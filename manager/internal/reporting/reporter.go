package reporting

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Run outcomes. These are the closed label vocabulary of the
// beacon_report_runs_total{outcome} counter (see internal/metrics):
// "ok" (Bifrost accepted the snapshot), "error" (build, transport,
// or a terminal/exhausted HTTP failure), and "skipped" (a tick that
// arrived while the previous run was still in flight). "disabled" is
// returned by RunOnce on a disabled Reporter only and is never
// counted: a disabled reporter has no runs.
const (
	OutcomeOK       = "ok"
	OutcomeError    = "error"
	OutcomeSkipped  = "skipped"
	OutcomeDisabled = "disabled"
)

// Delivery defaults. One run makes at most DefaultMaxAttempts POSTs
// with bounded exponential backoff between attempts; each attempt
// carries its own HTTP timeout so a hung Bifrost cannot stall the
// scheduler loop.
const (
	DefaultInterval      = 15 * time.Minute
	DefaultHTTPTimeout   = 10 * time.Second
	DefaultMaxAttempts   = 3
	maxAttemptsCap       = 10
	DefaultBaseBackoff   = time.Second
	DefaultMaxBackoff    = 30 * time.Second
	defaultResponseDrain = 1 << 20
)

// RunObserver is the narrow observability port notified exactly once
// per counted run (ok, error, or skipped). Nil disables observability.
type RunObserver interface {
	ObserveReportRun(outcome string)
}

// Config wires one Reporter. URL empty disables the reporter
// entirely (New succeeds, RunOnce is a no-op, Start starts nothing).
// Interval zero selects DefaultInterval. Secret, when non-empty,
// signs every attempt with HMAC-SHA256 (see Sign); load it from a
// file with LoadSecretFile and never log it. Org scopes the snapshot
// (empty = all orgs). MaxRows/PageSize zero select the package
// defaults. HTTPClient nil selects a client with DefaultHTTPTimeout
// and redirects disabled; a supplied client is copied and keeps its
// redirect policy when it sets one (the no-follow default applies
// otherwise), and the per-attempt context timeout always applies.
type Config struct {
	URL         string
	Interval    time.Duration
	Org         string
	Secret      []byte
	Instance    string
	Lister      store.Lister
	MaxRows     int
	PageSize    int
	HTTPClient  *http.Client
	HTTPTimeout time.Duration
	MaxAttempts int
	BaseBackoff time.Duration
	MaxBackoff  time.Duration
	Now         func() time.Time
	Logger      func(format string, args ...any)
	Observer    RunObserver
	// Sleep waits out one retry backoff or until ctx is done. Tests
	// inject millisecond values through BaseBackoff/MaxBackoff and
	// keep the default timer sleep.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Reporter is the scheduled snapshot sender. It is safe for
// concurrent RunOnce calls: at most one delivery is ever in flight,
// and concurrent callers observe OutcomeSkipped instead of piling up.
type Reporter struct {
	enabled     bool
	url         string
	interval    time.Duration
	org         string
	secret      []byte
	instance    string
	lister      store.Lister
	maxRows     int
	pageSize    int
	client      *http.Client
	timeout     time.Duration
	maxAttempts int
	baseBackoff time.Duration
	maxBackoff  time.Duration
	now         func() time.Time
	logf        func(format string, args ...any)
	observer    RunObserver
	sleep       func(ctx context.Context, d time.Duration) error

	running atomic.Bool
	skipped atomic.Uint64

	runMu       sync.Mutex
	loopRunning bool
	loopCancel  context.CancelFunc
	wg          sync.WaitGroup // scheduler loop goroutine
	runWg       sync.WaitGroup // in-flight tick runs launched by the loop
}

// New validates cfg and returns a Reporter. Empty URL is the
// disabled-by-default path and always succeeds. With a URL set the
// configuration fails fast: the URL must be an absolute http(s) URL
// with a host and no embedded credentials (a credentialed URL would
// put a secret where only an endpoint belongs), the interval must be
// positive, and a Lister is required. Errors never echo the URL:
// it may carry a token query parameter.
func New(cfg Config) (*Reporter, error) {
	r := &Reporter{
		org:         strings.TrimSpace(cfg.Org),
		instance:    strings.TrimSpace(cfg.Instance),
		lister:      cfg.Lister,
		maxRows:     cfg.MaxRows,
		pageSize:    cfg.PageSize,
		timeout:     cfg.HTTPTimeout,
		maxAttempts: cfg.MaxAttempts,
		baseBackoff: cfg.BaseBackoff,
		maxBackoff:  cfg.MaxBackoff,
		now:         cfg.Now,
		logf:        cfg.Logger,
		observer:    cfg.Observer,
		sleep:       cfg.Sleep,
	}
	if len(cfg.Secret) > 0 {
		r.secret = append([]byte(nil), cfg.Secret...)
	}
	if r.maxRows <= 0 {
		r.maxRows = DefaultMaxRows
	}
	if r.pageSize <= 0 {
		r.pageSize = DefaultPageSize
	}
	if r.timeout <= 0 {
		r.timeout = DefaultHTTPTimeout
	}
	if r.maxAttempts <= 0 {
		r.maxAttempts = DefaultMaxAttempts
	}
	if r.baseBackoff <= 0 {
		r.baseBackoff = DefaultBaseBackoff
	}
	if r.maxBackoff <= 0 {
		r.maxBackoff = DefaultMaxBackoff
	}
	if r.maxBackoff < r.baseBackoff {
		r.maxBackoff = r.baseBackoff
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.logf == nil {
		r.logf = func(string, ...any) {}
	}
	if r.sleep == nil {
		r.sleep = sleepContext
	}
	if cfg.HTTPClient != nil {
		client := *cfg.HTTPClient
		if client.CheckRedirect == nil {
			client.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		r.client = &client
	} else {
		r.client = &http.Client{
			Timeout: r.timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return r, nil
	}
	if r.maxAttempts > maxAttemptsCap {
		return nil, fmt.Errorf("reporting: max attempts exceeds cap %d", maxAttemptsCap)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("reporting: report webhook URL must be an absolute http(s) URL")
	}
	if u.User != nil {
		return nil, errors.New("reporting: report webhook URL must not embed credentials")
	}
	if cfg.Interval < 0 {
		return nil, errors.New("reporting: report interval must not be negative")
	}
	r.interval = cfg.Interval
	if r.interval == 0 {
		r.interval = DefaultInterval
	}
	if cfg.Lister == nil {
		return nil, errors.New("reporting: lister is required when a report webhook URL is set")
	}
	r.enabled = true
	r.url = rawURL
	return r, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Enabled reports whether a webhook URL is configured.
func (r *Reporter) Enabled() bool { return r.enabled }

// Interval returns the configured tick interval (zero when disabled).
func (r *Reporter) Interval() time.Duration { return r.interval }

// Skipped returns how many ticks/runs were skipped because a
// delivery was already in flight. The same events increment
// beacon_report_runs_total{outcome="skipped"} through the observer.
func (r *Reporter) Skipped() uint64 { return r.skipped.Load() }

// RunOnce builds one snapshot and delivers it, applying the retry
// policy. It never overlaps itself: a call made while a delivery is
// in flight returns OutcomeSkipped immediately (counted, logged,
// never queued). A disabled Reporter returns OutcomeDisabled without
// touching the lister, the network, or the observer.
func (r *Reporter) RunOnce(ctx context.Context) string {
	if !r.enabled {
		return OutcomeDisabled
	}
	if !r.running.CompareAndSwap(false, true) {
		r.skipped.Add(1)
		r.observe(OutcomeSkipped)
		r.logf("run outcome=%s attempt=0 status=0 nodes=0 truncated=false", OutcomeSkipped)
		return OutcomeSkipped
	}
	defer r.running.Store(false)

	outcome := r.deliver(ctx)
	r.observe(outcome)
	return outcome
}

func (r *Reporter) observe(outcome string) {
	if r.observer != nil {
		r.observer.ObserveReportRun(outcome)
	}
}

// deliver runs one build+POST cycle and returns ok/error. Log lines
// carry only outcome, attempt, status, and aggregate counts — never
// the URL (which may carry a token), never the signature or secret,
// and never a transport error string (net/http errors embed the URL).
func (r *Reporter) deliver(ctx context.Context) string {
	payload, err := BuildPayload(ctx, r.lister, r.org, r.maxRows, r.pageSize, r.instance, r.now())
	if err != nil {
		r.logf("run outcome=%s attempt=0 status=0 nodes=0 truncated=false stage=build", OutcomeError)
		return OutcomeError
	}
	body, err := payload.Marshal()
	if err != nil {
		r.logf("run outcome=%s attempt=0 status=0 nodes=%d truncated=%t stage=marshal", OutcomeError, payload.Counts.Nodes, payload.Truncated)
		return OutcomeError
	}
	signature := Sign(r.secret, body)

	for attempt := 1; attempt <= r.maxAttempts; attempt++ {
		if ctx.Err() != nil {
			r.logf("run outcome=%s attempt=%d status=0 nodes=%d truncated=%t stage=context", OutcomeError, attempt, payload.Counts.Nodes, payload.Truncated)
			return OutcomeError
		}
		status, retryable := r.attempt(ctx, body, signature)
		if status >= 200 && status < 300 {
			r.logf("run outcome=%s attempt=%d status=%d nodes=%d truncated=%t", OutcomeOK, attempt, status, payload.Counts.Nodes, payload.Truncated)
			return OutcomeOK
		}
		if !retryable || attempt == r.maxAttempts || ctx.Err() != nil {
			r.logf("run outcome=%s attempt=%d status=%d nodes=%d truncated=%t", OutcomeError, attempt, status, payload.Counts.Nodes, payload.Truncated)
			return OutcomeError
		}
		if err := r.sleep(ctx, r.backoff(attempt)); err != nil {
			r.logf("run outcome=%s attempt=%d status=%d nodes=%d truncated=%t stage=context", OutcomeError, attempt, status, payload.Counts.Nodes, payload.Truncated)
			return OutcomeError
		}
	}
	return OutcomeError
}

// attempt makes one POST. It returns the HTTP status (0 when no
// response arrived) and whether a failure is retryable: 5xx and
// transport/timeout failures are; any other HTTP status (3xx, 4xx)
// is terminal — resending the identical signed body cannot fix a
// client's error. The response body is drained bounded and never
// logged or returned.
func (r *Reporter) attempt(ctx context.Context, body []byte, signature string) (int, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		// A request that cannot even be built (already validated
		// at New) is a configuration error, not a retryable one.
		// The parse error may embed the URL, so it is dropped.
		return 0, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "beacon-manager/report-webhook")
	if signature != "" {
		req.Header.Set(SignatureHeader, signature)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		// Transport failure or timeout (including our per-attempt
		// deadline): retryable unless the caller's ctx is done,
		// which the caller checks before sleeping/retrying. The
		// error text embeds the request URL and is never surfaced.
		return 0, true
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, defaultResponseDrain))
	if resp.StatusCode >= 500 {
		return resp.StatusCode, true
	}
	return resp.StatusCode, false
}

// backoff returns the bounded wait after the given 1-based attempt.
func (r *Reporter) backoff(attempt int) time.Duration {
	d := r.baseBackoff
	for i := 1; i < attempt; i++ {
		if d >= r.maxBackoff/2 {
			return r.maxBackoff
		}
		d *= 2
	}
	if d > r.maxBackoff {
		return r.maxBackoff
	}
	return d
}

// Start begins the ticker loop: one snapshot per interval, the first
// after one interval (no immediate burst at boot). Each tick launches
// RunOnce in its own goroutine guarded by the same no-overlap CAS
// RunOnce always applies, so ticks arriving during a slow delivery
// are counted as skipped instead of queueing deliveries. Start is a
// no-op on a disabled Reporter and an error when already running.
func (r *Reporter) Start(ctx context.Context) error {
	if !r.enabled {
		return nil
	}
	r.runMu.Lock()
	defer r.runMu.Unlock()
	if r.loopRunning {
		return errors.New("reporting: already running")
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.loopCancel = cancel
	r.loopRunning = true
	r.wg.Add(1)
	go r.serve(runCtx)
	return nil
}

func (r *Reporter) serve(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// No new runs are launched past this point, so
			// in-flight runs (the only runWg adders) drain here.
			r.runWg.Wait()
			return
		case <-ticker.C:
			r.runWg.Add(1)
			go func() {
				defer r.runWg.Done()
				_ = r.RunOnce(ctx)
			}()
		}
	}
}

// Stop cancels the scheduler context and waits for the loop and any
// in-flight delivery to finish. It is idempotent and safe when the
// Reporter was never started (or is disabled).
func (r *Reporter) Stop() {
	r.runMu.Lock()
	if !r.loopRunning {
		r.runMu.Unlock()
		return
	}
	cancel := r.loopCancel
	r.runMu.Unlock()
	cancel()
	r.wg.Wait()
	r.runMu.Lock()
	r.loopRunning = false
	r.loopCancel = nil
	r.runMu.Unlock()
}

// Running reports whether the scheduler loop is active.
func (r *Reporter) Running() bool {
	r.runMu.Lock()
	defer r.runMu.Unlock()
	return r.loopRunning
}
