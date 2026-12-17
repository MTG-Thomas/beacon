// Runtime command: `beacon-probe run` keeps one callhome Connection to the
// manager open (the Probe coming online), read-only with respect to devices.
//
// Sequence per Connection (see callhome.go):
// dial /callhome/ws/v2 with the pinned CA and the initial Bearer JWT,
// agent-hello with the enrolled UDI, then services-notification advertising
// netconf. While connected the existing client serves manager-initiated
// requests: Relay Sessions (session-request / termination-request, relay.go),
// NETCONF on controller channel 1 (serve.go, probe hello sent proactively),
// and periodic token-request refreshes whose reply rotates the cached Bearer
// used for the next dial. A dropped Connection reconnects with the
// deterministic bounded exponential backoff in callhome.go. SIGINT/SIGTERM
// (the ctx runRun installs) closes the Connection cleanly: the manager then
// flips the Probe Node offline.
//
// Initial Bearer JWT: --token-file (or BEACON_PROBE_TOKEN) wins when
// supplied, preserving the operator-token behavior exactly. Otherwise
// the probe exchanges its enrolled access key at the manager's
// documented Go Probe bootstrap extension
// (POST /controller/chagent/initial-access/access-tokens, see
// initialaccess.go — our invention, not vendor wire; native probes do
// not use it), re-fetches when the cached token expires, and discards
// the cached token after a failed dial or dropped Connection so every
// reconnect re-authenticates through the exchange (a manager restart
// or a deleted network is then refused at fetch time, not masked by a
// still-valid cached JWT). While connected, token-request refreshes
// (and, in fetch mode, a failed refresh falls back to the same
// re-fetch). Tokens and the enrollment
// secret never appear in logs or errors: log lines here are fixed
// phrases plus non-secret values (MAC, manager version) and the
// transport's own fixed-phrase errors, which never embed credentials.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/MTG-Thomas/beacon/go-probe/snmp"
)

// probeRunConfig carries one `run` invocation's inputs. Zero backoff values
// select the defaults (200ms base, 5s cap). TokenRefreshInterval 0 disables
// periodic refresh. Observation, when set, is the polled view served on the
// controller NETCONF channel; the CLI leaves it unset (run configures no
// poll target), so discovery gets get no fabricated data.
//
// Token empty selects fetch mode: the initial Bearer JWT is exchanged
// from the enrolled access key at the manager's initial-access
// extension (initialaccess.go). InitialAccessManager overrides the
// fetch origin only (the split-port lab topology, where the TLS mux
// and the callhome listener bind different ports); empty uses Manager,
// then Enrollment.Manager — the single-origin deployment where one
// manager address serves both.
type probeRunConfig struct {
	Enrollment           Enrollment
	Manager              string // override for Enrollment.Manager; empty uses it
	InitialAccessManager string // override for the token-fetch origin; empty uses Manager/Enrollment.Manager
	Token                string // initial Bearer JWT when supplied (token-file mode); empty = fetch mode, never logged
	MAC                  string
	BackoffBase          time.Duration
	BackoffCap           time.Duration
	TokenRefreshInterval time.Duration
	ServiceHost          string
	ServicePort          int
	Observation          *snmp.Observation

	// TokenFetcher exchanges the enrolled key for a Bearer JWT. Nil
	// selects fetchInitialToken; tests inject a stub. The returned
	// token is never logged.
	TokenFetcher func(ctx context.Context, manager string, e Enrollment) (string, error)
}

// tokenStore is the current Bearer JWT: the supplied or fetched one at
// start, rotated by every successful token-request. Guarded for the
// refresher goroutine. exp records the JWT expiry claim (0 = unknown,
// e.g. opaque test tokens) so fetch mode can re-fetch before a dial
// with a dead token.
type tokenStore struct {
	mu  sync.RWMutex
	t   string
	exp int64
}

func (s *tokenStore) get() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.t
}

func (s *tokenStore) set(t string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.t = t
	s.exp = tokenExpiryUnix(t)
}

// clear drops the cached token. Fetch mode calls it after a failed dial
// or a dropped Connection so the next attempt re-authenticates through
// the initial-access exchange instead of redialing with a token the
// manager may have stopped accepting (restart with rotated keys, or a
// deleted network whose bootstrap must now refuse).
func (s *tokenStore) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.t = ""
	s.exp = 0
}

// needsFetch reports whether a fetch-mode dial must exchange a fresh
// token first: none cached, or the cached JWT expired (with a small
// safety margin so a token never dies mid-upgrade).
func (s *tokenStore) needsFetch(now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.t == "" {
		return true
	}
	if s.exp <= 0 {
		return false
	}
	return now.Unix() >= s.exp-30
}

// probeRuntime is one runProbe execution: config plus a serialized log sink
// (the token refresher goroutine and the connection loop both log).
type probeRuntime struct {
	cfg   probeRunConfig
	out   io.Writer
	logMu sync.Mutex
	store *tokenStore
}

func (r *probeRuntime) log(msg string) {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	fmt.Fprintf(r.out, "beacon-probe run: %s\n", msg)
}

// netconfHandler wraps ControllerServe.Handle for the long-lived
// Connection: a message the controller cannot serve (no observation
// configured, RPC before hello, malformed hello) drops that message without
// tearing down the Connection, and no data is ever fabricated. Framing
// failures are sticky stream corruption and stay fatal to the Connection.
func (r *probeRuntime) netconfHandler(serve *ControllerServe) func(channel uint32, payload []byte) ([][]byte, error) {
	return func(channel uint32, payload []byte) ([][]byte, error) {
		out, err := serve.Handle(channel, payload)
		if err != nil {
			if errors.Is(err, ErrNETCONFMessageTooLarge) || errors.Is(err, ErrNETCONFDelimiterInBody) {
				return nil, err
			}
			return nil, nil
		}
		return out, nil
	}
}

// netconfService builds the advertised netconf service entry. The values
// describe an endpoint for parity with the observed services-notification
// shape (api-version 1.0, TCP); NETCONF bytes actually ride channel 1 of
// the callhome Connection, and run opens no listening socket.
func netconfService(manager, hostOverride string, portOverride int) Service {
	host := hostOverride
	port := portOverride
	if u, err := managerURL(manager); err == nil {
		if host == "" {
			host = u.Hostname()
		}
		if port == 0 {
			port = 443
			if p := u.Port(); p != "" {
				if n, err := strconv.Atoi(p); err == nil {
					port = n
				}
			}
		}
	}
	if port == 0 {
		port = 8443
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return Service{
		Type: "netconf",
		Transport: Transport{
			APIVersion: "1.0",
			FQDNOrIP:   host,
			Port:       port,
			Protocol:   "TCP",
		},
	}
}

// validate fails closed on unusable runtime inputs. Error strings are
// fixed phrases: they never echo the token, the enrollment secret, or the
// CA bytes. It returns the resolved callhome manager, the resolved
// initial-access (token fetch) manager, and the parsed MAC. In fetch
// mode (Token empty) the enrolled key pair must be present; in
// token-file mode the supplied token must be well-formed and the fetch
// origin is resolved but unused.
func (r *probeRuntime) validate() (manager, iaManager, mac string, err error) {
	e := r.cfg.Enrollment
	manager = r.cfg.Manager
	if manager == "" {
		manager = e.Manager
	}
	if _, err := managerURL(manager); err != nil {
		return "", "", "", err
	}
	iaManager = strings.TrimSpace(r.cfg.InitialAccessManager)
	if iaManager == "" {
		iaManager = manager
	}
	if _, err := managerURL(iaManager); err != nil {
		return "", "", "", err
	}
	if e.ProductID == "" || e.NetworkID == "" || e.Version == "" {
		return "", "", "", errors.New("enrollment state is incomplete for run")
	}
	sum := sha256.Sum256([]byte(e.CAPEM))
	if !strings.EqualFold(hex.EncodeToString(sum[:]), e.CASHA256) {
		return "", "", "", errors.New("stored CA SHA256 mismatch")
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(e.CAPEM)) {
		return "", "", "", errors.New("invalid stored CA")
	}
	if r.cfg.Token != "" {
		if !bearerTokenChars(r.cfg.Token) {
			return "", "", "", errors.New("callhome token is invalid")
		}
	} else if e.KeyID == "" || e.Secret == "" {
		// Fetch mode needs the enrolled key pair; without it there is
		// no way to obtain the initial Bearer JWT.
		return "", "", "", errors.New("callhome token is invalid")
	}
	parsed, perr := net.ParseMAC(strings.TrimSpace(r.cfg.MAC))
	if perr != nil {
		return "", "", "", errors.New("run requires a valid --mac")
	}
	mac = parsed.String()
	if r.cfg.BackoffBase < 0 || r.cfg.BackoffCap < 0 {
		return "", "", "", errors.New("run backoff must not be negative")
	}
	base, capDur := r.cfg.BackoffBase, r.cfg.BackoffCap
	if base == 0 {
		base = 200 * time.Millisecond
	}
	if capDur == 0 {
		capDur = 5 * time.Second
	}
	if capDur < base {
		return "", "", "", errors.New("run backoff cap must be >= base")
	}
	r.cfg.BackoffBase, r.cfg.BackoffCap = base, capDur
	if r.cfg.TokenRefreshInterval < 0 {
		return "", "", "", errors.New("run token refresh interval must not be negative")
	}
	if r.cfg.ServicePort < 0 || r.cfg.ServicePort > 65535 {
		return "", "", "", errors.New("run requires a valid --service-port")
	}
	return manager, iaManager, mac, nil
}

// waitBackoff sleeps for d or reports false when ctx ends first.
func waitBackoff(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// fetchToken exchanges the enrolled key at iaManager via the
// configured fetcher (fetchInitialToken by default). The error is a
// fixed phrase by construction in initialaccess.go.
func (r *probeRuntime) fetchToken(ctx context.Context, iaManager string) (string, error) {
	fetch := r.cfg.TokenFetcher
	if fetch == nil {
		fetch = fetchInitialToken
	}
	return fetch(ctx, iaManager, r.cfg.Enrollment)
}

// runProbe is the testable core of `beacon-probe run`: connect, serve, and
// reconnect until ctx ends (clean nil) or configuration is unusable. It is
// read-only toward devices: Relay Sessions splice manager-requested bytes,
// NETCONF serves the configured observation (or nothing), and nothing here
// polls, scans, or writes to a device on its own initiative.
func runProbe(ctx context.Context, cfg probeRunConfig, out io.Writer) error {
	r := &probeRuntime{cfg: cfg, out: out, store: &tokenStore{t: cfg.Token, exp: tokenExpiryUnix(cfg.Token)}}
	manager, iaManager, mac, err := r.validate()
	if err != nil {
		return err
	}
	// Fetch mode (no operator token supplied): the initial Bearer JWT
	// comes from the enrolled key. Token-file mode never fetches here;
	// token-request keeps that token fresh exactly as before.
	fetchMode := cfg.Token == ""
	e := r.cfg.Enrollment
	udi := UDI{
		DevicePID: e.ProductID,
		DeviceSN:  e.NetworkID,
		PID:       e.ProductID,
		SN:        e.NetworkID,
		VID:       e.Version,
	}
	services := []Service{netconfService(manager, r.cfg.ServiceHost, r.cfg.ServicePort)}

	attempt := 0
	for ctx.Err() == nil {
		if fetchMode && r.store.needsFetch(time.Now()) {
			tok, ferr := r.fetchToken(ctx, iaManager)
			if ferr != nil {
				if ctx.Err() != nil {
					return nil
				}
				// Fetch errors are fixed phrases (HTTP status or a
				// generic failure) by construction, safe to log;
				// the secret and any peer body never reach here.
				r.log(fmt.Sprintf("initial token fetch failed (%v); retrying", ferr))
				delay := BackoffDelay(attempt, r.cfg.BackoffBase, r.cfg.BackoffCap)
				attempt++
				if !waitBackoff(ctx, delay) {
					return nil
				}
				continue
			}
			r.store.set(tok)
			r.log("initial token acquired")
		}
		client, version, err := Establish(ctx, EstablishConfig{
			Manager:  manager,
			CAPEM:    e.CAPEM,
			Token:    r.store.get(),
			MAC:      mac,
			UDI:      udi,
			Version:  e.Version,
			Services: services,
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// Establish errors are fixed phrases by construction in
			// ws.go/callhome.go (HTTP status or generic failure, never
			// the token or secret), so they are safe to log verbatim.
			r.log(fmt.Sprintf("connection failed (%v); reconnecting", err))
			if fetchMode {
				// The cached bootstrap token was refused (or the
				// dial never completed); discard it so the next
				// attempt re-exchanges the enrolled key rather
				// than retrying a dead token until its expiry.
				r.store.clear()
			}
			delay := BackoffDelay(attempt, r.cfg.BackoffBase, r.cfg.BackoffCap)
			attempt++
			if !waitBackoff(ctx, delay) {
				return nil
			}
			continue
		}
		attempt = 0
		r.log(fmt.Sprintf("connected mac=%s manager-version=%q", mac, version))

		// NETCONF on controller channel 1: attach the serve surface before
		// the proactive probe hello so a fast manager hello cannot race
		// the handler install (Establish returns after services, the
		// manager cannot have NETCONF bytes for us before then in the
		// observed sequence).
		serve := NewControllerServe()
		if r.cfg.Observation != nil {
			serve.SetObservation(*r.cfg.Observation)
		}
		client.SetNETCONFHandler(r.netconfHandler(serve))
		client.OnToken(r.store.set)
		helloWire, herr := ProbeHelloWire()
		if herr == nil {
			herr = client.SendNETCONF(1, helloWire)
		}
		if herr != nil {
			r.log("connection ended; reconnecting")
			if fetchMode {
				r.store.clear()
			}
			_ = client.Close()
			delay := BackoffDelay(attempt, r.cfg.BackoffBase, r.cfg.BackoffCap)
			attempt++
			if !waitBackoff(ctx, delay) {
				return nil
			}
			continue
		}

		stopRefresh := r.startTokenRefresher(ctx, client, fetchMode, iaManager)
		waitCh := make(chan error, 1)
		go func() { waitCh <- client.Wait() }()
		select {
		case <-ctx.Done():
			stopRefresh()
			_ = client.Close()
			<-waitCh
			r.log("shutdown complete")
			return nil
		case <-waitCh:
			stopRefresh()
			_ = client.Close()
			if ctx.Err() != nil {
				r.log("shutdown complete")
				return nil
			}
			r.log("connection ended; reconnecting")
			if fetchMode {
				// Re-authenticate through the bootstrap exchange
				// on the next dial: a manager restart (or a
				// deleted network) is then detected at fetch
				// time instead of being masked by a still-valid
				// cached JWT. token-request rotation served
				// this Connection only.
				r.store.clear()
			}
			delay := BackoffDelay(attempt, r.cfg.BackoffBase, r.cfg.BackoffCap)
			attempt++
			if !waitBackoff(ctx, delay) {
				return nil
			}
		}
	}
	return nil
}

// startTokenRefresher launches the periodic token-request loop for one
// Connection and returns its stop function. A failed refresh is logged with
// a fixed phrase (never the token or the manager's error text) and the
// current Connection is kept; the cached token is replaced only by a
// successful manager reply. In fetch mode a failed token-request falls
// back to re-fetching from the initial-access extension, so an expired
// cached token heals without waiting for the Connection to drop.
func (r *probeRuntime) startTokenRefresher(ctx context.Context, client *Client, fetchMode bool, iaManager string) func() {
	interval := r.cfg.TokenRefreshInterval
	if interval <= 0 {
		return func() {}
	}
	// runCtx is cancelled by stop so a refresh blocked on a silent peer
	// unblocks immediately instead of holding shutdown/reconnect open.
	runCtx, cancelRun := context.WithCancel(ctx)
	done := make(chan struct{})
	var once sync.Once
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-runCtx.Done():
				return
			case <-ticker.C:
				rctx, cancel := context.WithTimeout(runCtx, 20*time.Second)
				_, err := client.RefreshToken(rctx)
				cancel()
				if err != nil && runCtx.Err() == nil {
					if fetchMode {
						// Re-fetch fallback: errors are fixed
						// phrases, safe to log without detail.
						fctx, fcancel := context.WithTimeout(runCtx, 20*time.Second)
						tok, ferr := r.fetchToken(fctx, iaManager)
						fcancel()
						if ferr == nil {
							// setToken also fires OnToken, keeping
							// the runtime store in sync.
							client.setToken(tok)
							continue
						}
					}
					r.log("token refresh failed")
				}
			}
		}
	}()
	return func() {
		once.Do(func() {
			close(done)
			cancelRun()
		})
		wg.Wait()
	}
}

// errNoBearerToken marks "no operator token supplied" so runRun can
// select fetch mode instead of failing. It is a fixed phrase carrying
// no credential material.
var errNoBearerToken = errors.New("no operator Bearer token supplied")

// loadBearerToken resolves the operator-supplied initial Bearer JWT:
// --token-file wins over BEACON_PROBE_TOKEN. When neither is supplied
// it returns errNoBearerToken and runRun proceeds in fetch mode (the
// enrolled key is exchanged at the initial-access extension). The
// value is never returned in an error string.
func loadBearerToken(tokenFile string) (string, error) {
	if strings.TrimSpace(tokenFile) != "" {
		data, err := readPrivate(tokenFile)
		if err != nil {
			return "", err
		}
		tok := strings.TrimSpace(string(data))
		if !bearerTokenChars(tok) {
			return "", errors.New("callhome token is invalid")
		}
		return tok, nil
	}
	if tok := strings.TrimSpace(os.Getenv("BEACON_PROBE_TOKEN")); tok != "" {
		if !bearerTokenChars(tok) {
			return "", errors.New("callhome token is invalid")
		}
		return tok, nil
	}
	return "", errNoBearerToken
}

// defaultMAC picks the first up, non-loopback interface MAC. With no such
// interface the operator must pass --mac explicitly; no identity is
// fabricated.
func defaultMAC() (string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", errors.New("run requires --mac")
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(ifc.HardwareAddr) == 0 {
			continue
		}
		return ifc.HardwareAddr.String(), nil
	}
	return "", errors.New("run requires --mac (no non-loopback interface MAC found)")
}

// runRun implements `beacon-probe run`: load enrollment state, resolve the
// initial Bearer JWT (operator token-file/env when supplied, else the
// initial-access fetch from the enrolled key), and keep a callhome
// Connection open until SIGINT or SIGTERM. Read-only toward devices;
// see runProbe.
func runRun(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(out)
	state := fs.String("state", "state", "private state directory holding enrollment.json (Linux: mode 0700)")
	tokenFile := fs.String("token-file", "", "private file holding the initial Bearer JWT (or set BEACON_PROBE_TOKEN); when omitted, the token is fetched from the manager using the enrolled key")
	manager := fs.String("manager", "", "override the enrolled manager hostname or host:port (callhome dial)")
	initialAccessManager := fs.String("initial-access-manager", "", "override the initial-access token-fetch hostname or host:port (default: --manager, else the enrolled manager; set for split-port lab topologies)")
	macFlag := fs.String("mac", "", "probe MAC for agent-hello (default: first non-loopback interface MAC)")
	backoffBase := fs.Duration("backoff-base", 200*time.Millisecond, "reconnect backoff base delay")
	backoffCap := fs.Duration("backoff-cap", 5*time.Second, "reconnect backoff cap delay")
	refreshEvery := fs.Duration("token-refresh-interval", 30*time.Minute, "periodic token-request refresh interval (0 disables)")
	serviceHost := fs.String("service-host", "", "advertised NETCONF service host (default: manager hostname)")
	servicePort := fs.Int("service-port", 8443, "advertised NETCONF service port (advertised only; NETCONF rides the callhome channel)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	e, err := loadState(*state)
	if err != nil {
		return err
	}
	token, err := loadBearerToken(*tokenFile)
	if errors.Is(err, errNoBearerToken) {
		// Fetch mode: runProbe exchanges the enrolled key for the
		// initial Bearer JWT (and re-fetches on expiry).
		token = ""
	} else if err != nil {
		return err
	}
	mac := strings.TrimSpace(*macFlag)
	if mac == "" {
		mac, err = defaultMAC()
		if err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runProbe(ctx, probeRunConfig{
		Enrollment:           e,
		Manager:              strings.TrimSpace(*manager),
		InitialAccessManager: strings.TrimSpace(*initialAccessManager),
		Token:                token,
		MAC:                  mac,
		BackoffBase:          *backoffBase,
		BackoffCap:           *backoffCap,
		TokenRefreshInterval: *refreshEvery,
		ServiceHost:          strings.TrimSpace(*serviceHost),
		ServicePort:          *servicePort,
	}, out)
}
