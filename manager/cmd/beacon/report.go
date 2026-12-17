package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/metrics"
	"github.com/MTG-Thomas/beacon/manager/internal/reporting"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Scheduled inventory report webhook to Bifrost (see
// internal/reporting). Beacon posts a signed inventory snapshot
// on an interval; Bifrost owns delivery/email. There is no SMTP in
// Beacon. Default disabled: with no webhook URL the reporter is a
// no-op and serve behaves exactly as before.

// flagWasSet reports whether name was set explicitly on the flag set
// (flag defaults and env fallbacks do not count). It decides whether
// an env value may override a duration flag's default.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// reportSettings is the resolved flag/env configuration. Resolution
// is pure (see resolveReportSettings) so flag/env precedence and the
// fail-fast pairing rules are unit-testable without serving.
type reportSettings struct {
	URL        string
	Interval   time.Duration
	SecretFile string
	Org        string
}

// resolveReportSettings folds flags over BEACON_REPORT_* env values:
// an explicit flag wins, then the env, then the default (15m for the
// interval; empty/disabled for the rest). intervalFlagSet reports
// whether --report-interval was given explicitly, in which case the
// env interval is ignored. getenv is os.Getenv in production.
func resolveReportSettings(urlFlag, secretFileFlag, orgFlag string, intervalFlag time.Duration, intervalFlagSet bool, getenv func(string) string) (reportSettings, error) {
	s := reportSettings{
		URL:        firstNonEmpty(strings.TrimSpace(urlFlag), strings.TrimSpace(getenv("BEACON_REPORT_WEBHOOK_URL"))),
		Interval:   intervalFlag,
		SecretFile: firstNonEmpty(strings.TrimSpace(secretFileFlag), strings.TrimSpace(getenv("BEACON_REPORT_WEBHOOK_SECRET_FILE"))),
		Org:        firstNonEmpty(strings.TrimSpace(orgFlag), strings.TrimSpace(getenv("BEACON_REPORT_ORG"))),
	}
	if !intervalFlagSet {
		if raw := strings.TrimSpace(getenv("BEACON_REPORT_INTERVAL")); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil {
				return reportSettings{}, errors.New("--report-interval (or BEACON_REPORT_INTERVAL) must be a Go duration such as 15m")
			}
			s.Interval = d
		} else if s.Interval == 0 {
			s.Interval = reporting.DefaultInterval
		}
	}
	// An explicitly-set zero/negative interval is left untouched so
	// validate() rejects it when a URL is set, instead of silently
	// becoming the default.
	return s, nil
}

// validate enforces the pairing rules before any store or listener
// work: delivery settings without a webhook URL are a configuration
// error (a secret file alone must never look like signing is on),
// and with a URL the interval must be positive. URL syntax itself is
// validated by reporting.New.
func (s reportSettings) validate() error {
	if s.URL == "" {
		if s.SecretFile != "" {
			return errors.New("--report-webhook-secret-file requires --report-webhook-url (or BEACON_REPORT_WEBHOOK_URL)")
		}
		if s.Org != "" {
			return errors.New("--report-org requires --report-webhook-url (or BEACON_REPORT_WEBHOOK_URL)")
		}
		return nil
	}
	if s.Interval <= 0 {
		return errors.New("--report-interval must be positive when a report webhook URL is set")
	}
	return nil
}

// reportRunObserver adapts the metrics Registry to reporting's
// RunObserver port: one atomic increment per counted run.
type reportRunObserver struct {
	reg *metrics.Registry
}

func (o reportRunObserver) ObserveReportRun(outcome string) {
	o.reg.ObserveReportRun(outcome)
}

// startReportReporter loads the optional HMAC secret file, builds
// the Reporter over the same Lister the northbound reads, and starts
// its ticker. A disabled Reporter (empty URL) starts nothing and
// logs nothing. The enabled line carries interval and signed-ness
// only — never the URL (it may carry a token), never the secret or
// signature. Run logs go to errOut through the same sanitized logger
// reporting uses everywhere (status codes and counts only).
func startReportReporter(ctx context.Context, lister store.Lister, metricsReg *metrics.Registry, s reportSettings, out, errOut io.Writer) (*reporting.Reporter, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	var secret []byte
	if strings.TrimSpace(s.SecretFile) != "" {
		loaded, err := reporting.LoadSecretFile(s.SecretFile)
		if err != nil {
			return nil, err
		}
		secret = loaded
	}
	rep, err := reporting.New(reporting.Config{
		URL:      s.URL,
		Interval: s.Interval,
		Org:      s.Org,
		Secret:   secret,
		Lister:   lister,
		Observer: reportRunObserver{reg: metricsReg},
		// Skipped ticks may log concurrently with the active delivery.
		Logger: log.New(errOut, "beacon-manager report: ", 0).Printf,
	})
	if err != nil {
		return nil, err
	}
	if !rep.Enabled() {
		return rep, nil
	}
	if err := rep.Start(ctx); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "beacon-manager report webhook enabled interval=%s signed=%t\n", s.Interval, len(secret) > 0)
	return rep, nil
}
