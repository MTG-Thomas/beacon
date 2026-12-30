// Optional manager HTTPS listener plus graceful shutdown for both servers.
//
// Default disabled: without --tls-addr the binary serves exactly the
// historical plain-HTTP mux. When enabled, the SAME mux is served over TLS
// via tls.NewListener (min TLS 1.2) with http.Server timeouts matching the
// plain listener; SSE paths keep no absolute WriteTimeout on either. Both
// listeners start, both addresses are logged, and SIGINT/SIGTERM shuts
// both down (context cancel + Shutdown with timeout) before listeners and
// the store close.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
	"github.com/MTG-Thomas/beacon/manager/internal/enroll"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/live"
	"github.com/MTG-Thomas/beacon/manager/internal/metrics"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
	"github.com/MTG-Thomas/beacon/manager/internal/web"
)

// Backend names reported by /healthz and the startup line.
const (
	backendMemory   = "memory"
	backendPostgres = "postgres"
)

// serverTimeouts mirrors the historical plain-HTTP server: SSE is
// long-lived by design (15s keepalive comments below the 60s idle
// timeout, per-connection live queue, client/server close), while REST
// paths keep their own HandlerTimeout plus a 5s store ctx. Both listeners
// share them.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	idleTimeout       = 60 * time.Second
	shutdownTimeout   = 10 * time.Second
)

// muxDeps wires the shared mux. caPEM/issuer are nil/empty unless the lab
// enrollment lane is configured; the default mux is then byte-identical to
// the historical one.
type muxDeps struct {
	fleet  *fleet.Service
	agents *live.Hub // nil without enrolled agents
	store  store.Lister
	topo   *topology.Store
	keys   map[string][]byte
	log    northbound.EventLog
	caPEM  []byte
	issuer *labIssuer
	// networks/probes are the read-only admin sources behind
	// /api/v2/networks, /api/v2/probes and the matching UI pages.
	// Nil serves empty pages (existing deployments untouched).
	networks northbound.NetworkStore
	probes   northbound.ProbeStore
	// pnp is the frozen enrollment handler (/pnp/ca/pem + wizard params).
	// When nil, the lab lane serves the CA itself (tests and lab builds).
	pnp http.Handler
	now func() time.Time
	// backend names the store backend for /healthz ("memory" |
	// "postgres"); empty derives it from the concrete store type.
	backend string
	// callhomeConns reports live callhome Connections for /healthz;
	// nil reports zero (callhome accept disabled).
	callhomeConns func() int
	// metricsReg holds the discovery poll counters behind /metrics;
	// nil starts the handler at zero.
	metricsReg *metrics.Registry
	// relaySessions reports bound Relay Sessions for /metrics; nil
	// omits the gauge (no relay surface wired).
	relaySessions func() int
}

func buildMux(d muxDeps) *http.ServeMux {
	nb := &northbound.Server{Store: d.store, Topo: d.topo, Keys: d.keys, Log: d.log, Networks: d.networks, Probes: d.probes}
	mux := http.NewServeMux()
	// Liveness must keep working while Postgres is unavailable. Readiness
	// remains /healthz and includes the store ping.
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	var pinger store.Pinger
	if p, ok := d.store.(store.Pinger); ok {
		pinger = p
	}
	var counter store.NodeCounter
	if c, ok := d.store.(store.NodeCounter); ok {
		counter = c
	}
	mux.Handle("/healthz", newHealthHandler(healthConfig{
		Backend: healthBackend(d.backend, d.store),
		Pinger:  pinger,
		Counter: counter,
		Lister:  d.store,
		Conns:   d.callhomeConns,
	}))
	var outboxStats store.OutboxStats
	if o, ok := d.store.(store.OutboxStats); ok {
		outboxStats = o
	}
	// Unauthenticated scrape surface on the same (loopback-default)
	// listener as /healthz; see internal/metrics for the contract.
	mux.Handle("/metrics", metrics.NewHandler(metrics.Config{
		Registry:      d.metricsReg,
		Counter:       counter,
		Lister:        d.store,
		Outbox:        outboxStats,
		CallhomeConns: d.callhomeConns,
		RelaySessions: d.relaySessions,
		Now:           d.now,
	}))
	nbHandler := nb.Handler()
	mux.HandleFunc("/api/v2/nodes", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/nodes/", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/event-source", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/event-source/", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/topology", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/topology/", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/networks", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/networks/", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/probes", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/probes/", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/reports/inventory.csv", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/reports/inventory.csv/", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/reports/inventory.json", nbHandler.ServeHTTP)
	mux.HandleFunc("/api/v2/reports/inventory.json/", nbHandler.ServeHTTP)
	if d.pnp != nil {
		mux.Handle(enroll.CAPemPath, d.pnp)
		mux.Handle(enroll.CAPemPath+"/", d.pnp)
		mux.Handle(enroll.WizardPath, d.pnp)
		mux.Handle(enroll.WizardPath+"/", d.pnp)
		// Go Probe bootstrap extension (initialaccess.go in enroll):
		// same pnp handler, hence the same enrollment store instance.
		mux.Handle(enroll.InitialAccessPath, d.pnp)
		mux.Handle(enroll.InitialAccessPath+"/", d.pnp)
		// The lab parameters route is additive convenience; the frozen
		// CA and wizard paths come from the pnp handler above.
		mountLabIssuer(mux, d.issuer, d.keys, d.now)
	} else {
		mountPnP(mux, d.caPEM, d.issuer, d.keys, d.now)
	}
	// Fresh UI: server-rendered pages over the same Lister the API
	// reads, plus the read-only admin sources for /networks + /probes.
	web.MountWithAdmin(mux, d.store, d.networks, d.probes)
	if d.fleet != nil {
		mux.Handle(fleet.Path, d.fleet)
		// A nil *Hub in the interface would look like a live source.
		var agents web.LiveSource
		if d.agents != nil {
			mux.Handle(agentwire.Path, d.agents)
			agents = d.agents
		}
		web.MountFleet(mux, d.fleet, agents)
	} else {
		web.MountFleet(mux, nil, nil)
	}
	return mux
}

func newHTTPServer(addr string, mux http.Handler) *http.Server {
	return &http.Server{
		Addr:    addr,
		Handler: mux,
		// No absolute WriteTimeout: the SSE stream is long-lived by design
		// and bounded instead by 15s keepalive comments (below the 60s
		// IdleTimeout), the per-connection live queue with slow-consumer
		// disconnect, and client/server close. The REST paths keep their
		// own HandlerTimeout (10s) plus a 5s store ctx inside the handler.
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      0,
		IdleTimeout:       idleTimeout,
		BaseContext:       func(_ net.Listener) context.Context { return context.Background() },
	}
}

// tlsConfigForListener loads the manager cert/key pair for the optional
// TLS listener. Stdlib only, min TLS 1.2; the same cert backs both the
// HTTPS mux and the hostname the probe verifies after pinning the CA.
func tlsConfigForListener(certFile, keyFile string) (*tls.Config, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return nil, errors.New("tls-cert and tls-key must be set together with tls-addr")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("load manager TLS cert failed")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// startupInfo carries the non-secret facts for the single structured
// startup line: backend, listen addresses (bound, filled in by
// serveBoth), and counts. Counts only ever ride the line — never a DSN,
// key material, or credential.
type startupInfo struct {
	backend      string
	callhomeAddr string
	nodes        int64
	keys         int
	targets      int
}

// startupLogLine renders the one structured startup line from bound
// addresses (empty tlsAddr renders "-") and startupInfo counts.
func startupLogLine(info startupInfo, addr, tlsAddr string) string {
	backend := info.backend
	if backend == "" {
		backend = backendMemory
	}
	if tlsAddr == "" {
		tlsAddr = "-"
	}
	callhomeAddr := info.callhomeAddr
	if callhomeAddr == "" {
		callhomeAddr = "-"
	}
	return fmt.Sprintf("beacon-manager startup backend=%s addr=%s tls_addr=%s callhome_addr=%s nodes=%d keys=%d targets=%d\n",
		backend, addr, tlsAddr, callhomeAddr, info.nodes, info.keys, info.targets)
}

// serveBoth starts the plain-HTTP listener and, when tlsAddr is set, the
// TLS listener over the same mux. It emits the single structured startup
// line (bound addresses including the ephemeral port when :0 is used,
// backend, and counts from info) and blocks until SIGINT/SIGTERM or a
// listener error, then gracefully shuts both down with a timeout and
// closes the store. Serve errors from Shutdown (http.ErrServerClosed)
// are not failures.
func serveBoth(ctx context.Context, mux http.Handler, addr, tlsAddr, certFile, keyFile string, info startupInfo, out io.Writer, closeStore func() error) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("beacon: listen %s: %w", addr, err)
	}
	httpSrv := newHTTPServer(httpLn.Addr().String(), mux)

	var tlsLn net.Listener
	var tlsSrv *http.Server
	if strings.TrimSpace(tlsAddr) != "" {
		tlsCfg, err := tlsConfigForListener(certFile, keyFile)
		if err != nil {
			_ = httpLn.Close()
			return err
		}
		rawLn, err := net.Listen("tcp", tlsAddr)
		if err != nil {
			_ = httpLn.Close()
			return fmt.Errorf("beacon: listen %s: %w", tlsAddr, err)
		}
		tlsLn = tls.NewListener(rawLn, tlsCfg)
		tlsSrv = newHTTPServer(rawLn.Addr().String(), mux)
	}

	if closeStore == nil {
		closeStore = func() error { return nil }
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("beacon: http serve: %w", err)
		}
	}()
	if tlsSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tlsSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("beacon: tls serve: %w", err)
			}
		}()
	}

	tlsBoundAddr := ""
	if tlsLn != nil {
		tlsBoundAddr = tlsLn.Addr().String()
	}
	fmt.Fprintf(out, "%s", startupLogLine(info, httpLn.Addr().String(), tlsBoundAddr))

	select {
	case <-ctx.Done():
	case err := <-errCh:
		stop()
		shutdownBoth(httpSrv, tlsSrv)
		_ = closeStore()
		wg.Wait()
		return err
	}

	shutdownBoth(httpSrv, tlsSrv)
	_ = closeStore()
	wg.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

func shutdownBoth(httpSrv, tlsSrv *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	// Together, so one busy listener cannot use up the other's time.
	var wg sync.WaitGroup
	for _, srv := range []*http.Server{tlsSrv, httpSrv} {
		if srv != nil {
			wg.Go(func() { _ = srv.Shutdown(ctx) })
		}
	}
	wg.Wait()
}
