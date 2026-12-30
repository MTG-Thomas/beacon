// Command beacon is the fresh Beacon manager: Postgres-backed, read-only
// northbound first. Device writes arrive as explicit follow-ups.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/callhome"
	"github.com/MTG-Thomas/beacon/manager/internal/enroll"
	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/live"
	"github.com/MTG-Thomas/beacon/manager/internal/metrics"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/store/pgstore"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "beacon:", err)
		os.Exit(1)
	}
}

func run(args []string, out, errOut io.Writer) error {
	if len(args) > 0 && args[0] == "pull-observation" {
		return runPullObservation(args[1:], out, errOut)
	}
	// Read-only device tools dispatch before serve flags: `beacon c1200
	// read` contacts exactly one explicit target and never starts the
	// server. Plain `beacon` (serve) never dials a device unless the
	// explicit --c1200-enable flag opts in.
	if len(args) > 0 && args[0] == "c1200" {
		return runC1200(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "gen-cert" {
		return runGenCert(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "cert" {
		return runCert(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "netconf-set" {
		return runNetconfSet(args[1:], out, errOut)
	}
	fs := flag.NewFlagSet("beacon", flag.ContinueOnError)
	fs.SetOutput(errOut)
	addr := fs.String("addr", "127.0.0.1:8080", "listen address (loopback by default)")
	seedN := fs.Int("seed-synthetic", 0, "preload N synthetic nodes (local fixtures only, 0 boots empty)")
	seedInstance := fs.String("seed-instance", "lab-sim", "instance label for synthetic seed nodes")
	seedOrg := fs.String("seed-org", "org-sim", "org label for synthetic seed nodes")
	pgDSNFlag := fs.String("pg-dsn", "", "Postgres DSN for the durable store (or BEACON_PG_DSN); empty boots the in-memory fake")
	pgWait := fs.Duration("pg-wait", 0, "wait for Postgres DNS and TCP availability before migrations (0 disables)")
	requireKeys := fs.Bool("require-jwt-keys", false, "refuse to start without configured BEACON_JWT_KEYS")
	callhomeAddr := fs.String("callhome-addr", "", "callhome TLS listen address (default empty = disabled; when set, loopback-only unless --callhome-allow-nonloopback)")
	callhomeCert := fs.String("callhome-cert", "", "path to manager TLS cert PEM for callhome (empty generates an ephemeral loopback cert)")
	callhomeKey := fs.String("callhome-key", "", "path to manager TLS key PEM for callhome (empty generates an ephemeral loopback cert)")
	callhomeAllowRemote := fs.Bool("callhome-allow-nonloopback", false, "explicitly allow a non-loopback callhome bind")
	c1200Enable := fs.Bool("c1200-enable", false, "opt-in one-shot read-only C1200 poll at startup (default disabled; explicit target only)")
	c1200BaseURL := fs.String("c1200-base-url", "", "explicit C1200 device origin, e.g. https://192.0.2.79 (required with --c1200-enable)")
	c1200TargetID := fs.String("c1200-target-id", "", "caller-assigned stable inventory node id (required with --c1200-enable)")
	c1200Pin := fs.String("c1200-pin-sha256", "", "hex leaf-cert SHA-256 pin (required with --c1200-enable unless --c1200-trust-bootstrap)")
	c1200Bootstrap := fs.Bool("c1200-trust-bootstrap", false, "temporary first-contact mode: report the leaf pin, then re-run pinned")
	c1200Instance := fs.String("c1200-instance", "", "inventory instance scope for the C1200 poll (default c1200)")
	c1200Org := fs.String("c1200-org", "", "inventory org scope for the C1200 poll (default c1200)")
	tlsAddrFlag := fs.String("tls-addr", "", "optional HTTPS listen address serving the same mux (or BEACON_TLS_ADDR; default empty = plain HTTP only)")
	tlsCertFlag := fs.String("tls-cert", "", "manager TLS cert PEM for the HTTPS listener (or BEACON_TLS_CERT; required with --tls-addr)")
	tlsKeyFlag := fs.String("tls-key", "", "manager TLS key PEM for the HTTPS listener (or BEACON_TLS_KEY; required with --tls-addr)")
	fleetFlag := fs.String("fleet-config", "", "site and switch manifest (or BEACON_FLEET_CONFIG, requires TLS and Postgres)")
	pnpCAFlag := fs.String("pnp-ca-pem", "", "CA PEM served at GET /pnp/ca/pem for pinned enrollment bootstrap (or BEACON_PNP_CA_PEM; empty disables the route)")
	labNetworkFlag := fs.String("lab-network", "", "LAB ONLY: seed one in-memory network id for the enrollment round trip (or BEACON_LAB_NETWORK; requires --pnp-ca-pem)")
	labNetworkName := fs.String("lab-network-name", "", "LAB ONLY: network-name advertised for --lab-network (or BEACON_LAB_NETWORK_NAME; default = network id)")
	labNetworkSecret := fs.String("lab-network-secret", "", "LAB ONLY: fixed synthetic access-key secret for --lab-network (base64url of >=16 bytes, or BEACON_LAB_NETWORK_SECRET; empty = random per boot, so a restart invalidates enrolled probes)")
	discoverEnable := fs.Bool("discover", false, "opt-in read-only discovery poller loop (default disabled; polls only allowlisted targets from --discover-config)")
	discoverConfig := fs.String("discover-config", "", "path to JSON discovery targets file (or BEACON_DISCOVER_CONFIG); required with --discover")
	reportWebhookURL := fs.String("report-webhook-url", "", "scheduled inventory snapshot webhook URL (Bifrost; or BEACON_REPORT_WEBHOOK_URL; default empty = disabled)")
	reportInterval := fs.Duration("report-interval", 15*time.Minute, "scheduled report snapshot interval (or BEACON_REPORT_INTERVAL; applies only with --report-webhook-url)")
	reportSecretFile := fs.String("report-webhook-secret-file", "", "path to file holding the webhook HMAC-SHA256 signing secret (or BEACON_REPORT_WEBHOOK_SECRET_FILE; empty = unsigned)")
	reportOrg := fs.String("report-org", "", "org scope for report snapshots (or BEACON_REPORT_ORG; empty = all orgs; requires --report-webhook-url)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *seedN < 0 || *seedN > 10000 {
		return errors.New("seed-synthetic must be 0..10000")
	}

	// Scheduled report webhook (to Bifrost): resolve flags/env and
	// fail fast on misconfiguration before any store or listener
	// work. Empty URL = disabled. The reporter itself is built and
	// started below, after the store and metrics registry exist.
	reportCfg, err := resolveReportSettings(*reportWebhookURL, *reportSecretFile, *reportOrg, *reportInterval, flagWasSet(fs, "report-interval"), os.Getenv)
	if err != nil {
		return err
	}
	if err := reportCfg.validate(); err != nil {
		return err
	}

	// Store selection: BEACON_PG_DSN (or --pg-dsn) selects the durable
	// Postgres store and applies embedded migrations at startup; empty
	// selects the in-memory fake for demos and unit tests. The DSN comes
	// from the environment/secret store and is never logged.
	dsn := strings.TrimSpace(os.Getenv("BEACON_PG_DSN"))
	if *pgDSNFlag != "" {
		dsn = strings.TrimSpace(*pgDSNFlag)
	}
	if *pgWait < 0 || *pgWait > 5*time.Minute || (*pgWait > 0 && dsn == "") {
		return errors.New("pg-wait must be 0..5m and requires a Postgres DSN when enabled")
	}
	keys, primaryKID, err := loadKeys(os.Getenv("BEACON_JWT_KEYS"))
	if err != nil {
		return err
	}
	if *requireKeys && len(keys) == 0 {
		return errors.New("require-jwt-keys requires at least one key in BEACON_JWT_KEYS")
	}
	tlsAddr := firstNonEmpty(strings.TrimSpace(*tlsAddrFlag), strings.TrimSpace(os.Getenv("BEACON_TLS_ADDR")))
	tlsCert := firstNonEmpty(strings.TrimSpace(*tlsCertFlag), strings.TrimSpace(os.Getenv("BEACON_TLS_CERT")))
	tlsKey := firstNonEmpty(strings.TrimSpace(*tlsKeyFlag), strings.TrimSpace(os.Getenv("BEACON_TLS_KEY")))
	if tlsAddr == "" && (tlsCert != "" || tlsKey != "") {
		return errors.New("tls-cert and tls-key require --tls-addr (or BEACON_TLS_ADDR)")
	}
	fleetPath := firstNonEmpty(strings.TrimSpace(*fleetFlag), strings.TrimSpace(os.Getenv("BEACON_FLEET_CONFIG")))
	fleetKeys := os.Getenv("BEACON_FLEET_KEYS")
	if fleetKeys != "" && fleetPath == "" {
		return errors.New("BEACON_FLEET_KEYS requires a fleet config")
	}
	if fleetPath != "" {
		if dsn == "" || tlsAddr == "" || tlsCert == "" || tlsKey == "" {
			return errors.New("fleet config requires Postgres and a TLS listener with certificate and key")
		}
		if firstNonEmpty(*labNetworkFlag, os.Getenv("BEACON_LAB_NETWORK"), *pnpCAFlag, os.Getenv("BEACON_PNP_CA_PEM")) != "" {
			return errors.New("fleet config and lab enrollment are mutually exclusive")
		}
	}
	var fleetSvc *fleet.Service
	var enrollStore enroll.Store
	backend := backendMemory
	var st store.Lister
	var applier callhome.Store
	if dsn != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second+*pgWait)
		defer cancel()
		pgs, err := pgstore.OpenWithWait(ctx, dsn, *pgWait)
		if err != nil {
			return err
		}
		defer func() { _ = pgs.Close() }()
		if fleetPath != "" {
			f, err := os.Open(fleetPath)
			if err != nil {
				return err
			}
			fleetSvc, err = fleet.Open(ctx, pgs, f, fleetKeys, keys)
			_ = f.Close()
			if err != nil {
				return err
			}
			enrollStore = pgs
		}
		st = pgs
		applier = pgs
		backend = backendPostgres
		if *seedN > 0 {
			for _, n := range fixtures.Nodes(*seedInstance, *seedOrg, *seedN) {
				if _, err := pgs.ApplyObservation(ctx, observationFromNode(n)); err != nil {
					return err
				}
			}
		}
	} else {
		mem := store.NewMemory()
		st = mem
		applier = mem
		if *seedN > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for _, n := range fixtures.Nodes(*seedInstance, *seedOrg, *seedN) {
				if err := mem.Upsert(ctx, n); err != nil {
					return err
				}
			}
		}
	}
	// Probe session registry is passive: it records replayed or observed
	// control-plane events and never dials devices.
	reg := session.New(nil)

	// One topology store backs both writers and readers: discovery ingests
	// neighbor evidence into it after completed polls, and the northbound
	// /api/v2/topology handler snapshots the same store.
	topoStore := topology.NewStore()

	// Metrics registry: discovery poll counters land here from the
	// poller loop's record point; /metrics serves them plus the cheap
	// live gauges. Created before discovery starts so no early poll is
	// missed.
	metricsReg := metrics.NewRegistry()

	// Scheduled inventory report webhook to Bifrost: disabled unless
	// a URL is configured (flag or env). The ticker stops on the
	// deferred Stop when run returns (after serveBoth drains on
	// SIGINT/SIGTERM). Bifrost owns delivery/email — no SMTP here.
	reporter, err := startReportReporter(context.Background(), st, metricsReg, reportCfg, out, errOut)
	if err != nil {
		return err
	}
	defer reporter.Stop()

	// Startup-line facts gathered below: explicit target count (one-shot
	// C1200 poll plus discovery targets), the bound callhome address,
	// and the live callhome Connection counter for /healthz. Counts and
	// addresses only — never credentials or DSNs.
	targetCount := 0
	callhomeBoundAddr := ""
	var callhomeConns func() int
	var relaySessions func() int
	// chServer is set when the callhome accept side is enabled; the
	// admin adapters below snapshot its active Probes (nil = none).
	var chServer *callhome.Server

	// Optional C1200 poll: one-shot, read-only, behind an explicit flag.
	// Default disabled: serve never dials a device unless --c1200-enable
	// names an explicit target. Credentials come from the environment and
	// are never logged.
	if *c1200Enable {
		if err := runC1200Poll(applier, c1200PollOptions{
			BaseURL:        strings.TrimSpace(*c1200BaseURL),
			TargetID:       strings.TrimSpace(*c1200TargetID),
			PinSHA256:      strings.TrimSpace(*c1200Pin),
			TrustBootstrap: *c1200Bootstrap,
			Instance:       strings.TrimSpace(*c1200Instance),
			Org:            strings.TrimSpace(*c1200Org),
			User:           strings.TrimSpace(os.Getenv("C1200_USER")),
			Password:       os.Getenv("C1200_PASSWORD"),
		}, out); err != nil {
			return err
		}
		targetCount++
	}

	// Optional discovery loop: read-only, allowlisted, behind an explicit
	// flag. Default disabled: serve never dials a device unless --discover
	// names a JSON targets file. Credentials come from the environment and
	// are never logged.
	if *discoverEnable {
		cfgPath := strings.TrimSpace(*discoverConfig)
		if cfgPath == "" {
			cfgPath = strings.TrimSpace(os.Getenv("BEACON_DISCOVER_CONFIG"))
		}
		dm, err := startDiscoverManager(context.Background(), applier, topoStore, discoveryPollObserver{reg: metricsReg}, cfgPath, 0, out)
		if err != nil {
			return err
		}
		defer dm.Stop()
		targetCount += len(dm.Targets())
	}

	// Callhome accept side: TLS listener presenting the manager cert,
	// disabled by default. When enabled the bind stays loopback-only
	// unless --callhome-allow-nonloopback explicitly opts in.
	if strings.TrimSpace(*callhomeAddr) != "" {
		ch, err := callhome.New(callhome.Config{
			Keys:             keys,
			Registry:         reg,
			Store:            applier,
			CertFile:         strings.TrimSpace(*callhomeCert),
			KeyFile:          strings.TrimSpace(*callhomeKey),
			AllowNonLoopback: *callhomeAllowRemote,
		})
		if err != nil {
			return err
		}
		ln, err := ch.Listen(strings.TrimSpace(*callhomeAddr))
		if err != nil {
			return err
		}
		defer ln.Close()
		// Bound address and Connection counter ride the structured
		// startup line and /healthz; no separate listening line.
		callhomeBoundAddr = ln.Addr().String()
		callhomeConns = ch.ActiveConnections
		relaySessions = ch.ActiveRelaySessions
		chServer = ch
		go func() {
			if err := ch.Serve(ln); err != nil {
				fmt.Fprintln(errOut, "beacon: callhome:", err)
			}
		}()
	}
	nbLog, applier := sseLogForStore(st, applier)

	// Lab enrollment lane: PnP CA bytes plus one seeded in-memory network.
	// Both routes stay unmounted unless configured, so the default mux is
	// byte-identical to the historical one.
	pnpCAPath := firstNonEmpty(strings.TrimSpace(*pnpCAFlag), strings.TrimSpace(os.Getenv("BEACON_PNP_CA_PEM")))
	caPEM, caSHA, err := loadCAPEM(pnpCAPath)
	if err != nil {
		return err
	}
	var issuer *labIssuer
	labNetwork := firstNonEmpty(strings.TrimSpace(*labNetworkFlag), strings.TrimSpace(os.Getenv("BEACON_LAB_NETWORK")))
	labName := firstNonEmpty(strings.TrimSpace(*labNetworkName), strings.TrimSpace(os.Getenv("BEACON_LAB_NETWORK_NAME")))
	labSecret := firstNonEmpty(strings.TrimSpace(*labNetworkSecret), strings.TrimSpace(os.Getenv("BEACON_LAB_NETWORK_SECRET")))
	if labSecret != "" && labNetwork == "" {
		return errors.New("lab-network-secret requires --lab-network (or BEACON_LAB_NETWORK)")
	}
	if labNetwork != "" {
		if len(caPEM) == 0 {
			return errors.New("lab-network requires --pnp-ca-pem (or BEACON_PNP_CA_PEM) for the pinned CA")
		}
		issuer, err = newLabIssuerWithSecret(labNetwork, labName, caSHA, labSecret)
		if err != nil {
			return err
		}
		// The synthetic access key joins the verifier so the enrolled
		// network's key is immediately usable on /api/v2. Only the key
		// id reaches the log; the secret never does.
		rawSecret, err := base64.RawURLEncoding.DecodeString(issuer.keySecret)
		if err != nil || len(rawSecret) < 16 {
			return errors.New("lab issuance: secret failed")
		}
		keys[issuer.keyID] = rawSecret
		fmt.Fprintf(out, "%s", enrollmentLogLine(issuer, caSHA))
	}

	// Frozen enrollment handler: /pnp/ca/pem (unauthenticated, trust is the
	// pinned SHA) + the vendor wizard parameter path behind Bearer auth.
	// Networks live in the narrow enroll store; --lab-network seeds one for
	// the synthetic round trip.
	var pnp http.Handler
	if len(caPEM) > 0 {
		ca, err := enroll.LoadCA(caPEM)
		if err != nil {
			return err
		}
		enrollStore = enroll.NewMemoryStore()
		if labNetwork == "" {
			return errors.New("pnp-ca-pem requires --lab-network (or BEACON_LAB_NETWORK) to seed an enrollment network")
		}
		if err := enrollStore.UpsertNetwork(context.Background(), enroll.Network{
			ID: labNetwork, Name: labName, OrgID: "lab",
		}); err != nil {
			return err
		}
		enrollIssuer := &enroll.Issuer{Store: enrollStore, CA: ca}
		// One store instance backs the wizard, the lab parameters lane
		// and the Go Probe initial-access extension: seed the lab key's
		// hash into the same store so a probe enrolled through either
		// issuance lane can exchange its key for a bootstrap token.
		// Only the hash is stored; the secret never reaches logs.
		if issuer != nil {
			if err := enrollStore.PutKey(context.Background(), enroll.KeyRecord{
				KeyID:        issuer.keyID,
				NetworkID:    labNetwork,
				OrgID:        "lab",
				SecretHash:   enroll.HashSecret(issuer.keySecret),
				CreatedAt:    time.Now().UTC(),
				NeverExpires: true,
			}); err != nil {
				return err
			}
		}
		pnp = (&enroll.Handler{Keys: keys, Issuer: enrollIssuer, CA: ca, PrimaryKID: primaryKID}).Handler()
	}

	// Read-only admin adapters over the one enrollment store instance
	// and (when enabled) the callhome server. Nil-safe: an unconfigured
	// PnP/callhome lane serves empty admin pages, never errors.
	networksAdmin := &networkAdminAdapter{
		store:       enrollStore,
		countProbes: registryProbeCounter(reg),
	}
	var activeProbesFn func() []callhome.ProbeSnapshot
	if chServer != nil {
		activeProbesFn = chServer.ActiveProbes
	}
	probesAdmin := &probeAdminAdapter{active: activeProbesFn, store: enrollStore}

	var agents *live.Hub
	if fleetSvc != nil {
		agents = live.New(fleetSvc, fleetSvc.Agents())
	}
	if agents != nil {
		keeping, stop := context.WithCancel(context.Background())
		defer stop()
		go agents.Keep(keeping, fleetSvc, out)
	}

	mux := buildMux(muxDeps{
		store: st, topo: topoStore, keys: keys, log: nbLog,
		caPEM: caPEM, issuer: issuer, pnp: pnp,
		networks: networksAdmin, probes: probesAdmin, fleet: fleetSvc, agents: agents,
		backend: backend, callhomeConns: callhomeConns,
		metricsReg: metricsReg, relaySessions: relaySessions,
	})

	// One cheap count for the structured startup line (serveBoth owns
	// the bound addresses; /healthz stays authoritative for health).
	startupCtx, startupCancel := context.WithTimeout(context.Background(), 5*time.Second)
	startupNodes := startupNodeCount(startupCtx, st)
	startupCancel()
	// The Postgres handle closes via the deferred pgs.Close above after
	// both listeners drain; the memory fake needs no close.
	return serveBoth(context.Background(), mux, *addr, tlsAddr, tlsCert, tlsKey,
		startupInfo{
			backend:      backend,
			callhomeAddr: callhomeBoundAddr,
			nodes:        startupNodes,
			keys:         len(keys),
			targets:      targetCount,
		}, out, nil)
}

// sseLogForStore selects the SSE event source for the wired backend. A
// Store that implements northbound.EventLog (memstore.Handle, pgstore.Store)
// serves replay straight from the durable outbox, so a restart-driven
// reconnect replays committed rows. The in-memory demo fake retains no
// outbox, so SSE falls back to a retaining MemoryLog fed by fanoutApplier:
// every ApplyObservation below fans out into both. Unit tests inject their
// own EventLog, so no database is ever needed there.
func sseLogForStore(st store.Lister, applier callhome.Store) (northbound.EventLog, callhome.Store) {
	if el, ok := st.(northbound.EventLog); ok {
		return el, applier
	}
	mlog := northbound.NewMemoryLog()
	return mlog, &fanoutApplier{base: applier, log: mlog}
}

// fanoutApplier feeds the in-memory SSE log alongside the non-retaining
// store. Both writes carry the same event identity the store assigned, so
// replay ids stay stable and ordered.
type fanoutApplier struct {
	base callhome.Store
	log  *northbound.MemoryLog
}

func (f *fanoutApplier) ApplyObservation(ctx context.Context, obs inventory.Observation) (store.Event, error) {
	ev, err := f.base.ApplyObservation(ctx, obs)
	if err != nil {
		return ev, err
	}
	_ = f.log.Publish(ctx, ev)
	return ev, nil
}

// observationFromNode folds a fixture/read-model node into a durable
// observation. Labels default to empty (no fabricated metadata).
func observationFromNode(n inventory.Node) inventory.Observation {
	return inventory.Observation{
		Key:           n.Key,
		Name:          n.Name,
		IP:            n.IP,
		Model:         n.Model,
		Type:          n.Type,
		Reachability:  n.Reachability,
		Health:        n.Health,
		Labels:        n.Labels,
		SchemaVersion: n.SchemaVersion,
		Source:        n.Source,
		LastSeen:      n.LastSeen,
	}
}

// firstNonEmpty returns the first non-empty string: explicit flags win
// over environment fallbacks.
func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// loadKeys parses BEACON_JWT_KEYS as "kid1:base64secret1,kid2:..." and
// returns the key set plus the primary kid (the first entry listed),
// which initial-access issuance signs with. Secrets stay in the
// environment/secret store, never in the repo. Empty input boots with
// zero keys (northbound returns 401 until keys arrive).
func loadKeys(raw string) (map[string][]byte, string, error) {
	keys := make(map[string][]byte)
	primary := ""
	if strings.TrimSpace(raw) == "" {
		return keys, primary, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		kid, b64, ok := strings.Cut(entry, ":")
		if !ok || strings.TrimSpace(kid) == "" || strings.TrimSpace(b64) == "" {
			return nil, "", errors.New("BEACON_JWT_KEYS must be kid:base64secret,...")
		}
		secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			secret, err = base64.RawURLEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil {
				return nil, "", errors.New("BEACON_JWT_KEYS secret must be base64")
			}
		}
		if len(secret) < 16 {
			return nil, "", errors.New("BEACON_JWT_KEYS secret must be at least 16 bytes")
		}
		kid = strings.TrimSpace(kid)
		if primary == "" {
			primary = kid
		}
		keys[kid] = secret
	}
	return keys, primary, nil
}
