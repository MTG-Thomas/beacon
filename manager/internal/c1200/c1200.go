// Package c1200 implements a READ-ONLY driver for the Cisco C1200 web XML
// API (parity P0 step 3).
//
// Read-only XML sequence:
//
//	GET /System.xml?action=login&user=..&password=..   (sets a session cookie)
//	GET /wcd?{IPv4InterfaceList}                       (reads the IPv4 list)
//	GET /wcd?{SystemResources}{SystemGlobalSetting}    (reads system info)
//	GET /wcd?{FullInterfaceList}                       (reads all interfaces)
//	GET /wcd?{LLDPMEDNeighborList}                     (reads LLDP neighbors)
//	GET /wcd?{CDPNeighborList}                         (reads CDP neighbors)
//	GET /wcd?{ARPList}                                 (reads ARP entries)
//	GET /System.xml?action=logout                      (releases the session)
//
// The IPv4 read (Read) keeps its original contract. ReadSystem,
// ReadInterfaces, and ReadNeighbors share the same login/logout/pin path
// through one section reader; they are read-only too. ReadAll runs every
// view (system, full interfaces, IPv4, LLDP, CDP, ARP) in ONE login
// session and merges them into one inventory batch plus topology
// observations; any absent section fails the whole read closed.
//
// Responses are XML documents shaped like:
//
//	<ResponseData>
//	  <ActionStatus><statusCode>0</statusCode>...</ActionStatus>
//	  <DeviceConfiguration><IPv4InterfaceList>...</IPv4InterfaceList></DeviceConfiguration>
//	</ResponseData>
//
// The driver sends no SET, config, firmware, or any other write: login and
// logout are the session reads the device requires around the wcd read.
//
// Safety properties (all enforced, all covered by tests):
//
//   - Explicit target only: BaseURL names one https host. There is no sweep,
//     no subnet scan, no broadcast, and no default address.
//   - Stable identity: TargetID is caller-assigned and becomes the inventory
//     node id. IP addresses alone are never identity.
//   - TLS leaf pinning: the switch presents a self-signed leaf, so WebPKI
//     cannot apply. Exact-pin mode (PinSHA256) rejects any leaf whose
//     SHA-256 differs. TrustBootstrap is a documented, temporary
//     first-contact escape hatch: it accepts the presented leaf, reports it
//     as ObservedPinSHA256, and the operator must then re-run in exact-pin
//     mode. Verification is never silently skipped.
//   - Parser limits: standard documents over 64 KiB are rejected;
//     neighbor views (LLDP/CDP/ARP) accept up to 2 MiB (a busy switch
//     reports ~120 LLDP / ~280 ARP rows) under the same strict,
//     DTD-rejecting decoder, with 2 MiB as the hard absolute maximum
//     for any document. ARP is enrichment-only: an oversize ARP view
//     drops ARP evidence (flagged on the result) instead of failing
//     the poll. Other ARP failures (absent section, malformed XML,
//     non-zero status) still fail closed. Unknown entities fail
//     closed (strict decoding), and non-zero statusCode is an error.
//   - Transport limits: 6 s default timeouts, no proxy, no redirects
//     (fail closed), cookie jar for the login session only.
//   - Credentials (user/password) appear only in the login query string on
//     the wire. They are never logged, never returned in errors or results,
//     and transport errors are sanitized to a redacted URL before return.
//
// All peers in tests are synthetic loopback httptest TLS servers with
// generated certs. No hardware, real credentials, captures, or secrets.
package c1200

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// Limits and wire constants.
const (
	// MaxDocumentBytes caps standard-view XML documents (login, system,
	// interfaces, IPv4) at 64 KiB, matching the observed operator script.
	MaxDocumentBytes = 64 * 1024
	// MaxNeighborDocumentBytes caps neighbor-view documents (LLDP, CDP,
	// ARP) at 2 MiB: a busy switch reports ~120 LLDP and ~280 ARP rows,
	// which overflow 64 KiB. The strict DTD-rejecting decoder still
	// applies, and reads never buffer more than cap+1 bytes.
	MaxNeighborDocumentBytes = 2 * 1024 * 1024
	// MaxAbsoluteDocumentBytes is the hard maximum for any document.
	MaxAbsoluteDocumentBytes = MaxNeighborDocumentBytes
	// MaxTargetIDLen bounds a caller-assigned target id so every derived
	// node id fits inventory's 128-byte key part. Derived ids append
	// "/interface/<segment>" (longest template) or "/ipv4/<segment>" to
	// the target id, so validation reserves room for the longest suffix
	// template plus a 32-byte interface segment (the longest observed
	// device interface name is 28 bytes). A target id at this limit with
	// any observed-length segment still fits within 128 bytes; longer
	// device segments fail observation validation closed rather than
	// truncating identity.
	MaxTargetIDLen = inventory.MaxKeyPartLen - len("/interface/") - 32
	// DefaultTimeout applies to dial, TLS handshake, headers, and the
	// whole request, matching the observed 6 s timeouts.
	DefaultTimeout = 6 * time.Second
	// wcdQuery selects the IPv4 interface list view, as observed.
	wcdQuery = "{IPv4InterfaceList}"
	// wcdSystemQuery selects the system global setting view (live capture).
	wcdSystemQuery = "{SystemResources}{SystemGlobalSetting}"
	// wcdFullInterfaceQuery selects the full interface list view.
	wcdFullInterfaceQuery = "{FullInterfaceList}"
	// wcdLLDPQuery selects the LLDP-MED neighbor list view.
	wcdLLDPQuery = "{LLDPMEDNeighborList}"
	// wcdCDPQuery selects the CDP neighbor list view.
	wcdCDPQuery = "{CDPNeighborList}"
	// wcdARPQuery selects the ARP list view.
	wcdARPQuery = "{ARPList}"
	// maxStatusMessage keeps device status text bounded in errors.
	maxStatusMessage = 128
)

// Sentinel errors for transport policy. Credential-bearing failures are
// rebuilt as sanitized errors; these sentinels carry no request details.
var errNoRedirect = errors.New("c1200: redirects are not followed")

// errDocumentTooLarge marks a document-cap rejection so the ARP
// enrichment-only path can distinguish oversize (drop evidence, poll
// still completes) from every other failure (fail closed).
var errDocumentTooLarge = errors.New("c1200: document too large")

// ErrLogin matches a read whose login the switch answered but did not accept.
// Retrying the same credentials could lock the account.
var ErrLogin = errors.New("c1200: login was not accepted")

type loginError struct{ error }

func (e loginError) Unwrap() error        { return e.error }
func (e loginError) Is(target error) bool { return target == ErrLogin }

// Config wires one read-only C1200 client. Zero value is not usable:
// BaseURL and TargetID are required.
type Config struct {
	// BaseURL is the explicit device origin, e.g. "https://192.0.2.79".
	// Only https is accepted. Embedded userinfo is rejected.
	BaseURL string
	// TargetID is the caller-assigned stable inventory node id for the
	// device. IP addresses alone are never identity.
	TargetID string
	// Instance scopes inventory keys. Empty selects "c1200".
	Instance string
	// Org scopes inventory keys. Empty selects "c1200".
	Org string
	// PinSHA256 is the hex-encoded SHA-256 of the expected leaf
	// certificate (DER bytes). Required unless TrustBootstrap is set.
	PinSHA256 string
	// TrustBootstrap accepts the presented leaf on first contact and
	// reports it as ObservedPinSHA256. Temporary only: persist the
	// observed pin and re-run in exact-pin mode. Never the default.
	TrustBootstrap bool
	// Timeout bounds dial, handshake, headers, and whole requests.
	// Non-positive selects DefaultTimeout.
	Timeout time.Duration
	// Now stamps observations. Nil selects time.Now.
	Now func() time.Time
	// CBS selects the Cisco Business 250/350 XML dialect: the session path
	// prefix comes from GET / and credentials use the encrypted login
	// handshake. The zero value keeps the C1200 wire contract unchanged.
	CBS bool
	// SG selects the Cisco SG300 XML dialect: a two-hop session path
	// discovery, encrypted login without a login token, lowercase wcd views
	// and the SG300 port table. Mutually exclusive with CBS.
	SG bool
}

// Client is one pinned, cookie-holding C1200 reader. It is safe for
// sequential use; concurrent Read calls share the cookie jar.
type Client struct {
	cfg      Config
	base     *url.URL
	pin      []byte
	http     *http.Client
	mu       sync.Mutex
	pathMu   sync.Mutex
	prefix   string
	observed string
}

const (
	// cbsSystemFile is the XML action endpoint below the CBS session prefix.
	cbsSystemFile = "/system.xml"
	// cbsWCDFile is the CBS section reader endpoint below the session prefix.
	cbsWCDFile = "/device/wcd"
	// cbsCoreMetadataPath is the fixed suffix of the initial CBW path redirect.
	cbsMetadataFile = "log_off_page.htm"
)

// New validates cfg and builds the pinned transport. It performs no I/O.
func New(cfg Config) (*Client, error) {
	return newClient(cfg)
}

// parseBaseURL validates the explicit target origin.
func parseBaseURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("c1200: base-url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("c1200: invalid base-url: %v", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("c1200: base-url must be https")
	}
	if u.Host == "" {
		return nil, errors.New("c1200: base-url must name a host")
	}
	if u.User != nil {
		return nil, errors.New("c1200: base-url must not embed credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("c1200: base-url must be a bare origin")
	}
	u.Path = ""
	return u, nil
}

func newClient(cfg Config) (*Client, error) {
	if cfg.CBS && cfg.SG {
		return nil, errors.New("c1200: CBS and SG300 dialects are mutually exclusive")
	}
	base, err := parseBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.TargetID) == "" {
		return nil, errors.New("c1200: target-id is required")
	}
	if len(cfg.TargetID) > MaxTargetIDLen {
		return nil, fmt.Errorf("c1200: target-id exceeds %d bytes (reserving room for derived /interface/ suffixes within the %d-byte key part)", MaxTargetIDLen, inventory.MaxKeyPartLen)
	}
	if strings.ContainsRune(cfg.TargetID, '\x1f') {
		return nil, errors.New("c1200: target-id contains separator")
	}
	var pin []byte
	if cfg.TrustBootstrap {
		if strings.TrimSpace(cfg.PinSHA256) != "" {
			return nil, errors.New("c1200: pin and trust-bootstrap are mutually exclusive")
		}
	} else {
		pin, err = hex.DecodeString(strings.TrimSpace(cfg.PinSHA256))
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("c1200: pin-sha256 must be 64 hex chars (leaf SHA-256)")
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	c := &Client{cfg: cfg, base: base, pin: pin}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("c1200: cookie jar: %v", err)
	}
	// InsecureSkipVerify is set because the device presents a self-signed
	// leaf that no CA chain can validate; VerifyPeerCertificate below
	// replaces WebPKI with exact-pin verification, so verification is
	// never skipped: a mismatched leaf fails the handshake.
	tlsCfg := &tls.Config{
		InsecureSkipVerify:    true, //nolint:gosec // pin verification replaces WebPKI; see above.
		VerifyPeerCertificate: c.verifyPin,
	}
	if cfg.SG {
		// SG300 firmware 1.4.2.4 offers only TLS 1.2 RSA key exchange.
		// Go's default cipher list excludes that family, so name the two
		// AES-GCM suites explicitly while preserving exact leaf pinning.
		tlsCfg.MinVersion = tls.VersionTLS12
		tlsCfg.CipherSuites = []uint16{
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		}
	}
	tr := &http.Transport{
		Proxy:                 nil, // no proxy: one explicit target only.
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       tlsCfg,
	}
	c.http = &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errNoRedirect
		},
	}
	return c, nil
}

// verifyPin enforces exact-pin mode, or records the presented leaf in
// trust-bootstrap mode. It runs inside the TLS handshake and replaces
// WebPKI (the device presents a self-signed leaf no CA chain can validate),
// so verification is never skipped: a mismatched leaf fails the handshake.
func (c *Client) verifyPin(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("c1200: empty certificate chain")
	}
	sum := sha256.Sum256(rawCerts[0])
	hexPin := hex.EncodeToString(sum[:])
	c.mu.Lock()
	c.observed = hexPin
	c.mu.Unlock()
	if c.cfg.TrustBootstrap {
		return nil
	}
	if subtle.ConstantTimeCompare(sum[:], c.pin) != 1 {
		return errors.New("c1200: leaf pin mismatch")
	}
	return nil
}

// ObservedPinSHA256 reports the leaf pin seen on the last handshake.
// Empty before first contact.
func (c *Client) ObservedPinSHA256() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.observed
}

// Interface is one parsed interface entry. The IPv4 view (Read) leaves
// IfIndex zero, so its JSON output is unchanged; the FullInterfaceList
// view (ReadInterfaces) sets IfIndex and Name.
type Interface struct {
	IfIndex int    `json:"if_index,omitempty"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Mask    string `json:"mask,omitempty"`
	Status  string `json:"status,omitempty"`
}

// Result is one successful read. It carries no credentials.
type Result struct {
	TargetID          string                  `json:"target_id"`
	BaseURL           string                  `json:"base_url"`
	Interfaces        []Interface             `json:"interfaces"`
	Observations      []inventory.Observation `json:"-"`
	ObservedPinSHA256 string                  `json:"observed_pin_sha256"`
	LoggedOut         bool                    `json:"logged_out"`
}

// SystemInfo is the parsed SystemGlobalSetting view. Values are trimmed;
// empty strings mean the device did not report the field.
type SystemInfo struct {
	SystemName        string `json:"system_name,omitempty"`
	SystemDescription string `json:"system_description,omitempty"`
	SerialNumber      string `json:"serial_number,omitempty"`
	FirmwareVersion   string `json:"firmware_version,omitempty"`
	BootVersion       string `json:"boot_version,omitempty"`
	HardwareVersion   string `json:"hardware_version,omitempty"`
	MACAddress        string `json:"mac_address,omitempty"`
	SystemObjectID    string `json:"system_object_id,omitempty"`
	SystemUpTime      string `json:"system_up_time,omitempty"`
}

// SystemResult is one successful system read. It carries no credentials.
type SystemResult struct {
	TargetID          string                  `json:"target_id"`
	BaseURL           string                  `json:"base_url"`
	System            SystemInfo              `json:"system"`
	Observations      []inventory.Observation `json:"-"`
	ObservedPinSHA256 string                  `json:"observed_pin_sha256"`
	LoggedOut         bool                    `json:"logged_out"`
}

// InterfaceResult is one successful FullInterfaceList read. It carries no
// credentials.
type InterfaceResult struct {
	TargetID          string                  `json:"target_id"`
	BaseURL           string                  `json:"base_url"`
	Interfaces        []Interface             `json:"interfaces"`
	Observations      []inventory.Observation `json:"-"`
	ObservedPinSHA256 string                  `json:"observed_pin_sha256"`
	LoggedOut         bool                    `json:"logged_out"`
}

// NeighborProtocol identifies which device table a Neighbor came from.
type NeighborProtocol string

const (
	ProtocolLLDP NeighborProtocol = "lldp"
	ProtocolCDP  NeighborProtocol = "cdp"
	ProtocolARP  NeighborProtocol = "arp"
)

// Neighbor is one parsed LLDP/CDP/ARP neighbor entry, normalized across
// the three tables. Fields a table does not report stay empty: LLDP has
// no IP/MAC, CDP has no MAC, ARP has no remote interface, name, or
// platform (its RemoteID is the resolved remote MAC). MAC-shaped remote
// ids (and ARP MACs) are canonicalized to lowercase hex with no
// separators, so LLDP "02:00:00:00:00:6e" and CDP "02000000006e" name the
// same remote. LLDP portDescription is kept as PortDescription (a
// label); it is never used as RemoteIface, so editing a description
// cannot change link identity (RemoteIface stays empty when the device
// reports no advertised port id, folding in as dangling).
type Neighbor struct {
	Protocol        NeighborProtocol `json:"protocol"`
	LocalIface      string           `json:"local_iface"`
	RemoteID        string           `json:"remote_id"`
	RemoteIface     string           `json:"remote_iface,omitempty"`
	PortDescription string           `json:"port_description,omitempty"`
	Name            string           `json:"name,omitempty"`
	Platform        string           `json:"platform,omitempty"`
	IP              string           `json:"ip,omitempty"`
	MAC             string           `json:"mac,omitempty"`
	// SVI marks ARP rows sourced from a Layer-3 SVI interface
	// (interfaceType 3 or a VLAN* name). Such rows are retained as
	// neighbor facts but produce no topology link observation: SVI ARP
	// enumerates routed hosts, not physical adjacencies, and counting
	// each host as a dangling link would drown the dangling health
	// signal. See topologyObservations.
	SVI bool `json:"svi,omitempty"`
}

// NeighborResult is one successful neighbor read (LLDP + CDP + ARP, in one
// login session). TopologyObservations are the topology.Observation form
// of Neighbors; there is no second neighbor type. It carries no
// credentials. ARPTruncated reports that the ARP view exceeded the
// 2 MiB neighbor cap and its evidence was dropped (ARP is
// enrichment-only); the read still completed on LLDP/CDP evidence.
type NeighborResult struct {
	TargetID             string                 `json:"target_id"`
	BaseURL              string                 `json:"base_url"`
	Neighbors            []Neighbor             `json:"neighbors"`
	ARPTruncated         bool                   `json:"arp_truncated,omitempty"`
	TopologyObservations []topology.Observation `json:"-"`
	ObservedPinSHA256    string                 `json:"observed_pin_sha256"`
	LoggedOut            bool                   `json:"logged_out"`
}

// Read performs login -> wcd IPv4 list -> logout. Logout is attempted even
// when the read fails; a logout failure after a good read is returned as
// an error alongside the populated result. Its contract is unchanged by
// the section reader below.
func (c *Client) Read(ctx context.Context, user, password string) (Result, error) {
	var res Result
	if err := c.rejectSG("Read"); err != nil {
		return res, err
	}
	res.TargetID = c.cfg.TargetID
	res.BaseURL = c.base.Redacted()
	sec, err := c.fetchSections(ctx, user, password, []sectionQuery{{query: wcdQuery, maxBytes: MaxDocumentBytes}})
	res.ObservedPinSHA256 = sec.observedPin
	if !sec.usable {
		return res, err
	}
	res.LoggedOut = sec.loggedOut
	ifaces := interfacesFromEnvelope(sec.envs[0])
	obs, oerr := c.observations(ifaces, c.now())
	if oerr != nil {
		return res, oerr
	}
	res.Interfaces = ifaces
	res.Observations = obs
	if err != nil {
		return res, err
	}
	return res, nil
}

// ReadSystem performs login -> wcd SystemGlobalSetting -> logout and maps
// the result to one device inventory observation.
func (c *Client) ReadSystem(ctx context.Context, user, password string) (SystemResult, error) {
	var res SystemResult
	res.TargetID = c.cfg.TargetID
	res.BaseURL = c.base.Redacted()
	query := wcdSystemQuery
	if c.cfg.SG {
		query = sgSystemQuery
	}
	sec, err := c.fetchSections(ctx, user, password, []sectionQuery{{query: query, maxBytes: MaxDocumentBytes}})
	res.ObservedPinSHA256 = sec.observedPin
	if !sec.usable {
		return res, err
	}
	res.LoggedOut = sec.loggedOut
	info, merr := systemInfoFromEnvelope(sec.envs[0])
	if merr != nil {
		return res, merr
	}
	obs, oerr := c.systemObservations(info, c.now())
	if oerr != nil {
		return res, oerr
	}
	res.System = info
	res.Observations = obs
	if err != nil {
		return res, err
	}
	return res, nil
}

// ReadInterfaces performs login -> wcd FullInterfaceList -> logout and maps
// every entry to an interface inventory observation.
func (c *Client) ReadInterfaces(ctx context.Context, user, password string) (InterfaceResult, error) {
	var res InterfaceResult
	if err := c.rejectSG("ReadInterfaces"); err != nil {
		return res, err
	}
	res.TargetID = c.cfg.TargetID
	res.BaseURL = c.base.Redacted()
	sec, err := c.fetchSections(ctx, user, password, []sectionQuery{{query: wcdFullInterfaceQuery, maxBytes: MaxDocumentBytes}})
	res.ObservedPinSHA256 = sec.observedPin
	if !sec.usable {
		return res, err
	}
	res.LoggedOut = sec.loggedOut
	ifaces, merr := fullInterfacesFromEnvelope(sec.envs[0])
	if merr != nil {
		return res, merr
	}
	obs, oerr := c.interfaceObservations(ifaces, c.now())
	if oerr != nil {
		return res, oerr
	}
	res.Interfaces = ifaces
	res.Observations = obs
	if err != nil {
		return res, err
	}
	return res, nil
}

// ReadNeighbors performs login -> wcd LLDP list, CDP list, ARP list ->
// logout (one session) and maps every neighbor to a
// topology.Observation. A missing section in any table fails the whole
// read closed; no partial neighbor set is returned as success — except
// an oversize ARP view, which is enrichment-only: its evidence drops
// (ARPTruncated) and the read completes on LLDP/CDP. Neighbor views
// accept up to MaxNeighborDocumentBytes.
func (c *Client) ReadNeighbors(ctx context.Context, user, password string) (NeighborResult, error) {
	var res NeighborResult
	if err := c.rejectSG("ReadNeighbors"); err != nil {
		return res, err
	}
	res.TargetID = c.cfg.TargetID
	res.BaseURL = c.base.Redacted()
	sec, err := c.fetchSections(ctx, user, password, neighborSectionQueries())
	res.ObservedPinSHA256 = sec.observedPin
	if !sec.usable {
		return res, err
	}
	res.LoggedOut = sec.loggedOut
	res.ARPTruncated = sec.dropped[wcdARPQuery]
	neighbors, merr := neighborsFromSections(sec.envs[0], sec.envs[1], sec.arpEnvelope())
	if merr != nil {
		return res, merr
	}
	res.Neighbors = neighbors
	res.TopologyObservations = c.topologyObservations(neighbors, c.now())
	if err != nil {
		return res, err
	}
	return res, nil
}

// AllResult is one successful aggregate read (ReadAll): every view of the
// device fetched in one login session. Interfaces is the full interface
// list enriched with IPv4 address/mask/status merged by interface name;
// IPv4Interfaces is the raw IPv4 view. Observations is the merged
// inventory batch (device identity from the system view, one observation
// per full-list interface with IPv4 facts merged by name, plus one per
// IPv4-only interface under the legacy /ipv4/ keys so no address is
// dropped). It carries no credentials.
type AllResult struct {
	TargetID             string                  `json:"target_id"`
	BaseURL              string                  `json:"base_url"`
	System               SystemInfo              `json:"system"`
	Interfaces           []Interface             `json:"interfaces"`
	IPv4Interfaces       []Interface             `json:"ipv4_interfaces"`
	Neighbors            []Neighbor              `json:"neighbors"`
	ARPTruncated         bool                    `json:"arp_truncated,omitempty"`
	Observations         []inventory.Observation `json:"-"`
	TopologyObservations []topology.Observation  `json:"-"`
	ObservedPinSHA256    string                  `json:"observed_pin_sha256"`
	LoggedOut            bool                    `json:"logged_out"`
}

// ReadAll performs login -> wcd system, full-interface, IPv4, LLDP, CDP,
// ARP views -> logout, all in ONE session, and merges the views into one
// inventory batch plus topology observations (LocalNode = target id). Any
// absent section (system, full list, or any neighbor table) fails the
// whole read closed with no partial batch returned as success; the IPv4
// view is enrichment only, so its absence merges no addresses, and an
// oversize ARP view similarly drops only ARP evidence (ARPTruncated)
// while the batch completes. Logout is attempted even when a read
// fails, exactly as in the single-view reads.
func (c *Client) ReadAll(ctx context.Context, user, password string) (AllResult, error) {
	var res AllResult
	if err := c.rejectSG("ReadAll"); err != nil {
		return res, err
	}
	res.TargetID = c.cfg.TargetID
	res.BaseURL = c.base.Redacted()
	queries := []sectionQuery{
		{query: wcdSystemQuery, maxBytes: MaxDocumentBytes},
		{query: wcdFullInterfaceQuery, maxBytes: MaxDocumentBytes},
		{query: wcdQuery, maxBytes: MaxDocumentBytes},
	}
	queries = append(queries, neighborSectionQueries()...)
	sec, err := c.fetchSections(ctx, user, password, queries)
	res.ObservedPinSHA256 = sec.observedPin
	if !sec.usable {
		return res, err
	}
	res.LoggedOut = sec.loggedOut
	res.ARPTruncated = sec.dropped[wcdARPQuery]
	now := c.now()
	info, merr := systemInfoFromEnvelope(sec.envs[0])
	if merr != nil {
		return res, merr
	}
	full, merr := fullInterfacesFromEnvelope(sec.envs[1])
	if merr != nil {
		return res, merr
	}
	ipv4 := interfacesFromEnvelope(sec.envs[2])
	neighbors, merr := neighborsFromSections(sec.envs[3], sec.envs[4], sec.arpEnvelope())
	if merr != nil {
		return res, merr
	}
	obs, oerr := c.mergedObservations(info, full, ipv4, now)
	if oerr != nil {
		return res, oerr
	}
	res.System = info
	res.Interfaces = enrichInterfaces(full, ipv4)
	res.IPv4Interfaces = ipv4
	res.Neighbors = neighbors
	res.Observations = obs
	res.TopologyObservations = c.topologyObservations(neighbors, now)
	if err != nil {
		return res, err
	}
	return res, nil
}

// enrichInterfaces fills address/mask/status on full-list entries from
// the IPv4 view by exact interface name (first IPv4 entry wins). Names
// the IPv4 view does not report stay as the full list reported them.
func enrichInterfaces(full, ipv4 []Interface) []Interface {
	byName := ipv4ByName(ipv4)
	out := make([]Interface, len(full))
	copy(out, full)
	for i := range out {
		if out[i].Name == "" {
			continue
		}
		m, ok := byName[out[i].Name]
		if !ok {
			continue
		}
		if out[i].Address == "" {
			out[i].Address = m.Address
		}
		if out[i].Mask == "" {
			out[i].Mask = m.Mask
		}
		if out[i].Status == "" {
			out[i].Status = m.Status
		}
	}
	return out
}

// fullSegment derives the /interface/ key segment from device data:
// interface name, then if-index, then address. Only an entry reporting
// none of these falls back to its list position ("interface-<i>") —
// there is no stable device datum to derive identity from in that
// case, and the entry carries no other fields either. Documented last
// resort; reordering such entries can renumber them.
func fullSegment(iface Interface, idx int) string {
	if iface.Name != "" {
		return iface.Name
	}
	if iface.IfIndex > 0 {
		return "if-" + strconv.Itoa(iface.IfIndex)
	}
	if iface.Address != "" {
		return "addr-" + iface.Address
	}
	return "interface-" + strconv.Itoa(idx)
}

// ipv4Segment derives the /ipv4/ key segment from device data:
// interface name, then address. Only an entry reporting neither falls
// back to its list position ("ipv4-<i>") — there is no stable device
// datum to derive identity from in that case. Documented last resort;
// reordering such entries can renumber them.
func ipv4Segment(iface Interface, idx int) string {
	if iface.Name != "" {
		return iface.Name
	}
	if iface.Address != "" {
		return "addr-" + iface.Address
	}
	return "ipv4-" + strconv.Itoa(idx)
}

func ipv4ByName(ipv4 []Interface) map[string]Interface {
	byName := make(map[string]Interface, len(ipv4))
	for _, v := range ipv4 {
		if v.Name == "" {
			continue
		}
		if _, dup := byName[v.Name]; !dup {
			byName[v.Name] = v
		}
	}
	return byName
}

// mergedObservations folds the system, full-interface, and IPv4 views
// into one inventory batch: the device observation carries the system
// identity (name, model, firmware/serial/MAC labels) plus the primary
// IPv4 address and count; each full-list interface becomes an
// /interface/ observation with IPv4 facts merged by name; each IPv4-only
// interface (a name the full list does not report, e.g. VLAN1) keeps the
// legacy /ipv4/ observation so its address is never dropped. Duplicate
// keys collapse first-wins, matching the single-view mappers.
//
// Namespace precedence is stable and order-independent: a name present
// in BOTH views always lands under /interface/ here, a name present
// only in the IPv4 view always lands under /ipv4/. The IPv4-only Read
// path always uses /ipv4/ keys, so keys never migrate within a single
// driver path; switching paths yields the canonical /interface/ key
// deterministically (documented, not position-dependent). Segments
// derive from device data first (name, then if-index/address); the
// positional segment is a documented last resort for entries reporting
// neither (see fullSegment/ipv4Segment).
func (c *Client) mergedObservations(info SystemInfo, full, ipv4 []Interface, now time.Time) ([]inventory.Observation, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	devs, err := c.systemObservations(info, now)
	if err != nil {
		return nil, err
	}
	device := devs[0]
	for _, v := range ipv4 {
		if v.Address != "" {
			device.IP = v.Address
			break
		}
	}
	if len(ipv4) > 0 {
		device.Labels["ipv4-count"] = strconv.Itoa(len(ipv4))
	}
	out := []inventory.Observation{device}
	seen := map[string]bool{device.Key.Canonical(): true}
	fullNames := make(map[string]bool, len(full))
	for _, f := range full {
		if f.Name != "" {
			fullNames[f.Name] = true
		}
	}
	enriched := enrichInterfaces(full, ipv4)
	for i, iface := range enriched {
		segment := fullSegment(iface, i)
		key := inventory.Key{Instance: c.instance(), Org: c.org(), NodeID: c.cfg.TargetID + "/interface/" + segment}
		if seen[key.Canonical()] {
			continue
		}
		seen[key.Canonical()] = true
		name := iface.Name
		if name == "" {
			name = segment
		}
		labels := map[string]string{"parent": c.cfg.TargetID}
		if iface.Name != "" {
			labels["interface"] = iface.Name
		}
		if iface.IfIndex > 0 {
			labels["if-index"] = strconv.Itoa(iface.IfIndex)
		}
		for key2, val := range map[string]string{
			"address": iface.Address, "netmask": iface.Mask, "status": iface.Status,
		} {
			if val != "" {
				labels[key2] = val
			}
		}
		out = append(out, inventory.Observation{
			Key:          key,
			Name:         name,
			IP:           iface.Address,
			Type:         "interface",
			Reachability: "reachable",
			Health:       "ok",
			Labels:       labels,
			Source:       "c1200",
			LastSeen:     now,
		})
	}
	for i, v := range ipv4 {
		if v.Name != "" && fullNames[v.Name] {
			continue // merged into its /interface/ observation above
		}
		nodeID := ipv4Segment(v, i)
		key := inventory.Key{Instance: c.instance(), Org: c.org(), NodeID: c.cfg.TargetID + "/ipv4/" + nodeID}
		if seen[key.Canonical()] {
			continue
		}
		seen[key.Canonical()] = true
		name := v.Name
		if name == "" {
			name = v.Address
		}
		if name == "" {
			name = nodeID
		}
		labels := map[string]string{"parent": c.cfg.TargetID}
		if v.Name != "" {
			labels["interface"] = v.Name
		}
		for key2, val := range map[string]string{
			"address": v.Address, "netmask": v.Mask, "status": v.Status,
		} {
			if val != "" {
				labels[key2] = val
			}
		}
		out = append(out, inventory.Observation{
			Key:          key,
			Name:         name,
			IP:           v.Address,
			Type:         "interface",
			Reachability: "reachable",
			Health:       "ok",
			Labels:       labels,
			Source:       "c1200",
			LastSeen:     now,
		})
	}
	for _, o := range out {
		if err := o.Validate(); err != nil {
			return nil, fmt.Errorf("c1200: observation invalid: %w", err)
		}
	}
	return out, nil
}

// sectionQuery is one wcd view in a fetchSections batch: its wire
// query, its document cap, and whether an oversize response merely
// drops the section (enrichment-only, currently ARP alone). Every
// other failure — including an absent section in an enrichment-only
// view — still fails the read closed.
type sectionQuery struct {
	query          string
	maxBytes       int
	enrichmentOnly bool
}

// neighborSectionQueries is the shared LLDP/CDP/ARP tail: neighbor caps
// for all three, ARP enrichment-only (oversize drops ARP evidence).
func neighborSectionQueries() []sectionQuery {
	return []sectionQuery{
		{query: wcdLLDPQuery, maxBytes: MaxNeighborDocumentBytes},
		{query: wcdCDPQuery, maxBytes: MaxNeighborDocumentBytes},
		{query: wcdARPQuery, maxBytes: MaxNeighborDocumentBytes, enrichmentOnly: true},
	}
}

// sectionFetch is the outcome of the shared login/logout session path.
// usable means login and every wcd query succeeded (enrichment-only
// oversize drops excepted); envs is then valid even when err is a
// logout failure, aligned with the requested queries (a dropped
// section holds a zero envelope; see dropped). loggedOut mirrors the
// legacy Read rule: it is true only on a usable read whose logout also
// succeeded.
type sectionFetch struct {
	envs        []responseEnvelope
	dropped     map[string]bool
	usable      bool
	loggedOut   bool
	observedPin string
}

// arpEnvelope returns the ARP envelope for neighbor mapping, or nil
// when the ARP view was dropped as oversize (enrichment-only).
func (s sectionFetch) arpEnvelope() *responseEnvelope {
	if s.dropped[wcdARPQuery] {
		return nil
	}
	// ARP is always the last neighbor query; its envelope is the last
	// aligned entry.
	if len(s.envs) == 0 {
		return nil
	}
	env := s.envs[len(s.envs)-1]
	return &env
}

// fetchSections is the one section reader behind Read, ReadSystem,
// ReadInterfaces, and ReadNeighbors: login once, one GET /wcd per query
// in order, logout once (attempted even when a wcd read fails). It never
// writes to the device. On the first wcd failure no further queries are
// sent and the read fails closed. Logout runs regardless of how the
// wcd budget was spent: under context.WithoutCancel(parent) with its
// own fresh timeout, so an expired read budget cannot strand the
// device web session open.
func (c *Client) fetchSections(ctx context.Context, user, password string, queries []sectionQuery) (sectionFetch, error) {
	var out sectionFetch
	out.dropped = make(map[string]bool)
	if strings.TrimSpace(user) == "" {
		return out, errors.New("c1200: user is required")
	}
	if password == "" {
		return out, errors.New("c1200: password is required")
	}
	timeout := c.cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	parentCtx := ctx
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	prefix := ""
	if c.cfg.CBS {
		discovered, derr := c.cbsPrefix(ctx)
		if derr != nil {
			return out, derr
		}
		prefix = discovered
	} else if c.cfg.SG {
		discovered, derr := c.sgPrefix(ctx)
		if derr != nil {
			return out, derr
		}
		prefix = discovered
	}

	loginDoc, err := c.loginDocument(ctx, prefix, user, password)
	if err != nil {
		return out, err
	}
	if !c.cfg.SG {
		if _, _, err := parseDocument(loginDoc); err != nil {
			return out, loginError{fmt.Errorf("c1200: login: %w", err)}
		}
	}
	envs := make([]responseEnvelope, 0, len(queries))
	var wcdErr error
	for _, sq := range queries {
		maxBytes := sq.maxBytes
		if maxBytes <= 0 {
			maxBytes = MaxDocumentBytes
		}
		u := *c.base
		redacted := "GET /wcd"
		if c.cfg.CBS {
			u.Path = prefix + cbsWCDFile
			u.RawQuery = sq.query
			redacted = "GET cbs device/wcd"
		} else if c.cfg.SG {
			u.Path = prefix + sgWCDFile
			u.RawQuery = sq.query
			redacted = "GET sg wcd"
		} else {
			u.Path = "/wcd"
			u.RawQuery = sq.query
		}
		doc, err := c.getWithCap(ctx, u.String(), redacted, maxBytes)
		if err != nil {
			if sq.enrichmentOnly && errors.Is(err, errDocumentTooLarge) {
				out.dropped[sq.query] = true
				envs = append(envs, responseEnvelope{})
				continue
			}
			wcdErr = err
			break
		}
		env, present, err := parseDocumentWithCap(doc, maxBytes)
		if err != nil {
			if sq.enrichmentOnly && errors.Is(err, errDocumentTooLarge) {
				out.dropped[sq.query] = true
				envs = append(envs, responseEnvelope{})
				continue
			}
			wcdErr = fmt.Errorf("c1200: wcd: %w", err)
			break
		}
		if !present {
			wcdErr = errors.New("c1200: wcd: response is missing DeviceConfiguration")
			break
		}
		envs = append(envs, env)
	}
	logoutCtx, logoutCancel := context.WithTimeout(context.WithoutCancel(parentCtx), timeout)
	defer logoutCancel()
	logoutErr := c.logout(logoutCtx, prefix)
	out.observedPin = c.ObservedPinSHA256()
	if wcdErr != nil {
		return out, wcdErr
	}
	out.envs = envs
	out.usable = true
	out.loggedOut = logoutErr == nil
	if logoutErr != nil {
		return out, fmt.Errorf("c1200: logout: %w", logoutErr)
	}
	return out, nil
}

// interfacesFromEnvelope maps the parsed IPv4 list to Interface values,
// accepting both the C1200 live shape (ifEntry) and the legacy shape.
func interfacesFromEnvelope(env responseEnvelope) []Interface {
	if env.Device == nil {
		return nil
	}
	items := env.Device.IPv4List.entries()
	out := make([]Interface, 0, len(items))
	for _, item := range items {
		out = append(out, Interface{
			Name:    item.ifName(),
			Address: strings.TrimSpace(firstNonEmpty(item.IPAddress, item.IP, item.IPAddr)),
			Mask:    strings.TrimSpace(firstNonEmpty(item.Mask, item.Prefix, item.SubnetMask)),
			Status: strings.TrimSpace(firstNonEmpty(
				item.OperStatus, item.Status, item.State, item.AdminStatus, item.AdminStatusLow)),
		})
	}
	return out
}

// logout releases the device session. It is best-effort by policy: callers
// always attempt it, and Read reports the outcome via Result.LoggedOut.
func (c *Client) logout(ctx context.Context, prefix string) error {
	fullURL := c.systemURL("logout", "", "")
	redacted := "GET /System.xml?action=logout"
	if c.cfg.CBS {
		fullURL = c.deviceURL(prefix, cbsSystemFile, "action=logout")
		redacted = "GET cbs system.xml?action=logout"
	} else if c.cfg.SG {
		fullURL = c.deviceURL(prefix, sgSystemFile, "action=logout")
		redacted = "GET sg System.xml?action=logout"
	}
	doc, err := c.get(ctx, fullURL, redacted)
	if err != nil {
		return err
	}
	if _, _, err := parseDocument(doc); err != nil {
		return err
	}
	return nil
}

// systemURL builds the C1200 /System.xml URL for an action. Credentials ride
// in the query string only; error paths use redacted labels, never this URL.
func (c *Client) systemURL(action, user, password string) string {
	u := *c.base
	u.Path = "/System.xml"
	q := url.Values{}
	q.Set("action", action)
	if action == "login" {
		q.Set("user", user)
		q.Set("password", password)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// deviceURL builds one CBS, SG300 or C1200 request URL. CBS and SG300 paths
// carry the session path prefix discovered from GET /; C1200 file paths are
// root-relative.
func (c *Client) deviceURL(prefix, file, rawQuery string) string {
	u := *c.base
	u.Path = file
	if c.cfg.CBS || c.cfg.SG {
		u.Path = prefix + file
	}
	u.RawQuery = rawQuery
	return u.String()
}

// cbsPrefix discovers the CBS session path prefix from the device's root
// redirect (e.g. /cs7358a286/cbs/config/log_off_page.htm). It is cached for
// the lifetime of the one-target client and fails closed on any other shape.
func (c *Client) cbsPrefix(ctx context.Context) (string, error) {
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	if c.prefix != "" {
		return c.prefix, nil
	}
	root := c.base.String() + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, root, nil)
	if err != nil {
		return "", errors.New("cbs: invalid root request")
	}
	resp, err := c.http.Transport.RoundTrip(req)
	if err != nil {
		return "", sanitizeTransportError(err, "GET /")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return "", errors.New("cbs: expected session path redirect")
	}
	location := strings.TrimSpace(resp.Header.Get("Location"))
	if location == "" {
		return "", errors.New("cbs: missing session path redirect")
	}
	ref, err := url.Parse(location)
	if err != nil {
		return "", errors.New("cbs: invalid session path redirect")
	}
	baseRoot := *c.base
	baseRoot.Path = "/"
	resolved := baseRoot.ResolveReference(ref)
	if resolved.Scheme != c.base.Scheme || !strings.EqualFold(resolved.Host, c.base.Host) ||
		resolved.User != nil || resolved.RawQuery != "" || resolved.Fragment != "" {
		return "", errors.New("cbs: session path redirect leaves the target origin")
	}
	parts := strings.Split(strings.TrimPrefix(resolved.Path, "/"), "/")
	if len(parts) != 4 || len(parts[0]) != 10 || !strings.HasPrefix(parts[0], "cs") ||
		parts[1] != "cbs" || parts[2] != "config" ||
		!strings.EqualFold(parts[3], cbsMetadataFile) {
		return "", errors.New("cbs: unrecognized session path redirect")
	}
	for _, r := range parts[0][2:] {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return "", errors.New("cbs: unrecognized session path redirect")
		}
	}
	c.prefix = "/" + parts[0] + "/cbs/config"
	return c.prefix, nil
}

// loginDocument performs the C1200 plaintext login or the CBS/SG300
// encrypted login handshake.
func (c *Client) loginDocument(ctx context.Context, prefix, user, password string) ([]byte, error) {
	if c.cfg.SG {
		return c.loginSG(ctx, prefix, user, password)
	}
	if !c.cfg.CBS {
		return c.get(ctx, c.systemURL("login", user, password), "GET /System.xml?action=login")
	}
	return c.loginCBS(ctx, prefix, user, password)
}

// loginCBS implements the CBS250/350 login handshake: read EncryptionSetting
// (RSA public key + per-session token), encrypt the exact user/password/token
// query string when enabled, then capture the sessionID response header as a
// cookie. No credential value appears in errors or logs.
func (c *Client) loginCBS(ctx context.Context, prefix, user, password string) ([]byte, error) {
	// Drop any cookies left by an earlier read so a reused client can never
	// present a stale CBS session as a successful login.
	c.http.Jar.SetCookies(c.base, []*http.Cookie{
		{Name: "sessionID", Path: "/", MaxAge: -1},
		{Name: "userStatus", Path: "/", MaxAge: -1},
		{Name: "app", Path: "/", MaxAge: -1},
	})
	encURL := c.deviceURL(prefix, cbsWCDFile, "{EncryptionSetting}")
	encDoc, err := c.getWithCap(ctx, encURL, "GET cbs device/wcd?{EncryptionSetting}", MaxDocumentBytes)
	if err != nil {
		return nil, err
	}
	encEnv, present, err := parseDocument(encDoc)
	if err != nil {
		return nil, fmt.Errorf("cbs: encryption setting: %w", err)
	}
	if !present || encEnv.Device == nil || encEnv.Device.EncryptionSetting == nil {
		return nil, errors.New("cbs: encryption setting missing")
	}
	enc := encEnv.Device.EncryptionSetting
	var query string
	if strings.TrimSpace(enc.PasswEncryptEnable) == "1" {
		pub, err := parseCBSPublicKey(enc.RSAPublicKey)
		if err != nil {
			return nil, errors.New("cbs: invalid encryption public key")
		}
		token := strings.TrimSpace(enc.LoginToken)
		if token == "" || len(token) > 256 {
			return nil, errors.New("cbs: invalid login token")
		}
		plain := "user=" + cbsQueryEscape(user) + "&password=" + cbsQueryEscape(password) +
			"&ssd=true&token=" + token + "&"
		encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(plain))
		if err != nil {
			return nil, errors.New("cbs: credential encryption failed")
		}
		query = "action=login&cred=" + hex.EncodeToString(encrypted)
	} else {
		query = "action=login&user=" + cbsQueryEscape(user) + "&password=" + cbsQueryEscape(password) + "&ssd=true&"
	}
	loginURL := c.deviceURL(prefix, cbsSystemFile, query)
	headers, doc, err := c.getResponse(ctx, loginURL, "GET cbs system.xml?action=login", MaxDocumentBytes)
	if err != nil {
		return nil, err
	}
	env, _, err := parseDocument(doc)
	if err != nil {
		return nil, loginError{fmt.Errorf("cbs: login: %w", err)}
	}
	if strings.TrimSpace(env.Status.Code) != "0" {
		return nil, errors.New("cbs: login: unexpected status")
	}
	sid := strings.TrimSpace(headers.Get("sessionID"))
	if len(sid) > 256 {
		return nil, errors.New("cbs: login: invalid session")
	}
	if sid != "" {
		c.http.Jar.SetCookies(c.base, []*http.Cookie{
			{Name: "sessionID", Value: sid, Path: "/"},
			{Name: "userStatus", Value: "ok", Path: "/"},
			{Name: "app", Value: "switch", Path: "/"},
		})
	}
	if len(c.http.Jar.Cookies(c.base)) == 0 {
		return nil, errors.New("cbs: login: no session cookie")
	}
	return doc, nil
}

// cbsQueryEscape matches the CBS login page's createQueryUserName: only
// #, %, & and + are percent-encoded; the other punctuation is literal (the
// JavaScript escape sequences for those characters evaluate to themselves).
func cbsQueryEscape(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		switch r {
		case '#':
			b.WriteString("%23")
		case '%':
			b.WriteString("%25")
		case '&':
			b.WriteString("%26")
		case '+':
			b.WriteString("%2B")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// parseCBSPublicKey parses the PEM-looking RSA public key returned by the
// CBS EncryptionSetting section. It accepts PKCS#1 (the observed shape) and
// PKIX. Key sizes are bounded to the practical 1024..4096-bit range.
func parseCBSPublicKey(raw string) (*rsa.PublicKey, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	body := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		body = append(body, line)
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(body, ""))
	if err != nil {
		return nil, err
	}
	var pub *rsa.PublicKey
	if key, err := x509.ParsePKCS1PublicKey(der); err == nil {
		pub = key
	} else if generic, err := x509.ParsePKIXPublicKey(der); err == nil {
		pub, _ = generic.(*rsa.PublicKey)
	}
	if pub == nil || pub.N == nil || pub.E < 3 || pub.N.BitLen() < 1024 || pub.N.BitLen() > 4096 {
		return nil, errors.New("cbs: unusable encryption public key")
	}
	return pub, nil
}

// get performs one GET under the standard document cap with sanitized
// errors. redacted names the request for errors without credentials.
func (c *Client) get(ctx context.Context, fullURL, redacted string) ([]byte, error) {
	return c.getWithCap(ctx, fullURL, redacted, MaxDocumentBytes)
}

// getResponse performs one GET and returns response headers plus a body
// capped at maxBytes+1 bytes. Errors never include the request URL.
func (c *Client) getResponse(ctx context.Context, fullURL, redacted string, maxBytes int) (http.Header, []byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxDocumentBytes
	}
	if maxBytes > MaxAbsoluteDocumentBytes {
		maxBytes = MaxAbsoluteDocumentBytes
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("c1200: %s: %v", redacted, err)
	}
	req.Header.Set("Accept", "application/xml")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, sanitizeTransportError(err, redacted)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return nil, nil, fmt.Errorf("c1200: %s: unexpected status %s", redacted, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, nil, fmt.Errorf("c1200: %s: read failed: %v", redacted, err)
	}
	if len(body) > maxBytes {
		return nil, nil, fmt.Errorf("c1200: %s: document exceeds %d bytes: %w", redacted, maxBytes, errDocumentTooLarge)
	}
	return resp.Header.Clone(), body, nil
}

// getWithCap performs one GET buffering at most maxBytes+1 bytes (never
// more: the cap is enforced while reading, not after), so an oversize
// neighbor view cannot force an unbounded allocation. Oversize errors
// wrap errDocumentTooLarge.
func (c *Client) getWithCap(ctx context.Context, fullURL, redacted string, maxBytes int) ([]byte, error) {
	_, body, err := c.getResponse(ctx, fullURL, redacted, maxBytes)
	return body, err
}

// sanitizeTransportError strips any credential-bearing URL the http stack
// may attach (url.Error echoes the request URL, which for login carries
// user/password in the query) and replaces it with a redacted label.
func sanitizeTransportError(err error, redacted string) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		cp := *ue
		cp.URL = redacted
		return &cp
	}
	return fmt.Errorf("c1200: %s: %v", redacted, err)
}

// responseEnvelope mirrors the observed ResponseData shape. The root name is
// intentionally NOT pinned: C1200 firmware returns bare <ActionStatus> for
// logout (and possibly other action endpoints), so the decoder accepts any
// root and relies on child elements. DeviceConfiguration presence is what
// distinguishes a data read.
type responseEnvelope struct {
	Status actionStatus  `xml:"ActionStatus"`
	Device *deviceConfig `xml:"DeviceConfiguration"`
}

type actionStatus struct {
	Code         string `xml:"statusCode"`
	StatusString string `xml:"statusString"`
	Message      string `xml:"statusMessage"`
}

type deviceConfig struct {
	Ethernet            []ethernetEntry      `xml:"Standard802_3List>Entry"`
	Statistics          []statisticsEntry    `xml:"StatisticsList>InterfaceStatisticsEntry"`
	Power               []powerEntry         `xml:"PoEPSEInterfaceList>Interface"`
	VLANs               []vlanEntry          `xml:"VLANInterfaceISList>Entry"`
	IPv4List            ipv4InterfaceList    `xml:"IPv4InterfaceList"`
	SystemGlobalSetting *systemGlobalSetting `xml:"SystemGlobalSetting"`
	EncryptionSetting   *encryptionSetting   `xml:"EncryptionSetting"`
	SGPorts             *sgPortsView         `xml:"Ports"`
	FullInterfaceList   *fullInterfaceList   `xml:"FullInterfaceList"`
	LLDPMEDNeighborList *lldpNeighborList    `xml:"LLDPMEDNeighborList"`
	CDPNeighborList     *cdpNeighborList     `xml:"CDPNeighborList"`
	ARPList             *arpNeighborList     `xml:"ARPList"`
}

// encryptionSetting is the pre-login CBS EncryptionSetting view.
type encryptionSetting struct {
	PasswEncryptEnable string `xml:"passwEncryptEnable"`
	RSAPublicKey       string `xml:"rsaPublicKey"`
	LoginToken         string `xml:"loginToken"`
}

// systemGlobalSetting mirrors DeviceConfiguration.SystemGlobalSetting
// (live capture 2026-12-10).
type systemGlobalSetting struct {
	SystemName        string `xml:"systemName"`
	SystemDescription string `xml:"systemDescription"`
	SerialNumber      string `xml:"serialNumber"`
	FirmwareVersion   string `xml:"firmwareVersion"`
	BootVersion       string `xml:"bootVersion"`
	HardwareVersion   string `xml:"hardwareVersion"`
	MACAddress        string `xml:"MACAddress"`
	SystemObjectID    string `xml:"systemObjectID"`
	SystemUpTime      string `xml:"systemUpTime"`
}

// systemInfoFromEnvelope maps the system section, failing closed when the
// section is absent.
func systemInfoFromEnvelope(env responseEnvelope) (SystemInfo, error) {
	if env.Device == nil || env.Device.SystemGlobalSetting == nil {
		return SystemInfo{}, errors.New("c1200: wcd SystemGlobalSetting section is absent")
	}
	s := env.Device.SystemGlobalSetting
	return SystemInfo{
		SystemName:        strings.TrimSpace(s.SystemName),
		SystemDescription: strings.TrimSpace(s.SystemDescription),
		SerialNumber:      strings.TrimSpace(s.SerialNumber),
		FirmwareVersion:   strings.TrimSpace(s.FirmwareVersion),
		BootVersion:       strings.TrimSpace(s.BootVersion),
		HardwareVersion:   strings.TrimSpace(s.HardwareVersion),
		MACAddress:        strings.TrimSpace(s.MACAddress),
		SystemObjectID:    strings.TrimSpace(s.SystemObjectID),
		SystemUpTime:      strings.TrimSpace(s.SystemUpTime),
	}, nil
}

// fullInterfaceList mirrors
// DeviceConfiguration.FullInterfaceList.data.interfaceNameList.entry[].
type fullInterfaceList struct {
	Data *fullInterfaceData `xml:"data"`
}

type fullInterfaceData struct {
	InterfaceNameList fullInterfaceNameList `xml:"interfaceNameList"`
}

type fullInterfaceNameList struct {
	Entries []fullInterfaceEntry `xml:"entry"`
}

type fullInterfaceEntry struct {
	IfIndex int    `xml:"ifIndex"`
	IfName  string `xml:"ifName"`
}

// fullInterfacesFromEnvelope maps every FullInterfaceList entry. A
// present-but-empty section yields an empty (non-nil) slice; an absent
// section or a missing data element fails closed.
func fullInterfacesFromEnvelope(env responseEnvelope) ([]Interface, error) {
	if env.Device == nil || env.Device.FullInterfaceList == nil {
		return nil, errors.New("c1200: wcd FullInterfaceList section is absent")
	}
	data := env.Device.FullInterfaceList.Data
	if data == nil {
		return nil, errors.New("c1200: wcd FullInterfaceList section is missing data")
	}
	out := make([]Interface, 0, len(data.InterfaceNameList.Entries))
	for _, e := range data.InterfaceNameList.Entries {
		out = append(out, Interface{
			IfIndex: e.IfIndex,
			Name:    strings.TrimSpace(e.IfName),
		})
	}
	return out, nil
}

// lldpNeighborList mirrors DeviceConfiguration.LLDPMEDNeighborList.
type lldpNeighborList struct {
	Entries []lldpNeighborEntry `xml:"NeighborEntry"`
}

type lldpNeighborEntry struct {
	InterfaceName     string `xml:"interfaceName"`
	DeviceID          string `xml:"deviceID"`
	AdvertisedPortID  string `xml:"advertisedPortID"`
	PortDescription   string `xml:"portDescription"`
	SystemName        string `xml:"systemName"`
	SystemDescription string `xml:"systemDescription"`
	// TTL is parsed for shape completeness; Neighbor carries no TTL.
	TTL string `xml:"TTL"`
}

// cdpNeighborList mirrors DeviceConfiguration.CDPNeighborList.
type cdpNeighborList struct {
	Entries []cdpNeighborEntry `xml:"Entry"`
}

type cdpNeighborEntry struct {
	InterfaceName string `xml:"interfaceName"`
	RemDeviceID   string `xml:"remDeviceID"`
	RemPortID     string `xml:"remPortID"`
	Platform      string `xml:"platform"`
	Addr          string `xml:"addr"`
	RemSysName    string `xml:"remSysName"`
}

// arpNeighborList mirrors DeviceConfiguration.ARPList.
type arpNeighborList struct {
	Entries []arpNeighborEntry `xml:"ARPEntry"`
}

type arpNeighborEntry struct {
	InterfaceID     string `xml:"interfaceID"`
	InterfaceType   string `xml:"interfaceType"`
	InterfaceName   string `xml:"interfaceName"`
	IPAddress       string `xml:"IPAddress"`
	PhysicalAddress string `xml:"physicalAddress"`
	// Status gates ingestion: unresolved rows are skipped (see
	// isUnresolvedARPStatus). Neighbor carries no ARP status itself
	// (the topology observation has no field for it).
	Status string `xml:"status"`
}

// canonicalRemoteID canonicalizes MAC-shaped remote ids to lowercase
// hex with no separators (":", "-", "." and spaces stripped), so the
// LLDP form "02:00:00:00:00:6E" and the CDP form "02000000006e" collapse
// to one remote. Non-MAC-shaped ids are returned trimmed, unchanged.
func canonicalRemoteID(id string) string {
	trimmed := strings.TrimSpace(id)
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ':', '-', '.', ' ', '\t':
			return -1
		}
		return r
	}, trimmed)
	if len(compact) == 12 && isHexString(compact) {
		return strings.ToLower(compact)
	}
	return trimmed
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return len(s) > 0
}

// isAllZeroMAC reports whether a (canonical or raw) MAC is all zeros:
// after stripping separators every character is '0'. An empty MAC is
// not all-zero (callers treat empty as unresolved separately).
func isAllZeroMAC(mac string) bool {
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ':', '-', '.', ' ', '\t':
			return -1
		}
		return r
	}, strings.TrimSpace(mac))
	if compact == "" || !isHexString(compact) {
		return false
	}
	for i := 0; i < len(compact); i++ {
		if compact[i] != '0' {
			return false
		}
	}
	return true
}

// isUnresolvedARPStatus reports whether an ARP row status marks the
// entry unresolved. Observed live resolved rows carry status "3";
// any other numeric code is therefore treated as unresolved (until a
// firmware proves otherwise). Textual incomplete/unresolved markers
// match case-insensitively. An absent status is NOT unresolved by
// itself: ingestion then relies on the MAC checks (empty/all-zero MAC
// rows are skipped regardless).
func isUnresolvedARPStatus(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" {
		return false
	}
	switch s {
	case "incomplete", "unresolved", "pending", "failed", "invalid", "unknown":
		return true
	}
	if strings.Contains(s, "incomplete") || strings.Contains(s, "unresolved") {
		return true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n != 3
	}
	return false
}

// isSVIInterface reports whether an ARP row was sourced from a Layer-3
// SVI: interfaceType "3" (observed live for VLAN1), or a VLAN* interface
// name ("VLAN1", "VLAN 10", case-insensitive).
func isSVIInterface(name, ifaceType string) bool {
	if strings.TrimSpace(ifaceType) == "3" {
		return true
	}
	n := strings.ToLower(strings.TrimSpace(name))
	if !strings.HasPrefix(n, "vlan") {
		return false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(n, "vlan"))
	return rest != "" && rest[0] >= '0' && rest[0] <= '9'
}

// neighborsFromSections maps one entry per table row, in LLDP, CDP, ARP
// order. A present-but-empty table yields no neighbors; an absent table
// fails closed. A nil arpEnv means the ARP view was dropped as oversize
// (enrichment-only): LLDP/CDP neighbors still map, with no ARP rows and
// no absent-section error.
func neighborsFromSections(lldpEnv, cdpEnv responseEnvelope, arpEnv *responseEnvelope) ([]Neighbor, error) {
	lldp, err := lldpNeighborsFromEnvelope(lldpEnv)
	if err != nil {
		return nil, err
	}
	cdp, err := cdpNeighborsFromEnvelope(cdpEnv)
	if err != nil {
		return nil, err
	}
	var arp []Neighbor
	if arpEnv != nil {
		arp, err = arpNeighborsFromEnvelope(*arpEnv)
		if err != nil {
			return nil, err
		}
	}
	out := make([]Neighbor, 0, len(lldp)+len(cdp)+len(arp))
	out = append(out, lldp...)
	out = append(out, cdp...)
	out = append(out, arp...)
	return out, nil
}

func lldpNeighborsFromEnvelope(env responseEnvelope) ([]Neighbor, error) {
	if env.Device == nil || env.Device.LLDPMEDNeighborList == nil {
		return nil, errors.New("c1200: wcd LLDPMEDNeighborList section is absent")
	}
	entries := env.Device.LLDPMEDNeighborList.Entries
	out := make([]Neighbor, 0, len(entries))
	for _, e := range entries {
		// RemoteIface is the advertised port id ONLY. portDescription
		// is an operator-editable label kept in PortDescription; using
		// it as identity would rewire links on every description edit.
		out = append(out, Neighbor{
			Protocol:        ProtocolLLDP,
			LocalIface:      strings.TrimSpace(e.InterfaceName),
			RemoteID:        canonicalRemoteID(e.DeviceID),
			RemoteIface:     strings.TrimSpace(e.AdvertisedPortID),
			PortDescription: strings.TrimSpace(e.PortDescription),
			Name:            strings.TrimSpace(e.SystemName),
			Platform:        strings.TrimSpace(e.SystemDescription),
		})
	}
	return out, nil
}

func cdpNeighborsFromEnvelope(env responseEnvelope) ([]Neighbor, error) {
	if env.Device == nil || env.Device.CDPNeighborList == nil {
		return nil, errors.New("c1200: wcd CDPNeighborList section is absent")
	}
	entries := env.Device.CDPNeighborList.Entries
	out := make([]Neighbor, 0, len(entries))
	for _, e := range entries {
		out = append(out, Neighbor{
			Protocol:    ProtocolCDP,
			LocalIface:  strings.TrimSpace(e.InterfaceName),
			RemoteID:    canonicalRemoteID(e.RemDeviceID),
			RemoteIface: strings.TrimSpace(e.RemPortID),
			Name:        strings.TrimSpace(e.RemSysName),
			Platform:    strings.TrimSpace(e.Platform),
			IP:          strings.TrimSpace(e.Addr),
		})
	}
	return out, nil
}

// arpNeighborsFromEnvelope maps resolved ARP rows only. Rows with an
// unresolved status, an empty MAC, or an all-zero MAC are skipped:
// they name no resolved hardware peer, and ingesting them as dangling
// links would flood topology with noise (hosts every SVI has ever
// tried to reach). The previous IP fallback for unknown MACs is gone
// for the same reason — an IP alone is not a link endpoint.
// SVI-sourced rows that DO resolve are retained (marked SVI) so the
// facts stay visible; topologyObservations excludes them from link
// evidence (see there).
func arpNeighborsFromEnvelope(env responseEnvelope) ([]Neighbor, error) {
	if env.Device == nil || env.Device.ARPList == nil {
		return nil, errors.New("c1200: wcd ARPList section is absent")
	}
	entries := env.Device.ARPList.Entries
	out := make([]Neighbor, 0, len(entries))
	for _, e := range entries {
		mac := canonicalRemoteID(e.PhysicalAddress)
		if mac == "" || isAllZeroMAC(mac) {
			continue
		}
		if isUnresolvedARPStatus(e.Status) {
			continue
		}
		out = append(out, Neighbor{
			Protocol:   ProtocolARP,
			LocalIface: strings.TrimSpace(e.InterfaceName),
			RemoteID:   mac,
			IP:         strings.TrimSpace(e.IPAddress),
			MAC:        mac,
			SVI:        isSVIInterface(e.InterfaceName, e.InterfaceType),
		})
	}
	return out, nil
}

type ipv4InterfaceList struct {
	XMLName xml.Name        `xml:"IPv4InterfaceList"`
	Items   []ipv4Interface `xml:"IPv4Interface"`
	// C1200 firmware (observed live 2026-12-10) names entries ifEntry.
	EntryItems []ipv4Interface `xml:"ifEntry"`
	Unexpected *struct{}       `xml:",any"`
}

func (l ipv4InterfaceList) entries() []ipv4Interface {
	items := make([]ipv4Interface, 0, len(l.Items)+len(l.EntryItems))
	items = append(items, l.Items...)
	return append(items, l.EntryItems...)
}

// ipv4Interface tolerates tag variants across firmware shapes; accessors
// pick the first populated field. The lower-case names are the observed
// C1200 live shape (2026-12-10); the CamelCase names cover other firmware.
type ipv4Interface struct {
	Interface      string `xml:"Interface"`
	IfName         string `xml:"IfName"`
	Name           string `xml:"Name"`
	InterfaceName  string `xml:"interfaceName"`
	InterfaceType  string `xml:"interfaceType"`
	IPAddress      string `xml:"IPAddress"`
	IP             string `xml:"IP"`
	IPAddr         string `xml:"IPAddr"`
	Mask           string `xml:"SubnetMask"`
	Prefix         string `xml:"PrefixLength"`
	SubnetMask     string `xml:"subnetMask"`
	Status         string `xml:"Status"`
	StatusLow      string `xml:"status"`
	State          string `xml:"State"`
	AdminStatus    string `xml:"AdminStatus"`
	AdminStatusLow string `xml:"adminStatus"`
	OperStatus     string `xml:"operStatus"`
}

func (i ipv4Interface) ifName() string {
	return strings.TrimSpace(firstNonEmpty(i.Interface, i.IfName, i.Name, i.InterfaceName))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// parseDocument rejects DTD/ENTITY prologues, decodes strictly within the
// standard cap, and validates ActionStatus. It reports whether
// DeviceConfiguration was present.
func parseDocument(body []byte) (responseEnvelope, bool, error) {
	return parseDocumentWithCap(body, MaxDocumentBytes)
}

// parseDocumentWithCap is parseDocument under an explicit cap (neighbor
// views pass MaxNeighborDocumentBytes). The strict decoder and DTD
// rejection are identical at every cap; oversize wraps
// errDocumentTooLarge.
func parseDocumentWithCap(body []byte, maxBytes int) (responseEnvelope, bool, error) {
	var env responseEnvelope
	if maxBytes <= 0 {
		maxBytes = MaxDocumentBytes
	}
	if maxBytes > MaxAbsoluteDocumentBytes {
		maxBytes = MaxAbsoluteDocumentBytes
	}
	if len(body) > maxBytes {
		return env, false, fmt.Errorf("document exceeds %d bytes: %w", maxBytes, errDocumentTooLarge)
	}
	lowered := bytes.ToLower(body)
	if bytes.Contains(lowered, []byte("<!doctype")) {
		return env, false, errors.New("DTD is prohibited")
	}
	if bytes.Contains(lowered, []byte("<!entity")) {
		return env, false, errors.New("ENTITY declarations are prohibited")
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	if err := dec.Decode(&env); err != nil {
		return env, false, fmt.Errorf("invalid XML: %v", err)
	}
	if env.Status.Code == "" && env.Device == nil {
		// Some action endpoints (logout, observed live) return the bare
		// <ActionStatus> element as the document root. Decode that shape
		// explicitly; it never carries DeviceConfiguration.
		var root actionStatus
		dec2 := xml.NewDecoder(bytes.NewReader(body))
		dec2.Strict = true
		if err := dec2.Decode(&root); err == nil {
			env.Status = root
		}
	}
	codeStr := strings.TrimSpace(env.Status.Code)
	if codeStr == "" {
		// C1200 firmware (observed live 2026-12-10) returns an EMPTY
		// statusCode on successful wcd/logout reads. HTTP 200 plus a
		// decodable ResponseData is the success signal; an explicitly
		// non-zero code is still an error.
		return env, env.Device != nil, nil
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil {
		return env, false, fmt.Errorf("invalid statusCode %q", codeStr)
	}
	if code != 0 {
		msg := strings.TrimSpace(env.Status.Message)
		msg = strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == '\t' {
				return ' '
			}
			return r
		}, msg)
		if len([]rune(msg)) > maxStatusMessage {
			msg = string([]rune(msg)[:maxStatusMessage]) + "..."
		}
		if msg == "" {
			return env, false, fmt.Errorf("statusCode=%d", code)
		}
		return env, false, fmt.Errorf("statusCode=%d: %s", code, msg)
	}
	return env, env.Device != nil, nil
}

func (c *Client) now() time.Time {
	if c.cfg.Now != nil {
		return c.cfg.Now()
	}
	return time.Now()
}

func (c *Client) instance() string {
	if strings.TrimSpace(c.cfg.Instance) != "" {
		return strings.TrimSpace(c.cfg.Instance)
	}
	return "c1200"
}

func (c *Client) org() string {
	if strings.TrimSpace(c.cfg.Org) != "" {
		return strings.TrimSpace(c.cfg.Org)
	}
	return "c1200"
}

// observations maps the device plus each IPv4 interface to inventory
// observations. Display fields stay empty when unknown; identity,
// reachability, health, source, and last-seen are always set.
func (c *Client) observations(ifaces []Interface, now time.Time) ([]inventory.Observation, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	primary := ""
	for _, iface := range ifaces {
		if iface.Address != "" {
			primary = iface.Address
			break
		}
	}
	out := make([]inventory.Observation, 0, len(ifaces)+1)
	device := inventory.Observation{
		Key:          inventory.Key{Instance: c.instance(), Org: c.org(), NodeID: c.cfg.TargetID},
		Name:         c.cfg.TargetID,
		IP:           primary,
		Model:        "Cisco C1200",
		Type:         "device",
		Reachability: "reachable",
		Health:       "ok",
		Labels: map[string]string{
			"driver":     "c1200",
			"ipv4-count": strconv.Itoa(len(ifaces)),
		},
		Source:   "c1200",
		LastSeen: now,
	}
	out = append(out, device)
	seen := map[string]bool{device.Key.Canonical(): true}
	for i, iface := range ifaces {
		nodeID := ipv4Segment(iface, i)
		key := inventory.Key{Instance: c.instance(), Org: c.org(), NodeID: c.cfg.TargetID + "/ipv4/" + nodeID}
		if seen[key.Canonical()] {
			continue
		}
		seen[key.Canonical()] = true
		name := iface.Name
		if name == "" {
			name = iface.Address
		}
		if name == "" {
			name = nodeID
		}
		labels := map[string]string{"parent": c.cfg.TargetID}
		if iface.Name != "" {
			labels["interface"] = iface.Name
		}
		if iface.Address != "" {
			labels["address"] = iface.Address
		}
		if iface.Mask != "" {
			labels["netmask"] = iface.Mask
		}
		if iface.Status != "" {
			labels["status"] = iface.Status
		}
		out = append(out, inventory.Observation{
			Key:          key,
			Name:         name,
			IP:           iface.Address,
			Type:         "interface",
			Reachability: "reachable",
			Health:       "ok",
			Labels:       labels,
			Source:       "c1200",
			LastSeen:     now,
		})
	}
	for _, o := range out {
		if err := o.Validate(); err != nil {
			return nil, fmt.Errorf("c1200: observation invalid: %w", err)
		}
	}
	return out, nil
}

// systemObservations maps SystemInfo to the single device observation:
// name from systemName and model from systemDescription (each falling
// back to the legacy defaults when unreported), with firmware, serial,
// and MAC as labels. Only non-empty facts become labels.
func (c *Client) systemObservations(info SystemInfo, now time.Time) ([]inventory.Observation, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	name := info.SystemName
	if name == "" {
		name = c.cfg.TargetID
	}
	model := info.SystemDescription
	if model == "" {
		model = "Cisco C1200"
	}
	labels := map[string]string{"driver": "c1200"}
	for key, val := range map[string]string{
		"firmware":         info.FirmwareVersion,
		"boot-version":     info.BootVersion,
		"hardware-version": info.HardwareVersion,
		"serial":           info.SerialNumber,
		"mac":              info.MACAddress,
		"system-object-id": info.SystemObjectID,
		"uptime":           info.SystemUpTime,
	} {
		if val != "" {
			labels[key] = val
		}
	}
	out := []inventory.Observation{{
		Key:          inventory.Key{Instance: c.instance(), Org: c.org(), NodeID: c.cfg.TargetID},
		Name:         name,
		Model:        model,
		Type:         "device",
		Reachability: "reachable",
		Health:       "ok",
		Labels:       labels,
		Source:       "c1200",
		LastSeen:     now,
	}}
	for _, o := range out {
		if err := o.Validate(); err != nil {
			return nil, fmt.Errorf("c1200: observation invalid: %w", err)
		}
	}
	return out, nil
}

// interfaceObservations maps FullInterfaceList entries to interface
// observations with stable ids target/interface/<ifName>. Duplicate
// names (one device reporting a name twice) keep the first entry so the
// batch never carries duplicate keys.
func (c *Client) interfaceObservations(ifaces []Interface, now time.Time) ([]inventory.Observation, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	out := make([]inventory.Observation, 0, len(ifaces))
	seen := make(map[string]bool, len(ifaces))
	for i, iface := range ifaces {
		segment := fullSegment(iface, i)
		nodeID := c.cfg.TargetID + "/interface/" + segment
		key := inventory.Key{Instance: c.instance(), Org: c.org(), NodeID: nodeID}
		if seen[key.Canonical()] {
			continue
		}
		seen[key.Canonical()] = true
		name := iface.Name
		if name == "" {
			name = segment
		}
		labels := map[string]string{"parent": c.cfg.TargetID}
		if iface.Name != "" {
			labels["interface"] = iface.Name
		}
		if iface.IfIndex > 0 {
			labels["if-index"] = strconv.Itoa(iface.IfIndex)
		}
		if iface.Address != "" {
			labels["address"] = iface.Address
		}
		out = append(out, inventory.Observation{
			Key:          key,
			Name:         name,
			Type:         "interface",
			Reachability: "reachable",
			Health:       "ok",
			Labels:       labels,
			Source:       "c1200",
			LastSeen:     now,
		})
	}
	for _, o := range out {
		if err := o.Validate(); err != nil {
			return nil, fmt.Errorf("c1200: observation invalid: %w", err)
		}
	}
	return out, nil
}

// topologyObservations maps neighbors to topology.Observation values
// scoped to this client's instance/org: LocalNode is the target id.
// Exact duplicates collapse (first wins); the topology Builder dedupes
// evidence further, so re-applying a batch is a no-op there too.
//
// SVI-sourced ARP rows are excluded here: they
// are Layer-3 host reachability facts retained on Neighbor, not
// physical adjacencies. Counting every SVI host as a dangling link
// would make "dangling" useless as a health signal; dangling then
// means only genuine incomplete physical evidence (e.g. LLDP with no
// advertised port id, or non-SVI ARP with no remote interface).
func (c *Client) topologyObservations(neighbors []Neighbor, now time.Time) []topology.Observation {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	out := make([]topology.Observation, 0, len(neighbors))
	seen := make(map[string]bool, len(neighbors))
	for _, n := range neighbors {
		if n.Protocol == ProtocolARP && n.SVI {
			continue
		}
		var proto topology.Protocol
		switch n.Protocol {
		case ProtocolLLDP:
			proto = topology.ProtocolLLDP
		case ProtocolCDP:
			proto = topology.ProtocolCDP
		case ProtocolARP:
			proto = topology.ProtocolARP
		default:
			continue
		}
		obs := topology.Observation{
			Instance:    c.instance(),
			Org:         c.org(),
			LocalNode:   c.cfg.TargetID,
			LocalIface:  n.LocalIface,
			RemoteID:    n.RemoteID,
			RemoteIface: n.RemoteIface,
			Protocol:    proto,
			LastSeen:    now,
		}
		key := obs.Instance + "\x1f" + obs.Org + "\x1f" + obs.LocalNode + "\x1f" + obs.LocalIface +
			"\x1f" + obs.RemoteID + "\x1f" + obs.RemoteIface + "\x1f" + string(obs.Protocol)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, obs)
	}
	return out
}

// Applier is the narrow durable port a poll writes through. Both
// memstore.Handle, pgstore.Store, and the in-memory Lister fake satisfy it.
// It never dials a device.
type Applier interface {
	ApplyObservation(ctx context.Context, obs inventory.Observation) (store.Event, error)
}

// Poller binds a Client to a store for one-shot read-only polls of the
// single explicit target. It performs no sweeps and no writes to devices.
type Poller struct {
	Client *Client
	Store  Applier
	Now    func() time.Time
}

// Summary reports one read-only poll.
type Summary struct {
	TargetID          string `json:"target_id"`
	Interfaces        int    `json:"interfaces"`
	Applied           int    `json:"applied"`
	ObservedPinSHA256 string `json:"observed_pin_sha256"`
	LoggedOut         bool   `json:"logged_out"`
}

// Poll reads the explicit target once and applies every observation to the
// store. Credentials travel only to the device login query; they never
// reach the store, logs, or errors.
func (p *Poller) Poll(ctx context.Context, user, password string) (Summary, error) {
	var empty Summary
	if p == nil || p.Client == nil {
		return empty, errors.New("c1200: client is required")
	}
	if p.Store == nil {
		return empty, errors.New("c1200: store is required")
	}
	res, err := p.Client.Read(ctx, user, password)
	sum := Summary{
		TargetID:          res.TargetID,
		Interfaces:        len(res.Interfaces),
		ObservedPinSHA256: res.ObservedPinSHA256,
		LoggedOut:         res.LoggedOut,
	}
	if err != nil {
		return sum, err
	}
	for _, o := range res.Observations {
		if p.Now != nil {
			o.LastSeen = p.Now().UTC()
		}
		if _, aerr := p.Store.ApplyObservation(ctx, o); aerr != nil {
			return sum, aerr
		}
		sum.Applied++
	}
	return sum, nil
}
