// Lab-only enrollment bootstrap: PnP CA serving plus wizard parameters
// issuance behind a Bearer token.
//
// Enrollment starts with wizard parameters {ca-uri=/pnp/ca/pem, ca-sha256, access-key-id,
// access-key-secret, network-id, network-name} -> pinned CA download over
// TLS -> manager hostname verify. Production issuance (per-network,
// never-expiring, revocable by delete) is separate. This lab-only file lets
// the round trip be proven with synthetic material:
//
//   - GET /pnp/ca/pem serves the exact bytes of --pnp-ca-pem
//     (BEACON_PNP_CA_PEM), 404 when unconfigured.
//   - POST /api/v2/enrollment/parameters issues the parameter set for the
//     one network seeded by --lab-network (BEACON_LAB_NETWORK), Bearer
//     authenticated with the same JWT keys as the northbound API.
//
// Both routes mount only when configured, so the default plain-HTTP server
// keeps its byte-identical mux. Secrets (access-key-secret, Bearer tokens)
// never reach logs or errors: issuance logs the network and key id only.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// pnpCAURI is the frozen CA path the probe pins: parseParameters in
// go-probe rejects any ca-uri that is not exactly this.
const pnpCAURI = "/pnp/ca/pem"

// enrollmentPath is the lab-only versioned equivalent of the vendor wizard
// endpoint (POST .../chagent/wizard/callhome-connection-parameters). The
// vendor leg needs an admin session; this lane accepts the same Bearer
// HS256 JWT as /api/v2 so the round trip runs from scripts with no browser.
const enrollmentPath = "/api/v2/enrollment/parameters"

// labIssuer holds the one seeded lab network and its synthetic access key.
// Issuing twice returns the same key (production lifecycle parity for the
// lab lane); the secret is generated once with crypto/rand and never
// logged.
type labIssuer struct {
	networkID   string
	networkName string
	keyID       string
	keySecret   string
	caSHA256    string
}

// newLabIssuer seeds the lab network. networkID is required; an empty
// networkName defaults to the id so both PnP fields are always populated.
func newLabIssuer(networkID, networkName, caSHA256 string) (*labIssuer, error) {
	return newLabIssuerWithSecret(networkID, networkName, caSHA256, "")
}

// newLabIssuerWithSecret is newLabIssuer with an operator-fixed lab
// access-key secret (fixedSecret is the exact keySecret string the PnP
// parameters carry: base64url of at least 16 bytes). Empty selects the
// default random-per-boot secret. A fixed secret lets a lab manager
// restart keep recognizing probes enrolled before the restart (the
// enroll -> run -> restart -> reconnect proof); any undecodable or
// short value fails closed with a fixed error that never echoes it.
func newLabIssuerWithSecret(networkID, networkName, caSHA256, fixedSecret string) (*labIssuer, error) {
	networkID = strings.TrimSpace(networkID)
	if networkID == "" {
		return nil, errors.New("lab-network must not be empty")
	}
	networkName = strings.TrimSpace(networkName)
	if networkName == "" {
		networkName = networkID
	}
	if strings.TrimSpace(caSHA256) == "" {
		return nil, errors.New("lab issuance needs a pinned CA (set --pnp-ca-pem)")
	}
	keySecret := strings.TrimSpace(fixedSecret)
	if keySecret != "" {
		raw, err := base64.RawURLEncoding.DecodeString(keySecret)
		if err != nil || len(raw) < 16 {
			return nil, errors.New("lab-network-secret must be base64url of at least 16 bytes")
		}
	} else {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, errors.New("lab issuance: random failed")
		}
		keySecret = base64.RawURLEncoding.EncodeToString(raw)
	}
	return &labIssuer{
		networkID:   networkID,
		networkName: networkName,
		keyID:       "lab-" + networkID,
		keySecret:   keySecret,
		caSHA256:    caSHA256,
	}, nil
}

// parameters encodes the frozen parameter set as the vendor does: one
// query string carried in {"parameters": "..."}.
func (l *labIssuer) parameters() string {
	q := url.Values{}
	q.Set("ca-uri", pnpCAURI)
	q.Set("ca-sha256", l.caSHA256)
	q.Set("access-key-id", l.keyID)
	q.Set("access-key-secret", l.keySecret)
	q.Set("network-id", l.networkID)
	q.Set("network-name", l.networkName)
	return q.Encode()
}

// enrollmentLogLine is the single issuance audit line: network, key id,
// and CA pin only. The access-key secret never reaches logs.
func enrollmentLogLine(l *labIssuer, caSHA string) string {
	return "beacon-manager enrollment lab network=" + l.networkID + " key=" + l.keyID + " ca-sha256=" + caSHA + "\n"
}

// loadCAPEM reads the configured CA file, returning the exact bytes to
// serve plus the lowercase hex SHA-256 the PnP parameters pin (the probe
// hashes the downloaded PEM bytes, so the served bytes and the hashed
// bytes are one and the same file content).
func loadCAPEM(path string) (pemBytes []byte, shaHex string, err error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", errors.New("pnp-ca-pem unreadable")
	}
	if len(data) == 0 || len(data) > 1<<20 {
		return nil, "", errors.New("pnp-ca-pem empty or too large")
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

// mountPnP registers the lab enrollment routes. Call it only when the
// backing config is present: an unconfigured binary serves the historical
// mux untouched.
func mountPnP(mux *http.ServeMux, caPEM []byte, issuer *labIssuer, keys map[string][]byte, now func() time.Time) {
	if len(caPEM) > 0 {
		pemBytes := append([]byte(nil), caPEM...)
		mux.HandleFunc(pnpCAURI, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writeEnrollError(w, http.StatusMethodNotAllowed, "method-not-allowed")
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pemBytes)
		})
	}
	mountLabIssuer(mux, issuer, keys, now)
}

// mountLabIssuer registers only the lab parameters convenience route, so a
// caller that already mounts the frozen issuance handler can still expose it
// without a duplicate /pnp/ca/pem registration.
func mountLabIssuer(mux *http.ServeMux, issuer *labIssuer, keys map[string][]byte, now func() time.Time) {
	if issuer != nil {
		h := &enrollHandler{issuer: issuer, keys: keys, now: now}
		mux.Handle(enrollmentPath, h)
		mux.Handle(enrollmentPath+"/", h)
	}
}

// enrollHandler issues the parameter set for the seeded lab network. Auth
// mirrors the northbound discipline: Authorization Bearer HS256 only, no
// query-string tokens, no redirects. Only the seeded network-id is served.
type enrollHandler struct {
	issuer *labIssuer
	keys   map[string][]byte
	now    func() time.Time
}

func (h *enrollHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeEnrollError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	for _, k := range []string{"token", "access_token", "jwt", "access-token"} {
		if _, ok := r.URL.Query()[k]; ok {
			writeEnrollError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
	}
	auth := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || strings.TrimSpace(token) == "" || strings.Contains(token, " ") {
		writeEnrollError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	now := time.Now()
	if h.now != nil {
		now = h.now()
	}
	if _, err := northbound.Verify(strings.TrimSpace(token), h.keys, now); err != nil {
		writeEnrollError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	networkID := strings.TrimSpace(r.URL.Query().Get("network-id"))
	if networkID == "" {
		// Mirror the vendor shape: the wizard URL carries network-id in
		// the query string. A JSON body override is accepted for script
		// convenience but never widens the allowlist.
		var body struct {
			NetworkID string `json:"network_id"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)
		networkID = strings.TrimSpace(body.NetworkID)
	}
	if networkID == "" || networkID != h.issuer.networkID {
		writeEnrollError(w, http.StatusNotFound, "unknown-network")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"parameters": h.issuer.parameters()})
}

func writeEnrollError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
