package enroll

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// WizardPath and CAPPemPath are the allowlisted enrollment seams. Both the
// bare and trailing-slash variants are served with no redirects.
const (
	WizardPath = "/controller/api/v/chagent/wizard/callhome-connection-parameters"
	CAPemPath  = "/pnp/ca/pem"
)

// HandlerTimeout bounds enrollment HTTP handlers like northbound.
const HandlerTimeout = 10 * time.Second

// Handler serves enrollment issuance and the PnP CA behind the same Bearer
// auth as /api/v2: Authorization Bearer HS256 only, no query tokens, no
// redirects. Anonymous callers can never mint keys.
//
// The same Handler also serves the Go Probe bootstrap extension
// (initialaccess.go) from Issuer.Store — the one enrollment store
// instance, never a second copy — so keys the wizard issues (or the lab
// lane seeds) are immediately usable for initial-access tokens.
type Handler struct {
	Keys   map[string][]byte
	Now    func() time.Time
	Issuer *Issuer
	CA     *CA

	// PrimaryKID names the primary BEACON_JWT_KEYS signing kid for
	// initial-access issuance. Empty falls back to the
	// lexicographically smallest configured kid (see primaryKID).
	PrimaryKID string

	// iaMu guards iaFailures, the per-key-id initial-access throttle
	// (initialaccess.go). Lazily initialized; zero Handler is usable.
	iaMu       sync.Mutex
	iaFailures map[string][]time.Time
}

func (h *Handler) now() time.Time {
	if h != nil && h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// Handler returns the allowlisted mux. Unknown paths get JSON 404, wrong
// methods get JSON 405, and no path ever redirects.
func (h *Handler) Handler() http.Handler {
	mux := http.NewServeMux()
	wizard := http.TimeoutHandler(http.HandlerFunc(h.handleWizard), HandlerTimeout, `{"error":"timeout"}`)
	ca := http.TimeoutHandler(http.HandlerFunc(h.handleCA), HandlerTimeout, `{"error":"timeout"}`)
	initialAccess := http.TimeoutHandler(http.HandlerFunc(h.handleInitialAccess), HandlerTimeout, `{"error":"timeout"}`)
	mux.Handle(WizardPath, wizard)
	mux.Handle(WizardPath+"/", wizard)
	mux.Handle(CAPemPath, ca)
	mux.Handle(CAPemPath+"/", ca)
	mux.Handle(InitialAccessPath, initialAccess)
	mux.Handle(InitialAccessPath+"/", initialAccess)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hh, pattern := mux.Handler(r)
		if pattern == "" {
			writeError(w, http.StatusNotFound, "not-found")
			return
		}
		hh.ServeHTTP(w, r)
	})
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// authorize enforces the /api/v2 Bearer contract: query tokens always fail
// closed, then Authorization: Bearer <token> must verify.
func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) (northbound.Claims, bool) {
	q := r.URL.Query()
	for _, k := range []string{"token", "access_token", "jwt", "access-token"} {
		if _, ok := q[k]; ok {
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return northbound.Claims{}, false
		}
	}
	auth := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || strings.TrimSpace(token) == "" || strings.Contains(token, " ") {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return northbound.Claims{}, false
	}
	claims, err := northbound.Verify(strings.TrimSpace(token), h.Keys, h.now())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return northbound.Claims{}, false
	}
	return claims, true
}

func (h *Handler) handleCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	// The CA fetch is deliberately UNAUTHENTICATED: the probe has no key
	// yet, and trust comes only from the out-of-band SHA-256 pin checked
	// before any use. Requiring Bearer here
	// would break the frozen enrollment wire.
	ca := h.CA
	if h.Issuer != nil && h.Issuer.CA != nil {
		ca = h.Issuer.CA
	}
	if ca == nil || len(ca.PEM()) == 0 {
		writeError(w, http.StatusServiceUnavailable, "ca-unavailable")
		return
	}
	pem := ca.PEM()
	w.Header().Set("Content-Type", CAPEMContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pem)
}

func (h *Handler) handleWizard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	claims, ok := h.authorize(w, r)
	if !ok {
		return
	}
	if h.Issuer == nil {
		writeError(w, http.StatusServiceUnavailable, "enrollment-unavailable")
		return
	}
	q := r.URL.Query()
	networkID := strings.TrimSpace(q.Get("network-id"))
	pid := q.Get("pid")
	sn := q.Get("sn")
	vid := q.Get("vid")
	if vid == "" {
		vid = q.Get("version")
	}
	orgHint := strings.TrimSpace(r.Header.Get("X-Ctx-Org-Id"))
	if orgHint == "" {
		orgHint = strings.TrimSpace(q.Get("org-id"))
	}
	iss, err := h.Issuer.Issue(r.Context(), networkID, orgHint, claims.CID, pid, vid, sn)
	if err != nil {
		switch {
		case err == ErrNotFound:
			writeError(w, http.StatusNotFound, "unknown-network")
		case err == ErrCAUnavailable:
			writeError(w, http.StatusServiceUnavailable, "ca-unavailable")
		default:
			writeError(w, http.StatusBadRequest, "invalid-parameters")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"parameters": iss.Parameters})
}
