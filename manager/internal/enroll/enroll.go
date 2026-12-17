// Package enroll implements synthetic-first enrollment issuance and the
// PnP CA serving seam for the lab onboarding flow.
//
// Wizard parameters carry exactly six keys:
//
//	ca-uri=/pnp/ca/pem, ca-sha256 (hex SHA-256 of the served PEM bytes),
//	access-key-id, access-key-secret, network-id, network-name.
//
// Secrets are returned ONCE at issuance and never again: the store keeps
// only a SHA-256 hash and duplicate issuance returns the same live key id
// with an empty secret. Operators must save the secret from the first
// response. Deleting the network revokes its key: subsequent issuance for
// that network fails with unknown-network.
//
// UDI is synthetic: pid must be L-CBD-PRB=, sn must equal network-id, vid
// (or version) must be non-empty. Anything else is rejected.
//
// All fixtures are synthetic. Stdlib only.
package enroll

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// ExpectedProductID is the only accepted UDI pid.
const ExpectedProductID = "L-CBD-PRB="

// CAURI is the only accepted ca-uri value.
const CAURI = "/pnp/ca/pem"

// Sentinel errors mapped to HTTP status by the handler.
var (
	ErrNotFound       = errors.New("enroll: not found")
	ErrInvalidNetwork = errors.New("enroll: invalid network")
	ErrInvalidOrg     = errors.New("enroll: invalid org")
	ErrInvalidUDI     = errors.New("enroll: invalid UDI")
	ErrCAUnavailable  = errors.New("enroll: CA unavailable")
)

// Network is one enrollable probe network.
type Network struct {
	ID    string
	Name  string
	OrgID string
}

// KeyRecord is one per-network access key. It stores only the SHA-256 of
// the secret; the secret itself is shown once at issuance and never again.
type KeyRecord struct {
	KeyID      string
	NetworkID  string
	OrgID      string
	CreatedBy  string
	SecretHash [32]byte
	CreatedAt  time.Time

	// LastUsedAt is the last successful credential use (Issuer.Verify or
	// the initial-access exchange), recorded by TouchKey. Zero means the
	// key has never authenticated. It is bookkeeping only: it never
	// carries secret material and revocation stays delete-based.
	LastUsedAt time.Time

	// NeverExpires documents the vendor semantic: probe keys do not
	// expire. The field is always true for keys minted by Issuer.
	NeverExpires bool
}

// Store is the narrow persistence port for enrollment. MemoryStore is the
// in-memory implementation for tests and the synthetic-first slice; a
// Postgres adapter can follow later.
type Store interface {
	GetNetwork(ctx context.Context, networkID string) (Network, error)
	UpsertNetwork(ctx context.Context, n Network) error
	DeleteNetwork(ctx context.Context, networkID string) error
	GetKey(ctx context.Context, keyID string) (KeyRecord, error)
	GetKeyByNetwork(ctx context.Context, networkID string) (KeyRecord, error)
	PutKey(ctx context.Context, k KeyRecord) error
	DeleteKeysForNetwork(ctx context.Context, networkID string) error

	// ListNetworks returns every network sorted by ID; an empty org
	// lists all organizations, a non-empty org only that org's networks.
	// It backs the read-only admin surface (/api/v2/networks); it never
	// returns key material beyond the KeyRecord the caller already joins.
	ListNetworks(ctx context.Context, org string) ([]Network, error)

	// TouchKey records a successful credential use at time at. It is
	// best-effort bookkeeping for the admin surface: unknown keys are a
	// no-op error (ErrNotFound) and callers must not fail auth on it.
	TouchKey(ctx context.Context, keyID string, at time.Time) error
}

// ValidateNetwork rejects empty or malformed networks before they enter
// the store.
func ValidateNetwork(n Network) error {
	id := strings.TrimSpace(n.ID)
	if id == "" || len(id) > 128 {
		return fmt.Errorf("%w: network id required (1..128 chars)", ErrInvalidNetwork)
	}
	for _, r := range id {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-' {
			continue
		}
		return fmt.Errorf("%w: network id has invalid characters", ErrInvalidNetwork)
	}
	if strings.TrimSpace(n.Name) == "" || len(n.Name) > 256 {
		return fmt.Errorf("%w: network name required (1..256 chars)", ErrInvalidNetwork)
	}
	if strings.ContainsAny(n.Name, "\x00\n\r") {
		return fmt.Errorf("%w: network name has invalid characters", ErrInvalidNetwork)
	}
	if strings.TrimSpace(n.OrgID) == "" || len(n.OrgID) > 128 {
		return fmt.Errorf("%w: org required (1..128 chars)", ErrInvalidNetwork)
	}
	if strings.ContainsAny(n.OrgID, "\x00\n\r ") {
		return fmt.Errorf("%w: org has invalid characters", ErrInvalidNetwork)
	}
	return nil
}

// ValidateUDI enforces the synthetic UDI contract: pid must be
// L-CBD-PRB=, sn must equal networkID, vid must be non-empty.
func ValidateUDI(pid, vid, sn, networkID string) error {
	if pid != ExpectedProductID {
		return fmt.Errorf("%w: pid must be %q", ErrInvalidUDI, ExpectedProductID)
	}
	if strings.TrimSpace(networkID) == "" {
		return fmt.Errorf("%w: network id required", ErrInvalidUDI)
	}
	if sn != networkID {
		return fmt.Errorf("%w: sn must equal network-id", ErrInvalidUDI)
	}
	if strings.TrimSpace(vid) == "" {
		return fmt.Errorf("%w: vid/version required", ErrInvalidUDI)
	}
	return nil
}

// HashSecret returns the stored SHA-256 of a candidate secret.
func HashSecret(secret string) [32]byte {
	return sha256.Sum256([]byte(secret))
}

// VerifySecret compares a stored hash against a candidate secret in
// constant time.
func VerifySecret(stored [32]byte, candidate string) bool {
	sum := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(stored[:], sum[:]) == 1
}

// Issuance is one parameter issuance result. Secret is populated only when
// IsNew is true; repeats return the same KeyID with an empty Secret.
type Issuance struct {
	KeyID      string
	Secret     string
	IsNew      bool
	Parameters string
}

// Issuer mints one access key per network and builds wizard parameters.
type Issuer struct {
	Store Store
	CA    *CA
	Now   func() time.Time

	// Rand supplies key material; nil means crypto/rand.Reader.
	Rand io.Reader
}

func (iss *Issuer) now() time.Time {
	if iss != nil && iss.Now != nil {
		return iss.Now()
	}
	return time.Now()
}

func (iss *Issuer) rand() io.Reader {
	if iss != nil && iss.Rand != nil {
		return iss.Rand
	}
	return rand.Reader
}

// BuildParameters renders the exact wizard query string. Values are
// URL-encoded with url.Values (sorted keys) so network names with spaces
// or punctuation round-trip through url.ParseQuery.
func BuildParameters(caSHA256Hex, keyID, secret, networkID, networkName string) string {
	v := url.Values{}
	v.Set("access-key-id", keyID)
	v.Set("access-key-secret", secret)
	v.Set("ca-sha256", caSHA256Hex)
	v.Set("ca-uri", CAURI)
	v.Set("network-id", networkID)
	v.Set("network-name", networkName)
	return v.Encode()
}

// ParseParameters validates a wizard parameter string has exactly the six
// required single keys with non-empty values. On repeats the secret may be
// empty (not re-revealed); parse accepts that but callers must not treat an
// empty secret as usable. It mirrors the go-probe parseParameters shape.
func ParseParameters(raw string) (url.Values, error) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errors.New("enroll: invalid parameters encoding")
	}
	for _, k := range []string{"ca-uri", "ca-sha256", "access-key-id", "network-id", "network-name"} {
		if len(q[k]) != 1 || q.Get(k) == "" {
			return nil, fmt.Errorf("enroll: missing or duplicate parameter %s", k)
		}
	}
	// access-key-secret must be present exactly once but may be empty on
	// repeat issuance (secret shown once, never re-revealed).
	if len(q["access-key-secret"]) != 1 {
		return nil, errors.New("enroll: missing or duplicate parameter access-key-secret")
	}
	return q, nil
}

func randomHex(r io.Reader, nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", errors.New("enroll: random source failed")
	}
	return hex.EncodeToString(buf), nil
}

// Issue returns the live key for networkID, minting it on first use.
// Duplicate calls return the same KeyID with Secret == "" and IsNew ==
// false: the secret is shown once and never re-revealed because the store
// keeps only its hash.
func (iss *Issuer) Issue(ctx context.Context, networkID, orgHint, createdBy, pid, vid, sn string) (Issuance, error) {
	if iss == nil || iss.Store == nil {
		return Issuance{}, errors.New("enroll: issuer not configured")
	}
	if err := ctx.Err(); err != nil {
		return Issuance{}, err
	}
	networkID = strings.TrimSpace(networkID)
	if networkID == "" {
		return Issuance{}, fmt.Errorf("%w: network id required", ErrInvalidNetwork)
	}
	netw, err := iss.Store.GetNetwork(ctx, networkID)
	if err != nil {
		return Issuance{}, ErrNotFound
	}
	if strings.TrimSpace(netw.Name) == "" || strings.TrimSpace(netw.OrgID) == "" {
		return Issuance{}, ErrInvalidNetwork
	}
	if strings.TrimSpace(orgHint) != "" && orgHint != netw.OrgID {
		return Issuance{}, ErrInvalidOrg
	}
	if err := ValidateUDI(pid, vid, sn, networkID); err != nil {
		return Issuance{}, err
	}
	if iss.CA == nil {
		return Issuance{}, ErrCAUnavailable
	}
	sha := iss.CA.SHA256Hex()
	if sha == "" {
		return Issuance{}, ErrCAUnavailable
	}

	// Duplicate issuance: same live key, secret never re-revealed.
	duplicate := func(existing KeyRecord) (Issuance, error) {
		if existing.OrgID != netw.OrgID || existing.NetworkID != netw.ID {
			return Issuance{}, ErrInvalidOrg
		}
		params := BuildParameters(sha, existing.KeyID, "", netw.ID, netw.Name)
		return Issuance{KeyID: existing.KeyID, Secret: "", IsNew: false, Parameters: params}, nil
	}
	if existing, err := iss.Store.GetKeyByNetwork(ctx, networkID); err == nil {
		return duplicate(existing)
	} else if !errors.Is(err, ErrNotFound) {
		return Issuance{}, err
	}

	keySuffix, err := randomHex(iss.rand(), 8)
	if err != nil {
		return Issuance{}, err
	}
	keyID := "ak-" + keySuffix
	secBytes := make([]byte, 32)
	if _, err := io.ReadFull(iss.rand(), secBytes); err != nil {
		return Issuance{}, errors.New("enroll: random source failed")
	}
	secret := hex.EncodeToString(secBytes)
	rec := KeyRecord{
		KeyID:        keyID,
		NetworkID:    netw.ID,
		OrgID:        netw.OrgID,
		CreatedBy:    createdBy,
		SecretHash:   HashSecret(secret),
		CreatedAt:    iss.now().UTC(),
		NeverExpires: true,
	}
	if err := iss.Store.PutKey(ctx, rec); err != nil {
		// A competing first issuer may have committed since our lookup.
		// Return only that binding. Never expose the losing candidate.
		if errors.Is(err, ErrInvalidNetwork) {
			if existing, readErr := iss.Store.GetKeyByNetwork(ctx, networkID); readErr == nil {
				return duplicate(existing)
			}
		}
		return Issuance{}, err
	}
	params := BuildParameters(sha, keyID, secret, netw.ID, netw.Name)
	return Issuance{KeyID: keyID, Secret: secret, IsNew: true, Parameters: params}, nil
}

// Verify checks a candidate secret against the stored hash for keyID.
// A successful check records the use time (best-effort TouchKey) so the
// read-only admin surface can report key last-used without ever touching
// secret material.
func (iss *Issuer) Verify(ctx context.Context, keyID, candidateSecret string) bool {
	if iss == nil || iss.Store == nil || keyID == "" {
		return false
	}
	if err := ctx.Err(); err != nil {
		return false
	}
	rec, err := iss.Store.GetKey(ctx, keyID)
	if err != nil {
		return false
	}
	if !VerifySecret(rec.SecretHash, candidateSecret) {
		return false
	}
	_ = iss.Store.TouchKey(ctx, keyID, iss.now().UTC())
	return true
}

// RevokeNetwork deletes every key bound to networkID. DeleteNetwork on the
// store also revokes via cascade; this helper revokes without deleting the
// network row.
func (iss *Issuer) RevokeNetwork(ctx context.Context, networkID string) error {
	if iss == nil || iss.Store == nil {
		return errors.New("enroll: issuer not configured")
	}
	return iss.Store.DeleteKeysForNetwork(ctx, networkID)
}
