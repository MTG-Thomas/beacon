// Go Probe bootstrap extension client: exchange the enrolled access key
// for a short-lived Bearer JWT at the manager's initial-access endpoint.
//
// EXTENSION, NOT VENDOR WIRE. The path string matches what the native
// chagent binary names, but the native
// method, claim shape and response schema were never observed. This
// client implements our documented manager contract (see
// manager/internal/enroll/initialaccess.go) so `beacon-probe run` works
// from enrollment state alone, without an operator-supplied token file.
// Native probes do not use this exchange.
//
// Trust: the exchange runs over TLS with exactly the pinned CA from
// enrollment (SHA-256 checked against the enrolled pin before any use)
// and full hostname verification against the manager name — the same
// discipline as verifyManager and the callhome dial. No redirects, no
// proxy, no query-string credentials. The enrollment secret travels
// only in the POST body and never appears in errors, logs, or the
// returned token; failure errors are fixed phrases plus an HTTP status.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// initialAccessPath is the manager extension endpoint. It is a Go Probe
// extension path, not observed vendor wire behavior.
const initialAccessPath = "/controller/chagent/initial-access/access-tokens"

// maxInitialAccessResponse bounds a token response body. A JWT plus the
// documented envelope fields fit comfortably; anything larger is refused.
const maxInitialAccessResponse = 64 << 10

type initialAccessRequest struct {
	KeyID     string `json:"key-id"`
	KeySecret string `json:"key-secret"`
}

type initialAccessResponse struct {
	AccessToken string `json:"access-token"`
	TokenType   string `json:"token-type"`
	ExpiresIn   int64  `json:"expires-in"`
}

// fetchInitialToken exchanges the enrolled key-id/secret pair at
// manager for a Bearer JWT. manager is a hostname or host:port (the
// enrolled manager, or the --initial-access-manager override for the
// split-port lab topology). The returned token is opaque here: it is
// stored by the caller and never logged.
func fetchInitialToken(ctx context.Context, manager string, e Enrollment) (string, error) {
	return fetchInitialTokenWithClient(ctx, manager, e, nil)
}

// fetchInitialTokenWithClient is fetchInitialToken with an injectable
// HTTP client for tests; a nil client builds the pinned-CA client. The
// pin check always runs before any request, regardless of client.
func fetchInitialTokenWithClient(ctx context.Context, manager string, e Enrollment, client *http.Client) (string, error) {
	u, err := managerURL(manager)
	if err != nil {
		return "", err
	}
	if e.KeyID == "" || e.Secret == "" {
		return "", errors.New("enrollment state is incomplete for initial token fetch")
	}
	sum := sha256.Sum256([]byte(e.CAPEM))
	if !strings.EqualFold(hex.EncodeToString(sum[:]), e.CASHA256) {
		return "", errors.New("stored CA SHA256 mismatch")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(e.CAPEM)) {
		return "", errors.New("invalid stored CA")
	}
	if client == nil {
		tr := &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    roots,
				ServerName: u.Hostname(),
			},
		}
		defer tr.CloseIdleConnections()
		client = &http.Client{
			Transport: tr,
			Timeout:   20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("initial token redirects are forbidden")
			},
		}
	}

	reqBody, err := json.Marshal(initialAccessRequest{KeyID: e.KeyID, KeySecret: e.Secret})
	if err != nil {
		return "", errors.New("initial access token request failed")
	}
	u.Path = initialAccessPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(reqBody))
	if err != nil {
		return "", errors.New("initial access token request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		// Fixed phrase: transport errors can embed the URL and, in the
		// worst case, a peer-controlled message; neither is logged here.
		return "", errors.New("initial access token request failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInitialAccessResponse+1))
	if err != nil || len(body) > maxInitialAccessResponse {
		return "", errors.New("initial access token response unreadable")
	}
	if resp.StatusCode != http.StatusOK {
		// The body is deliberately discarded unparsed: a hostile or
		// confused peer must not be able to reflect the secret (or the
		// token) back into our errors or logs.
		return "", fmt.Errorf("initial access token request returned HTTP %d", resp.StatusCode)
	}
	var out initialAccessResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return "", errors.New("initial access token response is invalid")
	}
	if out.TokenType != "" && !strings.EqualFold(out.TokenType, "Bearer") {
		return "", errors.New("initial access token response is invalid")
	}
	if !bearerTokenChars(out.AccessToken) {
		return "", errors.New("initial access token response is invalid")
	}
	return out.AccessToken, nil
}

// tokenExpiryUnix best-effort decodes the exp claim of a JWT-shaped
// token without verifying its signature (the manager verifies at the
// callhome upgrade; the probe only needs scheduling). Unknown or
// malformed shapes return 0, meaning "no known expiry".
func tokenExpiryUnix(token string) int64 {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return 0
	}
	return claims.Exp
}
