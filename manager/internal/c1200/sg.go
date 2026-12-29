package c1200

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// sgSystemFile is the capitalised action endpoint below an SG300 session
	// config prefix. The device rejects lowercase action paths for login.
	sgSystemFile = "/System.xml"
	// sgWCDFile is the SG300 data view endpoint below the session prefix.
	// Unlike CBS, the SG300 data views live at config/wcd, not config/device/wcd.
	sgWCDFile = "/wcd"
	// sgEncryptFile is the pre-login EncryptionSetting view below the prefix.
	sgEncryptFile = "/device/wcd"
	// sgMetadataFile is the terminal filename of the two-hop root redirect.
	sgMetadataFile = "log_off_page.htm"
	sgSystemQuery  = "{SystemGlobalSetting}"
	sgPortsQuery   = "{ports}"
)

// SGSnapshotPort is one switch-reported port from the SG300 {ports} view.
type SGSnapshotPort struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// SGSnapshotResult is one pinned read-only SG300 system + port snapshot.
type SGSnapshotResult struct {
	TargetID          string           `json:"target_id"`
	BaseURL           string           `json:"base_url"`
	System            SystemInfo       `json:"system"`
	Ports             []SGSnapshotPort `json:"ports"`
	ObservedAt        time.Time        `json:"observed_at"`
	ObservedPinSHA256 string           `json:"observed_pin_sha256"`
	LoggedOut         bool             `json:"logged_out"`
}

type sgPortsView struct {
	Data *sgPortsData `xml:"data"`
}

type sgPortsData struct {
	Base *sgPortsBase `xml:"portsDataBase"`
}

type sgPortsBase struct {
	Ports []sgPort `xml:"port"`
}

type sgPort struct {
	Name         string `xml:"portName"`
	IfIndex      int    `xml:"ifIndex"`
	OperStatus   string `xml:"operStatus"`
	SuspStatus   string `xml:"suspStatus"`
	SwitchIfType string `xml:"swIfType"`
	POESupported string `xml:"POESupported"`
}

func sgPrefixFromPath(path string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) != 3 || len(parts[0]) != 10 || !strings.HasPrefix(parts[0], "cs") ||
		parts[1] != "config" || !strings.EqualFold(parts[2], sgMetadataFile) {
		return "", false
	}
	for _, r := range parts[0][2:] {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return "", false
		}
	}
	return "/" + parts[0] + "/config", true
}

func sgIntermediatePath(path string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) != 2 || parts[1] != "" || len(parts[0]) != 10 || !strings.HasPrefix(parts[0], "cs") {
		return "", false
	}
	for _, r := range parts[0][2:] {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return "", false
		}
	}
	return "/" + parts[0] + "/", true
}

func (c *Client) sgRedirectLocation(ctx context.Context, path string) (string, error) {
	u := *c.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errors.New("sg: invalid root request")
	}
	resp, err := c.http.Transport.RoundTrip(req)
	if err != nil {
		return "", sanitizeTransportError(err, "GET "+path)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return "", errors.New("sg: expected session path redirect")
	}
	location := strings.TrimSpace(resp.Header.Get("Location"))
	if location == "" {
		return "", errors.New("sg: missing session path redirect")
	}
	ref, err := url.Parse(location)
	if err != nil {
		return "", errors.New("sg: invalid session path redirect")
	}
	baseRoot := *c.base
	baseRoot.Path = "/"
	resolved := baseRoot.ResolveReference(ref)
	if resolved.Scheme != c.base.Scheme || !strings.EqualFold(resolved.Host, c.base.Host) ||
		resolved.User != nil || resolved.RawQuery != "" || resolved.Fragment != "" {
		return "", errors.New("sg: session path redirect leaves the target origin")
	}
	return resolved.Path, nil
}

// rejectSG keeps the SG300 dialect's bounded reader surface explicit. Calling
// a C1200/CBS view method on an SG client would send an unsupported query.
func (c *Client) rejectSG(method string) error {
	if c.cfg.SG {
		return fmt.Errorf("c1200: SG300 dialect does not support %s", method)
	}
	return nil
}

// sgPrefix discovers the SG300 session path prefix from the two-hop root
// redirect. Observed shape:
//
//	GET / -> /cs<8 hex>/ -> /cs<8 hex>/config/log_off_page.htm
//
// The prefix is cached for the lifetime of the one-target client and fails
// closed on any other shape.
func (c *Client) sgPrefix(ctx context.Context) (string, error) {
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	if c.prefix != "" {
		return c.prefix, nil
	}
	path, err := c.sgRedirectLocation(ctx, "/")
	if err != nil {
		return "", err
	}
	if prefix, ok := sgPrefixFromPath(path); ok {
		c.prefix = prefix
		return prefix, nil
	}
	intermediate, ok := sgIntermediatePath(path)
	if !ok {
		return "", errors.New("sg: unrecognized session path redirect")
	}
	path, err = c.sgRedirectLocation(ctx, intermediate)
	if err != nil {
		return "", err
	}
	prefix, ok := sgPrefixFromPath(path)
	if !ok {
		return "", errors.New("sg: unrecognized session path redirect")
	}
	if strings.Split(strings.TrimPrefix(prefix, "/"), "/")[0] != strings.Split(strings.TrimPrefix(intermediate, "/"), "/")[0] {
		return "", errors.New("sg: session path prefix changed between redirects")
	}
	c.prefix = prefix
	return prefix, nil
}

// loginSG implements the SG300 encrypted login handshake: read
// EncryptionSetting (RSA public key, no loginToken), encrypt the exact
// user/password/ssd query string when enabled, then capture the sessionID
// response header as cookies. Status code 9 means the account password is
// expired; the SG300 UI still treats that as a usable session and serves
// read-only views, which read-only collection preserves.
func (c *Client) loginSG(ctx context.Context, prefix, user, password string) ([]byte, error) {
	c.http.Jar.SetCookies(c.base, []*http.Cookie{
		{Name: "sessionID", Path: "/", MaxAge: -1},
		{Name: "userStatus", Path: "/", MaxAge: -1},
		{Name: "app", Path: "/", MaxAge: -1},
		{Name: "usernme", Path: "/", MaxAge: -1},
	})
	encURL := c.deviceURL(prefix, sgEncryptFile, "{EncryptionSetting}")
	encDoc, err := c.getWithCap(ctx, encURL, "GET sg device/wcd?{EncryptionSetting}", MaxDocumentBytes)
	if err != nil {
		return nil, err
	}
	encEnv, present, err := parseDocument(encDoc)
	if err != nil {
		return nil, fmt.Errorf("sg: encryption setting: %w", err)
	}
	if !present || encEnv.Device == nil || encEnv.Device.EncryptionSetting == nil {
		return nil, errors.New("sg: encryption setting missing")
	}
	enc := encEnv.Device.EncryptionSetting
	var query string
	if strings.TrimSpace(enc.PasswEncryptEnable) == "1" {
		pub, err := parseCBSPublicKey(enc.RSAPublicKey)
		if err != nil {
			return nil, errors.New("sg: invalid encryption public key")
		}
		plain := "user=" + cbsQueryEscape(user) + "&password=" + cbsQueryEscape(password) + "&ssd=true&"
		encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(plain))
		if err != nil {
			return nil, errors.New("sg: credential encryption failed")
		}
		query = "action=login&cred=" + hex.EncodeToString(encrypted)
	} else {
		query = "action=login&user=" + cbsQueryEscape(user) + "&password=" + cbsQueryEscape(password) + "&ssd=true&"
	}
	loginURL := c.deviceURL(prefix, sgSystemFile, query)
	headers, doc, err := c.getResponse(ctx, loginURL, "GET sg System.xml?action=login", MaxDocumentBytes)
	if err != nil {
		return nil, err
	}
	if _, err := parseSGLoginDocument(doc); err != nil {
		return nil, loginError{fmt.Errorf("sg: login: %w", err)}
	}
	sid := strings.TrimSpace(headers.Get("sessionID"))
	if len(sid) > 256 {
		return nil, errors.New("sg: login: invalid session")
	}
	if sid != "" {
		c.http.Jar.SetCookies(c.base, []*http.Cookie{
			{Name: "sessionID", Value: sid, Path: "/"},
			{Name: "userStatus", Value: "ok", Path: "/"},
			{Name: "app", Value: "switch", Path: "/"},
			{Name: "usernme", Value: cbsQueryEscape(user), Path: "/"},
		})
	}
	if len(c.http.Jar.Cookies(c.base)) == 0 {
		return nil, errors.New("sg: login: no session cookie")
	}
	return doc, nil
}

// parseSGLoginDocument validates a strict SG300 login response. Successful
// SG300 logins report statusCode 0; statusCode 9 (password expired) also
// issues a usable read-only session. All other non-zero codes fail closed.
func parseSGLoginDocument(body []byte) (responseEnvelope, error) {
	var env responseEnvelope
	if len(body) > MaxDocumentBytes {
		return env, fmt.Errorf("document exceeds %d bytes: %w", MaxDocumentBytes, errDocumentTooLarge)
	}
	lowered := bytes.ToLower(body)
	if bytes.Contains(lowered, []byte("<!doctype")) {
		return env, errors.New("DTD is prohibited")
	}
	if bytes.Contains(lowered, []byte("<!entity")) {
		return env, errors.New("ENTITY declarations are prohibited")
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	if err := dec.Decode(&env); err != nil {
		return env, fmt.Errorf("invalid XML: %v", err)
	}
	codeStr := strings.TrimSpace(env.Status.Code)
	if codeStr == "" {
		return env, errors.New("sg: login: missing statusCode")
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil {
		return env, fmt.Errorf("invalid statusCode %q", codeStr)
	}
	if code != 0 && code != 9 {
		msg := firstNonEmpty(env.Status.Message, env.Status.StatusString)
		msg = strings.TrimSpace(msg)
		if len([]rune(msg)) > maxStatusMessage {
			msg = string([]rune(msg)[:maxStatusMessage]) + "..."
		}
		if msg == "" {
			return env, fmt.Errorf("statusCode=%d", code)
		}
		return env, fmt.Errorf("statusCode=%d: %s", code, msg)
	}
	return env, nil
}

// ReadSGSnapshot reads the SG300 system identity and port table in one
// pinned login session and logs out. It performs no writes.
func (c *Client) ReadSGSnapshot(ctx context.Context, user, password string) (SGSnapshotResult, error) {
	var res SGSnapshotResult
	res.TargetID = c.cfg.TargetID
	res.BaseURL = c.base.Redacted()
	sec, err := c.fetchSections(ctx, user, password, []sectionQuery{
		{query: sgSystemQuery, maxBytes: MaxDocumentBytes},
		{query: sgPortsQuery, maxBytes: MaxDocumentBytes},
	})
	res.ObservedPinSHA256 = sec.observedPin
	if !sec.usable {
		return res, err
	}
	res.LoggedOut = sec.loggedOut
	info, merr := systemInfoFromEnvelope(sec.envs[0])
	if merr != nil {
		return res, merr
	}
	ports, merr := sgPortsFromEnvelope(sec.envs[1])
	if merr != nil {
		return res, merr
	}
	res.System = info
	res.Ports = ports
	res.ObservedAt = c.now().UTC()
	if err != nil {
		return res, err
	}
	return res, nil
}

func sgPortsFromEnvelope(env responseEnvelope) ([]SGSnapshotPort, error) {
	if env.Device == nil || env.Device.SGPorts == nil {
		return nil, errors.New("c1200: sg ports section is absent")
	}
	view := env.Device.SGPorts
	if view.Data == nil || view.Data.Base == nil {
		return nil, errors.New("c1200: sg ports section is incomplete")
	}
	if len(view.Data.Base.Ports) == 0 || len(view.Data.Base.Ports) > 256 {
		return nil, errors.New("c1200: sg ports section has an invalid port count")
	}
	out := make([]SGSnapshotPort, 0, len(view.Data.Base.Ports))
	seen := make(map[string]bool, len(view.Data.Base.Ports))
	for _, p := range view.Data.Base.Ports {
		name := strings.TrimSpace(p.Name)
		key := strings.ToLower(name)
		if name == "" || seen[key] {
			return nil, errors.New("c1200: sg ports section has a missing or duplicate name")
		}
		seen[key] = true
		var status string
		switch strings.TrimSpace(p.OperStatus) {
		case "1":
			status = "up"
		case "2":
			status = "down"
		case "", "6":
			status = "unknown"
		default:
			return nil, errors.New("c1200: sg ports section has an unrecognized status")
		}
		out = append(out, SGSnapshotPort{Name: name, Status: status})
	}
	return out, nil
}
