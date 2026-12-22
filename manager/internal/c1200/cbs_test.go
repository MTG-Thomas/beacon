package c1200

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	cbsTestUser   = "synthetic-user"
	cbsTestPrefix = "/cs7358a286/cbs/config"
	cbsTestToken  = "344f3965"
)

var (
	// Synthetic credential bytes covering CBS query escaping.
	cbsTestPassword = string([]byte{
		0x70, 0x25, 0x26, 0x2b, 0x23, 0x40, 0x27,
		0x22, 0x5e, 0x5b, 0x5d, 0x65, 0x6e, 0x64,
	})
	cbsTestEscaped = string([]byte{
		0x70, 0x25, 0x32, 0x35, 0x25, 0x32, 0x36, 0x25, 0x32, 0x42, 0x25,
		0x32, 0x33, 0x40, 0x27, 0x22, 0x5e, 0x5b, 0x5d, 0x65, 0x6e, 0x64,
	})
)

type cbsHits struct {
	mu       sync.Mutex
	root     int
	enc      int
	login    int
	logout   int
	wcd      int
	sessions bool
}

func (h *cbsHits) add(field *int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	(*field)++
}

func (h *cbsHits) snapshot() (root, enc, login, logout, wcd int, sessions bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.root, h.enc, h.login, h.logout, h.wcd, h.sessions
}

func cbsTestServer(t *testing.T, key *rsa.PrivateKey, hits *cbsHits, docs map[string]string) *httptest.Server {
	t.Helper()
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey),
	})
	encDoc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<ResponseData><DeviceConfiguration><version>1.0</version>
<EncryptionSetting type="section"><passwEncryptEnable>1</passwEncryptEnable><rsaPublicKey>%s</rsaPublicKey><loginToken>%s</loginToken></EncryptionSetting>
</DeviceConfiguration><ActionStatus><requestURL>EncryptionSetting</requestURL><statusCode></statusCode></ActionStatus></ResponseData>`, pubPEM, cbsTestToken)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.add(&hits.root)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Location", cbsTestPrefix+"/log_off_page.htm")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc(cbsTestPrefix+"/device/wcd", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.RawQuery
		if q == "{EncryptionSetting}" {
			hits.add(&hits.enc)
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(encDoc))
			return
		}
		hits.add(&hits.wcd)
		cookie, err := r.Cookie("sessionID")
		if err != nil || cookie.Value != "synthetic-session" {
			http.Error(w, "missing session", http.StatusForbidden)
			return
		}
		hits.mu.Lock()
		hits.sessions = true
		hits.mu.Unlock()
		doc, ok := docs[q]
		if !ok {
			http.Error(w, "unexpected wcd query", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(doc))
	})
	mux.HandleFunc(cbsTestPrefix+"/system.xml", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("action") {
		case "login":
			hits.add(&hits.login)
			if r.URL.Query().Get("user") != "" || r.URL.Query().Get("password") != "" {
				http.Error(w, "plaintext login rejected", http.StatusBadRequest)
				return
			}
			credHex := r.URL.Query().Get("cred")
			cred, err := hex.DecodeString(credHex)
			if err != nil || len(cred) == 0 {
				http.Error(w, "bad cred", http.StatusBadRequest)
				return
			}
			plain, err := rsa.DecryptPKCS1v15(rand.Reader, key, cred)
			if err != nil {
				http.Error(w, "decrypt failed", http.StatusBadRequest)
				return
			}
			want := "user=synthetic-user&password=" + cbsTestEscaped + "&ssd=true&token=" + cbsTestToken + "&"
			if string(plain) != want {
				http.Error(w, "plaintext mismatch", http.StatusBadRequest)
				return
			}
			w.Header().Set("sessionID", "synthetic-session")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ResponseData><ActionStatus><statusCode>0</statusCode><statusString>OK</statusString></ActionStatus></ResponseData>`))
		case "logout":
			hits.add(&hits.logout)
			cookie, err := r.Cookie("sessionID")
			if err != nil || cookie.Value != "synthetic-session" {
				http.Error(w, "missing session", http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ResponseData><ActionStatus><statusCode>0</statusCode><statusString>OK</statusString></ActionStatus></ResponseData>`))
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func cbsClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c, err := New(Config{
		BaseURL:   srv.URL,
		TargetID:  "cbs-pilot-01",
		PinSHA256: pinOf(t, srv),
		Timeout:   5 * time.Second,
		CBS:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCBSReadSystemEncryptedLogin(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &cbsHits{}
	srv := cbsTestServer(t, key, hits, map[string]string{
		"{SystemResources}{SystemGlobalSetting}": fixture(t, "live-system-shape.xml"),
	})
	c := cbsClient(t, srv)
	res, err := c.ReadSystem(context.Background(), cbsTestUser, cbsTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !res.LoggedOut || res.System.SerialNumber == "" || res.ObservedPinSHA256 != pinOf(t, srv) {
		t.Fatalf("unexpected result: %+v", res)
	}
	root, enc, login, logout, wcd, sessions := hits.snapshot()
	if root != 1 || enc != 1 || login != 1 || logout != 1 || wcd != 1 || !sessions {
		t.Fatalf("hits root=%d enc=%d login=%d logout=%d wcd=%d sessions=%v", root, enc, login, logout, wcd, sessions)
	}
}

func TestCBSReadSystemRefused(t *testing.T) {
	key := newTestRSAKey(t)
	var mu sync.Mutex
	loginCalls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Location", cbsTestPrefix+"/log_off_page.htm")
			w.WriteHeader(http.StatusFound)
		case cbsTestPrefix + "/device/wcd":
			pubPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)})
			_, _ = fmt.Fprintf(w, `<ResponseData><DeviceConfiguration><EncryptionSetting><passwEncryptEnable>1</passwEncryptEnable><rsaPublicKey>%s</rsaPublicKey><loginToken>%s</loginToken></EncryptionSetting></DeviceConfiguration><ActionStatus><statusCode></statusCode></ActionStatus></ResponseData>`, pubPEM, cbsTestToken)
		case cbsTestPrefix + "/system.xml":
			mu.Lock()
			loginCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`<ResponseData><ActionStatus><statusCode>4</statusCode><statusString>Invalid credentials</statusString></ActionStatus></ResponseData>`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c := cbsClient(t, srv)
	_, err := c.ReadSystem(context.Background(), cbsTestUser, cbsTestPassword)
	if err == nil || !strings.Contains(err.Error(), "statusCode=4") {
		t.Fatalf("err = %v, want refusal", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if loginCalls != 1 {
		t.Fatalf("login calls = %d, want 1", loginCalls)
	}
}

func TestCBSPrefixRejectsForeignRedirect(t *testing.T) {
	var loginCalls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Location", "/cs12345678/other/log_off_page.htm")
			w.WriteHeader(http.StatusFound)
			return
		}
		loginCalls++
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	c := cbsClient(t, srv)
	_, err := c.ReadSystem(context.Background(), cbsTestUser, cbsTestPassword)
	if err == nil || !strings.Contains(err.Error(), "unrecognized session path redirect") {
		t.Fatalf("err = %v, want prefix rejection", err)
	}
	if loginCalls != 0 {
		t.Fatalf("login calls = %d, want 0", loginCalls)
	}
}

func TestCBSPortsThroughCBSDialect(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &cbsHits{}
	docs := map[string]string{
		"{SystemResources}{SystemGlobalSetting}":                                                    fixture(t, "live-system-shape.xml"),
		"{Standard802_3List}{StatisticsList}{Ports}{Units}{PoEPSEInterfaceList}{FullInterfaceList}": fixture(t, "ports.xml"),
		"{VLANInterfaceISList}": fixture(t, "port-vlans.xml"),
		"{IPv4InterfaceList}":   fixture(t, "live-wcd-shape.xml"),
	}
	srv := cbsTestServer(t, key, hits, docs)
	c := cbsClient(t, srv)
	res, err := c.ReadInterfaceDetails(context.Background(), cbsTestUser, cbsTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if res.Schema != 3 || len(res.Ports) == 0 {
		t.Fatalf("unexpected port result: schema=%d ports=%d", res.Schema, len(res.Ports))
	}
}
