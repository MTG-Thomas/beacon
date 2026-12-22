package c1200

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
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
	sgTestPrefix = "/cscfb8dd5a/config"
	sgTestUser   = "synthetic-user"
	sgTestPass   = "p%&+#@'\"^[]end"
	sgTestEsc    = "p%25%26%2B%23@'\"^[]end"
)

type sgHits struct {
	mu           sync.Mutex
	root         int
	intermediate int
	enc          int
	login        int
	system       int
	ports        int
	logout       int
	logoutCookie bool
}

func (h *sgHits) add(field *int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	*field = *field + 1
}

type sgHitSummary struct {
	root, intermediate, enc, login, system, ports, logout int
	logoutCookie                                          bool
}

func (h *sgHits) snapshot() sgHitSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	return sgHitSummary{
		root: h.root, intermediate: h.intermediate, enc: h.enc, login: h.login,
		system: h.system, ports: h.ports, logout: h.logout, logoutCookie: h.logoutCookie,
	}
}

const sgSystemDoc = `<?xml version="1.0" encoding="UTF-8" ?>
<ResponseData><DeviceConfiguration><version>1.0</version>
<SystemGlobalSetting type="section">
<systemName>sg300-lab</systemName>
<systemDescription>SG300-28 28-Port Gigabit Managed Switch</systemDescription>
<systemObjectID>1.3.6.1.4.1.9.6.1.83.28.1</systemObjectID>
<systemUpTime>1101119400</systemUpTime>
<MACAddress>aa:bb:cc:dd:ee:ff</MACAddress>
<firmwareVersion>1.4.2.4</firmwareVersion>
<bootVersion>1.3.5.06</bootVersion>
<hardwareVersion>V05</hardwareVersion>
<serialNumber>SYNTH0001</serialNumber>
<modelType>10</modelType>
</SystemGlobalSetting></DeviceConfiguration>
<ActionStatus><requestURL>SystemGlobalSetting</requestURL><statusCode></statusCode></ActionStatus></ResponseData>`

const sgPortsDoc = `<?xml version="1.0" encoding="UTF-8" ?>
<ResponseData><DeviceConfiguration><version>1.0</version><Ports type="section"><data><portsDataBase>
<numberOfPorts>110</numberOfPorts>
<port><POESupported>2</POESupported><ifIndex>49</ifIndex><portName>gi1</portName><swIfType>3</swIfType><operStatus>1</operStatus><suspStatus>1</suspStatus></port>
<port><POESupported>2</POESupported><ifIndex>50</ifIndex><portName>gi2</portName><swIfType>3</swIfType><operStatus>2</operStatus><suspStatus>2</suspStatus></port>
<port><POESupported>2</POESupported><ifIndex>1000</ifIndex><portName>Po1</portName><swIfType>8</swIfType><operStatus>6</operStatus><suspStatus>2</suspStatus></port>
</portsDataBase></data></Ports></DeviceConfiguration>
<ActionStatus><requestURL>ports</requestURL><statusCode></statusCode></ActionStatus></ResponseData>`

func sgTestServer(t *testing.T, key *rsa.PrivateKey, hits *sgHits, loginCode string) *httptest.Server {
	t.Helper()
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey),
	})
	encDoc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<ResponseData><DeviceConfiguration><version>1.0</version>
<EncryptionSetting type="section"><passwEncryptEnable>1</passwEncryptEnable><rsaPublicKey>%s</rsaPublicKey></EncryptionSetting>
</DeviceConfiguration><ActionStatus><requestURL>EncryptionSetting</requestURL><statusCode></statusCode></ActionStatus></ResponseData>`, pubPEM)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		hits.add(&hits.root)
		w.Header().Set("Location", "/cscfb8dd5a/")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/cscfb8dd5a/", func(w http.ResponseWriter, r *http.Request) {
		hits.add(&hits.intermediate)
		w.Header().Set("Location", sgTestPrefix+"/log_off_page.htm")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc(sgTestPrefix+"/device/wcd", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "{EncryptionSetting}" {
			http.Error(w, "unexpected encryption query", http.StatusBadRequest)
			return
		}
		hits.add(&hits.enc)
		_, _ = w.Write([]byte(encDoc))
	})
	mux.HandleFunc(sgTestPrefix+"/wcd", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sessionID")
		if err != nil || cookie.Value != "synthetic-session" {
			http.Error(w, "missing session", http.StatusForbidden)
			return
		}
		switch r.URL.RawQuery {
		case "{SystemGlobalSetting}":
			hits.add(&hits.system)
			_, _ = w.Write([]byte(sgSystemDoc))
		case "{ports}":
			hits.add(&hits.ports)
			_, _ = w.Write([]byte(sgPortsDoc))
		default:
			http.Error(w, "unexpected wcd query", http.StatusBadRequest)
		}
	})
	mux.HandleFunc(sgTestPrefix+"/System.xml", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("action") {
		case "login":
			hits.add(&hits.login)
			if r.URL.Query().Get("user") != "" || r.URL.Query().Get("password") != "" {
				http.Error(w, "plaintext login rejected", http.StatusBadRequest)
				return
			}
			cred, err := hex.DecodeString(r.URL.Query().Get("cred"))
			if err != nil || len(cred) == 0 {
				http.Error(w, "bad cred", http.StatusBadRequest)
				return
			}
			plain, err := rsa.DecryptPKCS1v15(rand.Reader, key, cred)
			if err != nil {
				http.Error(w, "decrypt failed", http.StatusBadRequest)
				return
			}
			want := "user=" + sgTestUser + "&password=" + sgTestEsc + "&ssd=true&"
			if string(plain) != want {
				http.Error(w, "plaintext mismatch", http.StatusBadRequest)
				return
			}
			if loginCode != "0" && loginCode != "9" {
				_, _ = w.Write([]byte(`<ResponseData><ActionStatus><statusCode>` + loginCode + `</statusCode><statusString>Invalid credentials</statusString></ActionStatus></ResponseData>`))
				return
			}
			w.Header().Set("sessionID", "synthetic-session")
			message := "OK"
			if loginCode == "9" {
				message = "The password is expired"
			}
			_, _ = w.Write([]byte(`<ResponseData><ActionStatus><statusCode>` + loginCode + `</statusCode><statusString>` + message + `</statusString></ActionStatus></ResponseData>`))
		case "logout":
			hits.add(&hits.logout)
			if cookie, err := r.Cookie("sessionID"); err == nil && cookie.Value == "synthetic-session" {
				hits.mu.Lock()
				hits.logoutCookie = true
				hits.mu.Unlock()
			}
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8" ?><ActionStatus><version>1.0</version><system><action>logout does not exist</action></system></ActionStatus>`))
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func newSGClient(t *testing.T, srv *httptest.Server, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		BaseURL:   srv.URL,
		TargetID:  "sg300-pilot-01",
		PinSHA256: pinOf(t, srv),
		Timeout:   5 * time.Second,
		SG:        true,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSGConfigUsesPinnedLegacyRSAExchangeOnlyForSG(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &sgHits{}
	srv := sgTestServer(t, key, hits, "0")
	sgClient := newSGClient(t, srv, nil)
	tr, ok := sgClient.http.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 ||
		len(tr.TLSClientConfig.CipherSuites) != 2 {
		t.Fatalf("SG TLS config = %+v", tr)
	}
	plain, err := New(Config{BaseURL: srv.URL, TargetID: "c1200-pilot-01", PinSHA256: pinOf(t, srv)})
	if err != nil {
		t.Fatal(err)
	}
	plainTr := plain.http.Transport.(*http.Transport)
	if plainTr.TLSClientConfig == nil || plainTr.TLSClientConfig.CipherSuites != nil {
		t.Fatalf("non-SG client cipher suites changed: %+v", plainTr.TLSClientConfig)
	}
}

func TestSGReadSGSnapshotEncryptedLoginAndLogout(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &sgHits{}
	srv := sgTestServer(t, key, hits, "0")
	c := newSGClient(t, srv, nil)
	res, err := c.ReadSGSnapshot(context.Background(), sgTestUser, sgTestPass)
	if err != nil {
		t.Fatal(err)
	}
	if !res.LoggedOut || res.ObservedPinSHA256 != pinOf(t, srv) || res.TargetID != "sg300-pilot-01" {
		t.Fatalf("unexpected result metadata: %+v", res)
	}
	if res.System.SystemName != "sg300-lab" || res.System.SerialNumber != "SYNTH0001" ||
		res.System.FirmwareVersion != "1.4.2.4" || res.System.MACAddress != "aa:bb:cc:dd:ee:ff" ||
		res.System.SystemObjectID != "1.3.6.1.4.1.9.6.1.83.28.1" {
		t.Fatalf("unexpected system: %+v", res.System)
	}
	if len(res.Ports) != 3 || res.Ports[0].Name != "gi1" || res.Ports[0].Status != "up" ||
		res.Ports[1].Name != "gi2" || res.Ports[1].Status != "down" ||
		res.Ports[2].Name != "Po1" || res.Ports[2].Status != "unknown" {
		t.Fatalf("unexpected ports: %+v", res.Ports)
	}
	h := hits.snapshot()
	if h.root != 1 || h.intermediate != 1 || h.enc != 1 || h.login != 1 || h.system != 1 ||
		h.ports != 1 || h.logout != 1 || !h.logoutCookie {
		t.Fatalf("unexpected hits: %+v", h)
	}
}

func TestSGLoginExpiredPasswordStatusNineStillUsesSession(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &sgHits{}
	srv := sgTestServer(t, key, hits, "9")
	c := newSGClient(t, srv, nil)
	res, err := c.ReadSGSnapshot(context.Background(), sgTestUser, sgTestPass)
	if err != nil {
		t.Fatal(err)
	}
	if !res.LoggedOut || res.System.SerialNumber != "SYNTH0001" {
		t.Fatalf("status 9 read did not complete: %+v", res)
	}
	h := hits.snapshot()
	if h.root != 1 || h.enc != 1 || h.login != 1 || h.system != 1 || h.ports != 1 || h.logout != 1 {
		t.Fatalf("unexpected hits: %+v", h)
	}
}

func TestSGLoginRefusedFailsClosed(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &sgHits{}
	srv := sgTestServer(t, key, hits, "4")
	c := newSGClient(t, srv, nil)
	_, err := c.ReadSGSnapshot(context.Background(), sgTestUser, sgTestPass)
	if err == nil || !strings.Contains(err.Error(), "statusCode=4") || !strings.Contains(err.Error(), "Invalid credentials") {
		t.Fatalf("err = %v, want status refusal", err)
	}
	h := hits.snapshot()
	if h.login != 1 || h.system != 0 || h.ports != 0 || h.logout != 0 {
		t.Fatalf("refused login still touched data/logout: %+v", h)
	}
}

func TestSGLoginParserStrict(t *testing.T) {
	for _, body := range []string{
		`<ResponseData><ActionStatus><statusString>OK</statusString></ActionStatus></ResponseData>`,
		`<ResponseData><ActionStatus><statusCode></statusCode></ActionStatus></ResponseData>`,
		`<ResponseData><ActionStatus><statusCode>not-a-code</statusCode></ActionStatus></ResponseData>`,
		`<!DOCTYPE x [<!ENTITY y "z">]><ResponseData><ActionStatus><statusCode>0</statusCode></ActionStatus></ResponseData>`,
	} {
		if _, err := parseSGLoginDocument([]byte(body)); err == nil {
			t.Fatalf("accepted malformed login response: %s", body)
		}
	}
	env, err := parseSGLoginDocument([]byte(`<ResponseData><ActionStatus><statusCode>9</statusCode><statusString>The password is expired</statusString></ActionStatus></ResponseData>`))
	if err != nil || env.Status.Code != "9" {
		t.Fatalf("status 9 parse = %+v, %v", env, err)
	}
}

func TestSGUnsupportedC1200ViewsFailBeforeDial(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &sgHits{}
	srv := sgTestServer(t, key, hits, "0")
	c := newSGClient(t, srv, nil)
	ctx := context.Background()
	if _, err := c.Read(ctx, sgTestUser, sgTestPass); err == nil || !strings.Contains(err.Error(), "does not support Read") {
		t.Fatalf("Read err = %v", err)
	}
	if _, err := c.ReadPorts(ctx, sgTestUser, sgTestPass); err == nil || !strings.Contains(err.Error(), "does not support ReadPorts") {
		t.Fatalf("ReadPorts err = %v", err)
	}
	if _, err := c.ReadAll(ctx, sgTestUser, sgTestPass); err == nil || !strings.Contains(err.Error(), "does not support ReadAll") {
		t.Fatalf("ReadAll err = %v", err)
	}
	h := hits.snapshot()
	if h.root != 0 || h.intermediate != 0 || h.enc != 0 || h.login != 0 || h.logout != 0 {
		t.Fatalf("unsupported methods dialed device: %+v", h)
	}
	if _, err := New(Config{BaseURL: "https://192.0.2.1", TargetID: "x", PinSHA256: strings.Repeat("a", 64), CBS: true, SG: true}); err == nil {
		t.Fatal("accepted CBS and SG modes together")
	}
}

func TestSGReadSystemUsesLowercaseView(t *testing.T) {
	key := newTestRSAKey(t)
	hits := &sgHits{}
	srv := sgTestServer(t, key, hits, "0")
	c := newSGClient(t, srv, nil)
	res, err := c.ReadSystem(context.Background(), sgTestUser, sgTestPass)
	if err != nil || res.System.SerialNumber != "SYNTH0001" || !res.LoggedOut {
		t.Fatalf("ReadSystem = %+v, %v", res, err)
	}
	h := hits.snapshot()
	if h.system != 1 || h.ports != 0 || h.logout != 1 {
		t.Fatalf("unexpected hits: %+v", h)
	}
}

func TestSGPrefixRejectsUnexpectedRedirects(t *testing.T) {
	for _, tc := range []struct {
		name string
		root string
		next string
		want string
	}{
		{"foreign origin", "https://evil.example/cs12345678/config/log_off_page.htm", "", "leaves the target origin"},
		{"wrong shape", "/cs12345678/other/log_off_page.htm", "", "unrecognized session path redirect"},
		{"bad hex", "/cs1234567g/config/log_off_page.htm", "", "unrecognized session path redirect"},
		{"prefix changed", "/cs12345678/", "/cs87654321/config/log_off_page.htm", "prefix changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loginCalls := 0
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					w.Header().Set("Location", tc.root)
					w.WriteHeader(http.StatusFound)
				case "/cs12345678/":
					w.Header().Set("Location", tc.next)
					w.WriteHeader(http.StatusFound)
				default:
					loginCalls++
					http.Error(w, "unexpected", http.StatusBadRequest)
				}
			}))
			srv.TLS = &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384}}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			c := newSGClient(t, srv, nil)
			_, err := c.ReadSGSnapshot(context.Background(), sgTestUser, sgTestPass)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if loginCalls != 0 {
				t.Fatalf("login called %d times after bad redirect", loginCalls)
			}
		})
	}
}
