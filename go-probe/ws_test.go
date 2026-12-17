// Fake-server tests for the callhome WebSocket transport.
//
// Every server here is synthetic and bound to loopback: no Beacon socket,
// no captures, no secrets. Certificates are generated in-test and valid
// only for 127.0.0.1/localhost.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// testPKI mints a self-signed CA/server certificate for loopback tests and
// returns its PEM (the pinned CA the client must trust) and TLS identity.
func testPKI(t *testing.T) (caPEM string, cert tls.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "synthetic-callhome-test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return caPEM, cert
}

// readHTTPRequest reads one HTTP/1.x request head. Header names are
// lowercased; values are trimmed.
func readHTTPRequest(t *testing.T, br *bufio.Reader) (requestLine string, headers map[string]string) {
	t.Helper()
	headers = map[string]string{}
	requestLine = readLine(t, br)
	for {
		line := readLine(t, br)
		if line == "" {
			return requestLine, headers
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("bad header line %q", line)
		}
		headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
}

func readLine(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("fake server read: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

func correctAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// startFakeCallhome runs one connection: it validates the upgrade against
// expectedToken, writes 101 (or acceptOverride to simulate a bad peer), then
// runs frames. It returns the manager host:port and a join that fails the
// test if the server hangs.
func startFakeCallhome(t *testing.T, cert tls.Certificate, expectedToken, acceptOverride string, frames func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer)) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		defer ln.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		br := bufio.NewReader(conn)
		bw := bufio.NewWriter(conn)
		reqLine, headers := readHTTPRequest(t, br)
		parts := strings.SplitN(reqLine, " ", 3)
		authorized := len(parts) == 3 && parts[0] == "GET" && parts[1] == CallhomePath &&
			strings.EqualFold(headers["upgrade"], "websocket") &&
			hasToken(headers["connection"], "upgrade") &&
			headers["sec-websocket-version"] == "13" &&
			headers["authorization"] == "Bearer "+expectedToken &&
			headers["sec-websocket-key"] != ""
		if !authorized {
			status := "HTTP/1.1 400 Bad Request\r\n"
			if len(parts) == 3 && parts[1] == CallhomePath && headers["authorization"] != "Bearer "+expectedToken {
				status = "HTTP/1.1 401 Unauthorized\r\n"
			}
			_, _ = bw.WriteString(status + "Content-Length: 0\r\nConnection: close\r\n\r\n")
			_ = bw.Flush()
			return
		}
		accept := correctAccept(headers["sec-websocket-key"])
		if acceptOverride != "" {
			accept = acceptOverride
		}
		_, _ = bw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = bw.Flush()
		if acceptOverride != "" {
			return
		}
		frames(conn, br, bw)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("fake callhome server hung")
		}
	})
	return ln.Addr().String()
}

// srvReadFrame reads one client frame, requiring the client mask, and
// returns its opcode, FIN bit, and unmasked payload.
func srvReadFrame(t *testing.T, br *bufio.Reader) (opcode byte, fin bool, payload []byte) {
	t.Helper()
	var h [2]byte
	if _, err := ioReadFull(br, h[:]); err != nil {
		t.Fatalf("fake server frame header: %v", err)
	}
	fin = h[0]&0x80 != 0
	opcode = h[0] & 0x0F
	if h[1]&0x80 == 0 {
		t.Fatal("fake server: client frame must be masked")
	}
	n := int64(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		if _, err := ioReadFull(br, e[:]); err != nil {
			t.Fatal(err)
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := ioReadFull(br, e[:]); err != nil {
			t.Fatal(err)
		}
		n = int64(binary.BigEndian.Uint64(e[:]))
	}
	var key [4]byte
	if _, err := ioReadFull(br, key[:]); err != nil {
		t.Fatal(err)
	}
	if n > maxWSMessage {
		t.Fatalf("fake server: client frame too large (%d)", n)
	}
	payload = make([]byte, int(n))
	if _, err := ioReadFull(br, payload); err != nil {
		t.Fatal(err)
	}
	for i := range payload {
		payload[i] ^= key[i&3]
	}
	return opcode, fin, payload
}

func ioReadFull(r *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// srvWriteFrame writes one unmasked server frame.
func srvWriteFrame(t *testing.T, bw *bufio.Writer, fin bool, opcode byte, payload []byte) {
	t.Helper()
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	_ = bw.WriteByte(b0)
	switch {
	case len(payload) <= 125:
		_ = bw.WriteByte(byte(len(payload)))
	case len(payload) <= 65535:
		_ = bw.WriteByte(126)
		var e [2]byte
		binary.BigEndian.PutUint16(e[:], uint16(len(payload)))
		_, _ = bw.Write(e[:])
	default:
		_ = bw.WriteByte(127)
		var e [8]byte
		binary.BigEndian.PutUint64(e[:], uint64(len(payload)))
		_, _ = bw.Write(e[:])
	}
	_, _ = bw.Write(payload)
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
}

func srvWriteBinary(t *testing.T, bw *bufio.Writer, payload []byte) {
	t.Helper()
	srvWriteFrame(t, bw, true, 0x2, payload)
}

func srvWriteFragmented(t *testing.T, bw *bufio.Writer, part1, part2 []byte) {
	t.Helper()
	srvWriteFrame(t, bw, false, 0x2, part1)
	srvWriteFrame(t, bw, true, 0x0, part2)
}

func mustEnvelopeBytes(t *testing.T, kind byte, channel uint32, payload []byte) []byte {
	t.Helper()
	b, err := (Envelope{Kind: kind, Channel: channel, Payload: payload}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dialCtx(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), d)
}

// TestAcceptMatchesRFC6455Vector pins the upgrade accept computation to
// the RFC 6455 section 1.3 worked example, independent of the wsGUID
// constant, so a transposed GUID cannot hide behind self-consistent fakes.
func TestAcceptMatchesRFC6455Vector(t *testing.T) {
	const nonce = "dGhlIHNhbXBsZSBub25jZQ=="
	const want = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got := correctAccept(nonce); got != want {
		t.Fatalf("accept(%q) = %q, want RFC6455 vector %q", nonce, got, want)
	}
	if wsGUID != "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" {
		t.Fatalf("wsGUID = %q, want the RFC 6455 magic string", wsGUID)
	}
}

func TestDialUpgradeAndFragmentReassembly(t *testing.T) {
	caPEM, cert := testPKI(t)
	const token = "synthetic-test-token.abc123"
	// The receipt side tolerates the native jsronrpc typo; the fake emits
	// it exactly once to lock that path.
	controlBody := `{"jsronrpc":"2.0","id":"7","method":"services-notification","params":{"services":[]}}`
	wire := mustEnvelopeBytes(t, KindControl, 0, []byte(controlBody))
	manager := startFakeCallhome(t, cert, token, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		srvWriteFragmented(t, bw, wire[:len(wire)/2], wire[len(wire)/2:])
		// Hold the connection until the client goes away.
		_, _ = br.ReadByte()
	})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	conn, err := DialCallhome(ctx, manager, caPEM, token)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rctx, rcancel := dialCtx(t, 10*time.Second)
	defer rcancel()
	msg, err := conn.ReadMessage(rctx)
	if err != nil {
		t.Fatal(err)
	}
	stream := &EnvelopeStream{}
	envs, err := stream.Feed(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(envs) != 1 {
		t.Fatalf("got %d envelopes", len(envs))
	}
	decoded, err := envs[0].DecodeControl()
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Method != "services-notification" || decoded.Version != "2.0" || decoded.ID != "7" {
		t.Fatalf("decoded %+v", decoded)
	}
}

func TestDialRejectsUnauthorizedWithoutSecret(t *testing.T) {
	caPEM, cert := testPKI(t)
	manager := startFakeCallhome(t, cert, "synthetic-expected-token", "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	_, err := DialCallhome(ctx, manager, caPEM, "synthetic-wrong-token")
	if err == nil {
		t.Fatal("unauthorized dial accepted")
	}
	if !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected HTTP 401, got %v", err)
	}
	if strings.Contains(err.Error(), "synthetic-wrong-token") {
		t.Fatal("token leaked into error")
	}
}

func TestDialRejectsBadAccept(t *testing.T) {
	caPEM, cert := testPKI(t)
	const token = "synthetic-test-token.accept"
	manager := startFakeCallhome(t, cert, token, "bogus-accept-value", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	_, err := DialCallhome(ctx, manager, caPEM, token)
	if err == nil {
		t.Fatal("bad accept accepted")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("token leaked into error")
	}
}

func TestDialRejectsHeaderInjectionWithoutDial(t *testing.T) {
	caPEM, _ := testPKI(t)
	// Token validation happens before any network I/O: the manager points
	// at a closed loopback port and no server exists. If validation ever
	// regressed, the dial itself would fail without leaking the token.
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	for _, bad := range []string{"a\r\nInjected: x", "has space", ""} {
		if _, err := DialCallhome(ctx, "127.0.0.1:1", caPEM, bad); err == nil {
			t.Fatalf("token %q accepted", bad)
		} else if strings.Contains(err.Error(), bad) && bad != "" {
			t.Fatal("token echoed into error")
		}
	}
}

func TestServerMaskedFrameRejected(t *testing.T) {
	caPEM, cert := testPKI(t)
	const token = "synthetic-test-token.mask"
	manager := startFakeCallhome(t, cert, token, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		// Masked server frame: FIN+binary with mask bit and a 4-byte key.
		_, _ = bw.Write([]byte{0x82, 0x80 | 1, 0, 0, 0, 0, 'x'})
		_ = bw.Flush()
		_, _ = br.ReadByte()
	})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	conn, err := DialCallhome(ctx, manager, caPEM, token)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rctx, rcancel := dialCtx(t, 10*time.Second)
	defer rcancel()
	_, err = conn.ReadMessage(rctx)
	if err == nil || !errors.Is(err, ErrProtocol) {
		t.Fatalf("expected protocol error, got %v", err)
	}
}

func TestTextFrameRejected(t *testing.T) {
	caPEM, cert := testPKI(t)
	const token = "synthetic-test-token.text"
	manager := startFakeCallhome(t, cert, token, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		srvWriteFrame(t, bw, true, 0x1, []byte("not-binary"))
		_, _ = br.ReadByte()
	})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	conn, err := DialCallhome(ctx, manager, caPEM, token)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rctx, rcancel := dialCtx(t, 10*time.Second)
	defer rcancel()
	_, err = conn.ReadMessage(rctx)
	if err == nil || !errors.Is(err, ErrProtocol) {
		t.Fatalf("expected protocol error, got %v", err)
	}
}

func TestOversizeDeclaredLengthRejected(t *testing.T) {
	caPEM, cert := testPKI(t)
	const token = "synthetic-test-token.big"
	manager := startFakeCallhome(t, cert, token, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		// Declare 2MiB without sending the body; the client must refuse
		// on the length prefix alone.
		var e [8]byte
		binary.BigEndian.PutUint64(e[:], 2<<20)
		_, _ = bw.Write([]byte{0x82, 127})
		_, _ = bw.Write(e[:])
		_ = bw.Flush()
		_, _ = br.ReadByte()
	})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	conn, err := DialCallhome(ctx, manager, caPEM, token)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rctx, rcancel := dialCtx(t, 10*time.Second)
	defer rcancel()
	_, err = conn.ReadMessage(rctx)
	if err == nil || !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected oversize error, got %v", err)
	}
}

func TestPingAnsweredAndBinaryReturned(t *testing.T) {
	caPEM, cert := testPKI(t)
	const token = "synthetic-test-token.ping"
	wire := mustEnvelopeBytes(t, KindControl, 0, []byte(`{"jsonrpc":"2.0","id":"9","method":"session-request","params":{"protocol":"TCP","port":1,"ip":"127.0.0.1","session-id":"x"}}`))
	manager := startFakeCallhome(t, cert, token, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		srvWriteFrame(t, bw, true, 0x9, []byte("synthetic-ping"))
		opcode, _, payload := srvReadFrame(t, br)
		if opcode != 0xA || string(payload) != "synthetic-ping" {
			t.Errorf("expected pong echo, got opcode %d payload %q", opcode, payload)
		}
		srvWriteBinary(t, bw, wire)
		_, _ = br.ReadByte()
	})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	conn, err := DialCallhome(ctx, manager, caPEM, token)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rctx, rcancel := dialCtx(t, 10*time.Second)
	defer rcancel()
	msg, err := conn.ReadMessage(rctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg, wire) {
		t.Fatal("binary message after ping differs")
	}
}

func TestEnvelopeStreamSplitAcrossMessages(t *testing.T) {
	payload := []byte(`{"jsonrpc":"2.0","id":"1","result":{}}`)
	wire := mustEnvelopeBytes(t, KindControl, 0, payload)
	stream := &EnvelopeStream{}
	first, err := stream.Feed(wire[:len(wire)-2])
	if err != nil || len(first) != 0 {
		t.Fatalf("partial feed: %v %d", err, len(first))
	}
	if stream.Buffered() == 0 {
		t.Fatal("partial envelope not retained")
	}
	second, err := stream.Feed(wire[len(wire)-2:])
	if err != nil || len(second) != 1 {
		t.Fatalf("completion: %v %d", err, len(second))
	}
	if !bytes.Equal(second[0].Payload, payload) {
		t.Fatal("reassembled payload differs")
	}
	// Two envelopes in one message arrive together, in order.
	a := mustEnvelopeBytes(t, KindControl, 0, []byte(`{"jsonrpc":"2.0","id":"1","result":{}}`))
	b := mustEnvelopeBytes(t, KindNETCONF, 3, []byte("<x/>"))
	both, err := stream.Feed(append(a, b...))
	if err != nil || len(both) != 2 || both[0].Kind != KindControl || both[1].Channel != 3 {
		t.Fatalf("paired feed: %v %+v", err, both)
	}
	if stream.Buffered() != 0 {
		t.Fatal("stream retained bytes after complete feed")
	}
}

func TestDialErrorNeverCarriesSecret(t *testing.T) {
	caPEM, cert := testPKI(t)
	const secret = "synthetic-SECRET-token-zzz-999"
	manager := startFakeCallhome(t, cert, "synthetic-other-token", "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {})
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	_, err := DialCallhome(ctx, manager, caPEM, secret)
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("token leaked into dial error")
	}
}
