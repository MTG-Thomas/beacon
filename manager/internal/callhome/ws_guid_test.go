package callhome

import "testing"

// TestAcceptKeyRFC6455Vector pins acceptKey to the worked example in
// RFC 6455 section 1.3: key "dGhlIHNhbXBsZSBub25jZQ==" ("the sample nonce")
// accepts as "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=". The vector is independent of
// the wsGUID constant, so a transposed GUID (258EA5A5...) fails here even
// though manager-local fake clients share the constant and cannot see it.
func TestAcceptKeyRFC6455Vector(t *testing.T) {
	const nonce = "dGhlIHNhbXBsZSBub25jZQ=="
	const want = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got := acceptKey(nonce); got != want {
		t.Fatalf("acceptKey(%q) = %q, want RFC6455 vector %q", nonce, got, want)
	}
	if wsGUID != "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" {
		t.Fatalf("wsGUID = %q, want the RFC 6455 magic string", wsGUID)
	}
}
