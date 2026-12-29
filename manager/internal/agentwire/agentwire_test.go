package agentwire

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func TestSignatureCoversEveryField(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	public := key.Public().(ed25519.PublicKey)
	body := []byte(`{"op":"poll"}`)
	stamp, sig := Sign(key, "lab-agent", now, body)
	if !Verify(public, "lab-agent", stamp, sig, body, now.Add(MaxSkew-time.Second)) {
		t.Fatal("rejected a valid request")
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)).Public().(ed25519.PublicKey)
	for name, ok := range map[string]bool{
		"key":       Verify(other, "lab-agent", stamp, sig, body, now),
		"no key":    Verify(nil, "lab-agent", stamp, sig, body, now),
		"agent":     Verify(public, "other", stamp, sig, body, now),
		"stamp":     Verify(public, "lab-agent", stamp[:len(stamp)-1]+"1", sig, body, now),
		"padded":    Verify(public, "lab-agent", "0"+stamp, sig, body, now),
		"body":      Verify(public, "lab-agent", stamp, sig, []byte(`{"op":"result"}`), now),
		"late":      Verify(public, "lab-agent", stamp, sig, body, now.Add(MaxSkew+time.Second)),
		"early":     Verify(public, "lab-agent", stamp, sig, body, now.Add(-MaxSkew-time.Second)),
		"signature": Verify(public, "lab-agent", stamp, "", body, now),
	} {
		if ok {
			t.Errorf("accepted a changed %s", name)
		}
	}
}

// Coordinators in other languages seal logins too. Check them against this
// vector, and treat a change to it as a break in the protocol.
const (
	vectorRecipient = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
	vectorEphemeral = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
	vectorSealed    = "V9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CHN3y5S+1uYfwImPC+ua2GuJW4gLOGns5qwLxogVls5L1pqLYltDcEgqNoib/B8g+4Uc9aejc2uHDFTLY9t1tEt1TiRYpID/bCJTRXqu1zV1Rh136Jiss6B"
)

func private(t *testing.T, encoded string) *ecdh.PrivateKey {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSealedLoginVector(t *testing.T) {
	recipient := private(t, vectorRecipient)
	login := Login{Username: "reader", Password: "correct horse", ExpiresAt: 1798632000}
	sealed, err := sealLogin(private(t, vectorEphemeral), recipient.PublicKey(), "lab-agent", "lab", "edge-1", login)
	if err != nil || sealed != vectorSealed {
		t.Fatalf("sealed login changed: %s, %v", sealed, err)
	}
	got, err := OpenLogin(recipient, "lab-agent", "lab", "edge-1", vectorSealed, now)
	if err != nil || got != login {
		t.Fatal(got, err)
	}
}

func TestSealedLoginIsBoundToOneSwitchAndTime(t *testing.T) {
	recipient := private(t, vectorRecipient)
	login := Login{Username: "reader", Password: "p", ExpiresAt: now.Add(time.Hour).Unix()}
	sealed, err := SealLogin(recipient.PublicKey(), "lab-agent", "lab", "edge-1", login)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := SealLogin(recipient.PublicKey(), "lab-agent", "lab", "edge-1", login); again == sealed {
		t.Fatal("reused an ephemeral key")
	}
	open := func(key *ecdh.PrivateKey, agent, site, target, value string, at time.Time) bool {
		got, err := OpenLogin(key, agent, site, target, value, at)
		if err != nil && got != (Login{}) {
			t.Error("returned a login with an error")
		}
		return err == nil
	}
	if !open(recipient, "lab-agent", "lab", "edge-1", sealed, now) {
		t.Fatal("rejected a valid login")
	}
	for name, ok := range map[string]bool{
		"recipient": open(private(t, vectorEphemeral), "lab-agent", "lab", "edge-1", sealed, now),
		"agent":     open(recipient, "other", "lab", "edge-1", sealed, now),
		"site":      open(recipient, "lab-agent", "lab2", "edge-1", sealed, now),
		"target":    open(recipient, "lab-agent", "lab", "edge-2", sealed, now),
		"expired":   open(recipient, "lab-agent", "lab", "edge-1", sealed, now.Add(time.Hour)),
		"empty":     open(recipient, "lab-agent", "lab", "edge-1", "", now),
		"truncated": open(recipient, "lab-agent", "lab", "edge-1", sealed[:40], now),
		"oversized": open(recipient, "lab-agent", "lab", "edge-1", strings.Repeat("A", 8000), now),
	} {
		if ok {
			t.Errorf("opened a login with the wrong %s", name)
		}
	}
}
