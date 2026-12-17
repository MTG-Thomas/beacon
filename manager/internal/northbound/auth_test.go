package northbound

import (
	"strings"
	"testing"
	"time"
)

func testKeys() (map[string][]byte, string, []byte) {
	secret := []byte("synthetic-test-secret-32-bytes!!!")
	return map[string][]byte{"test-key-1": secret}, "test-key-1", secret
}

func validClaims(now time.Time) Claims {
	return Claims{
		Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0",
		Aud: Audience, IAT: now.Unix(), Exp: now.Add(time.Hour).Unix(),
	}
}

func TestVerifyRoundTrip(t *testing.T) {
	keys, kid, secret := testKeys()
	now := time.Now()
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(token, keys, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.CID != "cid-stable-1" || got.Aud != Audience {
		t.Fatalf("claims = %+v", got)
	}
}

func TestVerifyRejects(t *testing.T) {
	keys, kid, secret := testKeys()
	now := time.Now()
	sign := func(c Claims) string {
		tok, err := Sign(kid, secret, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	cases := map[string]func() string{
		"expired": func() string {
			c := validClaims(now)
			c.Exp = now.Add(-time.Minute).Unix()
			return sign(c)
		},
		"bad-aud": func() string {
			c := validClaims(now)
			c.Aud = "evil.example.com"
			return sign(c)
		},
		"missing-iss": func() string {
			c := validClaims(now)
			c.Iss = ""
			return sign(c)
		},
		"missing-cid": func() string {
			c := validClaims(now)
			c.CID = ""
			return sign(c)
		},
		"missing-appver": func() string {
			c := validClaims(now)
			c.AppVer = ""
			return sign(c)
		},
		"future-iat": func() string {
			c := validClaims(now)
			c.IAT = now.Add(10 * time.Minute).Unix()
			c.Exp = now.Add(time.Hour).Unix()
			return sign(c)
		},
		"bad-sig": func() string {
			tok := sign(validClaims(now))
			// Tamper the FIRST signature character, not the last: the final
			// base64 quantum of a 32-byte HMAC ignores its low 2 bits, so a
			// last-char swap is a no-op ~1/16 of the time (flaky). The first
			// character carries 6 significant bits and always changes the MAC.
			dot := strings.LastIndexByte(tok, '.')
			first := tok[dot+1]
			rep := byte('A')
			if first == 'A' {
				rep = 'B'
			}
			return tok[:dot+1] + string(rep) + tok[dot+2:]
		},
		"malformed": func() string { return "not.a.token.at.all.extra" },
		"empty":     func() string { return "" },
	}
	for name, fn := range cases {
		if _, err := Verify(fn(), keys, now); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	// Unknown kid.
	other, err := Sign("unknown", []byte("other-secret-32-bytes-padding!!"), validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(other, keys, now); err == nil {
		t.Error("unknown kid: expected rejection")
	}
	// Wrong alg header must never verify even with a valid signature shape.
	if _, err := Verify("bm9uZS5qd3Q.e30.c2ln", keys, now); err == nil {
		t.Error("none alg: expected rejection")
	}
}
