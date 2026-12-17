package apitoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var testNow = time.Unix(1_800_000_000, 0).UTC()

func validClaims() Claims {
	return Claims{
		Issuer:   "synthetic.lab",
		ClientID: "synthetic-client-id",
		AppVer:   "0.1",
		IssuedAt: testNow.Add(-time.Minute).Unix(),
		Expires:  testNow.Add(time.Hour).Unix(),
	}
}

// forge signs arbitrary header JSON with the test secret so Verify can be
// exercised against exact malformed-header vectors.
func forge(t *testing.T, headerJSON string, c Claims) string {
	t.Helper()
	cb, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	input := b64.EncodeToString([]byte(headerJSON)) + "." + b64.EncodeToString(cb)
	mac := hmac.New(sha256.New, []byte("synthetic-secret-value"))
	mac.Write([]byte(input))
	return input + "." + b64.EncodeToString(mac.Sum(nil))
}

func TestMintVerifyRoundTrip(t *testing.T) {
	token, err := Mint("synthetic-key-id", "synthetic-secret-value", validClaims())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(token, "."); got != 2 {
		t.Fatalf("token has %d dots", got)
	}
	c, err := Verify(token, "synthetic-secret-value", testNow)
	if err != nil {
		t.Fatal(err)
	}
	if c.Audience != Audience || c.Issuer != "synthetic.lab" || c.ClientID != "synthetic-client-id" || c.AppVer != "0.1" {
		t.Fatalf("claims lost: %+v", c)
	}
	// Mint pins the audience even if the caller passes another one.
	other, err := Mint("synthetic-key-id", "synthetic-secret-value", Claims{
		Issuer: "i", ClientID: "c", AppVer: "v", Audience: "elsewhere.invalid",
		IssuedAt: testNow.Add(-time.Minute).Unix(), Expires: testNow.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := Verify(other, "synthetic-secret-value", testNow); err != nil || c.Audience != Audience {
		t.Fatalf("audience not pinned: %+v %v", c, err)
	}
}

func TestNegativeTokens(t *testing.T) {
	good, err := Mint("synthetic-key-id", "synthetic-secret-value", validClaims())
	if err != nil {
		t.Fatal(err)
	}

	expired := validClaims()
	expired.Expires = testNow.Add(-time.Second).Unix()
	expiredToken, err := Mint("synthetic-key-id", "synthetic-secret-value", expired)
	if err != nil {
		t.Fatal(err)
	}

	future := validClaims()
	future.IssuedAt = testNow.Add(time.Hour).Unix()
	future.Expires = testNow.Add(2 * time.Hour).Unix()
	futureToken, err := Mint("synthetic-key-id", "synthetic-secret-value", future)
	if err != nil {
		t.Fatal(err)
	}

	wrongAud := validClaims()
	wrongAud.Audience = "elsewhere.invalid"
	wrongAudToken, err := sign("synthetic-key-id", "synthetic-secret-value", wrongAud)
	if err != nil {
		t.Fatal(err)
	}

	noKidToken := forge(t, `{"alg":"HS256","typ":"JWT","kid":""}`, validClaims())

	for _, tc := range []struct {
		name   string
		token  string
		secret string
		now    time.Time
	}{
		{"expired", expiredToken, "synthetic-secret-value", testNow},
		{"bad signature", good, "wrong-secret", testNow},
		{"tampered body", good[:strings.LastIndex(good, ".")] + "x", "synthetic-secret-value", testNow},
		{"wrong audience", wrongAudToken, "synthetic-secret-value", testNow},
		{"future iat", futureToken, "synthetic-secret-value", testNow},
		{"not a token", "abc", "synthetic-secret-value", testNow},
		{"two parts", "a.b", "synthetic-secret-value", testNow},
		{"empty secret", good, "", testNow},
		{"missing kid", noKidToken, "synthetic-secret-value", testNow},
		{"alg none", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIiwia2lkIjoieCJ9.eyJpc3MiOiJ4In0.", "synthetic-secret-value", testNow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Verify(tc.token, tc.secret, tc.now); err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}

	// Missing required claims fail even with a valid signature.
	for _, mutate := range []struct {
		name string
		f    func(*Claims)
	}{
		{"missing iss", func(c *Claims) { c.Issuer = "" }},
		{"missing cid", func(c *Claims) { c.ClientID = "" }},
		{"missing appver", func(c *Claims) { c.AppVer = "" }},
	} {
		c := validClaims()
		mutate.f(&c)
		token, err := Mint("synthetic-key-id", "synthetic-secret-value", c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(token, "synthetic-secret-value", testNow); err == nil {
			t.Fatalf("%s accepted", mutate.name)
		}
	}
}
