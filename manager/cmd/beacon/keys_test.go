package main

import (
	"encoding/base64"
	"io"
	"strings"
	"testing"
)

func TestClusterStartupRequiresConfiguration(t *testing.T) {
	t.Setenv("BEACON_PG_DSN", "")
	t.Setenv("BEACON_JWT_KEYS", " , ")
	for _, flag := range []string{"--require-jwt-keys", "--pg-wait=1s", "--pg-wait=-1s", "--pg-wait=6m"} {
		err := run([]string{flag, "--addr=invalid"}, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), strings.Split(flag[2:], "=")[0]) {
			t.Errorf("startup %s returned %v", flag, err)
		}
	}
}

func TestLoadKeys(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("synthetic-16-bytes!"))
	keys, primary, err := loadKeys("kid-1:" + secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys["kid-1"]) == 0 {
		t.Fatal("key missing")
	}
	if primary != "kid-1" {
		t.Fatalf("primary = %q, want kid-1", primary)
	}
	// The primary is the first BEACON_JWT_KEYS entry listed, regardless
	// of lexical order; initial-access issuance signs with it.
	_, primary, err = loadKeys("z-kid:" + secret + ",a-kid:" + secret)
	if err != nil {
		t.Fatal(err)
	}
	if primary != "z-kid" {
		t.Fatalf("primary = %q, want first-listed z-kid", primary)
	}
	if _, _, err := loadKeys(""); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"no-colon", "kid:", ":c2VjcmV0", "kid:not-base64!!!"} {
		if _, _, err := loadKeys(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
	short := base64.StdEncoding.EncodeToString([]byte("tiny"))
	if _, _, err := loadKeys("kid:" + short); err == nil {
		t.Error("short secret: expected error")
	}
}

func TestRunRejectsBadSeed(t *testing.T) {
	if err := run([]string{"-seed-synthetic", "-1"}, nil, nil); err == nil {
		t.Fatal("expected error for negative seed")
	}
}
