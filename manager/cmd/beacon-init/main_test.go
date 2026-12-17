package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLocalSetup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := setup(dir); err != nil {
		t.Fatal(err)
	}
	read := func(file string) string {
		t.Helper()
		path := filepath.Join(dir, file)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatal("file permits shared access")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := read("manager.env")
	if err := setup(dir); err == nil || before != read("manager.env") {
		t.Fatal("repeated setup could overwrite secrets")
	}
	vars := func(data string) map[string]string {
		result := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
			key, val, ok := strings.Cut(line, "=")
			if !ok || val == "" || result[key] != "" {
				t.Fatal("invalid environment file")
			}
			result[key] = val
		}
		return result
	}
	db, manager := vars(read("postgres.env")), vars(before)
	if len(db) != 2 || len(manager) != 3 || db["POSTGRES_PASSWORD"] == manager["PGPASSWORD"] ||
		db["BEACON_DB_PASSWORD"] != manager["PGPASSWORD"] || len(manager["PGPASSWORD"]) < 32 {
		t.Fatal("database roles share or lack credentials")
	}
	site, ok := strings.CutPrefix(manager["BEACON_FLEET_KEYS"], "demo:")
	jwt, okJWT := strings.CutPrefix(manager["BEACON_JWT_KEYS"], "local:")
	if !ok || !okJWT || site == jwt {
		t.Fatal("invalid signing key assignments")
	}
	for _, k := range []string{site, jwt} {
		if raw, err := base64.StdEncoding.DecodeString(k); err != nil || len(raw) != 32 {
			t.Fatal("invalid key")
		}
	}
	if uid := vars(read("compose.env"))["BEACON_LOCAL_UID"]; uid == "" || uid == "0" || uid == "-1" {
		t.Fatal("expected non-root UID")
	}
}
