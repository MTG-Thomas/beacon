// Command beacon-init creates private credentials for the local Compose lab.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: go -C manager run ./cmd/beacon-init")
		os.Exit(2)
	}
	if _, err := os.Stat("../compose.yaml"); err != nil {
		fmt.Fprintln(os.Stderr, "run from the project root with go -C manager run ./cmd/beacon-init")
		os.Exit(1)
	}
	if err := setup("../.beacon-local"); err != nil {
		fmt.Fprintln(os.Stderr, "cannot initialize local settings:", err)
		os.Exit(1)
	}
	fmt.Println("Created .beacon-local. Protect this directory and reuse it with this database.")
}

func key() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func setup(dir string) error {
	// Never rotate credentials underneath an existing database.
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	uid := os.Getuid()
	if uid <= 0 {
		uid = 65532
	}
	dbPassword := hex.EncodeToString(key())
	files := map[string]string{
		"compose.env":  fmt.Sprintf("BEACON_LOCAL_UID=%d\n", uid),
		"postgres.env": fmt.Sprintf("POSTGRES_PASSWORD=%s\nBEACON_DB_PASSWORD=%s\n", hex.EncodeToString(key()), dbPassword),
		"manager.env":  fmt.Sprintf("PGPASSWORD=%s\nBEACON_JWT_KEYS=local:%s\nBEACON_FLEET_KEYS=demo:%s\n", dbPassword, base64.StdEncoding.EncodeToString(key()), base64.StdEncoding.EncodeToString(key())),
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			return err
		}
	}
	return nil
}
