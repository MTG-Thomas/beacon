package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
)

const (
	configFile   = "config.json"
	identityFile = "identity.json"
	maxFile      = 256 << 10
)

// target is one switch this agent may read. The manager can only name it.
type target struct {
	Site      string `json:"site"`
	TargetID  string `json:"target_id"`
	IP        string `json:"ip"`
	Protocol  string `json:"protocol"`
	PinSHA256 string `json:"pin_sha256"`
}

type targetKey struct{ site, id string }

type config struct {
	Agent string `json:"agent"`
	// Manager is the HTTPS origin that accepts this agent.
	Manager string `json:"manager"`
	// Logins is the HTTPS endpoint that returns sealed switch logins.
	Logins    string   `json:"logins"`
	LoginsKey string   `json:"logins_key"`
	Targets   []target `json:"targets"`
}

type identity struct {
	Signing string `json:"signing_seed"`
	Sealing string `json:"sealing_key"`
}

type keys struct {
	signing ed25519.PrivateKey
	sealing *ecdh.PrivateKey
}

var (
	pinPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyPattern = regexp.MustCompile(`^[\x21-\x7e]{16,512}$`)
)

func readJSON(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open " + filepath.Base(path))
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(raw) > maxFile {
		return errors.New("cannot read " + filepath.Base(path))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		// The decoder quotes values, which can be secret.
		return errors.New("invalid " + filepath.Base(path))
	}
	return nil
}

func httpsURL(raw string, path bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" &&
		!u.ForceQuery && u.Fragment == "" && u.String() == raw && (len(u.Path) > 1) == path
}

func loadConfig(dir string) (config, map[targetKey]target, error) {
	var c config
	if err := readJSON(filepath.Join(dir, configFile), &c); err != nil {
		return c, nil, err
	}
	if !agentwire.ID.MatchString(c.Agent) || !httpsURL(c.Manager, false) || !httpsURL(c.Logins, true) || !keyPattern.MatchString(c.LoginsKey) {
		return c, nil, errors.New("config needs an agent ID, an HTTPS manager origin and an HTTPS logins endpoint with its key")
	}
	targets := map[targetKey]target{}
	for _, t := range c.Targets {
		ip, err := netip.ParseAddr(t.IP)
		k := targetKey{t.Site, t.TargetID}
		if _, dup := targets[k]; dup || err != nil || ip.String() != t.IP || !ip.IsGlobalUnicast() ||
			!agentwire.ID.MatchString(t.Site) || !agentwire.ID.MatchString(t.TargetID) ||
			!pinPattern.MatchString(t.PinSHA256) || readers[t.Protocol] == nil {
			return c, nil, errors.New("config has an invalid, duplicate or unsupported switch")
		}
		targets[k] = t
	}
	if len(targets) == 0 || len(targets) > 64 {
		return c, nil, errors.New("config needs 1 to 64 switches")
	}
	return c, targets, nil
}

func loadKeys(dir string) (keys, error) {
	var (
		id identity
		k  keys
	)
	if err := readJSON(filepath.Join(dir, identityFile), &id); err != nil {
		return k, err
	}
	seed, err1 := base64.StdEncoding.Strict().DecodeString(id.Signing)
	raw, err2 := base64.StdEncoding.Strict().DecodeString(id.Sealing)
	if err1 != nil || err2 != nil || len(seed) != ed25519.SeedSize {
		return k, errors.New("invalid " + identityFile)
	}
	sealing, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return k, errors.New("invalid " + identityFile)
	}
	return keys{ed25519.NewKeyFromSeed(seed), sealing}, nil
}

type publicKeys struct {
	Signing string `json:"signing_public_key"`
	Sealing string `json:"sealing_public_key"`
}

func (k keys) public() publicKeys {
	return publicKeys{
		Signing: base64.StdEncoding.EncodeToString(k.signing.Public().(ed25519.PublicKey)),
		Sealing: base64.StdEncoding.EncodeToString(k.sealing.PublicKey().Bytes()),
	}
}

// createKeys makes the agent's identity once. The private halves never leave
// this directory, so protect it before calling. An existing identity is kept.
func createKeys(dir string) (keys, error) {
	path := filepath.Join(dir, identityFile)
	if _, err := os.Lstat(path); err == nil {
		return loadKeys(dir)
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return keys{}, err
	}
	sealing, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return keys{}, err
	}
	raw, err := json.Marshal(identity{
		Signing: base64.StdEncoding.EncodeToString(signing.Seed()),
		Sealing: base64.StdEncoding.EncodeToString(sealing.Bytes()),
	})
	if err != nil {
		return keys{}, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return keys{}, errors.New("cannot create " + identityFile)
	}
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return keys{}, errors.New("cannot write " + identityFile)
	}
	return keys{signing, sealing}, nil
}
