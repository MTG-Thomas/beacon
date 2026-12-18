package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/collection"
)

var (
	idPattern        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	temporaryReceipt = regexp.MustCompile(`^\.[0-9]+\.tmp$`)
	errProfile       = errors.New("invalid runner installation or profile")
	errReceipt       = errors.New("runner receipt unavailable or interrupted")
	errRead          = errors.New("switch collection failed")
)

func validUUID(id string) bool {
	return idPattern.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

type runnerConfig struct {
	endpoint, apiKey        string
	secret                  []byte
	ip, target, pin, digest string
}

func parseConfig(data []byte) (runnerConfig, error) {
	m := object(data)
	cfg := runnerConfig{m.text("endpoint"), m.text("api_key"), base64Bytes(m.text("secret")),
		m.text("ip"), m.text("target_id"), m.text("pin_sha256"), m.text("collector_sha256")}
	u, err := url.Parse(cfg.endpoint)
	ip, ipErr := netip.ParseAddr(cfg.ip)
	if len(m) != 7 || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(cfg.endpoint, "?#") || cfg.apiKey == "" || strings.IndexFunc(cfg.apiKey, func(c rune) bool { return c < 33 || c > 126 }) != -1 ||
		len(cfg.secret) != 32 || ipErr != nil || ip.Zone() != "" || ip.Unmap().String() != cfg.ip ||
		!snapshotID.MatchString(cfg.target) || len(cfg.target) > c1200.MaxTargetIDLen ||
		!digestPattern.MatchString(cfg.pin) || !digestPattern.MatchString(cfg.digest) {
		return runnerConfig{}, errProfile
	}
	return cfg, nil
}

func (cfg runnerConfig) verifyImage(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return errProfile
	}
	defer file.Close()
	h := sha256.New()
	if _, err = io.Copy(h, file); err != nil || hex.EncodeToString(h.Sum(nil)) != cfg.digest {
		return errProfile
	}
	return nil
}

func (cfg runnerConfig) collect(ctx context.Context, username, password string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	host := cfg.ip
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	client, err := c1200.New(c1200.Config{BaseURL: "https://" + host, TargetID: cfg.target, PinSHA256: cfg.pin})
	if err != nil {
		return nil, errRead
	}
	result, err := client.ReadInterfaceDetails(ctx, username, password)
	if err != nil {
		return nil, errRead
	}
	return collection.PortSnapshot(cfg.ip, cfg.target, result)
}

func exchangeClient() *http.Client {
	return &http.Client{
		Timeout:       12 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 16 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type readSwitch func(context.Context, string, string) ([]byte, error)

// The empty, exclusive file is the durable pre-login fence. A crash before
// publishing a complete encrypted message leaves the request spent. Other
// schedule slots have their own files and can collect after the OS lock drops.
func (r *runner) execute(ctx context.Context, path string, collect readSwitch) error {
	state, err := readBounded(path, 128<<10)
	var record receipt
	if errors.Is(err, os.ErrNotExist) {
		g, err := r.start(ctx)
		if err != nil {
			return err
		}
		if !reserve(path) || ctx.Err() != nil || time.Now().Unix() >= g.expires {
			return errReceipt
		}
		raw, err := collect(ctx, g.username, g.password)
		if err != nil || len(raw) == 0 || len(raw) > 65536 {
			record.Failed = true
			raw = []byte(`{"error":"collection_failed"}`)
		}
		payload, err := r.seal(raw)
		if err != nil {
			return err
		}
		record.Message = r.message("finish", payload)
		record.SHA256 = sum(payload)
		if err := r.save(path, record); err != nil {
			return err
		}
	} else if err != nil || json.Unmarshal(state, &record) != nil || !r.validReceipt(record) {
		return errReceipt
	}
	if !record.Accepted {
		ack, err := r.send(ctx, record.Message, false)
		if err != nil {
			return err
		}
		if len(ack) != 3 || ack.text("status") != "accepted" || ack.text("sha256") != record.SHA256 {
			return errNoAck
		}
		record.Accepted = true
		if err := r.save(path, record); err != nil {
			return err
		}
	}
	if record.Failed {
		return errRead
	}
	return nil
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

type receipt struct {
	Message  json.RawMessage `json:"message"`
	SHA256   string          `json:"sha256"`
	Accepted bool            `json:"accepted"`
	Failed   bool            `json:"failed"`
	Tag      string          `json:"tag"`
}

// The wire MAC protects the ciphertext, not the local delivery state.
// Corrupt metadata must not turn an unacknowledged read into a success.
func (r *runner) receiptTag(rec receipt) string {
	return hex.EncodeToString(mac(r.cfg.secret, "beacon.runner/v1", "receipt", r.profile,
		r.request, rec.SHA256, strconv.FormatBool(rec.Accepted), strconv.FormatBool(rec.Failed)))
}

func (r *runner) validReceipt(stored receipt) bool {
	payload := object(stored.Message).text("payload")
	return payload != "" && stored.SHA256 == sum(payload) &&
		hmac.Equal([]byte(stored.Tag), []byte(r.receiptTag(stored))) &&
		bytes.Equal(stored.Message, r.message("finish", payload))
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errReceipt
	}
	return raw, nil
}

func reserve(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false
	}
	synced := f.Sync()
	return f.Close() == nil && synced == nil
}

func (r *runner) save(path string, rec receipt) error {
	rec.Tag = r.receiptTag(rec)
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return errReceipt
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	err = json.NewEncoder(f).Encode(rec)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || os.Rename(tmp, path) != nil {
		return errReceipt
	}
	return nil
}

// Prune only old receipt files belonging to this profile. Cleanup must not
// block a new poll. The coordinator still fences grants after slot expiry.
func prune(dir string, now time.Time) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range files {
		id, suffix, ok := strings.Cut(entry.Name(), ".json")
		if entry.Type().IsRegular() && ok && validUUID(id) && (suffix == "" || temporaryReceipt.MatchString(suffix)) {
			if info, err := entry.Info(); err == nil && now.Sub(info.ModTime()) > 24*time.Hour {
				os.Remove(filepath.Join(dir, entry.Name()))
			}
		}
	}
}
