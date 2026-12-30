package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/direct"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

const (
	Path    = "/beacon/v1/observations"
	maxBody = 65536
	// freshness suits a reading every 10 minutes. A switch with an agent needs
	// only an hourly one, because anyone who opens it can refresh it.
	freshness      = 15 * time.Minute
	agentFreshness = 75 * time.Minute
	// agentOverdue follows a normal hourly reading, which can take a few minutes
	// to arrive, and leaves time for more than one attempt before it is stale.
	agentOverdue = 67 * time.Minute
)

var (
	ErrConflict = errors.New("fleet: claim or observation conflict")
	// ErrSuperseded reports a valid observation that arrived after a newer one,
	// for example a scheduled reading delivered after a live refresh.
	ErrSuperseded = errors.New("fleet: a newer observation is already stored")
	runPattern    = regexp.MustCompile("^[A-Za-z0-9_-]{1,96}$")
	oidPattern    = regexp.MustCompile("^[.]?[0-2]([.][0-9]{1,10})+$")
)

type Key struct{ Site, Target string }
type Sample struct {
	ObservedAt     time.Time
	Name, Firmware string
	Ports          []Port
	ObjectID       string
	UptimeTicks    *uint32
}
type Receipt struct {
	EventID   string `json:"event_id"`
	Duplicate bool   `json:"duplicate"`
	// Superseded readings change nothing and have no event.
	Superseded bool `json:"superseded,omitempty"`
}

// Agent is an enrolled site agent and the only switches it may read.
type Agent struct {
	ID        string
	PublicKey ed25519.PublicKey
	Targets   []Key
}
type Store interface {
	RegisterFleet(context.Context, []Device) error
	Record(context.Context, Device, string, [32]byte, Sample) (Receipt, error)
	Samples(context.Context, string, Key) (map[Key]Sample, error)
}
type Service struct {
	db      Store
	keys    map[string][]byte
	devices map[Key]Device
	ordered []Device
	agents  []Agent
	served  map[Key]bool // switches an agent can read on demand
	now     func() time.Time
}

// Inventory projects the last successful poll. A system-group SNMP read
// cannot attest to the declared model or serial.
func (s Sample) Inventory(d Device) inventory.Observation {
	o := inventory.Observation{
		Key:  inventory.Key{Instance: "fleet." + d.Site, Org: d.Org, NodeID: d.TargetID},
		Name: s.Name, IP: d.IP, Type: "switch", Reachability: inventory.ReachabilityReachable,
		Health: inventory.HealthOK, LastSeen: s.ObservedAt, SchemaVersion: "v1", Source: d.Protocol,
		Labels: map[string]string{"site": d.Site, "identity": "unverified"},
	}
	if d.Protocol == "c1200-xml" || d.Protocol == "cbs-xml" || d.Protocol == "sg-xml" {
		o.Model = d.Model
		o.Labels["identity"] = "matched"
		o.Labels["serial"] = d.Serial
		o.Labels["firmware"] = s.Firmware
	} else {
		o.Labels["sysObjectID"] = s.ObjectID
	}
	return o
}

// Fleet loads only summary fields for a listing. A detail request names a
// single claim and includes its port data.
func (s *Service) Fleet(ctx context.Context, org string, detail Key) ([]Device, error) {
	samples, err := s.db.Samples(ctx, org, detail)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var result []Device
	for _, d := range s.ordered {
		key := Key{d.Site, d.TargetID}
		if org != "" && d.Org != org || detail != (Key{}) && key != detail {
			continue
		}
		d.Status = "pending"
		if v, ok := samples[key]; ok && d.Protocol != "direct" {
			d.ObservedAt = v.ObservedAt
			d.Name, d.Firmware, d.Ports = v.Name, v.Firmware, v.Ports
			d.Verified = d.Protocol == "c1200-xml" || d.Protocol == "cbs-xml" || d.Protocol == "sg-xml"
			d.Status = "fresh"
			limit := freshness
			if s.served[key] {
				limit = agentFreshness
			}
			if now.Sub(v.ObservedAt) > limit {
				d.Status = "stale"
			}
		}
		if d.Firmware == "" {
			d.Capability.Reason = "Awaiting observed firmware."
		} else {
			d.Capability = direct.Assess(d.Model, d.Firmware)
		}
		switch {
		case d.ExpectedName == "" && d.ExpectedFirmware == "":
			d.Drift = "unmanaged"
		case d.Status != "fresh" || !d.Verified:
			d.Drift = "unknown"
		case d.ExpectedFirmware != "" && d.Firmware != d.ExpectedFirmware || d.ExpectedName != "" && d.Name != d.ExpectedName:
			d.Drift = "drift"
		default:
			d.Drift = "match"
		}
		result = append(result, d)
	}
	return result, nil
}

// Overdue lists the switches with an agent whose scheduled reading is late.
func (s *Service) Overdue(ctx context.Context) ([]Key, error) {
	samples, err := s.db.Samples(ctx, "", Key{})
	if err != nil {
		return nil, err
	}
	var late []Key
	for _, d := range s.ordered {
		key := Key{d.Site, d.TargetID}
		if s.served[key] && s.now().Sub(samples[key].ObservedAt) > agentOverdue {
			late = append(late, key)
		}
	}
	return late, nil
}

type envelope struct {
	Schema     int             `json:"schema_version"`
	TargetID   string          `json:"target_id"`
	Target     string          `json:"target"`
	ObservedAt time.Time       `json:"observed_at"`
	Protocol   string          `json:"protocol"`
	Fields     json.RawMessage `json:"fields"`
}

func (e envelope) validSchema() bool {
	return e.Schema == 1 || (e.Protocol == "c1200-xml" || e.Protocol == "cbs-xml") && (e.Schema == 2 || e.Schema == 3)
}

func freshEnvelope(raw []byte, now time.Time) (envelope, bool) {
	var e envelope
	ok := len(raw) <= maxBody && decode(raw, &e) == nil && e.validSchema() &&
		!e.ObservedAt.Before(now.Add(-freshness)) && !e.ObservedAt.After(now.Add(30*time.Second))
	return e, ok
}

// ValidDelivery checks the wire envelope before forwarding. Only ServeHTTP
// can authenticate the site and match the device and fields to its claim.
func ValidDelivery(raw []byte, now time.Time) bool {
	e, ok := freshEnvelope(raw, now)
	return ok && idPattern.MatchString(e.TargetID) && validAddress(e.Target) &&
		(e.Protocol == "c1200-xml" || e.Protocol == "cbs-xml" || e.Protocol == "sg-xml" || e.Protocol == "snmpv2c") &&
		len(e.Fields) > 2 && e.Fields[0] == '{'
}

func parseSample(e envelope, d Device) (Sample, bool) {
	s := Sample{ObservedAt: e.ObservedAt.UTC()}
	switch d.Protocol {
	case "snmpv2c":
		var f struct {
			Name        string  `json:"name"`
			Description string  `json:"description"`
			ObjectID    string  `json:"object_id"`
			Uptime      *uint32 `json:"uptime_ticks"`
		}
		if decode(e.Fields, &f) != nil || !textOK(f.Name, 128) || !textOK(f.Description, 1024) || !oidPattern.MatchString(f.ObjectID) || len(f.ObjectID) > 256 || f.Uptime == nil {
			return Sample{}, false
		}
		// sysDescr is arbitrary device text. Do not retain it.
		s.Name, s.ObjectID, s.UptimeTicks = f.Name, f.ObjectID, f.Uptime
	case "c1200-xml", "cbs-xml", "sg-xml":
		var f struct {
			Name     string `json:"name"`
			Serial   string `json:"serial"`
			Model    string `json:"model"`
			Firmware string `json:"firmware"`
			Ports    []Port `json:"ports"`
		}
		if decode(e.Fields, &f) != nil || f.Model != d.Model || f.Serial != d.Serial ||
			!namePattern.MatchString(f.Name) || !firmwarePattern.MatchString(f.Firmware) ||
			!portstate.Valid(f.Ports, e.Schema) {
			return Sample{}, false
		}
		s.Name, s.Firmware, s.Ports = f.Name, f.Firmware, f.Ports
	default:
		return Sample{}, false
	}
	return s, true
}

func single(r *http.Request, k string) string {
	v := r.Header.Values(k)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

// ServeHTTP is isolated from interactive enrollment and API JWTs. The MAC
// covers the exact bytes, site and workflow run. Only a fresh, complete,
// explicitly assigned poll can change inventory.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST required", 405)
		return
	}
	if r.TLS == nil || r.URL.Path != Path || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if single(r, "Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "expected application/json", 415)
		return
	}
	site, run := single(r, "X-Beacon-Site"), single(r, "X-Beacon-Run")
	sig := single(r, "X-Beacon-Signature")
	key, ok := s.keys[site]
	if !ok || !runPattern.MatchString(run) || len(sig) != 71 {
		http.Error(w, "unauthorized", 401)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "invalid body", 413)
		return
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("beacon.observation/v1\n" + site + "\n" + run + "\n"))
	mac.Write(raw)
	if !hmac.Equal([]byte("sha256="+hex.EncodeToString(mac.Sum(nil))), []byte(sig)) {
		http.Error(w, "unauthorized", 401)
		return
	}
	receipt, refused := s.accept(r.Context(), site, run, raw)
	if refused != nil {
		http.Error(w, refused.message, refused.code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(receipt)
}

type refusal struct {
	code    int
	message string
}

func (r *refusal) Error() string { return "fleet: " + r.message }

// accept checks an authenticated observation against its claim and stores it.
func (s *Service) accept(ctx context.Context, site, run string, raw []byte) (Receipt, *refusal) {
	var none Receipt
	e, ok := freshEnvelope(raw, s.now())
	if !ok {
		return none, &refusal{400, "invalid or expired observation"}
	}
	d, ok := s.devices[Key{site, e.TargetID}]
	if !ok || d.Protocol == "direct" || e.Protocol != d.Protocol || e.Target != d.IP {
		return none, &refusal{403, "unassigned target"}
	}
	sample, ok := parseSample(e, d)
	if !ok {
		return none, &refusal{422, "incomplete or mismatched observation"}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	receipt, err := s.db.Record(ctx, d, run, sha256.Sum256(raw), sample)
	switch {
	case errors.Is(err, ErrSuperseded):
		return Receipt{Superseded: true}, nil
	case errors.Is(err, ErrConflict):
		return none, &refusal{409, "observation conflict"}
	case err != nil:
		return none, &refusal{503, "store unavailable"}
	}
	return receipt, nil
}

// Agents lists the site agents that the manifest enrolls.
func (s *Service) Agents() []Agent { return s.agents }

// AcceptLive stores an observation that an authenticated agent collected for
// one request. It must name that switch and have been read after the request.
// ErrSuperseded means that a reading with a later time was kept instead.
func (s *Service) AcceptLive(ctx context.Context, key Key, run string, asked time.Time, raw []byte) error {
	e, ok := freshEnvelope(raw, s.now())
	if !ok || e.TargetID != key.Target || e.ObservedAt.Before(asked.Add(-30*time.Second)) {
		return &refusal{400, "observation does not answer the request"}
	}
	receipt, refused := s.accept(ctx, key.Site, run, raw)
	switch {
	case refused != nil:
		return refused
	case receipt.Superseded:
		return ErrSuperseded
	}
	return nil
}
