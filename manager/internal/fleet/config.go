package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxManifest = 1 << 20
	maxDevices  = 4096
)

type manifest struct {
	Sites     []site        `json:"sites"`
	Templates []template    `json:"templates"`
	Agents    []agentRecord `json:"agents"`
}

// agentRecord enrolls one site agent. It may read only the listed switches.
type agentRecord struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	Targets   []struct {
		Site   string `json:"site"`
		Target string `json:"target_id"`
	} `json:"targets"`
}
type site struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Org     string  `json:"org"`
	Devices []claim `json:"devices"`
}
type template struct {
	ID       string `json:"id"`
	Firmware string `json:"firmware"`
}
type claim struct {
	TargetID     string `json:"target_id"`
	IP           string `json:"ip"`
	Protocol     string `json:"protocol"`
	Model        string `json:"model"`
	Serial       string `json:"serial"`
	Template     string `json:"template"`
	ExpectedName string `json:"expected_name"`
}

var (
	jsonKeyPattern  = regexp.MustCompile("^[a-z0-9_]+$")
	idPattern       = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,84}$")
	namePattern     = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
	serialPattern   = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
	modelPattern    = regexp.MustCompile("^[A-Z0-9][A-Z0-9-]{0,63}$")
	pilotModel      = regexp.MustCompile("^C1200-[1-9][0-9]?[A-Z]{1,3}(-[A-Z])?-([1-9][0-9]?[A-Z]{1,2}|D)$")
	cbsModel        = regexp.MustCompile("^(?:CBS(?:250|350)-[1-9][0-9]?[A-Z]{1,3}(?:-[A-Z])?-(?:[1-9][0-9]?[A-Z]{1,2}|D)|CBS350-(?:8XT|12XS|12XT|16XTS|24XS|24XT|24XTS))$")
	sgModel         = regexp.MustCompile("^(?:SG300-28PP|SG300-28)$")
	firmwarePattern = regexp.MustCompile("^[0-9]{1,5}([.][0-9]{1,5}){2,3}$")
	errJSON         = errors.New("fleet: invalid JSON document")
)

// Check object keys before decoding. encoding/json alone would silently merge
// duplicate keys and accept case variants and nulls for required fields.
func decode(raw []byte, out any) error {
	if !utf8.Valid(raw) {
		return errJSON
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !checkValue(dec, 0, "", false) {
		return errJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return errJSON
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return errJSON
	}
	return nil
}

func checkValue(d *json.Decoder, depth int, key string, inDetails bool) bool {
	if depth > 8 {
		return false
	}
	t, err := d.Token()
	if err != nil || t == nil {
		return false
	}
	// These zero values are reserved for absent fields in portstate.Details.
	// Once decoded into a struct, they look identical to omitted evidence.
	if inDetails && (t == "" || t == json.Number("0") &&
		(key == "pvid" || key == "vlan_id" || key == "lag_id" || key == "if_index")) {
		return false
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		var name string
		if delim == '{' {
			k, err := d.Token()
			name, ok = k.(string)
			if err != nil || !ok || seen[name] || !jsonKeyPattern.MatchString(name) {
				return false
			}
			seen[name] = true
		}
		if !checkValue(d, depth+1, name, inDetails || name == "details") {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

func textOK(v string, max int) bool {
	return len(v) > 0 && len(v) <= max && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) == -1
}

func (c claim) valid() bool {
	if !idPattern.MatchString(c.TargetID) || !serialPattern.MatchString(c.Serial) || !modelPattern.MatchString(c.Model) ||
		(c.ExpectedName != "" && !namePattern.MatchString(c.ExpectedName)) {
		return false
	}
	switch c.Protocol {
	case "direct":
		if c.IP == "" {
			return true
		}
	case "c1200-xml":
		if !pilotModel.MatchString(c.Model) {
			return false
		}
	case "cbs-xml":
		if !cbsModel.MatchString(c.Model) {
			return false
		}
	case "sg-xml":
		if !sgModel.MatchString(c.Model) {
			return false
		}
	case "snmpv2c":
	default:
		return false
	}
	return validAddress(c.IP)
}

func validAddress(address string) bool {
	ip, err := netip.ParseAddr(address)
	return err == nil && ip.IsGlobalUnicast() && ip.Zone() == "" && !ip.Is4In6() && ip.String() == address
}

// Open validates the complete manifest and secret bindings before registering
// any claims. Only the manager's manifest supplies site ownership.
func Open(ctx context.Context, db Store, r io.Reader, rawKeys string, jwtKeys map[string][]byte) (*Service, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxManifest+1))
	var m manifest
	if err != nil || len(raw) > maxManifest || decode(raw, &m) != nil || len(m.Sites) == 0 {
		return nil, errors.New("fleet: invalid or empty manifest (maximum 1 MiB)")
	}
	templates := map[string]string{}
	for _, t := range m.Templates {
		if !idPattern.MatchString(t.ID) || !firmwarePattern.MatchString(t.Firmware) || templates[t.ID] != "" {
			return nil, errors.New("fleet: invalid or duplicate firmware template")
		}
		templates[t.ID] = t.Firmware
	}
	svc := &Service{db: db, keys: map[string][]byte{}, devices: map[Key]Device{}, now: time.Now}
	seenSites, serials, collect := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, s := range m.Sites {
		if !idPattern.MatchString(s.ID) || !idPattern.MatchString(s.Org) || !textOK(s.Name, 256) || seenSites[s.ID] || len(s.Devices) == 0 {
			return nil, fmt.Errorf("fleet: invalid or duplicate site at index %d", i)
		}
		seenSites[s.ID] = true
		ips := map[string]bool{}
		for j, c := range s.Devices {
			k := Key{s.ID, c.TargetID}
			serial := strings.ToUpper(c.Serial)
			if _, exists := svc.devices[k]; exists || !c.valid() || serials[serial] || ips[c.IP] || len(svc.devices) >= maxDevices || (c.Template != "" && templates[c.Template] == "") {
				return nil, fmt.Errorf("fleet: invalid or duplicate claim at site %d device %d", i, j)
			}
			if c.IP != "" {
				ips[c.IP] = true
			}
			serials[serial] = true
			if c.Protocol != "direct" {
				collect[s.ID] = true
			}
			dev := Device{
				Site: s.ID, SiteName: s.Name, Org: s.Org, TargetID: c.TargetID,
				Model: c.Model, Serial: c.Serial, IP: c.IP, Protocol: c.Protocol,
				Template: c.Template, ExpectedFirmware: templates[c.Template], ExpectedName: c.ExpectedName,
			}
			svc.devices[k] = dev
			svc.ordered = append(svc.ordered, dev)
		}
	}
	if svc.agents, svc.served, err = openAgents(m.Agents, svc.devices); err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, key := range jwtKeys {
		used[string(key)] = true
	}
	if rawKeys != "" {
		for _, pair := range strings.Split(rawKeys, ",") {
			id, encoded, ok := strings.Cut(pair, ":")
			key, err := base64.StdEncoding.Strict().DecodeString(encoded)
			if !ok || err != nil || !collect[id] || svc.keys[id] != nil || len(key) != 32 || len(encoded) != 44 || used[string(key)] {
				return nil, errors.New("fleet: expected distinct site keys (site:base64 of 32 bytes)")
			}
			used[string(key)] = true
			svc.keys[id] = key
		}
	}
	if len(svc.keys) != len(collect) {
		return nil, errors.New("fleet: missing collector site key")
	}
	if err := db.RegisterFleet(ctx, svc.ordered); err != nil {
		return nil, fmt.Errorf("fleet: register sites: %w", err)
	}
	return svc, nil
}

// openAgents binds each agent's public key to switches the manifest declares.
// A switch has at most one agent, and a key identifies exactly one agent.
func openAgents(records []agentRecord, devices map[Key]Device) ([]Agent, map[Key]bool, error) {
	var agents []Agent
	ids, keys, served := map[string]bool{}, map[string]bool{}, map[Key]bool{}
	for i, r := range records {
		key, err := base64.StdEncoding.Strict().DecodeString(r.PublicKey)
		if err != nil || len(key) != ed25519.PublicKeySize || !idPattern.MatchString(r.ID) ||
			ids[r.ID] || keys[string(key)] || len(r.Targets) == 0 {
			return nil, nil, fmt.Errorf("fleet: invalid or duplicate agent at index %d", i)
		}
		ids[r.ID], keys[string(key)] = true, true
		a := Agent{ID: r.ID, PublicKey: key}
		for _, t := range r.Targets {
			k := Key{t.Site, t.Target}
			d, ok := devices[k]
			// An agent reads only these protocols. See cmd/beacon-agent.
			if !ok || served[k] || d.Protocol != "c1200-xml" && d.Protocol != "sg-xml" {
				return nil, nil, fmt.Errorf("fleet: invalid or duplicate switch for agent at index %d", i)
			}
			served[k] = true
			a.Targets = append(a.Targets, k)
		}
		agents = append(agents, a)
	}
	return agents, served, nil
}
