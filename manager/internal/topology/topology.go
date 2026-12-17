// Package topology builds a deterministic, read-only link map from
// neighbor observations (LLDP/CDP-style records). It performs no I/O and
// never dials devices: callers fold replayed or polled observations into a
// Builder, then serve Builder/Store snapshots over the northbound API.
//
// Model:
//
//	Topology{Instance, Org, Nodes, Links} is the read model. Link carries a
//	canonical single Protocol plus the full Protocols set, the merged
//	LastSeen, a Confidence score, an Evidence count, and explicit dangling
//	state.
//
// Folding rules (deterministic: the snapshot depends only on the SET of
// observations and seeds, never their order):
//
//   - Canonical link identity: the two (node, iface) endpoints are sorted
//     lexicographically, so an observation and its reverse-direction peer
//     (A:eth0 -> B:eth1 and B:eth1 -> A:eth0) fold into ONE link. Re-applying
//     the same link id updates the record in place; links are never
//     duplicated. Endpoint names are trimmed; matching is exact.
//   - Conflicting evidence: the same pair+iface pair reported via two
//     protocols (e.g. lldp and cdp) keeps BOTH observations: Protocols holds
//     the sorted unique set, LastSeen is the max over evidence, Evidence
//     counts distinct (direction, protocol, timestamp) sightings, and
//     Protocol is the canonical winner by precedence manual > lldp > cdp >
//     arp.
//     Exact duplicate evidence is a no-op, so duplicate/reordered input
//     produces the same digest.
//   - Dangling links are recorded, never dropped: a self-link (local node ==
//     remote id) is kept with Reason "self-link"; an observation with a blank
//     endpoint field is kept with Reason "missing-endpoint:<field>"; when the
//     caller registered known nodes via SeedNodes, a remote id outside the
//     known set that was never observed as a local endpoint anywhere is kept
//     with Reason "unknown-remote:<id>". With no seeded set the builder
//     learns nodes implicitly from what it observes. Dangling reasons are
//     re-evaluated at snapshot time, so seeding before or after folding
//     yields the same snapshot.
//   - Nodes are the union of explicitly seeded ids and every non-empty node
//     id seen in any observation, with the sorted union of observed local
//     interface names.
//
// Confidence rule (documented, deterministic):
//
//	manual evidence present          -> 1.0 (explicit intent wins)
//	both lldp and cdp evidence       -> 0.9 (corroborated discovery)
//	single-protocol evidence         -> 0.7 (unconfirmed discovery)
//	any dangling link                -> 0.2 (evidence kept, trust capped)
//
// Snapshots and digests:
//
//   - Builder.Snapshot returns nodes/links in stable sort (nodes by id,
//     links by id, iface lists and protocol sets sorted). Store.Snapshot(org)
//     merges every instance registered under org (empty org merges all orgs,
//     mirroring the nodes read model); merged views leave Instance empty and
//     link ids already carry their instance scope so nothing collides.
//   - Topology.Digest is a hex SHA-256 over the canonical encoding, so two
//     builders fed the same observations in different order (or with exact
//     duplicates) report identical digests.
package topology

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Discovery protocols. Unknown strings are rejected at Apply time.
type Protocol string

const (
	ProtocolLLDP   Protocol = "lldp"
	ProtocolCDP    Protocol = "cdp"
	ProtocolManual Protocol = "manual"
	// ProtocolARP is ARP evidence (e.g. a device ARP table). It carries no
	// remote interface, so such observations fold in as dangling links
	// (missing-endpoint:remote-iface) rather than being dropped.
	ProtocolARP Protocol = "arp"
)

// Confidence levels. See the package doc for the rule.
const (
	ConfidenceManual       = 1.0
	ConfidenceCorroborated = 0.9
	ConfidenceSingle       = 0.7
	ConfidenceDangling     = 0.2
)

// Limits keep keys index-friendly and payloads bounded.
const (
	MaxIDLen    = 128
	MaxIfaceLen = 128
)

// Dangling reasons.
const (
	ReasonSelfLink      = "self-link"
	ReasonMissingPrefix = "missing-endpoint:"
	ReasonUnknownPrefix = "unknown-remote:"
)

// Observation is one neighbor sighting: local node/iface observed a remote
// id/iface via a discovery protocol. Instance/Org scope the record; when set
// they must match the Builder they are applied to.
type Observation struct {
	Instance    string
	Org         string
	LocalNode   string
	LocalIface  string
	RemoteID    string
	RemoteIface string
	Protocol    Protocol
	LastSeen    time.Time
}

// Node is one topology member: its id plus the sorted union of local
// interface names seen in observations where it was the observer.
type Node struct {
	ID     string   `json:"id"`
	Ifaces []string `json:"ifaces,omitempty"`
}

// Link is the canonical record for one (node, iface) pair. Endpoints are
// stored in canonical sorted order, which reflects determinism rather than
// discovery direction. Protocols is the full sorted evidence set; Protocol
// is the canonical winner (manual > lldp > cdp > arp). Dangling links carry
// Dangling=true plus a machine-readable Reason.
type Link struct {
	ID         string     `json:"id"`
	SrcNode    string     `json:"src_node"`
	SrcIface   string     `json:"src_iface"`
	DstNode    string     `json:"dst_node"`
	DstIface   string     `json:"dst_iface"`
	Protocol   Protocol   `json:"protocol"`
	Protocols  []Protocol `json:"protocols"`
	LastSeen   time.Time  `json:"last_seen"`
	Confidence float64    `json:"confidence"`
	Evidence   int        `json:"evidence"`
	Dangling   bool       `json:"dangling,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// Topology is the read model for one scope.
type Topology struct {
	Instance string `json:"instance,omitempty"`
	Org      string `json:"org,omitempty"`
	Nodes    []Node `json:"nodes"`
	Links    []Link `json:"links"`
}

// Digest returns the hex SHA-256 over the canonical encoding of the
// topology. Snapshots are pre-sorted, so equal topologies digest equally
// regardless of the observation order that built them.
func (t Topology) Digest() string {
	h := sha256.New()
	fmt.Fprintf(h, "topo/v1\x00%s\x00%s\x00%d\x00%d\x00",
		t.Instance, t.Org, len(t.Nodes), len(t.Links))
	for _, n := range t.Nodes {
		fmt.Fprintf(h, "node\x00%s\x00%d\x00", n.ID, len(n.Ifaces))
		for _, f := range n.Ifaces {
			fmt.Fprintf(h, "%s\x00", f)
		}
	}
	for _, l := range t.Links {
		fmt.Fprintf(h, "link\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00",
			l.ID, l.SrcNode, l.SrcIface, l.DstNode, l.DstIface, string(l.Protocol))
		fmt.Fprintf(h, "%d\x00", len(l.Protocols))
		for _, p := range l.Protocols {
			fmt.Fprintf(h, "%s\x00", string(p))
		}
		fmt.Fprintf(h, "%d\x00%d\x00%v\x00%s\x00%f\x00",
			l.Evidence, l.LastSeen.UTC().UnixNano(), l.Dangling, l.Reason, l.Confidence)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Builder folds observations for one (instance, org) scope. It is safe for
// concurrent use.
type Builder struct {
	mu       sync.Mutex
	instance string
	org      string
	known    map[string]bool // explicitly seeded nodes; empty = permissive
	locals   map[string]bool // ids observed as a local endpoint
	nodes    map[string]*nodeState
	links    map[string]*linkState
}

type nodeState struct {
	ifaces map[string]bool
}

type linkState struct {
	src, srcIface, dst, dstIface string
	protocols                    map[Protocol]bool
	evidence                     map[string]bool // direction+protocol+timestamp dedupe
	remotes                      map[string]bool // claimed remote ids
	hardReasons                  map[string]bool // self-link / missing-endpoint (order-free)
	lastSeen                     time.Time
}

// New returns an empty builder for one scope.
func New(instance, org string) *Builder {
	return &Builder{
		instance: instance,
		org:      org,
		known:    make(map[string]bool),
		locals:   make(map[string]bool),
		nodes:    make(map[string]*nodeState),
		links:    make(map[string]*linkState),
	}
}

// SeedNodes registers known endpoints. Once at least one node is seeded, a
// remote id outside the known set (and never observed as a local endpoint)
// folds into a dangling link with an unknown-remote reason instead of
// silently joining the map. Seeding is idempotent and order-independent:
// seeds applied before or after observations yield the same snapshot.
func (b *Builder) SeedNodes(ids ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			b.known[id] = true
			b.ensureNodeLocked(id)
		}
	}
}

func (b *Builder) ensureNodeLocked(id string) *nodeState {
	ns, ok := b.nodes[id]
	if !ok {
		ns = &nodeState{ifaces: make(map[string]bool)}
		b.nodes[id] = ns
	}
	return ns
}

// validateObservationFields checks the scope-independent field rules shared
// by Builder.Apply and Store.Ingest: a known protocol, bounded fields, and a
// non-zero last-seen. Endpoint arguments are the already-trimmed fields.
func validateObservationFields(o Observation, local, localIface, remote, remoteIface string) error {
	switch o.Protocol {
	case ProtocolLLDP, ProtocolCDP, ProtocolManual, ProtocolARP:
	default:
		return fmt.Errorf("topology: unknown protocol %q", string(o.Protocol))
	}
	if len(local) > MaxIDLen || len(remote) > MaxIDLen {
		return errors.New("topology: node id exceeds max length")
	}
	if len(localIface) > MaxIfaceLen || len(remoteIface) > MaxIfaceLen {
		return errors.New("topology: iface exceeds max length")
	}
	if o.LastSeen.IsZero() {
		return errors.New("topology: last-seen is zero")
	}
	return nil
}

// Apply folds one observation. Unknown protocols, overlong fields, scope
// mismatches, and zero timestamps are rejected; blank endpoint fields and
// self-links are accepted as dangling links (never dropped, never an
// error). Re-applying identical evidence is a no-op.
func (b *Builder) Apply(o Observation) error {
	local := strings.TrimSpace(o.LocalNode)
	localIface := strings.TrimSpace(o.LocalIface)
	remote := strings.TrimSpace(o.RemoteID)
	remoteIface := strings.TrimSpace(o.RemoteIface)

	if err := validateObservationFields(o, local, localIface, remote, remoteIface); err != nil {
		return err
	}
	if o.Instance != "" && o.Instance != b.instance {
		return fmt.Errorf("topology: instance scope mismatch %q", o.Instance)
	}
	if o.Org != "" && o.Org != b.org {
		return fmt.Errorf("topology: org scope mismatch %q", o.Org)
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	// Hard dangling reasons are intrinsic to the observation and survive
	// reordering: the per-link set is unioned and the snapshot picks the
	// minimum, so concurrent phrasings of the same canonical link agree.
	var hardReason string
	switch {
	case local == "":
		hardReason = ReasonMissingPrefix + "local-node"
	case localIface == "":
		hardReason = ReasonMissingPrefix + "local-iface"
	case remote == "":
		hardReason = ReasonMissingPrefix + "remote-id"
	case remoteIface == "":
		hardReason = ReasonMissingPrefix + "remote-iface"
	case local == remote:
		hardReason = ReasonSelfLink
	}

	// Nodes: union of every non-empty id seen, plus the local iface where
	// this node was the observer. Observing proves existence, which is
	// what retires the unknown-remote reason at snapshot time.
	if local != "" {
		ns := b.ensureNodeLocked(local)
		if localIface != "" {
			ns.ifaces[localIface] = true
		}
		b.locals[local] = true
	}
	if remote != "" {
		b.ensureNodeLocked(remote)
	}

	aNode, aIface, zNode, zIface := local, localIface, remote, remoteIface
	if zNode < aNode || (zNode == aNode && zIface < aIface) {
		aNode, aIface, zNode, zIface = zNode, zIface, aNode, aIface
	}
	id := "topo/v1/" + b.instance + "/" + b.org + "/" + aNode + "/" + aIface + "/" + zNode + "/" + zIface
	st, ok := b.links[id]
	if !ok {
		st = &linkState{
			src: aNode, srcIface: aIface, dst: zNode, dstIface: zIface,
			protocols:   make(map[Protocol]bool),
			evidence:    make(map[string]bool),
			remotes:     make(map[string]bool),
			hardReasons: make(map[string]bool),
		}
		b.links[id] = st
	}
	if hardReason != "" {
		st.hardReasons[hardReason] = true
	}
	if remote != "" {
		st.remotes[remote] = true
	}
	evKey := local + "\x1f" + localIface + "\x1f" + remote + "\x1f" + remoteIface +
		"\x1f" + string(o.Protocol) + "\x1f" + o.LastSeen.UTC().Format(time.RFC3339Nano)
	if !st.evidence[evKey] {
		st.evidence[evKey] = true
		st.protocols[o.Protocol] = true
		if o.LastSeen.After(st.lastSeen) {
			st.lastSeen = o.LastSeen
		}
	}
	return nil
}

// ApplyAll folds a batch. Slices are applied in sorted canonical order so
// repeat runs never depend on input order.
func (b *Builder) ApplyAll(obs []Observation) error {
	cp := append([]Observation(nil), obs...)
	sort.Slice(cp, func(i, j int) bool {
		return obsKey(cp[i]) < obsKey(cp[j])
	})
	for _, o := range cp {
		if err := b.Apply(o); err != nil {
			return err
		}
	}
	return nil
}

func obsKey(o Observation) string {
	return strings.TrimSpace(o.LocalNode) + "\x1f" + strings.TrimSpace(o.LocalIface) + "\x1f" +
		strings.TrimSpace(o.RemoteID) + "\x1f" + strings.TrimSpace(o.RemoteIface) + "\x1f" +
		string(o.Protocol) + "\x1f" + o.LastSeen.UTC().Format(time.RFC3339Nano)
}

// Snapshot returns the read model in stable sort (nodes by id, links by
// id, iface lists and protocol sets sorted).
func (b *Builder) Snapshot() Topology {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshotLocked()
}

func (b *Builder) snapshotLocked() Topology {
	nodes := make([]Node, 0, len(b.nodes))
	for id, ns := range b.nodes {
		ifaces := make([]string, 0, len(ns.ifaces))
		for f := range ns.ifaces {
			ifaces = append(ifaces, f)
		}
		sort.Strings(ifaces)
		nodes = append(nodes, Node{ID: id, Ifaces: ifaces})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	links := make([]Link, 0, len(b.links))
	for id, st := range b.links {
		protos := make([]Protocol, 0, len(st.protocols))
		for p := range st.protocols {
			protos = append(protos, p)
		}
		sort.Slice(protos, func(i, j int) bool { return protos[i] < protos[j] })
		dangling, reason := b.danglingLocked(st)
		links = append(links, Link{
			ID:         id,
			SrcNode:    st.src,
			SrcIface:   st.srcIface,
			DstNode:    st.dst,
			DstIface:   st.dstIface,
			Protocol:   canonicalProtocol(protos),
			Protocols:  protos,
			LastSeen:   st.lastSeen,
			Confidence: confidenceFor(protos, dangling),
			Evidence:   len(st.evidence),
			Dangling:   dangling,
			Reason:     reason,
		})
	}
	sort.Slice(links, func(i, j int) bool { return links[i].ID < links[j].ID })
	return Topology{Instance: b.instance, Org: b.org, Nodes: nodes, Links: links}
}

// danglingLocked evaluates dangling state from the final sets, so the
// verdict never depends on the order of Apply and SeedNodes calls. Hard
// reasons (self-link, blank fields) are intrinsic; unknown-remote applies
// only with a seeded known set and retires once the remote is seeded or has
// been observed as a local endpoint.
func (b *Builder) danglingLocked(st *linkState) (bool, string) {
	if len(st.hardReasons) > 0 {
		reasons := make([]string, 0, len(st.hardReasons))
		for r := range st.hardReasons {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		return true, reasons[0]
	}
	if len(b.known) > 0 {
		unknown := make([]string, 0)
		for r := range st.remotes {
			if !b.known[r] && !b.locals[r] {
				unknown = append(unknown, r)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return true, ReasonUnknownPrefix + unknown[0]
		}
	}
	return false, ""
}

// Digest snapshots and digests atomically.
func (b *Builder) Digest() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshotLocked().Digest()
}

// canonicalProtocol picks the single representative: manual > lldp > cdp > arp.
func canonicalProtocol(protos []Protocol) Protocol {
	for _, want := range []Protocol{ProtocolManual, ProtocolLLDP, ProtocolCDP, ProtocolARP} {
		for _, p := range protos {
			if p == want {
				return want
			}
		}
	}
	return ""
}

// confidenceFor implements the documented confidence rule.
func confidenceFor(protos []Protocol, dangling bool) float64 {
	if dangling {
		return ConfidenceDangling
	}
	has := func(p Protocol) bool {
		for _, q := range protos {
			if q == p {
				return true
			}
		}
		return false
	}
	switch {
	case has(ProtocolManual):
		return ConfidenceManual
	case has(ProtocolLLDP) && has(ProtocolCDP):
		return ConfidenceCorroborated
	default:
		return ConfidenceSingle
	}
}

// Store is a concurrency-safe registry of builders keyed by
// (instance, org). Apply and Ingest route by the observation scope;
// Snapshot(org) merges every instance under org in stable sort (empty org
// merges all orgs, mirroring the nodes read model). It performs no I/O.
type Store struct {
	mu       sync.Mutex
	builders map[string]*Builder
}

// NewStore returns an empty registry.
func NewStore() *Store {
	return &Store{builders: make(map[string]*Builder)}
}

func storeKey(instance, org string) string {
	return instance + "\x1f" + org
}

// Apply routes the observation to its scoped builder, creating it on first
// use. Observations without scope are rejected: the store cannot guess
// tenancy.
func (s *Store) Apply(o Observation) error {
	if strings.TrimSpace(o.Instance) == "" || strings.TrimSpace(o.Org) == "" {
		return errors.New("topology: store apply requires instance and org")
	}
	s.mu.Lock()
	key := storeKey(o.Instance, o.Org)
	b, ok := s.builders[key]
	if !ok {
		b = New(o.Instance, o.Org)
		s.builders[key] = b
	}
	s.mu.Unlock()
	return b.Apply(o)
}

// Ingest folds a batch of neighbor observations into their scoped builders,
// creating builders on first use. Every observation must carry a non-empty
// instance and org (tenancy is never guessed). The whole batch is validated
// before anything is applied, so an invalid batch changes nothing; folding
// within each scope goes through Builder.ApplyAll, so snapshots depend only
// on the set of observations, never their order. Ingest is safe for
// concurrent use with Snapshot, Apply, and other Ingest calls, and ingested
// links are visible to the next Snapshot of their org.
func (s *Store) Ingest(obs []Observation) error {
	if s == nil {
		return errors.New("topology: nil store")
	}
	for _, o := range obs {
		if strings.TrimSpace(o.Instance) == "" || strings.TrimSpace(o.Org) == "" {
			return errors.New("topology: store ingest requires instance and org")
		}
		if err := validateObservationFields(o,
			strings.TrimSpace(o.LocalNode), strings.TrimSpace(o.LocalIface),
			strings.TrimSpace(o.RemoteID), strings.TrimSpace(o.RemoteIface)); err != nil {
			return err
		}
	}
	if len(obs) == 0 {
		return nil
	}
	s.mu.Lock()
	if s.builders == nil {
		s.builders = make(map[string]*Builder)
	}
	builders := make(map[string]*Builder)
	groups := make(map[string][]Observation)
	for _, o := range obs {
		key := storeKey(o.Instance, o.Org)
		b, ok := s.builders[key]
		if !ok {
			b = New(o.Instance, o.Org)
			s.builders[key] = b
		}
		builders[key] = b
		groups[key] = append(groups[key], o)
	}
	s.mu.Unlock()
	for key, groupObs := range groups {
		if err := builders[key].ApplyAll(groupObs); err != nil {
			return err
		}
	}
	return nil
}

// SeedNodes registers known endpoints for one scope, creating the builder
// on first use.
func (s *Store) SeedNodes(instance, org string, ids ...string) {
	s.mu.Lock()
	key := storeKey(instance, org)
	b, ok := s.builders[key]
	if !ok {
		b = New(instance, org)
		s.builders[key] = b
	}
	s.mu.Unlock()
	b.SeedNodes(ids...)
}

// Snapshot returns the merged read model for org across all its instances
// in stable sort. Unknown orgs yield an empty (non-nil) topology.
func (s *Store) Snapshot(org string) Topology {
	s.mu.Lock()
	var builders []*Builder
	for key, b := range s.builders {
		parts := strings.SplitN(key, "\x1f", 2)
		if org == "" || (len(parts) == 2 && parts[1] == org) {
			builders = append(builders, b)
		}
	}
	s.mu.Unlock()
	merged := Topology{Org: org, Nodes: []Node{}, Links: []Link{}}
	nodeIfaces := make(map[string]map[string]bool)
	seenLinks := make(map[string]Link)
	for _, b := range builders {
		snap := b.Snapshot()
		for _, n := range snap.Nodes {
			m, ok := nodeIfaces[n.ID]
			if !ok {
				m = make(map[string]bool)
				nodeIfaces[n.ID] = m
			}
			for _, f := range n.Ifaces {
				m[f] = true
			}
		}
		for _, l := range snap.Links {
			// Link ids already carry instance scope; first write wins
			// deterministically after the stable sort below. Identical ids
			// from one builder cannot occur (upserts are keyed by id).
			if _, ok := seenLinks[l.ID]; !ok {
				seenLinks[l.ID] = l
			}
		}
	}
	for id, m := range nodeIfaces {
		ifaces := make([]string, 0, len(m))
		for f := range m {
			ifaces = append(ifaces, f)
		}
		sort.Strings(ifaces)
		merged.Nodes = append(merged.Nodes, Node{ID: id, Ifaces: ifaces})
	}
	for _, l := range seenLinks {
		merged.Links = append(merged.Links, l)
	}
	sort.Slice(merged.Nodes, func(i, j int) bool { return merged.Nodes[i].ID < merged.Nodes[j].ID })
	sort.Slice(merged.Links, func(i, j int) bool { return merged.Links[i].ID < merged.Links[j].ID })
	return merged
}
