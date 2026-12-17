package topology

import (
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var topoTime = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

func obs(local, localIface, remote, remoteIface string, p Protocol, ts time.Time) Observation {
	return Observation{
		Instance: "lab-sim", Org: "org-sim",
		LocalNode: local, LocalIface: localIface,
		RemoteID: remote, RemoteIface: remoteIface,
		Protocol: p, LastSeen: ts,
	}
}

// ring builds n directed LLDP observations forming a ring
// node-001 -> node-002 -> ... -> node-00n -> node-001.
func ring(n int) []Observation {
	out := make([]Observation, 0, n)
	for i := 1; i <= n; i++ {
		next := i%n + 1
		out = append(out, obs(
			nodeID(i), "eth0", nodeID(next), "eth0",
			ProtocolLLDP, topoTime.Add(time.Duration(i)*time.Minute),
		))
	}
	return out
}

func nodeID(i int) string {
	return fmt.Sprintf("node-%03d", i)
}

func TestDigestStableAcrossShuffle(t *testing.T) {
	forward := ring(8)
	// Reversed input must fold to the same digest and snapshot.
	reversed := append([]Observation(nil), forward...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	// Rotated input must agree too.
	rotated := append([]Observation(nil), forward[3:]...)
	rotated = append(rotated, forward[:3]...)

	build := func(in []Observation) Topology {
		b := New("lab-sim", "org-sim")
		if err := b.ApplyAll(in); err != nil {
			t.Fatal(err)
		}
		return b.Snapshot()
	}
	a, b, c := build(forward), build(reversed), build(rotated)
	if a.Digest() != b.Digest() || a.Digest() != c.Digest() {
		t.Fatalf("digests differ:\n%s\n%s\n%s", a.Digest(), b.Digest(), c.Digest())
	}
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(a, c) {
		t.Fatal("snapshots differ across input order")
	}
	if len(a.Links) != 8 || len(a.Nodes) != 8 {
		t.Fatalf("ring of 8 = %d nodes %d links", len(a.Nodes), len(a.Links))
	}
}

func TestIdempotentReapply(t *testing.T) {
	in := ring(5)
	b := New("lab-sim", "org-sim")
	if err := b.ApplyAll(in); err != nil {
		t.Fatal(err)
	}
	first := b.Snapshot()
	firstDigest := b.Digest()
	// Exact duplicates must be a no-op: same digest, same link count.
	if err := b.ApplyAll(in); err != nil {
		t.Fatal(err)
	}
	if err := b.ApplyAll(in); err != nil {
		t.Fatal(err)
	}
	second := b.Snapshot()
	if firstDigest != b.Digest() || !reflect.DeepEqual(first, second) {
		t.Fatal("re-apply changed the snapshot: links duplicated or mutated")
	}
	if len(second.Links) != 5 {
		t.Fatalf("links = %d, want 5", len(second.Links))
	}
}

func TestCanonicalMergeAcrossProtocols(t *testing.T) {
	b := New("lab-sim", "org-sim")
	earlier := topoTime
	later := topoTime.Add(time.Hour)
	// Same pair+iface from two protocols, second seen from the reverse
	// direction: one canonical link, both observations kept.
	if err := b.Apply(obs("node-001", "eth0", "node-002", "eth1", ProtocolLLDP, earlier)); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply(obs("node-002", "eth1", "node-001", "eth0", ProtocolCDP, later)); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	if len(snap.Links) != 1 {
		t.Fatalf("links = %d, want 1 canonical link", len(snap.Links))
	}
	l := snap.Links[0]
	if !reflect.DeepEqual(l.Protocols, []Protocol{ProtocolCDP, ProtocolLLDP}) {
		t.Fatalf("protocols = %v, want [cdp lldp]", l.Protocols)
	}
	if l.Protocol != ProtocolLLDP {
		t.Fatalf("canonical protocol = %q, want lldp (manual > lldp > cdp)", l.Protocol)
	}
	if l.Confidence != ConfidenceCorroborated {
		t.Fatalf("confidence = %v, want %v", l.Confidence, ConfidenceCorroborated)
	}
	if !l.LastSeen.Equal(later) {
		t.Fatalf("last_seen = %v, want max %v", l.LastSeen, later)
	}
	if l.Evidence != 2 {
		t.Fatalf("evidence = %d, want 2", l.Evidence)
	}
	if l.Dangling || l.Reason != "" {
		t.Fatalf("link should not dangle: %+v", l)
	}
	// Endpoints are canonical (sorted), not discovery-ordered.
	if l.SrcNode != "node-001" || l.DstNode != "node-002" {
		t.Fatalf("endpoints not canonical: %+v", l)
	}
}

func TestManualWinsCanonical(t *testing.T) {
	b := New("lab-sim", "org-sim")
	if err := b.Apply(obs("node-001", "eth0", "node-002", "eth0", ProtocolCDP, topoTime)); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply(obs("node-001", "eth0", "node-002", "eth0", ProtocolManual, topoTime)); err != nil {
		t.Fatal(err)
	}
	l := b.Snapshot().Links[0]
	if l.Protocol != ProtocolManual || l.Confidence != ConfidenceManual {
		t.Fatalf("manual should win: %+v", l)
	}
}

func TestDanglingSelfLink(t *testing.T) {
	b := New("lab-sim", "org-sim")
	if err := b.Apply(obs("node-001", "eth0", "node-001", "eth1", ProtocolLLDP, topoTime)); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	if len(snap.Links) != 1 {
		t.Fatalf("self-link was dropped: %+v", snap.Links)
	}
	l := snap.Links[0]
	if !l.Dangling || l.Reason != ReasonSelfLink {
		t.Fatalf("self-link not marked: %+v", l)
	}
	if l.Confidence != ConfidenceDangling {
		t.Fatalf("dangling confidence = %v, want %v", l.Confidence, ConfidenceDangling)
	}
	if len(l.Protocols) != 1 || l.Protocols[0] != ProtocolLLDP {
		t.Fatalf("evidence dropped: %+v", l)
	}
}

func TestDanglingMissingEndpoint(t *testing.T) {
	b := New("lab-sim", "org-sim")
	if err := b.Apply(obs("node-001", "eth0", "node-002", "", ProtocolCDP, topoTime)); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	if len(snap.Links) != 1 {
		t.Fatalf("missing-endpoint link was dropped: %+v", snap.Links)
	}
	l := snap.Links[0]
	if !l.Dangling || l.Reason != ReasonMissingPrefix+"remote-iface" {
		t.Fatalf("missing endpoint not marked: %+v", l)
	}
}

func TestDanglingUnknownRemote(t *testing.T) {
	b := New("lab-sim", "org-sim")
	b.SeedNodes("node-001", "node-002")
	if err := b.Apply(obs("node-001", "eth0", "node-009", "eth0", ProtocolLLDP, topoTime)); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	if len(snap.Links) != 1 {
		t.Fatalf("unknown-remote link was dropped")
	}
	l := snap.Links[0]
	if !l.Dangling || l.Reason != ReasonUnknownPrefix+"node-009" {
		t.Fatalf("unknown remote not marked: %+v", l)
	}
	// Seeding the remote (even after folding) retires the reason: the
	// verdict depends on the set, not the call order.
	b.SeedNodes("node-009")
	snap = b.Snapshot()
	if snap.Links[0].Dangling {
		t.Fatalf("seeded remote still dangles: %+v", snap.Links[0])
	}
	if snap.Links[0].Confidence != ConfidenceSingle {
		t.Fatalf("confidence = %v, want single-protocol %v",
			snap.Links[0].Confidence, ConfidenceSingle)
	}
}

func TestSeedOrderIndependent(t *testing.T) {
	in := []Observation{obs("node-001", "eth0", "node-009", "eth0", ProtocolLLDP, topoTime)}
	early := New("lab-sim", "org-sim")
	early.SeedNodes("node-001", "node-002")
	if err := early.ApplyAll(in); err != nil {
		t.Fatal(err)
	}
	late := New("lab-sim", "org-sim")
	if err := late.ApplyAll(in); err != nil {
		t.Fatal(err)
	}
	late.SeedNodes("node-001", "node-002")
	if early.Digest() != late.Digest() {
		t.Fatal("seed-before vs seed-after digests differ")
	}
}

func TestSnapshotStableSort(t *testing.T) {
	b := New("lab-sim", "org-sim")
	in := append(ring(6), obs("node-002", "eth9", "node-005", "eth9", ProtocolManual, topoTime))
	if err := b.ApplyAll(in); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	for i := 1; i < len(snap.Nodes); i++ {
		if snap.Nodes[i-1].ID > snap.Nodes[i].ID {
			t.Fatalf("nodes unsorted at %d", i)
		}
	}
	for i := 1; i < len(snap.Links); i++ {
		if snap.Links[i-1].ID > snap.Links[i].ID {
			t.Fatalf("links unsorted at %d", i)
		}
	}
}

func TestApplyRejects(t *testing.T) {
	b := New("lab-sim", "org-sim")
	bad := []Observation{
		{Instance: "lab-sim", Org: "org-sim", LocalNode: "a", LocalIface: "e",
			RemoteID: "b", RemoteIface: "e", Protocol: "bogus", LastSeen: topoTime},
		{Instance: "other", Org: "org-sim", LocalNode: "a", LocalIface: "e",
			RemoteID: "b", RemoteIface: "e", Protocol: ProtocolLLDP, LastSeen: topoTime},
		{Instance: "lab-sim", Org: "other", LocalNode: "a", LocalIface: "e",
			RemoteID: "b", RemoteIface: "e", Protocol: ProtocolLLDP, LastSeen: topoTime},
		{Instance: "lab-sim", Org: "org-sim", LocalNode: "a", LocalIface: "e",
			RemoteID: "b", RemoteIface: "e", Protocol: ProtocolLLDP},
	}
	for i, o := range bad {
		if err := b.Apply(o); err == nil {
			t.Fatalf("case %d accepted: %+v", i, o)
		}
	}
}

func TestARPProtocolAccepted(t *testing.T) {
	b := New("lab-sim", "org-sim")
	// ARP evidence alone is a single-protocol discovery link.
	if err := b.Apply(obs("node-001", "eth0", "02:00:00:00:00:0a", "eth9", ProtocolARP, topoTime)); err != nil {
		t.Fatal(err)
	}
	l := b.Snapshot().Links[0]
	if l.Protocol != ProtocolARP || l.Confidence != ConfidenceSingle || l.Dangling {
		t.Fatalf("arp link = %+v, want complete single-protocol arp", l)
	}
	// CDP outranks ARP canonically; both protocols are kept.
	if err := b.Apply(obs("node-001", "eth0", "02:00:00:00:00:0a", "eth9", ProtocolCDP, topoTime)); err != nil {
		t.Fatal(err)
	}
	l = b.Snapshot().Links[0]
	if l.Protocol != ProtocolCDP || len(l.Protocols) != 2 {
		t.Fatalf("arp+cdp link = %+v, want canonical cdp with both kept", l)
	}
	// ARP without a remote interface dangles but is recorded.
	if err := b.Apply(obs("node-001", "eth0", "02:00:00:00:00:0b", "", ProtocolARP, topoTime)); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range b.Snapshot().Links {
		if l.Dangling && l.Reason == ReasonMissingPrefix+"remote-iface" {
			found = true
		}
	}
	if !found {
		t.Fatalf("arp missing-remote-iface link not recorded as dangling: %+v", b.Snapshot().Links)
	}
}

func TestStoreOrgScoping(t *testing.T) {
	s := NewStore()
	if err := s.Apply(obs("node-001", "eth0", "node-002", "eth0", ProtocolLLDP, topoTime)); err != nil {
		t.Fatal(err)
	}
	other := obs("node-001", "eth0", "node-002", "eth0", ProtocolCDP, topoTime)
	other.Org = "org-other"
	if err := s.Apply(other); err != nil {
		t.Fatal(err)
	}
	a := s.Snapshot("org-sim")
	if len(a.Links) != 1 || len(a.Nodes) != 2 {
		t.Fatalf("org-sim leaked: %+v", a)
	}
	if a.Links[0].Protocols[0] != ProtocolLLDP || len(a.Links[0].Protocols) != 1 {
		t.Fatalf("org-sim cross-contaminated: %+v", a.Links[0])
	}
	b := s.Snapshot("org-other")
	if len(b.Links) != 1 || b.Links[0].Protocols[0] != ProtocolCDP {
		t.Fatalf("org-other wrong: %+v", b)
	}
	empty := s.Snapshot("org-unknown")
	if len(empty.Links) != 0 || len(empty.Nodes) != 0 {
		t.Fatalf("unknown org leaked: %+v", empty)
	}
	if empty.Nodes == nil || empty.Links == nil {
		t.Fatal("empty snapshot must stay non-nil for JSON []")
	}
	all := s.Snapshot("")
	if len(all.Links) != 2 {
		t.Fatalf("empty org should merge all: %+v", all)
	}
	if err := s.Apply(Observation{}); err == nil {
		t.Fatal("unscoped store apply accepted")
	}
}

func TestStoreIngestFoldsAndScopes(t *testing.T) {
	s := NewStore()
	other := obs("node-001", "eth0", "node-002", "eth0", ProtocolCDP, topoTime)
	other.Org = "org-other"
	batch := append(ring(4), other)
	if err := s.Ingest(batch); err != nil {
		t.Fatal(err)
	}
	a := s.Snapshot("org-sim")
	if len(a.Links) != 4 || len(a.Nodes) != 4 {
		t.Fatalf("org-sim = %d nodes %d links, want 4/4", len(a.Nodes), len(a.Links))
	}
	b := s.Snapshot("org-other")
	if len(b.Links) != 1 || len(b.Nodes) != 2 {
		t.Fatalf("org-other = %d nodes %d links, want 2/1", len(b.Nodes), len(b.Links))
	}
	if got := s.Snapshot("org-unknown"); len(got.Links) != 0 || len(got.Nodes) != 0 {
		t.Fatalf("unknown org leaked: %+v", got)
	}
	if all := s.Snapshot(""); len(all.Links) != 5 {
		t.Fatalf("empty org should merge all: %d links, want 5", len(all.Links))
	}
	// Re-ingesting the same batch is a no-op: same digest, same counts.
	digest := a.Digest()
	if err := s.Ingest(batch); err != nil {
		t.Fatal(err)
	}
	again := s.Snapshot("org-sim")
	if again.Digest() != digest || len(again.Links) != 4 {
		t.Fatalf("re-ingest changed snapshot: %+v", again)
	}
}

func TestStoreIngestRejectsInvalidBatchAtomically(t *testing.T) {
	s := NewStore()
	good := obs("node-001", "eth0", "node-002", "eth0", ProtocolLLDP, topoTime)
	bad := obs("node-002", "eth0", "node-003", "eth0", Protocol("bogus"), topoTime)
	if err := s.Ingest([]Observation{good, bad}); err == nil {
		t.Fatal("batch with unknown protocol accepted")
	}
	if snap := s.Snapshot("org-sim"); len(snap.Links) != 0 || len(snap.Nodes) != 0 {
		t.Fatalf("rejected batch partially applied: %+v", snap)
	}
	unscoped := good
	unscoped.Org = ""
	if err := s.Ingest([]Observation{unscoped}); err == nil {
		t.Fatal("unscoped ingest accepted")
	}
	if snap := s.Snapshot("org-sim"); len(snap.Links) != 0 {
		t.Fatalf("unscoped ingest applied: %+v", snap)
	}
	if err := s.Ingest(nil); err != nil {
		t.Fatalf("empty ingest = %v, want nil", err)
	}
	var nilStore *Store
	if err := nilStore.Ingest([]Observation{good}); err == nil {
		t.Fatal("nil store ingest accepted")
	}
}

func TestStoreIngestRecordsDangling(t *testing.T) {
	s := NewStore()
	s.SeedNodes("lab-sim", "org-sim", "node-001")
	if err := s.Ingest([]Observation{
		obs("node-001", "eth0", "node-009", "eth0", ProtocolLLDP, topoTime),
		obs("node-001", "eth0", "node-001", "eth1", ProtocolLLDP, topoTime),
	}); err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot("org-sim")
	if len(snap.Links) != 2 {
		t.Fatalf("dangling links dropped: %+v", snap.Links)
	}
	reasons := map[string]bool{}
	for _, l := range snap.Links {
		if !l.Dangling {
			t.Fatalf("link not marked dangling: %+v", l)
		}
		reasons[l.Reason] = true
	}
	if !reasons[ReasonSelfLink] || !reasons[ReasonUnknownPrefix+"node-009"] {
		t.Fatalf("reasons = %v, want self-link and unknown-remote:node-009", reasons)
	}
}

func TestStoreIngestConcurrentWithSnapshot(t *testing.T) {
	s := NewStore()
	const writers = 4
	const perWriter = 25
	var ingestErrs atomic.Int64
	var badSnapshots atomic.Int64
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 2; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snap := s.Snapshot("org-sim")
				if snap.Nodes == nil || snap.Links == nil {
					badSnapshots.Add(1)
				}
				for j := 1; j < len(snap.Links); j++ {
					if snap.Links[j-1].ID > snap.Links[j].ID {
						badSnapshots.Add(1)
						break
					}
				}
				_ = s.Snapshot("")
			}
		}()
	}
	var wgw sync.WaitGroup
	for w := 0; w < writers; w++ {
		wgw.Add(1)
		go func(w int) {
			defer wgw.Done()
			batch := make([]Observation, 0, perWriter)
			for i := 0; i < perWriter; i++ {
				batch = append(batch, obs(
					fmt.Sprintf("node-w%d-%03d", w, i), "eth0",
					fmt.Sprintf("peer-w%d-%03d", w, i), "eth0",
					ProtocolLLDP, topoTime.Add(time.Duration(i)*time.Second),
				))
			}
			if err := s.Ingest(batch); err != nil {
				ingestErrs.Add(1)
			}
		}(w)
	}
	wgw.Wait()
	close(stop)
	readers.Wait()
	if ingestErrs.Load() != 0 {
		t.Fatalf("concurrent ingest errors = %d", ingestErrs.Load())
	}
	if badSnapshots.Load() != 0 {
		t.Fatalf("bad snapshots during ingest = %d", badSnapshots.Load())
	}
	snap := s.Snapshot("org-sim")
	if len(snap.Links) != writers*perWriter {
		t.Fatalf("links = %d, want %d", len(snap.Links), writers*perWriter)
	}
}
