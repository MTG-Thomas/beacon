package pgstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

func TestFleetReceiptsAndOwnership(t *testing.T) {
	dsn(t) // may wait, so before the timeout starts
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db := openEnrollmentPG(t, ctx)
	site := "lab-" + rand.Text()
	d := fleet.Device{Site: site, SiteName: "Demo", Org: site, TargetID: "one", IP: "192.0.2.5", Protocol: "c1200-xml", Model: "C1200-48P-4G", Serial: rand.Text()}
	defer func() {
		for _, q := range []string{"DELETE FROM fleet_receipts WHERE site_id=$1", "DELETE FROM fleet_claims WHERE site_id=$1", "DELETE FROM enroll_networks WHERE org_id=$1", "DELETE FROM nodes WHERE org=$1", "DELETE FROM outbox WHERE payload->>'org'=$1"} {
			if _, err := db.pool.Exec(ctx, q, site); err != nil {
				t.Error(err)
			}
		}
	}()
	if err := db.RegisterFleet(ctx, []fleet.Device{d}); err != nil {
		t.Fatal(err)
	}
	if n, err := db.GetNetwork(ctx, site); err != nil || n.OrgID != site || n.Name != d.SiteName {
		t.Fatal(n, err)
	}
	for _, change := range []func(*fleet.Device){
		func(c *fleet.Device) { c.Org = "other" },
		func(c *fleet.Device) { c.Serial = "different" },
		func(c *fleet.Device) { c.Model = "different" },
		func(c *fleet.Device) { c.Site += "-next"; c.Serial = strings.ToUpper(c.Serial) },
	} {
		copy := d
		change(&copy)
		if err := db.RegisterFleet(ctx, []fleet.Device{copy}); err == nil {
			t.Fatal("ownership changed")
		}
	}
	if _, err := db.GetNetwork(ctx, site+"-next"); err == nil {
		t.Fatal("failed batch left a network")
	}
	v := fleet.Sample{Name: "edge", Firmware: "4.1.3.36", ObservedAt: time.Now().UTC(), Ports: []fleet.Port{{Name: "gi1", Status: "up"}}}
	digest := sha256.Sum256([]byte("first"))
	type result struct {
		fleet.Receipt
		err error
	}
	ch := make(chan result, 8)
	for range cap(ch) {
		go func() {
			receipt, err := db.Record(ctx, d, "r1", digest, v)
			ch <- result{receipt, err}
		}()
	}
	fresh := 0
	id := ""
	for range cap(ch) {
		r := <-ch
		if r.err != nil || r.EventID == "" || id != "" && r.EventID != id {
			t.Fatal(r)
		}
		id = r.EventID
		if !r.Duplicate {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatalf("got %d original receipts", fresh)
	}
	if _, err := db.Record(ctx, d, "r1", [32]byte{}, v); !errors.Is(err, fleet.ErrConflict) {
		t.Fatal("accepted altered replay", err)
	}
	if _, err := db.Record(ctx, d, "r2", digest, v); !errors.Is(err, fleet.ErrConflict) {
		t.Fatal("accepted equal timestamp", err)
	}
	older := v
	older.ObservedAt = v.ObservedAt.Add(-time.Second)
	if _, err := db.Record(ctx, d, "r2", digest, older); !errors.Is(err, fleet.ErrSuperseded) {
		t.Fatal("accepted older sample", err)
	}

	// A failure after staging the node and event must roll both back.
	broken := v
	broken.ObservedAt = v.ObservedAt.Add(time.Second)
	broken.Ports = []fleet.Port{{Name: "\x00"}}
	if _, err := db.Record(ctx, d, "r2", digest, broken); err == nil {
		t.Fatal("invalid JSONB committed")
	}
	reopened := openEnrollmentPG(t, ctx)
	if err := reopened.RegisterFleet(ctx, []fleet.Device{d}); err != nil {
		t.Fatal(err)
	}
	if r, err := reopened.Record(ctx, d, "r1", digest, v); err != nil || !r.Duplicate || r.EventID != id {
		t.Fatal(r, err)
	}
	key := v.Inventory(d).Key
	if n, err := reopened.GetNode(ctx, key); err != nil || n.Version != 1 || n.Labels["serial"] != d.Serial {
		t.Fatal(n, err)
	}
	var count int
	if err := reopened.pool.QueryRow(ctx, "SELECT count(*) FROM outbox WHERE ordering_key=$1", key.Canonical()).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	target := fleet.Key{Site: site, Target: "one"}
	if rows, err := reopened.Samples(ctx, site, fleet.Key{}); err != nil || len(rows) != 1 || !rows[target].ObservedAt.Equal(v.ObservedAt) || len(rows[target].Ports) > 0 {
		t.Fatal(rows, err)
	}
	if rows, err := reopened.Samples(ctx, site, target); err != nil || !reflect.DeepEqual(rows[target].Ports, v.Ports) {
		t.Fatal(rows, err)
	}
	if rows, err := reopened.Samples(ctx, site+"-other", target); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	next := v
	next.ObservedAt = v.ObservedAt.Add(time.Nanosecond)
	next.Ports = []fleet.Port{
		{Name: "gi1", Status: "up", Details: &portstate.Details{
			IfIndex: 1, Kind: "physical", LAG: "LAG1", AutoNegotiate: new(false),
			PVID: 1, Tagged: []uint16{2, 4094}, Untagged: []uint16{1},
			PoE:      &portstate.PoE{Class: new(uint8(0)), PowerMW: new(uint32(0))},
			Counters: &portstate.Counters{RxBytes: new(^uint64(0)), TxBytes: new(uint64(0))},
		}},
		{Name: "LAG1", Status: "unknown", Details: &portstate.Details{IfIndex: 49, Kind: "lag"}},
	}
	nextDigest := sha256.Sum256([]byte("second"))
	receipt, err := reopened.Record(ctx, d, "r2", nextDigest, next)
	if err != nil || receipt.Duplicate || receipt.EventID == id {
		t.Fatal(receipt, err)
	}
	if r, err := db.Record(ctx, d, "r2", nextDigest, next); err != nil || !r.Duplicate || r.EventID != receipt.EventID {
		t.Fatal("missing v2 receipt", r, err)
	}
	if r, err := db.Record(ctx, d, "r1", digest, v); err != nil || !r.Duplicate || r.EventID != id {
		t.Fatal("missing v1 receipt", r, err)
	}
	if _, err := db.Record(ctx, d, "r3", digest, v); !errors.Is(err, fleet.ErrSuperseded) {
		t.Fatal("accepted stale v1 poll after v2", err)
	}
	if rows, err := db.Samples(ctx, site, target); err != nil || !reflect.DeepEqual(rows[target].Ports, next.Ports) ||
		!rows[target].ObservedAt.Equal(next.ObservedAt) {
		t.Fatal("v2 evidence lost in JSONB or overwritten by replay", rows, err)
	}
	if rows, err := db.Samples(ctx, site, fleet.Key{}); err != nil || len(rows) != 1 || rows[target].Ports != nil {
		t.Fatal("summary includes port details", rows, err)
	}
	if rows, err := db.Samples(ctx, site+"-other", target); err != nil || len(rows) != 0 {
		t.Fatal("foreign port details visible", rows, err)
	}
	interfaces := next
	interfaces.ObservedAt = next.ObservedAt.Add(time.Nanosecond)
	interfaces.Ports = []fleet.Port{
		{Name: "gi1", Status: "up", Details: &portstate.Details{
			Kind: "physical", IfIndex: 1, LAG: "LAG1",
			PoE: &portstate.PoE{PowerMW: new(uint32(0)), AllocatedMW: new(uint32(15400)), NegotiationOwner: "cdp"},
		}},
		{Name: "LAG1", Status: "up", Details: &portstate.Details{Kind: "lag", IfIndex: 49, LAGID: 1}},
		{Name: "VLAN1", Status: "down", Details: &portstate.Details{Kind: "vlan", VLANID: 1, Admin: "up"}},
	}
	if r, err := db.Record(ctx, d, "interfaces", sha256.Sum256([]byte("third")), interfaces); err != nil || r.Duplicate {
		t.Fatal(r, err)
	}
	if rows, err := reopened.Samples(ctx, site, target); err != nil || !reflect.DeepEqual(rows[target].Ports, interfaces.Ports) {
		t.Fatal("v3 interface evidence lost in JSONB", rows, err)
	}
	moved := d
	moved.IP = "192.0.2.6"
	if err := reopened.RegisterFleet(ctx, []fleet.Device{moved}); err != nil {
		t.Fatal(err)
	}
	if rows, err := db.Samples(ctx, site, target); err != nil || len(rows) != 0 {
		t.Fatal("stale data carried over", rows, err)
	}
	if _, err := db.Record(ctx, d, "r3", digest, v); !errors.Is(err, fleet.ErrConflict) {
		t.Fatal("superseded assignment accepted", err)
	}
}
