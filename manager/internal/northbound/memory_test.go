package northbound

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Records the controller-side footprint at the 25-device stretch workload.
// Stretch budget for a small deployment: <300 MiB RSS at idle
// with 25 simulated devices (hard ceiling 1 GiB). The test asserts the hard
// ceiling and logs Alloc/Sys so the PR can record the measured RSS.
func TestMemory25Devices(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	reg := session.New(func() time.Time { return fixtures.FixedTime() })
	nodes := fixtures.Nodes25()
	for _, n := range nodes {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := fixtures.ReplaySequence(reg, "02:00:5e:10:00:01", 3); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	t.Logf("25 devices: inventory=%d sessions=%d events=%d heapAlloc=%d heapSys=%d totalAlloc=%d",
		len(st.Snapshot()), len(reg.ListSessions()), len(reg.Events()),
		m.HeapAlloc, m.HeapSys, m.TotalAlloc)
	const hardCeiling = 1 << 30 // 1 GiB
	if m.HeapAlloc >= hardCeiling {
		t.Fatalf("HeapAlloc %d exceeds 1 GiB ceiling", m.HeapAlloc)
	}
}
