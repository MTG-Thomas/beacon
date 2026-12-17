package callhome

import (
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/relay"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
)

// TestActiveRelaySessions proves the metrics relay gauge sums the
// bound sessions of the live hand-out Connections only: sessions on a
// Connection that is not (or no longer) the registered one for its
// Probe do not count, and unbinding drops the count immediately.
func TestActiveRelaySessions(t *testing.T) {
	s, err := New(Config{Registry: session.New(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ActiveRelaySessions(); got != 0 {
		t.Fatalf("empty ActiveRelaySessions = %d, want 0", got)
	}

	bindN := func(b *relay.Binder, n uint32) {
		t.Helper()
		for ch := uint32(1); ch <= n; ch++ {
			if _, err := b.Bind(ch); err != nil {
				t.Fatal(err)
			}
		}
	}

	bAA := relay.NewBinder()
	bindN(bAA, 2)
	bBB := relay.NewBinder()
	bindN(bBB, 1)
	// A binder never registered as a live hand-out Connection.
	bOrphan := relay.NewBinder()
	bindN(bOrphan, 3)

	s.mu.Lock()
	s.liveByMAC["aa"] = &Connection{server: s, binder: bAA}
	s.liveByMAC["bb"] = &Connection{server: s, binder: bBB}
	s.mu.Unlock()

	if got := s.ActiveRelaySessions(); got != 3 {
		t.Fatalf("ActiveRelaySessions = %d, want 3 (2 on aa + 1 on bb, orphan excluded)", got)
	}
	bAA.Unbind(1)
	if got := s.ActiveRelaySessions(); got != 2 {
		t.Fatalf("ActiveRelaySessions after Unbind = %d, want 2", got)
	}
	// Once bb's Connection is gone from the hand-out registry its
	// sessions stop counting even though the binder is untouched.
	s.mu.Lock()
	delete(s.liveByMAC, "bb")
	s.mu.Unlock()
	if got := s.ActiveRelaySessions(); got != 1 {
		t.Fatalf("ActiveRelaySessions after bb removed = %d, want 1", got)
	}
}
