package relay_test

import (
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/relay"
)

// TestBinderActiveSessions proves the cheap metrics count tracks
// Bind/Unbind/CloseAll exactly: bound channels count, released and
// closed binders do not.
func TestBinderActiveSessions(t *testing.T) {
	b := relay.NewBinder()
	if got := b.ActiveSessions(); got != 0 {
		t.Fatalf("empty ActiveSessions = %d, want 0", got)
	}
	if _, err := b.Bind(1); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Bind(2); err != nil {
		t.Fatal(err)
	}
	if got := b.ActiveSessions(); got != 2 {
		t.Fatalf("ActiveSessions after 2 binds = %d, want 2", got)
	}
	b.Unbind(1)
	if got := b.ActiveSessions(); got != 1 {
		t.Fatalf("ActiveSessions after Unbind = %d, want 1", got)
	}
	// Unbinding an unknown channel is a no-op, not a negative count.
	b.Unbind(99)
	if got := b.ActiveSessions(); got != 1 {
		t.Fatalf("ActiveSessions after unknown Unbind = %d, want 1", got)
	}
	b.CloseAll()
	if got := b.ActiveSessions(); got != 0 {
		t.Fatalf("ActiveSessions after CloseAll = %d, want 0", got)
	}
	// A closed binder binds nothing new.
	if _, err := b.Bind(3); err == nil {
		t.Fatal("Bind after CloseAll succeeded, want error")
	}
	if got := b.ActiveSessions(); got != 0 {
		t.Fatalf("ActiveSessions after rejected Bind = %d, want 0", got)
	}
}
