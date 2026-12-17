package session

import (
	"testing"
)

// TestListProbesSortedCopies: known probes come back sorted by MAC with
// services copied (mutating the result must not corrupt the registry).
func TestListProbesSortedCopies(t *testing.T) {
	r := New(fixedClock())
	if _, err := r.Hello("bb:02", UDI{SN: "net-1"}, "v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Hello("aa:01", UDI{SN: "net-2"}, "v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.NotifyServices("aa:01", []Service{{Type: "netconf"}}); err != nil {
		t.Fatal(err)
	}
	got := r.ListProbes()
	if len(got) != 2 || got[0].MAC != "aa:01" || got[1].MAC != "bb:02" {
		t.Fatalf("ListProbes = %+v, want sorted [aa:01 bb:02]", got)
	}
	got[0].Services[0].Type = "mutated"
	again, ok := r.GetProbe("aa:01")
	if !ok || len(again.Services) != 1 || again.Services[0].Type != "netconf" {
		t.Fatalf("registry corrupted via copy: %+v", again)
	}
	if empty := New(fixedClock()).ListProbes(); len(empty) != 0 {
		t.Fatalf("empty registry ListProbes = %+v", empty)
	}
}
