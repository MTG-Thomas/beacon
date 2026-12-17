package session

import (
	"encoding/json"
	"testing"
	"time"
)

func fixedClock() func() time.Time {
	t := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	return func() time.Time { return t }
}

func TestHelloOpenCloseTokenSequence(t *testing.T) {
	r := New(fixedClock())
	if _, err := r.Hello("aa:bb:cc:dd:ee:01", UDI{PID: "L-CBD-PRB=", SN: "net-1"}, "2.12.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.NotifyServices("aa:bb:cc:dd:ee:01", []Service{{Type: "netconf"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open("aa:bb:cc:dd:ee:01", "1", "TCP", "198.51.100.7", 830); err != nil {
		t.Fatal(err)
	}
	if _, err := r.TokenRefresh("aa:bb:cc:dd:ee:01"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Close("1"); err != nil {
		t.Fatal(err)
	}
	evs := r.Events()
	want := []EventType{EventHello, EventServices, EventOpen, EventToken, EventClose}
	if len(evs) != len(want) {
		t.Fatalf("events = %d, want %d", len(evs), len(want))
	}
	for i, w := range want {
		if evs[i].Type != w || evs[i].Seq != uint64(i+1) {
			t.Fatalf("event %d = %+v, want type %s seq %d", i, evs[i], w, i+1)
		}
	}
	s, ok := r.GetSession("1")
	if !ok || s.Open {
		t.Fatalf("session = %+v, %v; want closed", s, ok)
	}
}

func TestReplayDeterministic(t *testing.T) {
	replay := func() []Event {
		r := New(fixedClock())
		_, _ = r.Hello("mac-1", UDI{SN: "net-1"}, "v1")
		_, _ = r.Open("mac-1", "7", "TCP", "198.51.100.7", 830)
		_, _ = r.Close("7")
		_, _ = r.Open("mac-1", "7", "TCP", "198.51.100.7", 830)
		return r.Events()
	}
	a, b := replay(), replay()
	if len(a) != len(b) {
		t.Fatalf("lengths %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("event %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestOpenIsIdempotentAndScoped(t *testing.T) {
	r := New(fixedClock())
	if _, err := r.Open("mac-a", "s-1", "TCP", "198.51.100.7", 830); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open("mac-a", "s-1", "TCP", "198.51.100.7", 830); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open("mac-b", "s-1", "TCP", "198.51.100.8", 830); err == nil {
		t.Fatal("expected ownership error")
	}
	// Unknown close still appends so traces stay complete.
	before := len(r.Events())
	if _, err := r.Close("unknown"); err != nil {
		t.Fatal(err)
	}
	if len(r.Events()) != before+1 {
		t.Fatal("unknown close must append")
	}
}

func TestNormalizeSessionID(t *testing.T) {
	for raw, want := range map[string]string{
		`"abc"`: `abc`,
		`1`:     `1`,
		`42`:    `42`,
	} {
		got, err := NormalizeSessionID(json.RawMessage(raw))
		if err != nil || got != want {
			t.Errorf("NormalizeSessionID(%s) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := NormalizeSessionID(json.RawMessage(`""`)); err == nil {
		t.Error("expected error for empty string id")
	}
	if _, err := NormalizeSessionID(json.RawMessage(`{}`)); err == nil {
		t.Error("expected error for object id")
	}
}
