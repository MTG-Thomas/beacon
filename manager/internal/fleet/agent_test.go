package fleet

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

var agentKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))

func withAgents(agents string) string {
	return strings.Replace(config, `"templates":`, `"agents":[`+agents+`],"templates":`, 1)
}

func TestAgentEnrollment(t *testing.T) {
	good := `{"id":"lab-agent","public_key":"` + agentKey + `","targets":[{"site":"lab","target_id":"one"}]}`
	s, err := Open(t.Context(), new(fake), strings.NewReader(withAgents(good)), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a := s.Agents(); len(a) != 1 || a[0].ID != "lab-agent" || len(a[0].Targets) != 1 || a[0].Targets[0] != (Key{"lab", "one"}) {
		t.Fatal(a)
	}
	if s, _ := service(t); s.Agents() != nil {
		t.Fatal("agents without enrollment")
	}
	second := strings.Replace(good, "lab-agent", "other", 1)
	cbs := strings.Replace(strings.Replace(withAgents(good), `"c1200-xml"`, `"cbs-xml"`, 1), "C1200-48P-4G", "CBS350-48P-4G", 1)
	if _, err := Open(t.Context(), new(fake), strings.NewReader(cbs), keys, nil); err == nil || !strings.Contains(err.Error(), "agent") {
		t.Error("accepted a protocol the agent cannot read", err)
	}
	for name, agents := range map[string]string{
		"duplicate agent":  good + "," + good,
		"shared key":       good + "," + strings.Replace(second, `"one"`, `"two"`, 1),
		"shared switch":    good + "," + strings.Replace(second, agentKey, base64.StdEncoding.EncodeToString([]byte(strings.Repeat("m", 32))), 1),
		"unknown switch":   strings.Replace(good, `"one"`, `"none"`, 1),
		"SNMP switch":      strings.Replace(good, `"one"`, `"two"`, 1),
		"direct claim":     strings.Replace(good, `"site":"lab"`, `"site":"other"`, 1),
		"no switches":      strings.Replace(good, `{"site":"lab","target_id":"one"}`, "", 1),
		"short key":        strings.Replace(good, agentKey, "YWJj", 1),
		"address in claim": strings.Replace(good, `"target_id":"one"`, `"target_id":"one","ip":"192.0.2.9"`, 1),
	} {
		if _, err := Open(t.Context(), new(fake), strings.NewReader(withAgents(agents)), keys, nil); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestLiveObservationMustAnswerTheRequest(t *testing.T) {
	s, f := service(t)
	at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) // when poll was observed
	key := Key{"lab", "one"}
	if err := s.AcceptLive(t.Context(), key, "live-1", at, []byte(poll)); err != nil || f.calls != 1 {
		t.Fatal(err, f.calls)
	}
	for name, tc := range map[string]struct {
		key  Key
		at   time.Time
		body string
	}{
		"older reading": {key, at.Add(31 * time.Second), poll},
		"other switch":  {Key{"lab", "two"}, at, poll},
		"other site":    {Key{"other", "one"}, at, poll},
		"wrong serial":  {key, at, strings.Replace(poll, "SN1", "SN9", 1)},
		"wrong address": {key, at, strings.Replace(poll, "192.0.2.1", "192.0.2.9", 1)},
		"empty":         {key, at, ""},
	} {
		if err := s.AcceptLive(t.Context(), tc.key, "live-2", tc.at, []byte(tc.body)); err == nil || f.calls != 1 {
			t.Errorf("accepted %s", name)
		}
	}
	// Whoever asked must learn that the page shows another reading.
	f.err = ErrSuperseded
	if err := s.AcceptLive(t.Context(), key, "live-3", at, []byte(poll)); !errors.Is(err, ErrSuperseded) {
		t.Fatal(err)
	}
}

func TestLateScheduledReadingIsAcknowledged(t *testing.T) {
	s, f := service(t)
	f.err = ErrSuperseded
	receipt, refused := s.accept(t.Context(), "lab", "round-1", []byte(poll))
	if refused != nil || receipt != (Receipt{Superseded: true}) {
		t.Fatal(receipt, refused)
	}
}

func TestOnlyASwitchWithAnAgentStaysFreshForAnHour(t *testing.T) {
	enrolled := withAgents(`{"id":"lab-agent","public_key":"` + agentKey + `","targets":[{"site":"lab","target_id":"one"}]}`)
	for name, tc := range map[string]struct {
		config string
		age    time.Duration
		status string
	}{
		"no agent, recent":  {config, 15 * time.Minute, "fresh"},
		"no agent, overdue": {config, 16 * time.Minute, "stale"},
		"agent, hourly":     {enrolled, 75 * time.Minute, "fresh"},
		"agent, overdue":    {enrolled, 76 * time.Minute, "stale"},
	} {
		f := new(fake)
		s, err := Open(t.Context(), f, strings.NewReader(tc.config), keys, nil)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) // when poll was observed
		s.now = func() time.Time { return at }
		if err := s.AcceptLive(t.Context(), Key{"lab", "one"}, "live-1", at, []byte(poll)); err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return at.Add(tc.age) }
		rows, err := s.Fleet(t.Context(), "demo", Key{"lab", "one"})
		if err != nil || len(rows) != 1 || rows[0].Status != tc.status {
			t.Errorf("%s: %v %v", name, rows, err)
		}
	}
}

func TestOverdueNamesOnlyLateSwitchesWithAnAgent(t *testing.T) {
	f := new(fake)
	s, err := Open(t.Context(), f, strings.NewReader(withAgents(`{"id":"lab-agent","public_key":"`+agentKey+`","targets":[{"site":"lab","target_id":"one"}]}`)), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	one, two := Key{"lab", "one"}, Key{"lab", "two"} // two has no agent
	for age, want := range map[time.Duration]int{66 * time.Minute: 0, 68 * time.Minute: 1} {
		f.data = map[Key]Sample{one: {ObservedAt: now.Add(-age)}, two: {ObservedAt: now.Add(-age)}}
		if late, err := s.Overdue(t.Context()); err != nil || len(late) != want || want == 1 && late[0] != one {
			t.Errorf("%v: %v %v", age, late, err)
		}
	}
	// A switch that was never read is late too.
	f.data = nil
	if late, err := s.Overdue(t.Context()); err != nil || len(late) != 1 || late[0] != one {
		t.Error(late, err)
	}
	f.err = errors.New("database away")
	if late, err := s.Overdue(t.Context()); err == nil || late != nil {
		t.Error(late, err)
	}
}
