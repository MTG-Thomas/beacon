package fleet

import (
	"strings"
	"testing"
	"time"
)

const sgConfig = `{"sites":[{"id":"lab","name":"Office","org":"demo","devices":[
{"target_id":"sg1","serial":"SN-SG1","model":"SG300-28PP","ip":"192.0.2.18","protocol":"sg-xml","expected_name":"sg-office"}
]}]}`

const sgPoll = `{"schema_version":1,"target_id":"sg1","target":"192.0.2.18","protocol":"sg-xml","observed_at":"2026-12-22T12:00:00Z","fields":{"name":"sg-office","serial":"SN-SG1","model":"SG300-28PP","firmware":"1.4.2.4","ports":[{"name":"gi1","status":"up"},{"name":"Po1","status":"unknown"}]}}`

func TestSGPollAndInventory(t *testing.T) {
	f := new(fake)
	s, err := Open(t.Context(), f, strings.NewReader(sgConfig), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 22, 12, 0, 1, 0, time.UTC) }
	check(t, s, request(sgPoll), 200)
	rows, err := s.Fleet(t.Context(), "demo", Key{"lab", "sg1"})
	if err != nil || len(rows) != 1 || !rows[0].Verified || rows[0].Status != "fresh" || rows[0].Model != "SG300-28PP" {
		t.Fatalf("fleet rows = %+v err=%v", rows, err)
	}
	sample := f.data[Key{"lab", "sg1"}]
	inv := sample.Inventory(rows[0])
	if inv.Model != "SG300-28PP" || inv.Labels["identity"] != "matched" || inv.Labels["serial"] != "SN-SG1" {
		t.Fatalf("inventory = %+v", inv)
	}
}

func TestSGModelAndSchemaAreStrict(t *testing.T) {
	for _, change := range []struct{ old, new string }{
		{`"model":"SG300-28PP"`, `"model":"SG300-52"`},
		{`"protocol":"sg-xml"`, `"protocol":"c1200-xml"`},
	} {
		f := new(fake)
		bad := strings.Replace(sgConfig, change.old, change.new, 1)
		if _, err := Open(t.Context(), f, strings.NewReader(bad), keys, nil); err == nil {
			t.Fatalf("manifest accepted %q -> %q", change.old, change.new)
		}
	}

	f := new(fake)
	s, err := Open(t.Context(), f, strings.NewReader(sgConfig), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 22, 12, 0, 1, 0, time.UTC) }
	poll := strings.Replace(sgPoll, `"schema_version":1`, `"schema_version":2`, 1)
	check(t, s, request(poll), 400)

	f = new(fake)
	s, err = Open(t.Context(), f, strings.NewReader(sgConfig), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 22, 12, 0, 1, 0, time.UTC) }
	poll = strings.Replace(sgPoll, `"model":"SG300-28PP"`, `"model":"SG300-28"`, 1)
	check(t, s, request(poll), 422)
}
