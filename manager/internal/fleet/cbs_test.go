package fleet

import (
	"strings"
	"testing"
	"time"
)

const cbsConfig = `{"sites":[{"id":"lab","name":"Lab","org":"demo","devices":[
{"target_id":"cbs1","serial":"SN-CBS1","model":"CBS250-24PP-4G","ip":"192.0.2.3","protocol":"cbs-xml","expected_name":"cbs-east"}
]}]}`

const cbsPoll = `{"schema_version":1,"target_id":"cbs1","target":"192.0.2.3","protocol":"cbs-xml","observed_at":"2026-12-14T12:00:00Z","fields":{"name":"cbs-east","serial":"SN-CBS1","model":"CBS250-24PP-4G","firmware":"3.5.0.24","ports":[{"name":"gi1","status":"unknown"}]}}`

func TestCBSPollAndInventory(t *testing.T) {
	f := new(fake)
	s, err := Open(t.Context(), f, strings.NewReader(cbsConfig), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 14, 12, 0, 1, 0, time.UTC) }
	check(t, s, request(cbsPoll), 200)
	rows, err := s.Fleet(t.Context(), "demo", Key{"lab", "cbs1"})
	if err != nil || len(rows) != 1 || !rows[0].Verified || rows[0].Status != "fresh" || rows[0].Model != "CBS250-24PP-4G" {
		t.Fatalf("fleet rows = %+v err=%v", rows, err)
	}
	sample := f.data[Key{"lab", "cbs1"}]
	inv := sample.Inventory(rows[0])
	if inv.Model != "CBS250-24PP-4G" || inv.Labels["identity"] != "matched" || inv.Labels["serial"] != "SN-CBS1" {
		t.Fatalf("inventory = %+v", inv)
	}
}

func TestCBSModelMustMatchDialect(t *testing.T) {
	f := new(fake)
	bad := strings.Replace(cbsConfig, `"protocol":"cbs-xml"`, `"protocol":"c1200-xml"`, 1)
	if _, err := Open(t.Context(), f, strings.NewReader(bad), keys, nil); err == nil {
		t.Fatal("CBS model accepted for c1200-xml claim")
	}
}
