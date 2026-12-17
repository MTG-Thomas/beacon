package c1200

import (
	"os"
	"testing"
)

// TestLiveShapeLogout pins the logout root shape: C1200 firmware returns a
// bare <ActionStatus> document for logout (observed 2026-12-10), not the
// <ResponseData> wrapper used by data reads. The decoder must accept it.
func TestLiveShapeLogout(t *testing.T) {
	body, err := os.ReadFile("testdata/live-logout-shape.xml")
	if err != nil {
		t.Fatal(err)
	}
	env, present, err := parseDocument(body)
	if err != nil {
		t.Fatalf("parseDocument(live logout) = %v, want success", err)
	}
	if present {
		t.Fatal("logout must not report DeviceConfiguration")
	}
	if env.Status.Code != "0" {
		t.Fatalf("statusCode = %q, want 0", env.Status.Code)
	}
}

// TestLiveShapeWCD pins the parser to the REAL C1200 response structure
// observed on a test switch (values sanitized to TEST-NET;
// element names, nesting and the EMPTY success statusCode are verbatim).
// This guards the three incompatibilities the live read exposed:
// ifEntry element name, interfaceName/IPAddr/operStatus fields, and an
// empty statusCode on success.
func TestLiveShapeWCD(t *testing.T) {
	body, err := os.ReadFile("testdata/live-wcd-shape.xml")
	if err != nil {
		t.Fatal(err)
	}
	env, present, err := parseDocument(body)
	if err != nil {
		t.Fatalf("parseDocument(live shape) = %v, want success with empty statusCode", err)
	}
	if !present {
		t.Fatal("DeviceConfiguration not detected in live shape")
	}
	ifaces := interfacesFromEnvelope(env)
	if len(ifaces) != 2 {
		t.Fatalf("interfaces = %d, want 2 (ifEntry entries)", len(ifaces))
	}
	if ifaces[0].Name != "MTPLAP point to point Port 1" || ifaces[0].Address != "169.254.0.1" ||
		ifaces[0].Mask != "255.255.255.0" || ifaces[0].Status != "1" {
		t.Fatalf("iface[0] = %+v", ifaces[0])
	}
	if ifaces[1].Name != "VLAN1" || ifaces[1].Address != "192.0.2.79" {
		t.Fatalf("iface[1] = %+v", ifaces[1])
	}
}
