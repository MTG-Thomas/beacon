package netconfrpc

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDirectState is the scripted device behind the pipe fakes below: one
// interface description leaf plus behavior switches for failure paths.
type fakeDirectState struct {
	mu        sync.Mutex
	desc      string
	hasDesc   bool
	behavior  string // "", "edit-rpc-error", "get-rpc-error", "ignore-first-edit", "ignore-all-edits", "hello-11-only"
	edits     []fakeEdit
	editCount int
}

type fakeEdit struct {
	operation string
	value     string // description text; "" for delete/empty
}

func (s *fakeDirectState) snapshot() (string, bool, []fakeEdit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	edits := append([]fakeEdit(nil), s.edits...)
	return s.desc, s.hasDesc, edits
}

const fakeServerHello = `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>` +
	`<capability>urn:ietf:params:netconf:base:1.0</capability>` +
	`<capability>urn:ietf:params:netconf:capability:writable-running:1.0</capability>` +
	`</capabilities><session-id>42</session-id></hello>`

const fakeServerHello11Only = `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>` +
	`<capability>urn:ietf:params:netconf:base:1.1</capability>` +
	`</capabilities><session-id>42</session-id></hello>`

func fakeMsgID(doc string) string {
	i := strings.Index(doc, `message-id="`)
	if i < 0 {
		return ""
	}
	rest := doc[i+len(`message-id="`):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func fakeEditOf(doc string) fakeEdit {
	e := fakeEdit{operation: EditMerge}
	if i := strings.Index(doc, `nc:operation="`); i >= 0 {
		rest := doc[i+len(`nc:operation="`):]
		e.operation = rest[:strings.IndexByte(rest, '"')]
	}
	if strings.Contains(doc, "<description/>") || strings.Contains(doc, "<description></description>") {
		return e
	}
	if i := strings.Index(doc, "<description>"); i >= 0 {
		rest := doc[i+len("<description>"):]
		e.value = rest[:strings.Index(rest, "</description>")]
	}
	return e
}

// serveFakeDirectDevice speaks just enough NETCONF over the pipe end:
// hello, target gets (eth0 description), edit-config with the state's
// current description, close-session. Behaviors select failure paths.
func serveFakeDirectDevice(conn net.Conn, st *fakeDirectState) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	fr := NewFramer10(0)
	var pending [][]byte
	readDoc := func() string {
		if len(pending) > 0 {
			m := pending[0]
			pending = pending[1:]
			return string(m)
		}
		for {
			buf := make([]byte, 8192)
			_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				return ""
			}
			msgs, err := fr.Push(buf[:n])
			if err != nil {
				return ""
			}
			if len(msgs) > 0 {
				if len(msgs) > 1 {
					pending = append(pending, msgs[1:]...)
				}
				return string(msgs[0])
			}
		}
	}
	write := func(doc string) {
		wire, err := EncodeNETCONF10([]byte(doc), 0)
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, _ = conn.Write(wire)
	}
	if readDoc() == "" { // client hello
		return
	}
	if st.behavior == "hello-11-only" {
		write(fakeServerHello11Only)
		return
	}
	write(fakeServerHello)
	for {
		doc := readDoc()
		if doc == "" {
			return
		}
		id := fakeMsgID(doc)
		reply := func(inner string) string {
			return `<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` + inner + `</rpc-reply>`
		}
		switch {
		case strings.Contains(doc, "<close-session"):
			write(reply("<ok/>"))
			return
		case strings.Contains(doc, "<edit-config"):
			st.mu.Lock()
			e := fakeEditOf(doc)
			st.edits = append(st.edits, e)
			st.editCount++
			count := st.editCount
			behavior := st.behavior
			st.mu.Unlock()
			if behavior == "edit-rpc-error" {
				write(reply(`<rpc-error><error-type>application</error-type><error-tag>access-denied</error-tag><error-severity>error</error-severity><error-message>fake deny</error-message></rpc-error>`))
				continue
			}
			apply := behavior != "ignore-all-edits" && !(behavior == "ignore-first-edit" && count == 1)
			if apply {
				st.mu.Lock()
				if e.operation == EditDelete || e.operation == EditRemove {
					st.hasDesc = false
					st.desc = ""
				} else {
					st.desc = e.value
					st.hasDesc = true
				}
				st.mu.Unlock()
			}
			write(reply("<ok/>"))
		case strings.Contains(doc, "<get>"):
			if st.behavior == "get-rpc-error" {
				write(reply(`<rpc-error><error-type>application</error-type><error-tag>operation-failed</error-tag><error-severity>error</error-severity><error-message>fake get failure</error-message></rpc-error>`))
				continue
			}
			st.mu.Lock()
			desc, has := st.desc, st.hasDesc
			st.mu.Unlock()
			inner := ""
			if has {
				inner = `<description>` + desc + `</description>`
			}
			write(reply(`<data><interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>eth0</name>` + inner + `</interface></interfaces></data>`))
		}
	}
}

func directSessionOverPipe(t *testing.T, st *fakeDirectState) *DirectSession {
	t.Helper()
	client, server := net.Pipe()
	go serveFakeDirectDevice(server, st)
	s := NewDirectSession(client, 5*time.Second)
	t.Cleanup(func() { _ = client.Close() })
	return s
}

func TestDirectSetLeafHappy(t *testing.T) {
	st := &fakeDirectState{desc: "lab-initial", hasDesc: true}
	s := directSessionOverPipe(t, st)
	ctx := context.Background()
	res, err := s.SetLeaf(ctx, SetRequest{Target: testDescTarget, Value: "beacon-p4-proof-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Old != "lab-initial" || !res.OldPresent || res.New != "beacon-p4-proof-1" || res.Readback != "beacon-p4-proof-1" || res.Module != "ietf-interfaces" {
		t.Fatalf("result = %+v", res)
	}
	if res.RolledBack {
		t.Fatalf("unexpected rollback: %+v", res)
	}
	desc, has, edits := st.snapshot()
	if !has || desc != "beacon-p4-proof-1" || len(edits) != 1 || edits[0].operation != EditMerge || edits[0].value != "beacon-p4-proof-1" {
		t.Fatalf("state desc=%q has=%v edits=%+v", desc, has, edits)
	}
	// Hello was consumed by SetLeaf's implicit handshake; GetTarget now
	// reads the new value back through the same session.
	v, present, err := s.GetTarget(ctx, testDescTarget)
	if err != nil || !present || v != "beacon-p4-proof-1" {
		t.Fatalf("get after set = %q %v %v", v, present, err)
	}
}

func TestDirectSetLeafOldAbsent(t *testing.T) {
	st := &fakeDirectState{hasDesc: false}
	s := directSessionOverPipe(t, st)
	res, err := s.SetLeaf(context.Background(), SetRequest{Target: testDescTarget, Value: "first-description"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("result = %+v", res)
	}
	if res.OldPresent || res.Old != "" {
		t.Fatalf("old = %q present=%v, want absent", res.Old, res.OldPresent)
	}
	desc, has, _ := st.snapshot()
	if !has || desc != "first-description" {
		t.Fatalf("state = %q %v", desc, has)
	}
}

func TestDirectEditRPCErrorNoRollback(t *testing.T) {
	st := &fakeDirectState{desc: "lab-initial", hasDesc: true, behavior: "edit-rpc-error"}
	s := directSessionOverPipe(t, st)
	res, err := s.SetLeaf(context.Background(), SetRequest{Target: testDescTarget, Value: "beacon-p4-proof-1"})
	if err == nil {
		t.Fatal("rpc-error edit succeeded")
	}
	var rpcErr RpcError
	if !errors.As(err, &rpcErr) || rpcErr.Tag != "access-denied" {
		t.Fatalf("err = %v (%T), want RpcError access-denied", err, err)
	}
	if res.OK || res.RolledBack || res.Old != "lab-initial" {
		t.Fatalf("result = %+v", res)
	}
	desc, has, edits := st.snapshot()
	if !has || desc != "lab-initial" || len(edits) != 1 {
		t.Fatalf("state=%q edits=%+v (atomic failure must not roll back)", desc, edits)
	}
}

func TestDirectRollbackOnReadbackMismatch(t *testing.T) {
	st := &fakeDirectState{desc: "lab-initial", hasDesc: true, behavior: "ignore-first-edit"}
	s := directSessionOverPipe(t, st)
	res, err := s.SetLeaf(context.Background(), SetRequest{Target: testDescTarget, Value: "beacon-p4-proof-1"})
	if err == nil {
		t.Fatal("mismatch succeeded")
	}
	if !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	if res.OK || !res.RolledBack || res.Rollback != "lab-initial" || res.Readback != "lab-initial" {
		t.Fatalf("result = %+v", res)
	}
	desc, has, edits := st.snapshot()
	if len(edits) != 2 || edits[1].operation != EditMerge || edits[1].value != "lab-initial" {
		t.Fatalf("edits = %+v, want rollback merge to lab-initial", edits)
	}
	if !has || desc != "lab-initial" {
		t.Fatalf("final state = %q %v", desc, has)
	}
}

func TestDirectRollbackExplicitValue(t *testing.T) {
	st := &fakeDirectState{desc: "lab-initial", hasDesc: true, behavior: "ignore-first-edit"}
	s := directSessionOverPipe(t, st)
	explicit := "explicit-rollback"
	res, err := s.SetLeaf(context.Background(), SetRequest{Target: testDescTarget, Value: "beacon-p4-proof-1", RollbackValue: &explicit})
	if err == nil {
		t.Fatal("mismatch succeeded")
	}
	if !res.RolledBack || res.Rollback != "explicit-rollback" {
		t.Fatalf("result = %+v", res)
	}
	desc, _, edits := st.snapshot()
	if len(edits) != 2 || edits[1].value != "explicit-rollback" || desc != "explicit-rollback" {
		t.Fatalf("edits=%+v desc=%q", edits, desc)
	}
}

func TestDirectRollbackDeleteWhenOldAbsent(t *testing.T) {
	st := &fakeDirectState{hasDesc: false, behavior: "ignore-first-edit"}
	s := directSessionOverPipe(t, st)
	res, err := s.SetLeaf(context.Background(), SetRequest{Target: testDescTarget, Value: "beacon-p4-proof-1"})
	if err == nil {
		t.Fatal("mismatch succeeded")
	}
	if !res.RolledBack || res.OldPresent {
		t.Fatalf("result = %+v err=%v", res, err)
	}
	_, has, edits := st.snapshot()
	if len(edits) != 2 || edits[1].operation != EditDelete {
		t.Fatalf("edits = %+v, want rollback delete", edits)
	}
	if has {
		t.Fatal("description present after delete rollback")
	}
}

func TestDirectHandshakeRejectsBase11Only(t *testing.T) {
	st := &fakeDirectState{behavior: "hello-11-only"}
	s := directSessionOverPipe(t, st)
	if _, err := s.Handshake(context.Background()); !errors.Is(err, ErrNoBase10) {
		t.Fatalf("handshake err = %v, want ErrNoBase10", err)
	}
}

func TestDirectGetRPCErrorSurfaced(t *testing.T) {
	st := &fakeDirectState{behavior: "get-rpc-error"}
	s := directSessionOverPipe(t, st)
	_, err := s.SetLeaf(context.Background(), SetRequest{Target: testDescTarget, Value: "x"})
	if err == nil {
		t.Fatal("get rpc-error accepted")
	}
	var rpcErr RpcError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("err = %v (%T), want wrapped RpcError", err, err)
	}
}
