package live

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

type late struct {
	keys []fleet.Key
	err  error
}

func (l late) Overdue(context.Context) ([]fleet.Key, error) {
	return append([]fleet.Key(nil), l.keys...), l.err
}

func TestOnlyAnOverdueSwitchIsReadUnasked(t *testing.T) {
	s := start(t, nil)
	s.answer(observed)
	s.online()
	var out strings.Builder
	last := map[fleet.Key]attempt{}
	s.hub.readOverdue(t.Context(), late{}, last, &out)
	s.hub.readOverdue(t.Context(), late{[]fleet.Key{edge}, errors.New("database away")}, last, &out)
	if len(s.store.runs) != 0 || out.Len() != 0 {
		t.Fatal(s.store.runs, out.String())
	}
	s.hub.readOverdue(t.Context(), late{keys: []fleet.Key{edge}}, last, &out)
	if len(s.store.runs) != 1 || s.store.keys[0] != edge || !strings.Contains(out.String(), "target=edge-1 result=stored") {
		t.Fatal(s.store.runs, s.store.keys, out.String())
	}
}

func TestAFailingSwitchIsNotAskedEveryRound(t *testing.T) {
	s := start(t, nil)
	asked := 0
	refuse := func(j agentwire.Job) agentwire.Request {
		asked++
		return agentwire.Request{Op: agentwire.OpResult, Job: j.ID, Refused: agentwire.RefusedRead}
	}
	status := s.answer(refuse)
	s.online()
	var out strings.Builder
	last, overdue := map[fleet.Key]attempt{}, late{keys: []fleet.Key{edge}}
	s.hub.readOverdue(t.Context(), overdue, last, &out)
	<-status
	s.hub.readOverdue(t.Context(), overdue, last, &out) // too soon
	if asked != 1 {
		t.Fatal(asked)
	}
	// After the gap it is asked again. The same failure is reported once.
	last[edge] = attempt{last[edge].at.Add(-keepGap), last[edge].err}
	status = s.answer(refuse)
	s.hub.readOverdue(t.Context(), overdue, last, &out)
	<-status
	if asked != 2 || strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), ErrFailed.Error()) {
		t.Fatal(asked, out.String())
	}
}

type lines chan string

func (l lines) Write(p []byte) (int, error) {
	l <- string(p)
	return len(p), nil
}

func TestKeepLooksEveryMinuteUntilItsContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		hub := New(new(intake), []fleet.Agent{{ID: "lab-agent", Targets: []fleet.Key{edge}}})
		out, done, began := make(lines, 1), make(chan struct{}), time.Now()
		go func() {
			hub.Keep(ctx, late{keys: []fleet.Key{edge}}, out)
			close(done)
		}()
		if line := <-out; !strings.Contains(line, ErrOffline.Error()) || time.Since(began) != keepEvery {
			t.Error(line, time.Since(began))
		}
		cancel()
		<-done
	})
}
