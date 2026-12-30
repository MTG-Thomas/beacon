package live

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

const (
	// Keep looks for late readings this often, and leaves a switch alone for
	// keepGap after each attempt.
	keepEvery  = time.Minute
	keepGap    = 3 * time.Minute
	listWithin = 5 * time.Second
)

// Readings names the switches whose scheduled reading is late.
type Readings interface {
	Overdue(context.Context) ([]fleet.Key, error)
}

type attempt struct {
	at  time.Time
	err error
}

// Keep reads a switch through its agent when the scheduled reading is late, for
// example because other work occupies the site's runner. It ends with ctx.
func (h *Hub) Keep(ctx context.Context, readings Readings, out io.Writer) {
	last := map[fleet.Key]attempt{}
	tick := time.NewTicker(keepEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			h.readOverdue(ctx, readings, last, out)
		}
	}
}

func (h *Hub) readOverdue(ctx context.Context, readings Readings, last map[fleet.Key]attempt, out io.Writer) {
	listing, cancel := context.WithTimeout(ctx, listWithin)
	defer cancel()
	keys, err := readings.Overdue(listing)
	if err != nil {
		return // the next round asks again
	}
	now := h.now()
	keys = slices.DeleteFunc(keys, func(k fleet.Key) bool { return now.Sub(last[k].at) < keepGap })
	errs := make([]error, len(keys))
	var wg sync.WaitGroup
	for i, k := range keys {
		wg.Go(func() { errs[i] = h.Refresh(ctx, k) })
	}
	wg.Wait()
	for i, k := range keys {
		switch before, tried := last[k]; {
		case errs[i] == nil:
			fmt.Fprintf(out, "beacon-manager overdue reading site=%s target=%s result=stored\n", k.Site, k.Target)
		case !tried || before.err != errs[i]: // report a lasting failure once
			fmt.Fprintf(out, "beacon-manager overdue reading site=%s target=%s result=%q\n", k.Site, k.Target, errs[i])
		}
		last[k] = attempt{now, errs[i]}
	}
}
