// Package discovery implements a read-only, allowlist-only discovery poller
// loop.
//
// Explicit targets only: each target carries a kind (c1200 | snmp), an
// address, a stable target-id, and org/instance scopes. There are no sweeps,
// no ranges, no CIDR expansion, and no default targets: a target that is not
// listed is never contacted.
//
// Scheduler: per-target intervals, bounded worker concurrency, and
// jitter-free deterministic dispatch (targets always dispatch in sorted
// target-id order; no random jitter is ever added). Time is injected through
// the Clock interface so tests drive a virtual clock without sleeps, while
// production uses SystemClock.
//
// Sources are narrow interfaces so tests need no hardware: the C1200 source
// wraps internal/c1200 (Client.ReadAll: one login session merging system,
// full-interface, IPv4, and neighbor views; the same session's neighbor
// evidence is cached — bounded by C1200Source.NeighborTTL, so direct
// Neighbors calls after expiry re-read instead of serving stale evidence —
// for the poller's post-completion ingestion) and the SNMP source wraps
// a small observation fetcher interface. The manager must only ever call an
// SNMP implementation through that interface; this package adds no SNMP
// dependency (go-probe owns the SNMP implementation).
//
// Inventory rule (already enforced by internal/inventory): a partial or
// failed poll must never delete or mark nodes offline. Discovery only ever
// calls Applier.ApplyObservation (upserts). It has no delete path, no
// mark-offline path, and no full-reconciliation path. A completed poll
// advances the target checkpoint; an incomplete/partial/failed poll leaves
// the checkpoint untouched while still advancing the next-due schedule so a
// sick target cannot hot-loop.
//
// Status is exposed through Snapshot only. No HTTP contract is added here.
package discovery
