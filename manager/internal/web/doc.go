// Package web is the Swarm Slice 5 fresh UI shell: a self-contained,
// server-rendered inventory UI with zero Cisco assets and zero brand
// overlays.
//
// Only the standard library plus html/template and embed are used: no npm,
// no JavaScript build, no Cisco JS/CSS/images, no network fetch of any
// kind (in particular, never cisco.com). HTMX appears only as hx-*
// attributes that degrade to plain links when no HTMX runtime is present;
// the runtime itself is never bundled or fetched by this package.
//
// Wiring into the manager binary (manager/cmd/beacon/main.go) mounts
// HandlerWithAdmin/MountWithAdmin so the read-only admin pages
// (/networks, /probes) list Beacon Network key metadata and active
// Probes through the same northbound read types — never secrets.
//
// Auth model: the UI reads through the narrow store.Lister port with a
// per-request timeout, exactly like the read-only northbound. Org scoping
// resolves X-Ctx-Org-Id first (header wins, matching the northbound) and
// falls back to the ?org= query parameter. Bearer tokens are never
// accepted in query strings, mirroring the northbound fail-closed rule.
package web
