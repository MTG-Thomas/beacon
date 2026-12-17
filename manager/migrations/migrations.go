// Package migrations embeds the Slice 4 schema so the pgstore binary and
// the DDL can never drift. Deployments apply the files in lexical order;
// pgstore.Open applies them idempotently at startup (IF NOT EXISTS).
package migrations

import "embed"

// FS holds *.sql in lexical order (001, 002, ...).
//
//go:embed *.sql
var FS embed.FS
