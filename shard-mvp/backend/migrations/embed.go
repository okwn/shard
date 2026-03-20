package migrations

import "embed"

// FS contains SQL schema migrations for the backend.
//
//go:embed *.sql
var FS embed.FS
