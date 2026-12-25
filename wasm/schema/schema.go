// Package schema is the tables of this app's sandbox, as one SQL script.
//
// A script and not `Schema.Create`, which is ent's migration engine: it links
// Atlas, with its diff planner, all three of its SQL dialects and the HCL
// parser those import. In the app `pd new` writes that is 9 MB of a 41 MB
// module a browser downloads, spent deciding what to do to a database that is
// always empty here.
//
// `schema.sql` is written from this app's schema, and again after every change
// to it:
//
//	PDTEST_UPDATE=1 go test ./wasm/schema
//
// Without the variable the same test compares, so `go test ./...` fails while
// the script is not what ent would create.
package schema

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
)

// Script is the statements that make the tables, in one transaction.
//
//go:embed schema.sql
var Script string

// Load makes the tables in db, which has none.
//
// In one call: the driver runs every statement of it in one round trip to the
// worker the database is in.
func Load(ctx context.Context, db *sql.DB) error {
	if !strings.Contains(Script, "CREATE TABLE") {
		return errors.New("wasm/schema/schema.sql has no tables: write it with `PDTEST_UPDATE=1 go test ./wasm/schema`, and build the sandbox again")
	}
	if _, err := db.ExecContext(ctx, Script); err != nil {
		return fmt.Errorf("execute wasm/schema/schema.sql: %w", err)
	}

	return nil
}
