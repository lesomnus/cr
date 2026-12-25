package schema_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/protobuf-orm/ent/dialect"
	entsql "github.com/protobuf-orm/ent/dialect/sql"

	"github.com/lesomnus/payday/config"
	"github.com/lesomnus/payday/pdtest"

	// The engine a process opens. A test is one, and the script is SQLite's
	// whichever database this app is deployed on.
	_ "github.com/lesomnus/payday/config/dbsqlite3"

	entmigrate "github.com/lesomnus/cr/internal/ent/migrate"
	"github.com/lesomnus/cr/wasm/schema"
)

// TestTheScriptIsThisSchema holds `schema.sql` to what ent creates today, and
// writes it when [pdtest.Update] is set. A column that is in an entity and not
// in the script is `no such column` in a browser, at the first read.
func TestTheScriptIsThisSchema(t *testing.T) {
	ctx := t.Context()

	db := open(t)
	if err := entmigrate.NewSchema(entsql.OpenDB(dialect.SQLite, db)).Create(ctx); err != nil {
		t.Fatal(err)
	}

	tables := tablesOf(t, ctx, db)
	want := "-- Written by TestTheScriptIsThisSchema. Do not edit; write it again with\n" +
		"--\n" +
		"--     " + pdtest.Update + "=1 go test ./wasm/schema\n" +
		"BEGIN;\n" + tables + "COMMIT;\n"

	got := schema.Script
	if v := os.Getenv(pdtest.Update); v != "" && v != "0" && v != "false" {
		if err := os.WriteFile("schema.sql", []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}

		// What was embedded is the file as it was when this was compiled.
		got = want
	}
	if got != want {
		t.Fatalf("schema.sql is not the schema ent creates.\n\n    %s=1 go test ./wasm/schema\n\nwrites it", pdtest.Update)
	}

	// And it runs, into a database ent never saw, which is what the page has.
	schema.Script = got
	db = open(t)
	if err := schema.Load(ctx, db); err != nil {
		t.Fatal(err)
	}
	if loaded := tablesOf(t, ctx, db); loaded != tables {
		t.Fatalf("the script made another schema:\n%s", loaded)
	}
}

// open is a database with nothing in it.
func open(t *testing.T) *sql.DB {
	t.Helper()

	db, _, err := config.DbConfig{
		Driver:       "sqlite3",
		Dsn:          "file:" + filepath.Join(t.TempDir(), "schema.db") + "?_pragma=foreign_keys(1)",
		MaxOpenConns: 1,
	}.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	return db
}

// tablesOf is every statement that makes db's tables and indexes again, read
// from the database rather than asked of ent. Tables first and then by name,
// so that a diff of the script is a diff of the schema.
func tablesOf(t *testing.T, ctx context.Context, db *sql.DB) string {
	t.Helper()

	rows, err := db.QueryContext(ctx, `
		SELECT sql FROM sqlite_master
		WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
		ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	var b strings.Builder
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		b.WriteString(s + ";\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return b.String()
}
