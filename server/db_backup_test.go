package server

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
)

// The binary scrubs the database password from its environment at startup. A
// backup started later must still be able to sign in to PostgreSQL.
func TestBackupKeepsDatabasePasswordAfterScrub(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is not set")
	}
	for _, k := range secretEnv { // t.Setenv restores what the scrub unsets
		t.Setenv(k, os.Getenv(k))
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithSecretScrub())

	if os.Getenv("ARTEX_PG_DSN") != "" {
		t.Fatal("the scrub did not run, so this test proves nothing")
	}
	if s.pgDSN != dsn {
		t.Fatalf("the server did not keep the database URL it started with")
	}
	_, env, err := pgConnFromDSN(s.pgDSN)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "PGPASSWORD=") }) {
		t.Fatal("pg_dump would run without a password")
	}
}
