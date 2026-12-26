package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/lesomnus/cr/cmd"
	"github.com/lesomnus/cr/gc"
	"github.com/lesomnus/cr/gc/entruns"
	"github.com/lesomnus/cr/index"
	"github.com/lesomnus/payday/config"
	"github.com/lesomnus/payday/valid"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"
)

func TestGcRescanOrphans(t *testing.T) {
	for _, full := range []bool{false, true} {
		name := "online"
		if full {
			name = "full"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			c := cmd.Config{
				Db:    config.DbConfig{Driver: "sqlite3", Dsn: "file:" + filepath.Join(t.TempDir(), "cr.db"), Migrate: true},
				Watch: config.WatchConfig{Broker: config.BrokerMemory},
				Registry: cmd.RegistryConfig{
					Storage: cmd.StorageConfig{Driver: "os", Os: cmd.OsStorageConfig{Root: t.TempDir()}},
					Gc:      cmd.GcConfig{Orphaned: 24 * time.Hour},
				},
			}
			_, ix, closeAll, err := open(ctx, &c)
			require.NoError(t, err)
			t.Cleanup(closeAll)
			const repo = "acme/app"
			_, err = ix.Repo().Ensure(ctx, repo)
			require.NoError(t, err)
			missing := digest.FromString("missing")
			kept := digest.FromString("kept")
			for _, subject := range []digest.Digest{missing, kept} {
				require.NoError(t, ix.Manifest().Put(ctx, repo, index.Manifest{
					Digest: digest.FromString("referrer-" + subject.String()), Subject: subject,
					MediaType: "application/vnd.oci.image.manifest.v1+json",
				}, nil))
			}
			done, err := ix.Orphan().Seed(ctx, repo)
			require.NoError(t, err)
			require.True(t, done)
			before, err := ix.Orphan().Get(ctx, repo, kept)
			require.NoError(t, err)
			require.NoError(t, ix.Orphan().Erase(ctx, repo, missing))
			closeAll()

			run := func(args ...string) error {
				command := NewCmdGc(&c)
				command.Writer = io.Discard
				return command.Run(ctx, args)
			}
			require.ErrorContains(t, run("--rescan-orphans"), "stop it and pass --offline")
			args := []string{"--offline"}
			if full {
				args = append(args, "--full")
			}
			require.NoError(t, run(args...))
			_, ix, closeAll, err = open(ctx, &c)
			require.NoError(t, err)
			t.Cleanup(closeAll)
			_, err = ix.Orphan().Get(ctx, repo, missing)
			require.ErrorIs(t, err, index.ErrNotFound, "ordinary/full GC does not rescan")
			closeAll()

			require.NoError(t, run(append(args, "--rescan-orphans")...))
			_, ix, closeAll, err = open(ctx, &c)
			require.NoError(t, err)
			defer closeAll()
			_, err = ix.Orphan().Get(ctx, repo, missing)
			require.NoError(t, err, "the CLI restarts discovery")
			after, err := ix.Orphan().Get(ctx, repo, kept)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestGcRescanOrphansDisabled(t *testing.T) {
	for _, grace := range []time.Duration{0, -time.Hour} {
		c := cmd.Config{Registry: cmd.RegistryConfig{Gc: cmd.GcConfig{Orphaned: grace}}}
		err := NewCmdGc(&c).Run(t.Context(), []string{"--rescan-orphans", "--offline"})
		require.ErrorContains(t, err, "--rescan-orphans requires registry.gc.orphaned > 0")
	}
}

func TestGcPreview(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	const repo = "acme/app"
	c := cmd.Config{
		Db:    config.DbConfig{Driver: "sqlite3", Dsn: "file:" + filepath.Join(dir, "cr.db"), Migrate: true},
		Watch: config.WatchConfig{Broker: config.BrokerMemory},
		Auth: cmd.AuthConfig{Policy: write(t, filepath.Join(dir, "policy.yaml"), `
tag_rules:
  - name: prune
    repo: "acme/**"
    tag: "dev-*"
    kind: retention
    keep: 0
`)},
	}
	var out bytes.Buffer
	run := func(args ...string) error {
		out.Reset()
		command := NewCmdGc(&c)
		command.Writer = &out
		return command.Run(ctx, append([]string{"preview"}, args...))
	}
	require.ErrorContains(t, run(), "--repo")
	require.ErrorContains(t, run("--repo", "bad:tag"), "--repo")
	require.ErrorIs(t, run("--repo", repo), valid.ErrNotMigrated)
	require.True(t, c.Db.Migrate)
	_, ix, closeAll, err := open(ctx, &c)
	require.NoError(t, err)
	_, err = ix.Repo().Ensure(ctx, repo)
	require.NoError(t, err)
	d := digest.FromString("one")
	require.NoError(t, ix.Tag().Set(ctx, repo, "dev-123", d, ""))
	closeAll()

	// No blob storage is configured. Run both formats against the same tag.
	require.NoError(t, run("--repo", repo))
	require.Contains(t, out.String(), "REMOVE  dev-123")
	require.Contains(t, out.String(), "rank 1, keep 0")
	require.NoError(t, run("--repo", repo, "--json"))
	var report gc.RetentionPreview
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	require.Equal(t, repo, report.Repo)
	require.False(t, report.ObservedAt.IsZero())
	require.Equal(t, 1, report.Remove)
	require.Len(t, report.Tags, 1)
	require.Equal(t, d.String(), report.Tags[0].Digest)
	require.Equal(t, "prune", report.Tags[0].Matches[0].Name)

	c.Db.Migrate = false
	s, ix, closeAll, err := open(ctx, &c)
	require.NoError(t, err)
	defer closeAll()
	tags, err := ix.Tag().All(ctx, repo)
	require.NoError(t, err)
	require.Len(t, tags, 1)
	runs, err := entruns.New(s.Ent).List(ctx, 10)
	require.NoError(t, err)
	require.Empty(t, runs)
}
