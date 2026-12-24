package cli

import (
	"fmt"
	"testing"

	"github.com/lesomnus/payday/config"
	"github.com/lesomnus/payday/valid"
	"github.com/lesomnus/z"
	"github.com/stretchr/testify/require"

	"github.com/lesomnus/cr/api"
	"github.com/lesomnus/cr/cmd"
	"github.com/lesomnus/cr/index/entindex"
)

// With `server.allow_general_writes`, `cr repository patch` writes a description, on a database `cr` migrated and
// on no other. Repositories are global, and payday refuses callers the writes
// of a global entity whose schema does not open them.
func TestLocalPatchesRepository(t *testing.T) {
	c := cmd.Config{
		Db:    config.DbConfig{Driver: "sqlite3", Dsn: fmt.Sprintf("file:%s/cr.db?_pragma=journal_mode(WAL)", t.TempDir())},
		Watch: config.WatchConfig{Broker: config.BrokerMemory},
		// Patch is closed to callers without it, whatever the entity.
		Server: config.ServerConfig{AllowGeneralWrites: true},
	}
	_, _, err := (&local{c: &c}).Connect(t.Context())
	require.ErrorIs(t, err, valid.ErrNotMigrated)

	s, err := cmd.Build(t.Context(), c)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	require.NoError(t, Migrate(t.Context(), s))
	tenant, err := s.Ungated.Tenant().Add(t.Context(), api.TenantAddRequest_builder{Alias: "operator"}.Build())
	require.NoError(t, err)
	_, err = s.Ungated.Holder().Add(t.Context(), api.HolderAddRequest_builder{Tenant: tenant.Ref(), Alias: "admin"}.Build())
	require.NoError(t, err)
	_, err = entindex.New(s.Ent).Repo().Ensure(t.Context(), "acme/app")
	require.NoError(t, err)

	conn, done, err := (&local{c: &c}).Connect(t.Context())
	require.NoError(t, err)
	t.Cleanup(done)
	repos := api.NewRepositoryServiceClient(conn)
	list, err := repos.List(t.Context(), api.RepositoryListRequest_builder{}.Build())
	require.NoError(t, err)
	require.Len(t, list.GetItems(), 1)
	repo := list.GetItems()[0]
	v, err := repos.Patch(t.Context(), api.RepositoryPatchRequest_builder{
		Ref: repo.Ref(), Desc: z.Ptr("the storefront"), DateUpdated: repo.GetDateUpdated(),
	}.Build())
	require.NoError(t, err)
	require.Equal(t, "the storefront", v.GetDesc())
}
