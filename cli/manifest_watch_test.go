package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lesomnus/cr/api"
	"github.com/lesomnus/cr/cmd"
	"github.com/lesomnus/payday/auth"
	"github.com/lesomnus/payday/config"
	"github.com/lesomnus/payday/pdpb"
	"github.com/lesomnus/payday/pdtest"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestRegistryManifestCreationWatch(t *testing.T) {
	c := cmd.Config{
		Db:       config.DbConfig{Driver: "sqlite3", Dsn: fmt.Sprintf("file:%s/cr.db?_pragma=journal_mode(WAL)", t.TempDir())},
		Watch:    config.WatchConfig{Broker: config.BrokerMemory},
		Registry: cmd.RegistryConfig{Storage: cmd.StorageConfig{Driver: "os", Os: cmd.OsStorageConfig{Root: t.TempDir()}}},
	}
	s, err := cmd.Build(t.Context(), c)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	require.NoError(t, Migrate(t.Context(), s))
	require.NoError(t, Registry(t.Context(), &c, s))
	tenant, err := s.Ungated.Tenant().Add(t.Context(), api.TenantAddRequest_builder{Alias: "operator"}.Build())
	require.NoError(t, err)
	_, err = s.Ungated.Holder().Add(t.Context(), api.HolderAddRequest_builder{Tenant: tenant.Ref(), Alias: "admin"}.Build())
	require.NoError(t, err)
	s.Auth = auth.PlainInProcess()
	g, err := s.Grpc(t.Context(), c)
	require.NoError(t, err)
	l := bufconn.Listen(1 << 20)
	go g.Serve(l)
	t.Cleanup(func() { g.Stop(); l.Close() })
	conn, err := grpc.NewClient("passthrough:///registry-watch",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return l.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	unauth, err := pdpb.NewResourceServiceClient(conn).Watch(t.Context(), pdpb.WatchRequest_builder{}.Build())
	require.NoError(t, err)
	_, err = unauth.Recv()
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	const kind = "application/vnd.dev.sigstore.bundle.v0.3+json"
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(t.Context(), "authorization", "Plain @operator/admin"), 5*time.Second)
	defer cancel()
	stream, err := pdpb.NewResourceServiceClient(conn).Watch(ctx, pdpb.WatchRequest_builder{Filter: `has(event.value) && type(event.value) == app.Manifest && event.kind == payday.CHANGE_KIND_CREATED && event.value.artifact_type == "` + kind + `"`}.Build())
	require.NoError(t, err)
	_, err = stream.Header()
	require.NoError(t, err)
	configBlob := []byte("{}")
	configDigest := digest.FromBytes(configBlob)
	manifest, err := json.Marshal(v1.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: v1.MediaTypeImageManifest, ArtifactType: kind,
		Config: v1.Descriptor{MediaType: v1.MediaTypeEmptyJSON, Digest: configDigest, Size: int64(len(configBlob))},
		Layers: []v1.Descriptor{},
	})
	require.NoError(t, err)
	push := func(repo string) {
		t.Helper()
		blob := httptest.NewRecorder()
		s.Routes["/v2/"].ServeHTTP(blob, httptest.NewRequest(http.MethodPost,
			"/v2/"+repo+"/blobs/uploads/?digest="+configDigest.String(), bytes.NewReader(configBlob)))
		require.Equal(t, http.StatusCreated, blob.Code, blob.Body.String())
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/v2/"+repo+"/manifests/"+digest.FromBytes(manifest).String(), bytes.NewReader(manifest))
		req.Header.Set("Content-Type", v1.MediaTypeImageManifest)
		s.Routes["/v2/"].ServeHTTP(w, req)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	}
	push("stage")
	first, err := stream.Recv()
	require.NoError(t, err)
	firstValue := &api.Manifest{}
	require.NoError(t, first.GetValue().UnmarshalTo(firstValue))
	require.Equal(t, "stage", firstValue.GetRepo())
	require.Equal(t, kind, firstValue.GetArtifactType())
	require.Equal(t, pdpb.ChangeKind_CHANGE_KIND_CREATED, first.GetKind())
	push("stage")
	push("prod")
	second, err := stream.Recv()
	require.NoError(t, err)
	secondValue := &api.Manifest{}
	require.NoError(t, second.GetValue().UnmarshalTo(secondValue))
	require.Equal(t, "prod", secondValue.GetRepo())
	require.Equal(t, firstValue.GetDigest(), secondValue.GetDigest())
	require.NotEqual(t, firstValue.GetId(), secondValue.GetId())
}

// A subscriber is sent the rows of its own tenant and never another's, whoever
// writes first: the stream is held to the wall Get and List are behind.
func TestResourceWatchKeepsTenantsApart(t *testing.T) {
	c := cmd.Config{
		Db:    config.DbConfig{Driver: "sqlite3", Dsn: fmt.Sprintf("file:%s/cr.db?_pragma=journal_mode(WAL)", t.TempDir())},
		Watch: config.WatchConfig{Broker: config.BrokerMemory},
	}
	s, err := cmd.Build(t.Context(), c)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	require.NoError(t, Migrate(t.Context(), s))
	s.Auth = auth.PlainInProcess()
	g, err := s.Grpc(t.Context(), c)
	require.NoError(t, err)
	conn := pdtest.Serve(t, g)
	holders := api.NewHolderServiceClient(conn)

	type subscriber struct {
		ctx    context.Context
		tenant *api.Tenant
		stream grpc.ServerStreamingClient[pdpb.WatchEvent]
	}
	subscribe := func(alias string) subscriber {
		t.Helper()
		tenant, err := s.Ungated.Tenant().Add(t.Context(), api.TenantAddRequest_builder{Alias: alias}.Build())
		require.NoError(t, err)
		_, err = s.Ungated.Holder().Add(t.Context(), api.HolderAddRequest_builder{Tenant: tenant.Ref(), Alias: "admin"}.Build())
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(t.Context(), "authorization", "Plain @"+alias+"/admin"), 10*time.Second)
		t.Cleanup(cancel)
		stream, err := pdpb.NewResourceServiceClient(conn).Watch(ctx, pdpb.WatchRequest_builder{
			Filter: `has(event.value) && type(event.value) == app.Holder && event.kind == payday.CHANGE_KIND_CREATED`,
		}.Build())
		require.NoError(t, err)
		_, err = stream.Header()
		require.NoError(t, err)
		return subscriber{ctx, tenant, stream}
	}
	a, b := subscribe("alpha"), subscribe("beta")
	add := func(v subscriber, alias string) *api.Holder {
		t.Helper()
		h, err := holders.Add(v.ctx, api.HolderAddRequest_builder{Tenant: v.tenant.Ref(), Alias: alias}.Build())
		require.NoError(t, err)
		return h
	}
	// Events come in the order of the writes, so a row of the other tenant
	// that was let through would arrive before the one expected.
	b1 := add(b, "one")
	a1 := add(a, "one")
	a2 := add(a, "two")
	b2 := add(b, "two")
	for _, tt := range []struct {
		to     subscriber
		wanted []*api.Holder
		hidden *api.Holder
	}{
		{a, []*api.Holder{a1, a2}, b1},
		{b, []*api.Holder{b1, b2}, a1},
	} {
		for _, want := range tt.wanted {
			event, err := tt.to.stream.Recv()
			require.NoError(t, err)
			got := &api.Holder{}
			require.NoError(t, event.GetValue().UnmarshalTo(got))
			require.Equal(t, want.GetId(), got.GetId())
			require.Equal(t, tt.to.tenant.GetId(), got.GetTenant().GetId())
		}
		// And Get says the same of the row the stream left out.
		_, err := holders.Get(tt.to.ctx, api.HolderGetRequest_builder{Ref: tt.hidden.Ref()}.Build())
		require.Equal(t, codes.NotFound, status.Code(err))
	}
}
