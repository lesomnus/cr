package registry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lesomnus/flob"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	"github.com/lesomnus/cr/index/memindex"
	"github.com/lesomnus/cr/registry"
)

type directStore struct {
	flob.Store
	data   []byte
	refuse error
}

func (s *directStore) PresignUpload(_ context.Context, d flob.Digest, size int64, ttl time.Duration) (flob.PresignedUpload, error) {
	if s.refuse != nil {
		return flob.PresignedUpload{}, s.refuse
	}
	return flob.PresignedUpload{URL: "https://storage.example.org/staged", Method: "PUT", Header: http.Header{"Content-Type": {"application/octet-stream"}}}, nil
}
func (s *directStore) TakeUpload(ctx context.Context, m flob.Meta) (flob.Meta, error) {
	if s.data == nil {
		return flob.Meta{}, flob.ErrNotExist
	}
	if int64(len(s.data)) != m.Size {
		return flob.Meta{}, flob.ErrDigestMismatch
	}
	meta, err := s.Add(ctx, m, bytes.NewReader(s.data))
	if err == nil {
		s.data = nil
	}
	return meta, err
}
func (s *directStore) DropUploads(context.Context) error { s.data = nil; return nil }

type testPool map[string]*directStore

func (p testPool) Use(name string) flob.Store { return p[name] }

type directPlan struct {
	URL     string
	Headers http.Header
	Token   string
}

func TestDirectUpload(t *testing.T) {
	guard := newGuarded(t).guard
	now := time.Now()
	data := []byte("layer")
	d := digest.FromBytes(data).String()
	path := "/v2/team/app/blobs/uploads/"
	start := path + "?direct&digest=" + d + "&size=5"
	pool := flob.NewMemStores()
	store := &directStore{Store: pool.Use("team/app")}
	stores := testPool{"team/app": store, "team/other": {Store: pool.Use("team/other")}}
	direct, err := registry.NewDirectUploads(bytes.Repeat([]byte{1}, 32), true)
	require.NoError(t, err)
	newReplica := func() *harness {
		return &harness{t: t, h: registry.New(registry.Config{Stores: stores, Index: memindex.New(), Guard: guard, DirectUploads: direct, RedirectTTL: time.Minute, Now: func() time.Time { return now }})}
	}
	x := newReplica()
	require.Equal(t, 401, x.do("POST", start, nil).StatusCode)
	auth := []string{"Authorization", basic("carol")}
	for _, req := range []struct{ method, url string }{{"POST", path}, {"POST", path + "?digest=" + d}, {"PATCH", path + "id"}, {"PUT", path + "id?digest=" + d}} {
		require.Equal(t, 405, x.do(req.method, req.url, data, auth...).StatusCode)
	}
	require.Equal(t, 400, x.do("POST", start, data, auth...).StatusCode)
	require.Equal(t, 400, x.do("POST", path+"?direct&digest="+d+"&size=0", nil, auth...).StatusCode)
	require.Equal(t, 400, x.do("POST", path+"?direct&digest="+d, nil, auth...).StatusCode)
	require.Equal(t, 400, x.do("POST", path+"?direct&digest=no&size=5", nil, auth...).StatusCode)
	store.refuse = flob.ErrPresignUnavailable
	require.Equal(t, 405, x.do("POST", start, nil, auth...).StatusCode)
	store.refuse = flob.ErrBlobTooLarge
	require.Equal(t, 400, x.do("POST", start, nil, auth...).StatusCode)
	store.refuse = nil
	res := x.do("POST", start, nil, auth...)
	require.Equal(t, 202, res.StatusCode)
	require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	var plan directPlan
	require.NoError(t, json.Unmarshal(read(t, res), &plan))
	require.Equal(t, "https://storage.example.org/staged", plan.URL)
	require.Equal(t, "application/octet-stream", plan.Headers.Get("Content-Type"))
	finish := res.Header.Get("Location")
	require.NotContains(t, finish, plan.Token)
	x = newReplica()
	require.Equal(t, 401, x.do("PUT", finish, nil, "Cr-Upload-Token", plan.Token).StatusCode)
	require.Equal(t, 404, x.do("PUT", finish, nil, auth...).StatusCode)
	headers := append(auth, "Cr-Upload-Token", plan.Token)
	complete := func(url string) int { return x.do("PUT", url, nil, headers...).StatusCode }
	require.Equal(t, 404, complete(finish))
	store.data = data
	for _, altered := range []string{strings.Replace(finish, "team/app", "team/other", 1), strings.Replace(finish, "size=5", "size=6", 1), strings.Replace(finish, d, digest.FromString("other").String(), 1), finish + "0"} {
		require.Equal(t, 404, complete(altered))
	}
	require.Equal(t, 400, x.do("PUT", finish, data, headers...).StatusCode)
	require.Equal(t, 201, complete(finish))
	require.Equal(t, 201, complete(finish))
	require.Equal(t, data, read(t, x.do("GET", "/v2/team/app/blobs/"+d, nil, auth...)))
	_, err = stores["team/other"].Stat(t.Context(), flob.Digest(d))
	require.True(t, errors.Is(err, flob.ErrNotExist))
	now = now.Add(2 * time.Minute)
	require.Equal(t, 404, complete(finish))
}

func TestDirectUploadModes(t *testing.T) {
	_, err := registry.NewDirectUploads(nil, true)
	require.Error(t, err)
	opt, err := registry.NewDirectUploads(make([]byte, 32), false)
	require.NoError(t, err)
	for _, mode := range []*registry.DirectUploads{nil, opt} {
		x := &harness{t: t, h: registry.New(registry.Config{Stores: flob.NewMemStores(), Index: memindex.New(), DirectUploads: mode})}
		path := "/v2/test/blobs/uploads/"
		require.Equal(t, 405, x.do("POST", path+"?direct&digest="+digest.FromString("layer").String()+"&size=5", nil).StatusCode)
		require.Equal(t, 202, x.do("POST", path, nil).StatusCode)
	}
}
