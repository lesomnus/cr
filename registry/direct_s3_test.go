package registry_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/lesomnus/flob"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	"github.com/lesomnus/cr/index/memindex"
	"github.com/lesomnus/cr/registry"
)

// Use a disposable bucket. Only explicit test credentials are used.
func TestDirectUploadS3(t *testing.T) {
	endpoint := os.Getenv("CR_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set CR_TEST_S3_ENDPOINT for the S3 integration test")
	}
	pool, err := flob.NewS3Stores(flob.S3Config{
		Endpoint: endpoint, Bucket: os.Getenv("CR_TEST_S3_BUCKET"), UsePathStyle: true,
		Prefix:      fmt.Sprintf("direct-%d", time.Now().UnixNano()),
		Credentials: flob.Credentials{AccessKeyID: os.Getenv("CR_TEST_S3_ID"), SecretAccessKey: os.Getenv("CR_TEST_S3_SECRET")},
	})
	require.NoError(t, err)
	probe := pool.CheckPresign(t.Context())
	direct, err := registry.NewDirectUploads(make([]byte, 32), true)
	require.NoError(t, err)
	x := &harness{t: t, h: registry.New(registry.Config{Stores: pool, Index: memindex.New(), DirectUploads: direct, Redirect: true})}
	data := bytes.Repeat([]byte("layer!"), 1<<18)
	d := digest.FromBytes(data)
	client := &http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, name := range []string{"team/first", "team/second"} {
		start := fmt.Sprintf("/v2/%s/blobs/uploads/?direct&digest=%s&size=%d", name, d, len(data))
		res := x.do("POST", start, nil)
		if os.Getenv("CR_TEST_S3_EXPECT_REFUSAL") == "1" {
			require.True(t, errors.Is(probe, flob.ErrPresignUnavailable))
			require.Equal(t, 405, res.StatusCode)
			require.Empty(t, res.Header.Get("Location"))
			return
		}
		require.NoError(t, probe)
		require.Equal(t, 202, res.StatusCode)
		var plan directPlan
		require.NoError(t, json.Unmarshal(read(t, res), &plan))
		put := func(body []byte) int {
			req, err := http.NewRequestWithContext(t.Context(), "PUT", plan.URL, bytes.NewReader(body))
			if err != nil {
				t.Fatal("invalid presigned URL")
			}
			req.Header = plan.Headers.Clone()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal("S3 PUT failed")
			}
			defer resp.Body.Close()
			return resp.StatusCode
		}
		finish := func() int {
			return x.do("PUT", res.Header.Get("Location"), nil, "Cr-Upload-Token", plan.Token).StatusCode
		}
		require.Equal(t, 4, put(data[1:])/100)
		require.Equal(t, 4, put(make([]byte, len(data)))/100)
		require.Equal(t, 404, finish())
		require.Equal(t, 2, put(data)/100)
		require.Equal(t, 201, finish())
		require.Equal(t, 201, finish())
		require.Equal(t, 201, x.do("POST", start, nil).StatusCode)
	}
	require.NoError(t, pool.Use("team/first").Erase(t.Context(), flob.Digest(d)))
	res := x.do("GET", "/v2/team/second/blobs/"+d.String(), nil)
	require.Equal(t, 307, res.StatusCode)
	require.Empty(t, read(t, res))
	resp, err := client.Get(res.Header.Get("Location"))
	if err != nil {
		t.Fatal("S3 GET failed")
	}
	defer resp.Body.Close()
	require.Equal(t, 200, resp.StatusCode)
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.True(t, bytes.Equal(data, b))
	uploader, ok := flob.AsNamespaceUploader(pool.Use("team/abandoned"))
	require.True(t, ok)
	expired, err := uploader.PresignUpload(t.Context(), flob.Digest(d), int64(len(data)), time.Second)
	require.NoError(t, err)
	time.Sleep(2 * time.Second)
	req, err := http.NewRequestWithContext(t.Context(), "PUT", expired.URL, bytes.NewReader(data))
	if err != nil {
		t.Fatal("invalid presigned URL")
	}
	req.Header = expired.Header.Clone()
	denied, err := client.Do(req)
	if err != nil {
		t.Fatal("expired PUT failed without an HTTP response")
	}
	denied.Body.Close()
	require.Equal(t, 4, denied.StatusCode/100)
	t.Logf("layer bytes per successful PUT and GET: registry 0, S3 %d", len(b))
}
