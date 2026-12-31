package registry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/lesomnus/flob"
	"github.com/opencontainers/go-digest"

	"github.com/lesomnus/cr/oci"
)

// DirectUploads signs short-lived completion tickets shared by registry replicas.
// A ticket never replaces the push authorization checked on both requests.
type DirectUploads struct {
	key      []byte
	required bool
}

func NewDirectUploads(key []byte, required bool) (*DirectUploads, error) {
	if len(key) < 32 {
		return nil, errors.New("direct upload signing key must be at least 32 bytes")
	}
	return &DirectUploads{key: append([]byte(nil), key...), required: required}, nil
}

func (u *DirectUploads) signature(name string, d digest.Digest, size, expires int64) []byte {
	mac := hmac.New(sha256.New, u.key)
	fmt.Fprintf(mac, "cr-upload-v1\n%s\n%s\n%d\n%d", name, d, size, expires)
	return mac.Sum(nil)
}

const ticketHeader = "Cr-Upload-Token"

type uploadPlan struct {
	URL     string      `json:"url"`
	Headers http.Header `json:"headers"`
	Token   string      `json:"token"`
}

// handleDirectUpload runs after the usual route, push and mirror checks.
// A normal OCI POST has neither the digest nor the size needed to sign the PUT.
func (g *Registry) handleDirectUpload(w http.ResponseWriter, r *http.Request, name, id string) bool {
	u := g.c.DirectUploads
	q := r.URL.Query()
	prepare := id == "" && r.Method == http.MethodPost && q.Has("direct")
	complete := id == "direct" && r.Method == http.MethodPut
	if !prepare && !complete {
		if u != nil && u.required && (r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodPut) {
			g.fail(w, r, oci.ErrUnsupported("direct blob upload required"))
			return true
		}
		return false
	}
	g.directUpload(w, r, name, prepare)
	return true
}

func (g *Registry) directUpload(w http.ResponseWriter, r *http.Request, name string, prepare bool) {
	u := g.c.DirectUploads
	q := r.URL.Query()
	w.Header().Set("Cache-Control", "no-store")
	if u == nil {
		g.fail(w, r, oci.ErrUnsupported("direct uploads disabled"))
		return
	}
	if r.ContentLength != 0 {
		g.fail(w, r, oci.ErrBlobUploadInvalid("direct upload control requests must be empty"))
		return
	}
	d, err := oci.ParseDigest(q.Get("digest"))
	if err != nil || d.Algorithm() != digest.SHA256 {
		g.fail(w, r, oci.ErrDigestInvalid("direct upload requires sha256"))
		return
	}
	size, err := strconv.ParseInt(q.Get("size"), 10, 64)
	if err != nil || size < 0 {
		g.fail(w, r, oci.ErrSizeInvalid("expected a nonnegative size"))
		return
	}
	if (size == 0) != (d == digest.FromBytes(nil)) {
		g.fail(w, r, oci.ErrSizeInvalid("size inconsistent with empty blob digest"))
		return
	}
	ctx := r.Context()
	if !prepare {
		expires, err := strconv.ParseInt(q.Get("expires"), 10, 64)
		sig, decodeErr := base64.RawURLEncoding.DecodeString(r.Header.Get(ticketHeader))
		if err != nil || decodeErr != nil || expires <= g.c.Now().Unix() || !hmac.Equal(sig, u.signature(name, d, size, expires)) {
			g.fail(w, r, oci.ErrBlobUploadUnknown("invalid or expired direct upload"))
			return
		}
	}
	if b, ok := g.wellKnown(d); ok {
		if int64(len(b)) != size {
			g.fail(w, r, oci.ErrSizeInvalid("unexpected blob size"))
		} else {
			g.created(w, name, d)
		}
		return
	}
	store := g.store(name)
	uploader, ok := flob.AsNamespaceUploader(store)
	if !ok {
		g.fail(w, r, oci.ErrUnsupported("store cannot sign direct uploads"))
		return
	}
	meta := flob.Meta{Digest: flob.Digest(d), Size: size}
	if prepare {
		expires := g.c.Now().Add(g.c.RedirectTTL).Unix()
		var plan flob.PresignedUpload
		plan, err = uploader.PresignUpload(ctx, meta.Digest, size, g.c.RedirectTTL)
		if err == nil {
			w.Header().Set("Location", fmt.Sprintf("%s?digest=%s&size=%d&expires=%d", uploadPath(name, "direct"), d, size, expires))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(uploadPlan{URL: plan.URL, Headers: plan.Header, Token: base64.RawURLEncoding.EncodeToString(u.signature(name, d, size, expires))})
			return
		}
	} else {
		_, err = uploader.TakeUpload(ctx, meta)
		if err == nil {
			g.upload(ctx, "completed")
			g.created(w, name, d)
			return
		}
	}
	switch {
	case errors.Is(err, flob.ErrAlreadyExists), !prepare && errors.Is(err, flob.ErrNotExist):
		// A retry after a lost 201 can only claim a reference already in this repository.
		info, statErr := store.Stat(ctx, meta.Digest)
		if errors.Is(statErr, flob.ErrNotExist) {
			g.fail(w, r, oci.ErrBlobUploadUnknown("no staged upload"))
			return
		}
		if statErr != nil {
			g.fail(w, r, statErr)
			return
		}
		n, statErr := info.Size(ctx)
		if statErr != nil {
			g.fail(w, r, statErr)
			return
		}
		if n != size {
			g.fail(w, r, oci.ErrSizeInvalid("unexpected blob size"))
			return
		}
		g.upload(ctx, "exists")
		g.created(w, name, d)
	case errors.Is(err, flob.ErrPresignUnavailable):
		g.fail(w, r, oci.ErrUnsupported("verified direct upload unavailable"))
	case errors.Is(err, flob.ErrBlobTooLarge):
		g.fail(w, r, oci.ErrSizeInvalid("exceeds single PUT limit"))
	case errors.Is(err, flob.ErrDigestMismatch):
		g.fail(w, r, oci.ErrDigestInvalid("staged object does not match"))
	default:
		g.fail(w, r, err)
	}
}
