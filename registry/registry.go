// Package registry is the /v2 handler, written against flob and the index and
// nothing concrete.
package registry

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lesomnus/flob"
	"github.com/lesomnus/otx/log"
	"github.com/opencontainers/go-digest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/lesomnus/cr/auth"
	"github.com/lesomnus/cr/blob"
	"github.com/lesomnus/cr/index"
	"github.com/lesomnus/cr/oci"
	"github.com/lesomnus/cr/telemetry"
)

// Config is what the handler is built from.
type Config struct {
	Stores flob.Stores
	Index  index.Index

	// MaxManifestSize is the largest manifest a push may carry; zero is 4 MiB.
	MaxManifestSize int64

	// ChunkMinLength is advertised as `OCI-Chunk-Min-Length` when an upload
	// starts; zero advertises nothing.
	ChunkMinLength int64

	// DisableWellKnown sends the constant blobs to the store like any other.
	DisableWellKnown bool

	// Guard is who may do what; nil lets everybody do everything.
	Guard *auth.Guard

	// Redirect answers a blob GET with a 307 to a URL the store signs, when
	// the store can sign one, instead of streaming the bytes through.
	Redirect bool

	// RedirectTTL is how long such a URL is good for; zero is 15 minutes.
	RedirectTTL time.Duration

	// DirectUploads enables the prepare/complete extension. Nil keeps ordinary OCI uploads.
	DirectUploads *DirectUploads

	// Collector is what `/admin/gc` drives; nil serves no such endpoint.
	Collector Collector

	// Proxies make the repositories under their prefixes pull-through caches.
	// The stores for those repositories must read through to the same
	// upstreams; see [blob.Cache].
	Proxies []*Proxy

	// Now is the clock; nil is time.Now.
	Now func() time.Time

	// Meter is what the registry's own metrics are made with; nil measures
	// nothing.
	Meter metric.Meter
}

// Registry answers the distribution API.
type Registry struct {
	c Config

	proxies  proxies
	flights  flights
	verdicts verdicts

	// errors counts every error envelope answered, by its code, and
	// cacheRequests every manifest request to a pull-through cache, by how
	// it was answered, and cacheReferrers every referrers request to one.
	errors         metric.Int64Counter
	cacheRequests  metric.Int64Counter
	cacheReferrers metric.Int64Counter
	uploads        metric.Int64Counter

	// verifies counts every manifest a verifying proxy was asked for, by
	// what its signatures decided.
	verifies metric.Int64Counter
}

func New(c Config) *Registry {
	if c.MaxManifestSize <= 0 {
		c.MaxManifestSize = 4 << 20
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.RedirectTTL <= 0 {
		c.RedirectTTL = flob.DefaultRedirectTTL
	}
	g := &Registry{c: c}
	g.errors = telemetry.Counter(c.Meter, "cr.registry.errors", "{error}", "Errors the registry answered, by their code.")
	g.cacheRequests = telemetry.Counter(c.Meter, "cr.cache.requests", "{request}", "Manifest requests to a pull-through cache, by how they were answered.")
	g.cacheReferrers = telemetry.Counter(c.Meter, "cr.cache.referrers", "{request}", "Referrers requests to a pull-through cache, by how they were answered.")
	g.uploads = telemetry.Counter(c.Meter, "cr.uploads", "{upload}", "Blob uploads that ended, by how.")
	g.verifies = telemetry.Counter(c.Meter, "cr.verify.requests", "{request}", "Manifest requests to a verifying pull-through cache, by what the signatures decided.")
	g.proxies.list = slices.Clone(c.Proxies)
	slices.SortStableFunc(g.proxies.list, func(a, b *Proxy) int { return len(b.Prefix) - len(a.Prefix) })
	return g
}

// writes reports whether a request to rt with method would write to the
// repository: an upload, or a manifest put.
func writes(rt route, method string) bool {
	return rt == routeUpload || (rt == routeManifest && method == http.MethodPut)
}

// RouteOf names the route r is for, without the repository or the digest in
// it: what a span and a metric are labelled with.
func RouteOf(r *http.Request) string {
	p := r.URL.Path
	switch p {
	case "/v2", "/v2/":
		return "/v2/"
	case "/v2/_catalog", "/v1/_ping", "/v1/search", "/token", "/token/exchange", "/.well-known/jwks.json", "/admin/gc":
		return p
	}
	if strings.HasPrefix(p, "/admin/gc/") {
		return "/admin/gc/{id}"
	}
	rest, ok := strings.CutPrefix(p, "/v2/")
	if !ok {
		return "other"
	}
	_, rt, arg := parse(rest)
	switch rt {
	case routeBlob:
		return "/v2/{name}/blobs/{digest}"
	case routeUpload:
		if arg == "" {
			return "/v2/{name}/blobs/uploads/"
		}
		return "/v2/{name}/blobs/uploads/{reference}"
	case routeManifest:
		return "/v2/{name}/manifests/{reference}"
	case routeTags:
		return "/v2/{name}/tags/list"
	case routeReferrers:
		return "/v2/{name}/referrers/{digest}"
	}
	return "other"
}

type route int

const (
	routeNone route = iota
	routeBlob
	routeUpload
	routeManifest
	routeTags
	routeReferrers
)

// parse splits what follows `/v2/` into the repository name, the route and
// the route's argument. A name may contain any of the words the routes are
// made of, so the route is read from the right.
func parse(rest string) (name string, r route, arg string) {
	segs := strings.Split(rest, "/")
	n := len(segs)
	join := func(k int) string { return strings.Join(segs[:k], "/") }
	switch {
	case n >= 3 && segs[n-2] == "tags" && segs[n-1] == "list":
		return join(n - 2), routeTags, ""
	case n >= 4 && segs[n-3] == "blobs" && segs[n-2] == "uploads":
		return join(n - 3), routeUpload, segs[n-1]
	case n >= 3 && segs[n-2] == "blobs" && segs[n-1] == "uploads":
		return join(n - 2), routeUpload, ""
	case n >= 3 && segs[n-2] == "blobs":
		return join(n - 2), routeBlob, segs[n-1]
	case n >= 3 && segs[n-2] == "manifests":
		return join(n - 2), routeManifest, segs[n-1]
	case n >= 3 && segs[n-2] == "referrers":
		return join(n - 2), routeReferrers, segs[n-1]
	}
	return "", routeNone, ""
}

// Name is the repository a request on r for name is for: under the proxy
// that r's `ns` or host picks, or name itself. A guard's token endpoint
// answers a scope with it, so that a token asked for `library/alpine` on a
// mirror's host is good for the pull it is asked for.
func (g *Registry) Name(r *http.Request, name string) string {
	if n, ok := g.proxies.named(name, r.URL.Query().Get("ns"), r.Host); ok {
		return n
	}
	return name
}

func (g *Registry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")

	p := r.URL.Path
	if p == "/v2" || p == "/v2/" {
		// A client learns how to authenticate from this answer, and
		// `docker login` checks a credential against it, so a request
		// with no credential is challenged even where anonymous pulls
		// are allowed. A client certificate the policy vouches for is a
		// credential.
		if g.c.Guard != nil && !g.c.Guard.Presented(r) {
			g.fail(w, r, g.c.Guard.Challenge(r, nil, false))
			return
		}
		if r = g.guard(w, r, "", []auth.Action{}...); r == nil {
			return
		}
		g.base(w, r)
		return
	}
	rest, ok := strings.CutPrefix(p, "/v2/")
	if !ok {
		g.fail(w, r, errNoRoute)
		return
	}
	if rest == "_catalog" {
		if r = g.guard(w, r, "", auth.ActionCatalog); r == nil {
			return
		}
		g.only(w, r, g.catalog, http.MethodGet)
		return
	}

	name, rt, arg := parse(rest)
	if rt == routeNone {
		g.fail(w, r, errNoRoute)
		return
	}
	// Before anything reads the name, so that the policy, the challenge's
	// scope and the cache all see the repository the request is for.
	name, ok = g.proxies.named(name, r.URL.Query().Get("ns"), r.Host)
	if !ok {
		g.fail(w, r, oci.ErrNameUnknown("this registry caches no "+r.URL.Query().Get("ns")))
		return
	}
	if !oci.ValidName(name) {
		g.fail(w, r, oci.ErrNameInvalid(name))
		return
	}
	if want, ok := need(rt, r.Method, arg); ok {
		if r = g.guard(w, r, name, want...); r == nil {
			return
		}
	}
	if p := g.proxies.of(name); p != nil && writes(rt, r.Method) {
		g.fail(w, r, oci.ErrUnsupported("the repository is a pull-through cache of "+p.Upstream.String()))
		return
	}

	switch rt {
	case routeBlob:
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			g.getBlob(w, r, name, arg)
		case http.MethodDelete:
			g.deleteBlob(w, r, name, arg)
		default:
			g.fail(w, r, errMethod)
		}
	case routeUpload:
		if g.handleDirectUpload(w, r, name, arg) {
			return
		}
		if arg == "" {
			if r.Method != http.MethodPost {
				g.fail(w, r, errMethod)
				return
			}
			g.postUpload(w, r, name)
			return
		}
		switch r.Method {
		case http.MethodGet:
			g.statUpload(w, r, name, arg)
		case http.MethodPatch:
			g.patchUpload(w, r, name, arg)
		case http.MethodPut:
			g.putUpload(w, r, name, arg)
		case http.MethodDelete:
			g.cancelUpload(w, r, name, arg)
		default:
			g.fail(w, r, errMethod)
		}
	case routeManifest:
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			g.getManifest(w, r, name, arg)
		case http.MethodPut:
			g.putManifest(w, r, name, arg)
		case http.MethodDelete:
			g.deleteManifest(w, r, name, arg)
		default:
			g.fail(w, r, errMethod)
		}
	case routeTags:
		g.only(w, r, func(w http.ResponseWriter, r *http.Request) { g.listTags(w, r, name) }, http.MethodGet)
	case routeReferrers:
		g.only(w, r, func(w http.ResponseWriter, r *http.Request) { g.referrers(w, r, name, arg) }, http.MethodGet)
	}
}

var (
	errNoRoute = oci.NewError(http.StatusNotFound, oci.CodeUnsupported, "no such endpoint")
	errMethod  = oci.NewError(http.StatusMethodNotAllowed, oci.CodeUnsupported, "method not allowed")
)

func (g *Registry) only(w http.ResponseWriter, r *http.Request, h http.HandlerFunc, methods ...string) {
	for _, m := range methods {
		if r.Method == m || (m == http.MethodGet && r.Method == http.MethodHead) {
			h(w, r)
			return
		}
	}
	g.fail(w, r, errMethod)
}

func (g *Registry) base(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		g.fail(w, r, errMethod)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", "2")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		w.Write([]byte("{}"))
	}
}

// fail answers err. Anything that is not already an envelope error is the
// registry's own failure: logged here, and answered as 500 with nothing of it
// in the body.
func (g *Registry) fail(w http.ResponseWriter, r *http.Request, err error) {
	var e *oci.Error
	switch {
	case errors.As(err, &e):
	case errors.Is(err, index.ErrBusy):
		err = oci.ErrUnavailable(1, "the repository is being written to; retry")
		errors.As(err, &e)
	case errors.Is(err, context.Canceled):
		// The client went away; there is nobody to answer.
		return
	case errors.Is(err, blob.ErrUpstreamUnreachable), upstreamAnswered(err):
		// Behind the registry, and not the client's to fix: logged, and
		// answered as a gateway's failure rather than as ours.
		ctx := r.Context()
		log.From(ctx).WarnContext(ctx, "registry: upstream",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("err", err.Error()),
		)
		if errors.Is(err, blob.ErrUpstreamUnreachable) {
			err = oci.ErrGatewayTimeout("the upstream did not answer")
		} else {
			err = oci.ErrBadGateway("the upstream answered with an error")
		}
		errors.As(err, &e)
	default:
		ctx := r.Context()
		log.From(ctx).ErrorContext(ctx, "registry",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("err", err.Error()),
		)
	}

	// The code beside the status, which is what tells a 400 that was a
	// MANIFEST_BLOB_UNKNOWN from one that was a DENIED.
	code, status := string(oci.CodeUnknown), http.StatusInternalServerError
	if e != nil {
		code, status = string(e.Code), e.Status
	}
	g.errors.Add(r.Context(), 1, metric.WithAttributes(
		attribute.String("cr.error.code", code),
		attribute.String("http.route", RouteOf(r)),
		attribute.Int("http.response.status_code", status),
	))
	oci.WriteError(w, err)
}

// upstreamAnswered reports whether err is an upstream that answered with an
// error, or refused cr's credential.
func upstreamAnswered(err error) bool {
	var s *blob.UpstreamStatusError
	return errors.As(err, &s) || errors.Is(err, blob.ErrUpstreamUnauthorized)
}

// upload counts a blob upload that ended: `completed`, `exists` for a digest
// the repository already had, `mounted` from another repository, `cancelled`.
func (g *Registry) upload(ctx context.Context, outcome string) {
	g.uploads.Add(ctx, 1, metric.WithAttributes(attribute.String("cr.upload.outcome", outcome)))
}

func (g *Registry) store(name string) flob.Store {
	return g.c.Stores.Use(name)
}

func (g *Registry) wellKnown(d digest.Digest) ([]byte, bool) {
	if g.c.DisableWellKnown {
		return nil, false
	}
	return wellKnown(d)
}

func blobPath(name string, d digest.Digest) string {
	return "/v2/" + name + "/blobs/" + d.String()
}

func uploadPath(name, id string) string {
	return "/v2/" + name + "/blobs/uploads/" + id
}

func manifestPath(name string, d digest.Digest) string {
	return "/v2/" + name + "/manifests/" + d.String()
}

// pageOf reads `n` and `last`. An `n` that is not a number is ignored, which
// is what distribution does.
func pageOf(r *http.Request) (index.Page, bool) {
	q := r.URL.Query()
	p := index.Page{Last: q.Get("last")}
	given := false
	if s := q.Get("n"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			p.N = n
			given = true
		}
	}
	return p, given
}
