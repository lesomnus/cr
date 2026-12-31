package cmd

import (
	"time"
)

// RegistryConfig is what the distribution API is served with.
type RegistryConfig struct {
	Storage StorageConfig `yaml:"storage"`

	// MaxManifestSize is the largest manifest a push may carry, in bytes;
	// zero is 4 MiB.
	MaxManifestSize int64 `yaml:"max_manifest_size"`

	// DisableWellKnown sends the constant blobs -- `{}`, the empty layer, the
	// empty tar, the empty blob -- to the store like any other, rather than
	// answering them from memory.
	DisableWellKnown bool `yaml:"disable_well_known"`

	// LockWait bounds how long a write that changes what a repository
	// references waits for that repository's lock before it is answered 503;
	// zero is thirty seconds.
	LockWait time.Duration `yaml:"lock_wait"`

	Gc GcConfig `yaml:"gc"`

	// Proxies make the repositories under a prefix a pull-through cache of
	// another registry.
	Proxies []ProxyConfig `yaml:"proxies"`
}

// ProxyConfig is one pull-through cache.
type ProxyConfig struct {
	// Prefix is the repositories that are the cache: `docker.io` covers
	// `docker.io/library/ubuntu`, and so does a request for `library/ubuntu`
	// with `ns=docker.io`, which is how a client asks a mirror. Empty covers
	// every repository, which makes the deployment a mirror and nothing else.
	Prefix string `yaml:"prefix"`

	// Upstream is the registry's URL: `https://registry-1.docker.io`.
	Upstream string `yaml:"upstream"`
	// Upstreams are tried in order on transport failures or HTTP 5xx.
	// Each has its own auth; mutually exclusive with Upstream and Auth.
	Upstreams []ProxyUpstreamConfig `yaml:"upstreams"`

	// Remote is the upstream repository the prefix stands for; empty maps
	// what follows the prefix to itself.
	Remote string `yaml:"remote"`

	// Hosts are names this deployment is reached by, `dockerhub.example.com`,
	// that make a request for `library/ubuntu` one for the prefix's
	// `library/ubuntu`: for a client that is given a mirror by host and does
	// not say `ns`. A port in the request is not compared. The reverse proxy
	// in front has to pass the Host the client asked for.
	Hosts []string `yaml:"hosts"`

	// Auth is how the single Upstream is asked; none is anonymously.
	// With Upstreams, configure auth on each entry instead.
	Auth ProxyAuthConfig `yaml:"auth"`

	// Username, Password and TokenFile are where `auth` used to be. They are
	// kept only so that a configuration still carrying them is refused rather
	// than read as anonymous.
	Username  string `yaml:"username,omitempty"`
	Password  string `yaml:"password,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`

	// TagTtl is how long a tag is served from the cache before the upstream
	// is asked again; zero is five minutes.
	TagTtl time.Duration `yaml:"tag_ttl"`

	// TagMaxStale is how long after the upstream last confirmed a tag it is
	// still served while the upstream is failing; past it the pull fails.
	// Zero is no bound, which is what a cache is for.
	TagMaxStale time.Duration `yaml:"tag_max_stale"`

	// ReferrersTtl is how long a referrers list is served from what the
	// upstream last answered before it is asked again. It is also how long
	// a signature the upstream removed can still be listed. Zero is TagTtl.
	ReferrersTtl time.Duration `yaml:"referrers_ttl"`

	// ReferrersMaxStale is how old the upstream's last answer about a
	// referrers list may be and still be served while the upstream is
	// failing; past it the request fails rather than vouch for a list
	// nobody has checked. Zero is an hour.
	ReferrersMaxStale time.Duration `yaml:"referrers_max_stale"`

	// Retention is how long the cache keeps what nobody pulls; zero keeps
	// it until a full collection finds it unreferenced.
	Retention time.Duration `yaml:"retention"`

	// Verify makes the cache serve an image from this upstream only when it
	// is signed by somebody it trusts; unset serves what the upstream has.
	Verify ProxyVerifyConfig `yaml:"verify"`
}

// ProxyUpstreamConfig is one ordered origin, with its own credential.
// An omitted Auth is anonymous; no credential is inherited from the proxy.
type ProxyUpstreamConfig struct {
	URL  string          `yaml:"url"`
	Auth ProxyAuthConfig `yaml:"auth"`
}

// ProxyVerifyConfig is who a pull-through cache trusts to sign the images it
// serves: a Notary Project (notation) signature whose chain ends at one of
// Roots, by a signer whose subject is one of Identities. Nothing is asked of
// the network: revocation is not checked.
type ProxyVerifyConfig struct {
	// Mode is `require`, the default, which refuses an image that does not
	// verify, or `audit`, which serves it and says so.
	Mode string `yaml:"mode"`

	// Roots are PEM files of the root CAs a signer's chain must end at: the
	// root, not an intermediate.
	Roots []string `yaml:"roots"`

	// Identities are the subjects a signing certificate may have, as
	// distinguished names with at least C, ST and O: `C=KR, ST=Seoul,
	// O=Holiday Robotics, CN=Image Signer`. `*` is any the roots issued.
	Identities []string `yaml:"identities"`

	// TSARoots are PEM files of the root CAs a timestamp authority's chain
	// must end at. A signature whose certificate has expired is accepted only
	// with a timestamp they vouch for, from within the certificate's
	// validity; one whose certificate is valid needs none.
	TSARoots []string `yaml:"tsa_roots"`
}

// IsSet is whether anything is said.
func (c ProxyVerifyConfig) IsSet() bool {
	return c.Mode != "" || len(c.Roots) > 0 || len(c.Identities) > 0 || len(c.TSARoots) > 0
}

// ProxyAuthConfig is the credential a pull-through cache asks its upstream
// with, by kind.
//
// A value marked SECRET is a [Secret]: written as it is, or `${file:/path}`,
// the file's content without the whitespace around it, RE-READ WHEN IT CHANGES
// -- replaced by a rename, which is how Kubernetes updates a mounted Secret --
// so a rotated credential is used without a restart. `${env:NAME}` is read
// once, when the configuration is.
type ProxyAuthConfig struct {
	// Kind is `password` or `bearer`; empty is no credential at all.
	//
	// `password` answers the upstream's challenge with Username and Password:
	// Basic, or a token from the realm it names. Docker Hub's access tokens,
	// `dckr_pat_...`, are a password.
	//
	// `bearer` sends Token as `Authorization: Bearer` from the first request.
	// It is not the token a registry hands out after a challenge; that
	// exchange is `password`'s. It is a credential put in place out of band —
	// minted against a device certificate, say, and replaced before it
	// expires — for an upstream that expects one it never issued.
	Kind string `yaml:"kind"`

	// Username is `password`'s.
	Username string `yaml:"username"`
	// Password is `password`'s. SECRET.
	Password Secret `yaml:"password"`
	// Token is `bearer`'s. SECRET.
	Token Secret `yaml:"token"`
}

func (c ProxyAuthConfig) IsSet() bool {
	return c.Kind != "" || c.Username != "" || !c.Password.IsZero() || !c.Token.IsZero()
}

// StorageConfig says where blobs and manifests are kept.
type StorageConfig struct {
	// Driver is `os`, `s3` or `memory`.
	Driver string `yaml:"driver"`

	Os OsStorageConfig `yaml:"os"`
	S3 S3StorageConfig `yaml:"s3"`

	Upload   UploadConfig   `yaml:"upload"`
	Redirect RedirectConfig `yaml:"redirect"`

	// Routes put the repositories under a prefix on another store; the one
	// above holds everything no route covers. The longest prefix wins, and a
	// prefix covers the names that continue it after a slash.
	Routes []StorageRouteConfig `yaml:"routes"`
}

type StorageRouteConfig struct {
	Prefix string `yaml:"prefix"`

	Driver string          `yaml:"driver"`
	Os     OsStorageConfig `yaml:"os"`
	S3     S3StorageConfig `yaml:"s3"`
}

type OsStorageConfig struct {
	// Root is the directory flob keeps everything under.
	Root string `yaml:"root"`
}

// S3StorageConfig is a bucket on S3 or anything that speaks it with
// conditional writes: MinIO, and not every other.
type S3StorageConfig struct {
	// Endpoint is the service's URL; empty is AWS in Region.
	Endpoint string `yaml:"endpoint"`

	// PublicEndpoint is the URL clients reach for a redirect, when it is not
	// the one cr reaches: a CDN, a public hostname.
	PublicEndpoint string `yaml:"public_endpoint"`

	Region string `yaml:"region"`
	Bucket string `yaml:"bucket"`

	// Prefix is where in the bucket this deployment keeps everything.
	Prefix string `yaml:"prefix"`

	AccessKeyId     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
	SessionToken    string `yaml:"session_token"`

	// Credentials holds the three above as one set, instead of them: the JSON
	// an AWS `credential_process` prints, with `AccessKeyId`,
	// `SecretAccessKey`, and optionally `SessionToken` and `Expiration`. As
	// `${file:/path}` it is RE-READ WHEN IT CHANGES, so temporary credentials
	// are replaced without a restart, all three at once. See [S3Credentials].
	Credentials S3Credentials `yaml:"credentials"`

	// PathStyle addresses the bucket in the path rather than the host, which
	// MinIO and most S3-compatible servers want.
	PathStyle bool `yaml:"path_style"`

	// PartSize is how much of an upload is buffered per part; zero is 16 MiB.
	PartSize int64 `yaml:"part_size"`

	// SpoolDir is where a blob is written in full before it is uploaded:
	// one whose size is not known before it is read, or any on a service
	// that does not check `x-amz-checksum-sha256`; empty is the system's
	// temporary directory. It holds the largest such blob times the uploads
	// in flight, and on a memory-backed filesystem that is memory.
	SpoolDir string `yaml:"spool_dir"`
}

// UploadConfig controls staged and direct uploads.
type UploadConfig struct {
	// Direct is off (default), optional or required for blob uploads.
	Direct string `yaml:"direct"`
	// DirectKeyFile holds the shared signing key for direct completion tickets.
	DirectKeyFile string `yaml:"direct_key_file"`

	// TTL is how long an upload nobody appends to survives; zero is 24 hours.
	TTL time.Duration `yaml:"ttl"`

	// Retention is how long a finished upload's receipt is kept, so a retried
	// final PUT gets the same answer; zero is 24 hours.
	Retention time.Duration `yaml:"retention"`
}

// RedirectConfig is whether a blob GET is sent to the object store.
type RedirectConfig struct {
	// Enabled answers a blob GET with a 307 to a presigned URL when the
	// store can sign one. Only S3 can.
	Enabled bool `yaml:"enabled"`

	// Ttl is how long a presigned URL is good for; zero is 15 minutes.
	Ttl time.Duration `yaml:"ttl"`
}

// GcConfig is the collection that runs on its own: expired uploads, untagged
// manifests, and retention rules.
type GcConfig struct {
	// Every is how often it runs; zero is an hour, and a negative duration
	// never runs it.
	Every time.Duration `yaml:"every"`

	// Untagged is how old a manifest nothing tags, holds or refers to must be
	// before it is deleted; zero keeps them.
	Untagged time.Duration `yaml:"untagged"`

	// Orphaned is the grace after an absent subject becomes a GC candidate;
	// zero disables orphan collection independently of Untagged.
	Orphaned time.Duration `yaml:"orphaned"`

	// Delay is how long a blob must have been in a repository before a full
	// collection's sweep erases it, so that a push in flight keeps its blobs;
	// zero is an hour, and a negative duration erases at once.
	Delay time.Duration `yaml:"delay"`

	// FullEvery is how often a full collection, which also sweeps every
	// repository's store, runs on its own; zero never. `POST /admin/gc` and
	// `cr gc --full` run one when asked.
	FullEvery time.Duration `yaml:"full_every"`
}
