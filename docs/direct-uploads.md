# Direct blob uploads to S3

A client that knows the digest and length can send the layer to object
storage. cr authorizes the push, signs the request and publishes the
repository reference. The client still pushes manifests and tags to cr.

## Configuration

Merge these fields into the existing [S3 configuration](operating.md).
Generate a private random key once (for example, run `umask 077` then
`openssl rand -out upload.key 32`). Mount the same file on all replicas.
The file contains at least 32 raw bytes. Replacing it requires restarting
the replicas and invalidates outstanding completion tickets.

```yaml
registry:
  storage:
    driver: s3
    upload:
      direct: optional
      direct_key_file: /run/secrets/upload.key
    redirect:
      enabled: true
      ttl: 15m
```

- `off` (default) serves ordinary OCI pushes.
- `optional` also accepts direct requests. Failure to prepare a direct
  upload never starts a proxied upload. Ordinary pushes are still allowed.
- `required` rejects ordinary blob upload POST, PATCH and PUT, including
  mount requests, across **all** storage routes. The handler does not read
  their bodies. A sender or buffering reverse proxy can still send bytes
  before seeing the rejection. Use a cooperating client for zero layer
  traffic. A route without direct upload support cannot accept new layers.

`redirect.enabled` controls downloads separately. It does not enforce
redirects on a store without presigning. The TTL applies to direct uploads
even when download redirects are off. Allow enough time to finish the PUT
and completion request. Keep clocks synchronized. Use HTTPS for both
origins. Clients must reach the S3 `public_endpoint` with its signed host,
path, headers and query intact. Protect URLs and tickets from logs and caches.
An issued URL remains usable until expiry or credential revocation, even if
the user loses push access. Completion checks push access again.

## Client protocol

1. Authenticate to cr with push permission. Send an empty
   `POST /v2/<name>/blobs/uploads/?direct&digest=sha256:<hex>&size=<bytes>`.
   A `201` means the blob is available. For `202`, require a registry-local
   completion path in `Location` and the JSON object below. Stop on missing
   fields, on `405` or on other errors. An ordinary OCI upload location alone
   does not indicate support.

   ```json
   {
     "url": "https://storage.example.org/...",
     "headers": {
       "Content-Length": ["1572864"],
       "Content-Type": ["application/octet-stream"],
       "X-Amz-Checksum-Sha256": ["<base64 of the raw SHA-256>"]
     },
     "token": "<completion ticket>"
   }
   ```

2. Use a separate HTTP client with no registry authorization, cookies or
   ticket. PUT the exact bytes to the returned storage URL with all supplied
   headers. Do not append a digest parameter or follow redirects. Only a
   single PUT up to 5 GiB is supported. No PATCH, resume or multipart.
3. After storage returns 2xx, send an empty authenticated PUT to the saved
   cr location with `Cr-Upload-Token` set to the ticket. Expect `201`.
   cr verifies repository, digest, size and expiry, inspects staging,
   copies inside the bucket if needed and creates a conditional reference.
   Retry a lost response with the same request before expiry. After expiry,
   prepare again. A digest alone never creates a reference in another
   repository.

## Storage and cleanup

Use a private bucket. Only cr should have general write access. The backend
must enforce the signed SHA-256 checksum, support HEAD, server-side copy,
strong ETags and conditional writes (including `If-None-Match: *` for
references). The checksum probe must reject a bad checksum with 400 and
accept a good one. It does not certify conditional writes.

Successful completion attempts to remove staging. Configure a bucket
lifecycle rule **only** for `<prefix>up/` to remove interrupted, replayed
or abandoned uploads, for example after one day for a 15-minute ticket.
Allow for in-flight transfers and copy time. Expire noncurrent versions
separately on versioned buckets. Ordinary upload TTL and receipt retention
do not clean these objects. Removing a reference does not reclaim shared
pool bytes. Never expire the pool by object age.

## Compatibility checks

Run `go test ./registry -run '^TestDirectUploadS3$' -count=1 -v` with
`CR_TEST_S3_ENDPOINT`, `CR_TEST_S3_BUCKET`, `CR_TEST_S3_ID` and
`CR_TEST_S3_SECRET` for a disposable path-style bucket in us-east-1.
Remove the test bucket afterwards. Set `CR_TEST_S3_EXPECT_REFUSAL=1`
only to verify refusal on an incompatible backend.

- VersityGW 1.12.0 (POSIX) accepted a 1,572,864-byte layer per PUT and
  returned the same bytes on GET. The in-process registry handler received
  empty control requests and returned a bodyless download redirect.
  A second repository retained access after deletion of the first reference.
- Ceph RGW 18.2.7 (Reef, local DBStore) stored a probe with an incorrect
  checksum. Preparation returned 405. Test the intended RGW release and
  storage configuration before enabling this on Ceph.
- BuildKit v0.35.2's vendored containerd registry pusher omitted size and
  digest on initial POST. With an external 202 Location it appended a digest
  query and sent no signed checksum header. In a 2 MiB replay test both the
  redirecting handler and destination could receive the full body with
  307 and 308. Stock pushes need the ordinary path. Docker Engine has not
  been tested with this extension.
