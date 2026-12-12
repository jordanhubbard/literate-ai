# Reference HTTP shared cache

The explicitly started reference service implements the artifact-byte protocol in
[accepted ADR 0044](../decisions/0044-action-dag-and-shared-cache.md).
It uses the existing local shared-cache owner for committed publication, quota,
retention and safe file access. It stores opaque bytes; a hit grants no acceptance,
build, package, release or deployment authority. Consumers still verify the current
complete manifest, payload hash and their own target/ABI/provenance requirements.

## Start an instance

Use an installed framework Python environment. Supply an existing private
`SharedCacheConfiguration` JSON file (the
`urn:literate-ai:schema:v2:shared-cache-configuration` contract), a private absolute
physical cache-root path with no symlink ancestors, and independently generated
reader and writer secrets through the environment. Credentials must be distinct,
16–8,192 printable ASCII characters; do not put them in Git, shell arguments or
the configuration JSON. The JSON's `credential_reference` is an opaque client-side
resolver reference, not a server secret. Resolve each client's reference privately.

A portable configuration example is below. Replace the example endpoint and
private resolver reference before deployment; no credential material belongs here.

```json
{
  "schema": "urn:literate-ai:schema:v2:shared-cache-configuration",
  "scope": "team",
  "namespace": "team-cache",
  "local_root_reference": "shared-cache",
  "policies": [
    {
      "schema": "urn:literate-ai:schema:v2:shared-cache-namespace-policy",
      "namespace": "package",
      "mode": "read-write"
    }
  ],
  "maximum_bytes": 1073741824,
  "retention_seconds": 604800,
  "endpoint": "https://cache.example/cache",
  "tls_required": true,
  "credential_reference": "cache/team-writer"
}
```

Use the same scope and configured namespace on all clients. A read-only client
selects `read-only` policies and its own private reader credential reference;
these permission differences preserve the shared storage identity.

```sh
python -m literate_ai.adapters.cache.http_reference \
  --configuration /private/cache-configuration.json \
  --root /private/cache-root --port 8765
```

The operator supplies `LITAI_CACHE_READER_TOKEN` before startup. Supply
`LITAI_CACHE_WRITER_TOKEN` to permit writes, or leave it absent for a read-only
service. Each configured artifact namespace's access policy independently governs
writes; a writer secret cannot bypass a read-only namespace. Writers can read;
reader secrets cannot write. Authorization is checked before path/body processing.
No credentials, request paths, payloads or raw failures enter service logs.

The listener always binds IPv4 loopback. Remote deployments require a separately
operated HTTPS reverse proxy on the shared host. Keep client `tls_required: true`,
forward the exact configured endpoint path and Authorization/If-None-Match headers,
disable redirects and shared response caching, enforce finite upstream connection,
header/body and deadline limits, and restrict reachability to the intended clients.
Do not expose the loopback HTTP port directly to a LAN. This command installs no
service, proxy, firewall rule or listener outside loopback. Run it as an unprivileged
user with a dedicated private root and one active instance per root. Stop through
the operator's foreground interrupt or supervisor; restart discards pending uploads
and preserves committed entries.

Use one instance/root/configuration/credential pair per writer group. It enforces a
group budget, not individual-machine quotas within a shared writer credential.
Separate instances and roots are required when writers require separate quotas.

## Paths and immutable publication

For endpoint `https://cache.example/cache`, configured namespace `team-cache` and
artifact namespace `package`, the exact paths are:

```text
/cache/team-cache/package/objects/<64 lowercase SHA-256 hex digits>
/cache/team-cache/package/manifests/<64 lowercase key digest>.json
```

Only configured artifact namespaces are served. Query strings, escaped path
segments, traversal, extra separators and alternate digest spellings refuse.
GET returns exact identity-encoded bytes, or 404 for absent/expired manifests.
Authentication is required for every GET and PUT. All responses use `no-store`.

Writers PUT the complete payload first, then the canonical manifest JSON. Both
requests require exactly one `If-None-Match: *` and a single bounded decimal
Content-Length. Chunked/ambiguous framing and encoded request bodies refuse.
Objects must hash to their URL digest. The manifest's namespace/key must match
its URL, its configuration must match the local owner, and its size/hash must
match the already uploaded object. Package/container target, ABI and SBOM fields
remain mandatory. Manifests without payloads refuse.

Creation returns 201. An existing identical entry returns 412, which the existing
HTTP client follows with a GET and exact byte comparison. A different manifest
under the same key refuses before eviction or replacement. Corrupt objects and
unsafe local paths refuse. Publication reuses the local owner's atomic writes
and locks; readers can observe misses during eviction and must never infer success
from status alone. Repeating an exact expired manifest can renew it through the
same local retention owner. Concurrent identical writers are idempotent while
their entries remain in the bounded cache; eviction or staging expiry can require
a fresh explicit publication attempt.

## Resource bounds

`maximum_bytes` bounds committed object-plus-manifest inventory **per configured
artifact namespace**, with the local owner's existing bounded inventory and oldest
entry eviction. It is not one aggregate quota across all configured namespaces.
Expired manifests are misses on reads; writes reclaim expired entries and objects
unreferenced by any retained manifest. Raw content-addressed object GETs can still
see such objects before reclamation. Reads do not renew retention.

Pending payloads stay in memory, never in an unbounded disk spool. Defaults are
64 MiB total pending bytes, 1,024 pending objects, 60-second pending lifetime,
64 MiB maximum individual object, four connections, and a 30-second socket lifetime.
Expiry is collected lazily on subsequent requests without renewing entries on GET.
Interrupted uploads create no pending/committed partial object. Restart loses only
pending data. Capacity pressure refuses rather than queueing more application work.

Flags expose `--pending-bytes` (up to 4 GiB), `--maximum-object-bytes` (up to 1 GiB,
also bounded by pending and committed policy), `--pending-seconds` (up to 3,600),
`--maximum-connections` (up to 32), and `--deadline-seconds` (up to 300). Manifest
requests are capped at 1 MiB. The connection bound applies before starting handler
threads; excess connections close. The socket lifetime covers trickle headers and
bodies, including authenticated requests. It does not cancel an already executing
local publication: a disconnected client must treat the result as uncertain and
re-read exact bytes.

Provision memory for pending payloads **plus** concurrent request/response buffers,
manifest buffers and the local owner's bounded inventory. Each connection can hold
an object body and copies during verification/publication; the pending byte quota
alone is not the process-memory bound. Disk peak includes local atomic-write
temporaries in addition to committed inventory and filesystem overhead. Provision
these headrooms before raising budgets for real native artifacts. This reference
buffers complete objects and is not a streaming multi-tenant cache appliance.

## FreeBSD native unit cache keying

Native FreeBSD build units (`buildworld`, `buildkernel`, `port-origin`, and
`retained-unit`) are keyed by `FreeBsdNativeUnitCacheInput` in
`literate_ai.contracts.freebsd_unit_cache` and accessed through
`FreeBsdUnitSharedCache` in `literate_ai.adapters.cache.freebsd_units`:

- Every key binds Component coordinate and authoring identity, FreeBSD target
  name, architecture, release string, exact `FreeBsdToolchainIdentity`
  (compiler family/version, linker identity, FreeBSD ABI, sysroot digest, make
  identity), sorted flavor selectors, unit identifier, build options, observed
  source-input digest (`observe_freebsd_unit_inputs`, which hashes files and
  explicit symlink targets independently of checkout path or mtimes), dependency
  identities, output media type, and SBOM identity (mandatory for `package` and
  `container` namespaces).
- On lookup, `FreeBsdUnitSharedCache` validates every authority field of the
  relayed manifest (`namespace`, configuration identity, `key_identity`,
  `authority_identities`, `provider_identity`, `target_identity`,
  `abi_identity`, `sbom_identity`, `media_type`, `mode`, `size_bytes`) before
  downloading and full-rehashing the payload bytes. Any authority mismatch or
  corrupt payload fails closed.
- Operators can compute keys and exercise `put`/`get` directly with:

```sh
python -m literate_ai.adapters.cache.freebsd_units key \
  --input-json /private/unit-input.json --source-dir /path/to/unit-src

LITAI_CACHE_TOKEN="$WRITER_TOKEN" \
  python -m literate_ai.adapters.cache.freebsd_units put \
  --configuration /private/writer-cache.json \
  --local-root /private/worker-a-cache \
  --input-json /private/unit-input.json \
  --source-dir /path/to/unit-src \
  --artifact /private/unit-output.tar.zst

LITAI_CACHE_TOKEN="$READER_TOKEN" \
  python -m literate_ai.adapters.cache.freebsd_units get \
  --configuration /private/reader-cache.json \
  --local-root /private/worker-b-cache \
  --input-json /private/unit-input.json \
  --source-dir /path/to/unit-src \
  --artifact /private/unit-restored.tar.zst
```

## Operator HTTPS reverse-proxy reference

Production multi-worker deployments must terminate TLS in front of the loopback
`http_reference` listener. The reverse proxy MUST:

1. Serve TLS 1.2+ with valid certificates (`tls_required: true` on all clients)
   and bind `http_reference` exclusively to `127.0.0.1`.
2. Preserve exact URI paths (no normalization/rewriting), `Authorization`, and
   `If-None-Match` headers on every request, and forbid redirects (`proxy_redirect off`).
3. Disable proxy response caching and chunked upstream re-encoding so exact
   `Content-Length` framing and `Cache-Control: no-store` reach the service intact.
4. Enforce finite header, body, and upstream timeouts aligned with
   `--maximum-object-bytes` and `--deadline-seconds`, and keep credentials out
   of access/error logs.

Reference `nginx` location block:

```nginx
server {
    listen 443 ssl http2;
    server_name cache.example;
    ssl_certificate     /etc/ssl/cache.example/fullchain.pem;
    ssl_certificate_key /etc/ssl/cache.example/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    client_max_body_size 64m;
    client_body_timeout  30s;
    send_timeout         30s;

    location ^~ /cache/ {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_redirect off;
        proxy_cache off;
        proxy_request_buffering on;
        proxy_buffering off;
        proxy_connect_timeout 5s;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
        proxy_set_header Host $host;
        proxy_set_header Authorization $http_authorization;
        proxy_set_header If-None-Match $http_if_none_match;
        proxy_set_header Accept-Encoding identity;
    }
}
```

## Qualification boundary

Real loopback HTTP tests exercise the existing client and
`FreeBsdUnitSharedCache` with cold/warm/read-only, corrupt and conflicting
entries, identical concurrent writers, authentication/path/framing refusal,
committed and pending quotas, expiry, interrupted bodies, slow headers, and
simulated multi-worker unchanged-rerun and compatible-update workflows. Final
two-physical-FreeBSD-worker throughput speedup qualification (e.g.,
`mudflap-freebsd` + `daemon-freebsd` over TLS) remains an operator hardware gate
against real `buildworld`, `buildkernel`, and poudriere workloads.
