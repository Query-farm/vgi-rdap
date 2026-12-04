# RDAP registrations for DuckDB

Join domains, IP networks and ASNs to authoritative registration data from SQL.
This TypeScript VGI worker discovers registry endpoints through IANA bootstrap
files and returns typed records, embedded contacts, events and nameservers.

Version 0.1.0. Standalone releases run without installing Bun or Node.js.
See the [executed registration-audit tutorial](examples/registration-audit/report.html)
for a traffic join that preserves unknown networks and reconciles request counts.

## Attach a released worker

Use DuckDB 2.0.1 with VGI protocol 3.4. The release resolver selects the archive
for Linux x86-64/arm64, macOS arm64 or Windows x86-64:

```sql
SET allow_extension_repositories = 'allowed';
CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
WITH PREFIX 'https://duckdb-extensions.query.farm';
INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;
ATTACH 'rdap' (TYPE vgi, LOCATION 'github-auto://Query-farm/vgi-rdap@v0.1.0');
```

Archives, SHA-256 checksums, Sigstore signature bundles and build provenance are
available on the [release page](https://github.com/Query-farm/vgi-rdap/releases/tag/v0.1.0).
For resident HTTP operation, download the matching archive and run the executable
with the flags below; compilation is only needed when working from source.

## Build and attach

Requires Bun and uv for development. Build a standalone executable:

```sh
make compile
./dist/vgi-rdap-worker --http --host 127.0.0.1 --port 8000
```

In stock DuckDB 2.0.1, attach that resident process:

```sql
SET allow_extension_repositories = 'allowed';
CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
WITH PREFIX 'https://duckdb-extensions.query.farm';
INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;
INSTALL httpfs;
LOAD httpfs;

ATTACH 'rdap' (TYPE vgi, LOCATION 'http://127.0.0.1:8000');
SELECT normalized_query, network_name, start_address, end_address,
       country, source_url, error
FROM rdap.main.lookup('8.8.8.8');
```

On systems supporting the VGI Unix-socket launcher, `LOCATION
'launch:/absolute/path/to/dist/vgi-rdap-worker'` starts a resident worker for you.
The launcher path is tested with Haybarn 2.0.1rc3. Direct executable/stdio attachment
also works, but may start isolated processes between calls. Use **resident HTTP
or `launch:`** when you need a shared cache, pacing and lookup budget. Multiple
replicas have independent state and limits.

The default service binds to loopback. It is an unauthenticated worker endpoint;
keep it private or put authentication and access control in front of it before
exposing a hosted service. The outbound client makes anonymous RDAP requests and
has no API token configuration.

## SQL functions

All functions are in `rdap.main`.

| Function | Result |
| --- | --- |
| `classify(query)` | Local scalar STRUCT: `object_class`, `normalized`, `valid`; NULL input returns NULL |
| `lookup(query)` | One registration row per input, with network/domain/ASN fields and `raw_json` |
| `entities(query)` | Embedded entity rows, including nested entities, roles, every email/phone, parent handle and depth |
| `events(query)` | Current record's events with `TIMESTAMPTZ`, actor and original date text |
| `nameservers(query)` | Registered nameservers and embedded IPv4/IPv6 lists; no DNS resolution |

The four readers accept named `ttl_seconds := 3600` (0–86400) and
`timeout_ms := 10000` (100–60000). TTL is the maximum accepted cache age; server
cache policy can shorten it. Zero requests revalidation, using ETag or
Last-Modified when available. The timeout covers bootstrap, origin queueing,
redirects and retries for each lookup. A caller timing out does not cancel work
still needed by another caller.

Inputs may be an ASCII/Unicode domain, IPv4/IPv6 address, CIDR, `AS15169` or `15169`.
Domains are lowercased and converted to ASCII; IPv6 is compressed; CIDR host bits
are masked. Bare integers are ASNs, including the full unsigned 32-bit range,
returned in SQL as BIGINT. URLs, emails, scoped IPv6 and ambiguous numeric IP
spellings are invalid. Domains require at least two labels. Classification
validates syntax, not registration or reachability.

```sql
SELECT q, rdap.main.classify(q).normalized
FROM (VALUES ('BÜCHER.de.'), ('192.0.2.129/24'), ('AS15169')) t(q)
ORDER BY q;

SELECT t.ip, e.entity_handle, e.roles, e.emails, e.error
FROM (VALUES ('8.8.8.8')) t(ip)
LEFT JOIN LATERAL rdap.main.entities(t.ip) e ON true;
```

A reader failure produces one error row, preserving the input. Successful empty
child lists produce zero rows: use `LEFT JOIN LATERAL` to retain their parent.
NULL and malformed inputs produce `null_query` and `invalid_query` without HTTP.
Typical other errors include `no_authority`, `not_found` (404), `timeout`,
`lookup_budget_exhausted`, `destination_not_public`, `invalid_json`,
`invalid_record`, `response_too_large` and `http_<status>`. Check `error IS NULL`
before using registration fields. Invalid configuration and SQL argument
constraints fail at startup/bind rather than becoming data rows.

## Provenance and interpretation

Every reader carries `query`, `normalized_query`, `object_class`, `authority_url`,
`bootstrap_published_at`, `bootstrap_stale`, `source_url`, `http_status`,
`validation_status`, `from_cache`, `cache_status`, `fetched_at`, `validated_at`,
and `error`. Timestamps use UTC microseconds; malformed dates remain NULL.

`http_status` describes the retained object response. `validation_status` records
200/404 or conditional 304 for that fetch; it is NULL on a fresh cache hit.
`cache_status` is `none`, `miss`, `hit`, `revalidated` or `shared`. `from_cache`
includes concurrent shared responses. A 304 retains the body fetch timestamp and
advances its validation timestamp. Registry country is **not geolocation**.

Entity parsing preserves repeated jCard values; it does not follow remote entity
links or infer hidden identities. `redaction_declared` detects explicit `redacted`
entries; false does not establish that data is complete. `lookup.raw_json` preserves
notices, terms links and untyped extensions. `entities.raw_jcard` preserves the
original embedded contact card. Registration records and published contacts can
be incomplete or restricted; follow the serving registry's use terms.

The worker reads current registration objects. It does not supply historical
WHOIS snapshots, domain availability, recursive search, DNS answers, geolocation,
or a determination of who generated traffic. IANA authority selection uses the
longest matching domain suffix/IP prefix and narrowest matching ASN range. A
CIDR authority must cover the entire requested network. One deterministic secure
endpoint is selected from matching alternatives; cross-endpoint failover is not
implemented.

## Request, cache and resource limits

Defaults apply to one resident process:

- One request in flight per origin, at least 1 second between starts; four HTTP
  requests in flight across origins. 429 and 5xx use at most three attempts per
  hop and honor Retry-After, including HTTP dates. If the delay exceeds the
  caller's deadline, the call times out; later calls still honor origin cooldown.
- Five redirects; all hops and DNS answers are validated. HTTPS is required for
  public endpoints. Private, loopback, reserved and mapped/transition addresses
  are refused. The socket uses a checked DNS address while TLS verifies the
  original hostname. Credentials, cookies and authorization are not forwarded.
- 2 MiB limit on compressed and decompressed response bodies; bounded JSON depth,
  node count and embedded entity traversal. Oversized/complex data produces an
  error rather than silently truncated output.
- 1,000 uncached resource fetches/revalidations per process. Cache hits and shared
  in-flight requests do not consume another lookup; retries are independently
  bounded. Bootstrap fetches do not consume this resource budget.
- In-memory LRU cache: 2,048 records, 32 MiB accounting budget. Accounting estimates
  parsed overhead; this is not a hard RSS ceiling. Cache 200/404 responses,
  respect no-store/no-cache/max-age/Age, and merge 304 cache headers.
- IANA bootstrap refresh after 24 hours with ETag revalidation. On refresh failure,
  a cached snapshot may be used for up to seven days since its last successful
  validation, with `bootstrap_stale = true`. An exhausted caller deadline is not
  bypassed. Nothing is persisted to disk.

| Environment variable | Default | Accepted range / purpose |
| --- | --- | --- |
| `RDAP_ORIGIN_INTERVAL_MS` | `1000` | 100–60000; spacing per origin |
| `RDAP_MAX_LOOKUPS_PER_PROCESS` | `1000` | 1–100000; uncached resource budget |
| `RDAP_MAX_RESPONSE_BYTES` | `2097152` | 1024–8388608; raw and decoded cap |
| `RDAP_CACHE_ENTRIES` | `2048` | 1–10000 |
| `RDAP_CACHE_BYTES` | `33554432` | 1024–268435456; estimated accounting budget |
| `RDAP_BOOTSTRAP_BASE_URL` | `https://data.iana.org/rdap/` | HTTPS base ending in `/`, no credentials, query or fragment |
| `RDAP_LOCAL_ORIGINS` | empty | Exact loopback origins allowed for offline tests; does not permit private LAN hosts |

Deduplicate source inputs and materialize enrichment results before reusing them.
A process restart resets the budget/cache. Horizontally scaled services need
external coordination if they require an aggregate registry request ceiling.
These limits do not grant permission for bulk collection.

## Verification and provenance

```sh
make check                  # static checks, unit tests, SQL on all transports, metadata
make test-stock             # isolated executable, stock DuckDB, offline fixtures
make test-live              # three public lookups: 8.8.8.8, AS15169, example.com
make example-registration   # execute SQL and regenerate the tutorial
```

The initial implementation was verified on macOS arm64 using Bun 1.3.14,
Haybarn 2.0.1rc3 and stock DuckDB 2.0.1 with signed VGI extension `9773130dde`.
`make check` includes starter recipe tests; the metadata gate executes examples
and needs public RDAP access. Live verification is a small interoperability check,
not a load test or a complete survey of registries. CI checks Linux and Windows transports, compiled artifacts and the Docker image.
See [workflow results](https://github.com/Query-farm/vgi-rdap/actions) for the selected revision.

Initialized from official `vgi-starter-typescript` v1.4.1, commit
`0df9d374915bde9ed9608b9cce1952443a203676`; its unmodified baseline passed before
implementation. The starter's dependency ranges and lock resolution are retained:
VGI SDK 0.52.1, RPC 0.30.1, Arrow 21.1.1 (protocol 3.4).
`ipaddr.js` 2.5.0 adds IP parsing/range matching under the MIT license; see
[third-party notices](THIRD_PARTY_NOTICES.md). Worker code uses the [0BSD license](LICENSE).

Protocol references: [IANA bootstrap registries](https://www.iana.org/assignments/rdap-dns/rdap-dns.xhtml),
[bootstrap discovery (RFC 9224)](https://www.rfc-editor.org/rfc/rfc9224),
[queries (RFC 9082)](https://www.rfc-editor.org/rfc/rfc9082),
[responses (RFC 9083)](https://www.rfc-editor.org/rfc/rfc9083).

## Support

Report reproducible bugs and feature requests through [GitHub issues](https://github.com/Query-farm/vgi-rdap/issues).
Include the release version, engine version and a small redacted input.
Support is best effort with no SLA; the documented resource and format limits apply.
