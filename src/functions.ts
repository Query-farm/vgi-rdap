import {
  batchFromColumns,
  bool,
  defineRowTransformFunction,
  defineScalarFunction,
  FunctionStability,
  field,
  int32,
  int64,
  list,
  parentRowsMetadata,
  schema,
  struct,
  timestampMicros,
  utf8,
  type VgiField,
} from "@query-farm/vgi";
import { CLIENT, type Lookup } from "./client.ts";
import { column, objectTags } from "./meta.ts";
import { entitiesOf, eventsOf, nameserversOf, recordOf } from "./parse.ts";
import { classifyQuery } from "./query.ts";

const STRING = utf8();
const STRINGS = list(field("item", STRING, false));
const TS = timestampMicros("UTC");
const BASE: VgiField[] = [
  column("query", STRING, "Original query, including NULL or invalid values."),
  column("normalized_query", STRING, "Normalized ASCII domain, canonical IP/CIDR or decimal ASN."),
  column("object_class", STRING, "domain, ip or autnum; NULL when input is invalid."),
  column("authority_url", STRING, "HTTPS RDAP base selected by IANA bootstrap longest matching key."),
  column("bootstrap_published_at", STRING, "IANA's publication timestamp from the bootstrap document."),
  column(
    "bootstrap_stale",
    bool,
    "True when a failed bootstrap refresh used a cached snapshot, at most seven days old.",
    false,
  ),
  column("source_url", STRING, "Final requested RDAP URL after HTTP redirects; NULL before resolution."),
  column("http_status", int32, "RDAP object's HTTP response status; cached bodies retain their original status."),
  column("validation_status", int32, "Latest validation response, including 304; NULL on a fresh cache hit."),
  column("from_cache", bool, "True for a cache hit, 304 revalidation or shared concurrent response.", false),
  column("cache_status", STRING, "none, miss, hit, revalidated or shared.", false),
  column("fetched_at", TS, "Time the retained response body was fetched."),
  column("validated_at", TS, "Time the retained body was last fetched or revalidated."),
  column("error", STRING, "Failure code such as invalid_query, not_found, timeout or http_429; NULL on success."),
];
const RECORD: VgiField[] = [
  column("handle", STRING, "Registry's object handle."),
  column("ldh_name", STRING, "ASCII domain name from the response."),
  column("unicode_name", STRING, "Unicode domain name when supplied."),
  column("network_name", STRING, "Network or ASN name supplied by the registry."),
  column("network_type", STRING, "Registry-specific allocation or assignment type."),
  column("country", STRING, "Registry country field; not IP geolocation or verified owner residence."),
  column("start_address", STRING, "First IP address in the returned allocation."),
  column("end_address", STRING, "Last IP address in the returned allocation."),
  column("ip_version", STRING, "v4 or v6 when returned."),
  column("asn_start", int64(), "First ASN in the allocation; unsigned 32-bit values fit `BIGINT`."),
  column("asn_end", int64(), "Last ASN in the allocation."),
  column("parent_handle", STRING, "Registry's enclosing allocation handle."),
  column("statuses", STRINGS, "Status strings as published, without interpreting them as risk scores.", false),
  column("registration_ts", TS, "First registration event timestamp, or NULL when absent/invalid."),
  column("expiration_ts", TS, "First expiration event timestamp, or NULL when absent/invalid."),
  column("last_changed_ts", TS, "First last-changed event timestamp, or NULL when absent/invalid."),
  column("registrar_name", STRING, "First registrar entity's formatted name, when supplied."),
  column(
    "redaction_declared",
    bool,
    "True for explicit RDAP redacted entries on the object or embedded entities; false does not prove completeness.",
    false,
  ),
  column("raw_json", STRING, "Full successful RDAP response as JSON text, preserving notices and untyped extensions."),
];
const ENTITY: VgiField[] = [
  column("entity_handle", STRING, "Handle of this embedded entity."),
  column("parent_handle", STRING, "Handle of its containing object or entity."),
  column("depth", int32, "Zero for a direct entity, increasing for nested embedded entities.", false),
  column("roles", STRINGS, "Published entity roles, including registrar or abuse.", false),
  column("full_name", STRING, "First jCard fn value."),
  column("organization", STRING, "First jCard org value; structured components joined with semicolons."),
  column("emails", STRINGS, "Every embedded jCard email value; no extra entity URL is fetched.", false),
  column("phones", STRINGS, "Every embedded jCard tel value.", false),
  column(
    "redaction_declared",
    bool,
    "Explicit redacted entries on this entity; absence is not proof of unredacted data.",
    false,
  ),
  column("raw_jcard", STRING, "Original embedded jCard as JSON text, preserving repeated or untyped properties."),
];
const EVENT: VgiField[] = [
  column("action", STRING, "Published eventAction, for example registration or expiration."),
  column("actor", STRING, "Published eventActor, if present."),
  column("event_ts", TS, "Parsed RFC3339 timestamp, or NULL for an invalid date."),
  column("raw_date", STRING, "Original eventDate string for diagnostics."),
];
const NAMESERVER: VgiField[] = [
  column("ldh_name", STRING, "Nameserver ASCII name."),
  column("unicode_name", STRING, "Nameserver Unicode name."),
  column("handle", STRING, "Nameserver handle."),
  column("ipv4", STRINGS, "IPv4 addresses embedded in the registration record; no DNS lookup.", false),
  column("ipv6", STRINGS, "IPv6 addresses embedded in the registration record; no DNS lookup.", false),
];

function sqlType(f: VgiField): string {
  if (f.type.typeId === 2) return (f.type as { bitWidth?: number }).bitWidth === 64 ? "BIGINT" : "INTEGER";
  return (
    ({ 5: "VARCHAR", 6: "BOOLEAN", 10: "TIMESTAMPTZ", 12: "VARCHAR[]" } as Record<number, string>)[f.type.typeId] ??
    "VARCHAR"
  );
}

type Row = Record<string, unknown>;
type Args = { ttl_seconds: number; timeout_ms: number };
const COMMON_DOC =
  "Per-row input query accepts a domain, IPv4/IPv6 address or CIDR, or an ASN such as AS15169. IANA bootstrap chooses the authority. Named ttl_seconds defaults to 3600 (0 forces revalidation), timeout_ms to 10000 (100..60000). One failure row preserves NULL, malformed, missing and rate-limited inputs. Results and per-origin pacing are shared within a worker process, not across replicas or restarts. Default pacing is one request per second per origin, at most three attempts and five HTTP redirects. The process permits 1000 uncached resource lookups before returning lookup_budget_exhausted; configure RDAP_MAX_LOOKUPS_PER_PROCESS explicitly for larger sessions. Cache state may vary between HTTP replicas. No identity should be inferred from missing or redacted fields. Anonymous RDAP only; no domain availability or geolocation claim.";

const READER_DOCS: Record<string, string> = {
  lookup:
    "Exactly one row per input, on success or failure. IP records expose network_name, start_address, end_address and ip_version; ASN records expose asn_start/asn_end as `BIGINT`; domain records expose ldh_name, unicode_name and registrar_name. Fields inapplicable to an object class remain NULL. Country is registry metadata, not geolocation. registration_ts, expiration_ts and last_changed_ts are the first matching event dates as UTC `TIMESTAMPTZ`; absent or invalid dates are NULL. raw_json preserves the complete successful response.",
  entities:
    "One row per embedded entity, recursively traversing nested entities. Flattening retains every email and phone; raw_jcard preserves repeated properties. No external entity links are followed. redaction_declared only detects explicit declarations.",
  events:
    "One row per event in the current object's events array; this is not a historical snapshot service. action preserves the published eventAction, including extension values. Common values include registration, expiration, last changed, last update of RDAP database and transfer; do not assume this list is exhaustive. actor is the optional eventActor. event_ts converts a valid RFC3339 eventDate to UTC `TIMESTAMPTZ` with microsecond precision; missing or invalid dates are NULL and raw_date preserves the original text.",
  nameservers:
    "One row per nameserver embedded in a domain registration record. IP/CIDR and ASN records normally have no nameservers and return zero successful rows. ldh_name is the ASCII name, unicode_name its optional Unicode spelling, and handle the registry handle. ipv4 and ipv6 are arrays of addresses embedded by the registry, not live DNS answers. No DNS resolution is performed.",
};

const specs = [
  {
    name: "lookup",
    title: "Look up registration data",
    description: "Resolve domains, IP networks and ASNs to typed RDAP registration rows using IANA bootstrap.",
    fields: RECORD,
    rows: (r: Lookup): Row[] => [{ ...recordOf(r.data), raw_json: r.error ? null : JSON.stringify(r.data) }],
    example:
      "SELECT query, network_name, start_address, end_address, country, error FROM rdap.main.lookup('8.8.8.8') ORDER BY query",
    angle: "Inspect a network allocation with provenance",
  },
  {
    name: "entities",
    title: "Flatten embedded RDAP contacts",
    description: "Flatten embedded RDAP entities and nested jCard contacts into typed rows.",
    fields: ENTITY,
    rows: (r: Lookup): Row[] => entitiesOf(r.data),
    example:
      "SELECT entity_handle, roles, organization, emails, error FROM rdap.main.entities('1.1.1.1') ORDER BY entity_handle",
    angle: "Inspect embedded network contacts and any lookup failure",
  },
  {
    name: "events",
    title: "Read registration events",
    description: "Return registration, expiration and change events as timestamped RDAP rows.",
    fields: EVENT,
    rows: (r: Lookup): Row[] => eventsOf(r.data),
    example: "SELECT action, event_ts FROM rdap.main.events('example.com') ORDER BY event_ts, action",
    angle: "Inspect registration history supplied in the current record",
  },
  {
    name: "nameservers",
    title: "Read registered nameservers",
    description: "Return nameservers and embedded IP addresses from the current RDAP registration record.",
    fields: NAMESERVER,
    rows: (r: Lookup): Row[] => nameserversOf(r.data),
    example: "SELECT ldh_name, ipv4, ipv6 FROM rdap.main.nameservers('example.com') ORDER BY ldh_name",
    angle: "List registered nameservers without performing DNS queries",
  },
];

export const readers = specs.map((spec) => {
  const output = schema([...BASE, ...spec.fields]);
  const readerDoc = READER_DOCS[spec.name] ?? "";
  const cardinality =
    spec.name === "lookup"
      ? ""
      : " Successful empty child sets produce zero rows; use LEFT JOIN LATERAL ... ON true to preserve the input.";
  const columnDocs = spec.fields.map((f) => `- ${f.name}: ${f.metadata.get("comment")}`).join("\n");
  const failed = Object.fromEntries(
    spec.fields.map((f) => [
      f.name,
      f.type.typeId === 12 ? [] : f.type.typeId === 6 ? false : f.name === "depth" ? 0 : null,
    ]),
  );
  return defineRowTransformFunction<Args>({
    name: spec.name,
    description: spec.description,
    args: { query: STRING },
    namedArgs: { ttl_seconds: int32, timeout_ms: int32 },
    argDefaults: { ttl_seconds: 3600, timeout_ms: 10000 },
    argDocs: {
      query: "Domain, IPv4/IPv6 address or CIDR, or ASN; NULL/invalid input returns an error row without a request.",
      ttl_seconds: "Maximum cache age in seconds (0..86400); 0 revalidates. Server cache policy can shorten this.",
      timeout_ms: "Whole-lookup deadline including bootstrap, queue wait, redirects and retries (100..60000 ms).",
    },
    argConstraints: { ttl_seconds: { ge: 0, le: 86400 }, timeout_ms: { ge: 100, le: 60000 } },
    inputRowsPerCall: 16,
    maxWorkers: 1,
    stability: FunctionStability.VOLATILE,
    onBind: () => ({ outputSchema: output }),
    process: async (params, batch, out) => {
      const inputs = Array.from((batch.getChildAt(0) ?? []) as Iterable<string | null>);
      const responses = await CLIENT.lookupBatch(inputs, params.args);
      const rows: Row[] = [];
      const parents: number[] = [];
      for (let i = 0; i < responses.length; i++) {
        const result = responses[i];
        if (!result) continue;
        const { data: _data, ...base } = result;
        let values: Row[];
        try {
          values = result.error ? [{ ...failed }] : spec.rows(result);
        } catch {
          values = [{ ...failed }];
          base.error = "invalid_record";
        }
        for (const value of values) {
          rows.push({ ...base, ...value });
          parents.push(i);
        }
      }
      const columns = Object.fromEntries(output.fields.map((f) => [f.name, rows.map((row) => row[f.name] ?? null)]));
      out.emit(batchFromColumns(columns, output), parentRowsMetadata(parents, rows.length));
    },
    tags: {
      ...objectTags({
        title: spec.title,
        category: "registration",
        keywords: "RDAP, WHOIS, domain, IP, ASN, registration, IANA, contacts, cache",
        docLlm: `${spec.description} ${COMMON_DOC} ${readerDoc}${cardinality} Columns: ${columnDocs}`,
        docMd: `## ${spec.name}(query, ttl_seconds := 3600, timeout_ms := 10000)\n\n${spec.description}\n\n${COMMON_DOC}\n\n${readerDoc}${cardinality}\n\n### Result columns\n\n${columnDocs}\n\n See [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083) for the source format and the README for exact cache, redaction and network boundaries.`,
      }),
      "vgi.result_columns_schema": JSON.stringify(
        output.fields.map((f) => ({ name: f.name, type: sqlType(f), description: f.metadata.get("comment") })),
      ),
      "vgi.executable_examples": JSON.stringify([
        {
          description: "Invalid inputs preserve an error row without network access",
          sql: `SELECT error FROM rdap.main.${spec.name}('https://not-a-query.example') ORDER BY error`,
          expected_result: [["invalid_query"]],
        },
      ]),
    },
    examples: [
      { sql: spec.example, description: spec.angle },
      {
        sql: `SELECT error FROM rdap.main.${spec.name}('https://not-a-query.example') ORDER BY error`,
        description: "Diagnose invalid resource input without network access",
      },
    ],
  });
});

export const classify = defineScalarFunction({
  name: "classify",
  description: "Classify and normalize domain names, IPv4/IPv6 addresses or CIDRs, and ASNs without network access.",
  params: { query: STRING },
  argDocs: {
    query:
      "Resource text; AS-prefixed and bare decimal numbers are ASNs. NULL returns NULL. URLs and scoped IPs are invalid.",
  },
  returns: struct([
    column("object_class", STRING, "domain, ip or autnum; NULL for invalid input."),
    column("normalized", STRING, "Normalized resource; NULL for invalid input."),
    column("valid", bool, "Whether the input has a supported valid syntax.", false),
  ]),
  compute: (batch) => Array.from((batch.getChildAt(0) ?? []) as Iterable<string | null>, classifyQuery),
  tags: {
    ...objectTags({
      title: "Classify RDAP queries",
      category: "validation",
      keywords: "RDAP, normalize, IDN, punycode, ASN, IPv6, CIDR, domain",
      docLlm:
        "classify(query) returns a `STRUCT` with object_class, normalized and valid. NULL returns NULL. AS15169 and 15169 normalize to autnum/15169; IPv6 is compressed and CIDR host bits are masked; IDNs become lower-case ASCII. Fully qualified domain names require at least two labels. Does not test registration or network reachability. Use it to validate URL-free resource columns before lookup.",
      docMd:
        "## classify(query)\n\nValidate resource syntax locally and return a typed `STRUCT`. It accepts domains, IPs/CIDRs and ASNs; a URL is not a domain query. Bare integers are ASNs. IDNs are converted to ASCII, and CIDR addresses are masked to the network. Valid syntax does not establish that an object is registered.",
    }),
    "vgi.executable_examples": JSON.stringify([
      {
        description: "Normalize an ASN",
        sql: "SELECT rdap.main.classify('AS15169').normalized AS normalized ORDER BY normalized",
        expected_result: [["15169"]],
      },
    ]),
  },
  examples: [
    {
      sql: "SELECT q, rdap.main.classify(q).object_class AS object_class, rdap.main.classify(q).normalized AS normalized FROM (VALUES ('AS15169'), ('8.8.8.8'), ('BÜCHER.de')) t(q) ORDER BY q",
      description: "Normalize a mixed list before registration lookups",
    },
  ],
});
