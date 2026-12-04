import { field, type VgiDataType, type VgiField } from "@query-farm/vgi";

export const CATALOG_NAME = "rdap";
export const VERSION = "0.1.0";
export const SOURCE_URL = "https://github.com/Query-farm/vgi-rdap";
export const SCHEMA_CATEGORIES = [
  {
    name: "validation",
    title: "Resource validation",
    description: "Classify domains, IP networks and ASNs without network access.",
  },
  {
    name: "registration",
    title: "Registration data",
    description: "Resolve registry records and their embedded contacts, events and nameservers.",
  },
] as const;
export type Category = (typeof SCHEMA_CATEGORIES)[number]["name"];
export const keywordsArray = (words: string) =>
  JSON.stringify(
    words
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
export function objectTags(options: {
  title: string;
  category: Category;
  keywords: string;
  docLlm: string;
  docMd: string;
}): Record<string, string> {
  return {
    "vgi.title": options.title,
    "vgi.category": options.category,
    "vgi.keywords": keywordsArray(options.keywords),
    "vgi.doc_llm": options.docLlm,
    "vgi.doc_md": options.docMd,
  };
}
export function column(name: string, type: VgiDataType, comment: string, nullable = true): VgiField {
  return field(name, type, nullable, new Map([["comment", comment]]));
}
export const CATALOG_COMMENT =
  "Current domain, IP network and ASN registration records resolved through IANA RDAP bootstrap, with typed dates, status values, nested contacts, nameservers and source provenance.";
export const CATALOG_DOC_LLM =
  "RDAP registration data for DuckDB. Normalize domains, IP/CIDR addresses and ASNs locally, then join rows to current registration data and embedded contacts. Readers accept per-row positional query values and named ttl_seconds/timeout_ms options. Registration output includes provenance, HTTP status, cache state, timestamps and error. IANA bootstrap resolves the authoritative service using longest matching keys. Embedded jCard emails/phones remain lists and nested entities retain parent/depth. Anonymous HTTPS queries use bounded responses, redirects, per-origin pacing and retries; public DNS addresses are validated and pinned before connecting. Only an explicitly configured loopback fixture origin can use local HTTP. Cache and request budget apply per worker process. Missing or redacted identity is unknown, not a risk verdict; registration country is not geolocation. Current records are not historical WHOIS or a bulk registry dataset. See function metadata for failure and cache semantics.";
export const CATALOG_DOC_MD =
  "# RDAP registration data in SQL\n\nJoin a domain watchlist or an IP/ASN summary to current registry records without maintaining a WHOIS parsing script. The worker handles IANA authority discovery, typed results, embedded jCard contacts, bounded caching and per-origin pacing.\n\nOffline normalization prepares mixed resource columns for live enrichment; child relations expose embedded contacts, timestamps and name-server records. Failures remain queryable as rows. Preserve absent identity as unknown; `redaction_declared` indicates explicit declarations only.\n\nThe protocol sources are [IANA bootstrap](https://data.iana.org/rdap/), [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224), [RDAP queries, RFC 9082](https://www.rfc-editor.org/rfc/rfc9082), and [RDAP responses, RFC 9083](https://www.rfc-editor.org/rfc/rfc9083). This is current public registration information, not historical WHOIS, geolocation, availability checking or a bulk-data service. Respect each authority's usage terms.";
export const SCHEMA_COMMENT = "Normalize resource identifiers and join them to current RDAP registration records.";
export const SCHEMA_DOC_LLM =
  "The main schema provides offline normalization and batched registration readers usable with LATERAL joins. NULL/invalid lookup inputs yield an error row. Successful child readers may return no rows; use LEFT JOIN LATERAL to preserve the source relation. ttl_seconds=0 forces revalidation; timeout_ms bounds the entire lookup. All readers share a bounded process-local cache. Materialize results for reproducible analysis.";
export const SCHEMA_DOC_MD =
  "## main\n\nReaders work on literals and correlated resource columns, returning typed registration data or embedded child records.\n\nNamed options control cache age and deadline. Use `LEFT JOIN LATERAL ... ON true` to retain successful objects with no child records. Missing registration identity remains unknown.";
export const AGENT_TEST_TASKS = [
  {
    name: "normalize_asn",
    prompt: "Use the rdap worker to normalize AS15169. Return its normalized value as normalized.",
  },
  ...["lookup", "entities", "events", "nameservers"].map((name) => ({
    name: `invalid_${name}`,
    prompt: `Use rdap.main.${name} to diagnose the input https://not-a-query.example. Return the error column. Do not fetch a real resource.`,
  })),
];
export const CATALOG_TAGS: Record<string, string> = {
  "vgi.title": "RDAP Registration Data",
  "vgi.subtitle": "Join domains, IPs and ASNs to registry records, embedded contacts and registration events.",
  "vgi.doc_llm": CATALOG_DOC_LLM,
  "vgi.doc_md": CATALOG_DOC_MD,
  "vgi.source_url": SOURCE_URL,
  "vgi.icon_url": "https://query.farm/media-kit/products/vgi/vgi-logo.png",
  "vgi.license": "0BSD",
  "vgi.author": "Query.Farm",
  "vgi.copyright": "Copyright 2026 Query Farm LLC",
  "vgi.keywords": keywordsArray(
    "RDAP, WHOIS, IANA, domain registration, IP network, ASN, abuse contact, registrar, DuckDB",
  ),
  "vgi.support_contact": `${SOURCE_URL}/issues`,
  "vgi.support_policy_url": `${SOURCE_URL}#support`,
  "vgi.agent_test_tasks": JSON.stringify(AGENT_TEST_TASKS),
};
export const SCHEMA_TAGS: Record<string, string> = {
  "vgi.title": "RDAP Functions",
  domain: "registration",
  "vgi.keywords": keywordsArray("RDAP, domain, IP, ASN, registration, lookup, jCard"),
  "vgi.doc_llm": SCHEMA_DOC_LLM,
  "vgi.doc_md": SCHEMA_DOC_MD,
  "vgi.categories": JSON.stringify(SCHEMA_CATEGORIES),
};
