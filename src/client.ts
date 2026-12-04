import { checkedUrl, Flight, HttpClient, type HttpReply, integerEnv, RdapError } from "./http.ts";
import { array, type Obj, parseJson, text } from "./parse.ts";
import { classifyQuery, matchKey, type Query, registryKind } from "./query.ts";

type Bootstrap = { data: Obj; checkedAt: number; fetchedAt: number; etag: string | undefined };
type Entry = {
  reply: HttpReply;
  data: Obj;
  checkedAt: number;
  fetchedAt: number;
  maxAge: number;
  bytes: number;
  validationStatus: number;
};

function cacheAge(headers: Record<string, string>): number {
  const policy = headers["cache-control"] ?? "";
  if (/\bno-cache\b/i.test(policy)) return 0;
  const declared = policy.match(/(?:^|,)\s*max-age="?(\d+)/i)?.[1];
  const age = /^\d+$/.test(headers.age ?? "") ? Number(headers.age) : 0;
  return Math.max(0, (declared ? Number(declared) : 86400) - age) * 1000;
}
export type Lookup = {
  query: string | null;
  normalized_query: string | null;
  object_class: string | null;
  authority_url: string | null;
  bootstrap_published_at: string | null;
  bootstrap_stale: boolean;
  source_url: string | null;
  http_status: number | null;
  validation_status: number | null;
  from_cache: boolean;
  cache_status: string;
  fetched_at: bigint | null;
  validated_at: bigint | null;
  error: string | null;
  data: Obj;
};
export type LookupOptions = { ttl_seconds: number; timeout_ms: number };
type ClientConfig = {
  bootstrapBase: string;
  maxLookups: number;
  cacheEntries: number;
  cacheBytes: number;
  bootstrapTtlMs: number;
  bootstrapStaleMs: number;
  concurrency: number;
};
export const CLIENT_CONFIG: ClientConfig = {
  bootstrapBase: process.env.RDAP_BOOTSTRAP_BASE_URL ?? "https://data.iana.org/rdap/",
  maxLookups: integerEnv("RDAP_MAX_LOOKUPS_PER_PROCESS", 1000, 1, 100000),
  cacheEntries: integerEnv("RDAP_CACHE_ENTRIES", 2048, 1, 10000),
  cacheBytes: integerEnv("RDAP_CACHE_BYTES", 32 * 1024 * 1024, 1024, 256 * 1024 * 1024),
  bootstrapTtlMs: 86400000,
  bootstrapStaleMs: 7 * 86400000,
  concurrency: 4,
};

export class RdapClient {
  private bootstrapCache = new Map<string, Bootstrap>();
  private bootstrapInflight = new Map<string, Flight<Bootstrap>>();
  private cache = new Map<string, Entry>();
  private inflight = new Map<string, Flight<Entry>>();
  private bytes = 0;
  private lookups = 0;
  constructor(
    readonly http = new HttpClient(),
    readonly config = CLIENT_CONFIG,
  ) {
    const base = checkedUrl(config.bootstrapBase, http.config);
    if (base.search || new URL(config.bootstrapBase).hash || !base.pathname.endsWith("/"))
      throw new Error("RDAP_BOOTSTRAP_BASE_URL must end with / and have no query or fragment");
  }

  private async bootstrap(kind: string, signal: AbortSignal): Promise<{ snapshot: Bootstrap; stale: boolean }> {
    const cached = this.bootstrapCache.get(kind);
    if (cached && Date.now() - cached.checkedAt < this.config.bootstrapTtlMs) return { snapshot: cached, stale: false };
    let pending = this.bootstrapInflight.get(kind);
    if (!pending || pending.controller.signal.aborted) {
      pending = new Flight(async (sharedSignal) => {
        const reply = await this.http.get(
          `${this.config.bootstrapBase}${kind}.json`,
          sharedSignal,
          cached?.etag ? { "if-none-match": cached.etag } : {},
        );
        if (reply.status === 304 && cached) {
          const refreshed = { ...cached, checkedAt: Date.now() };
          this.bootstrapCache.set(kind, refreshed);
          return refreshed;
        }
        if (reply.status !== 200) throw new RdapError(`bootstrap_http_${reply.status}`, reply.status, reply.url);
        const data = parseJson(reply.body);
        if (!Array.isArray(data.services) || !text(data.publication)) throw new RdapError("invalid_bootstrap");
        const snapshot = { data, checkedAt: Date.now(), fetchedAt: Date.now(), etag: reply.headers.etag };
        this.bootstrapCache.set(kind, snapshot);
        return snapshot;
      });
      this.bootstrapInflight.set(kind, pending);
      const current = pending;
      void pending.promise
        .finally(() => {
          if (this.bootstrapInflight.get(kind) === current) this.bootstrapInflight.delete(kind);
        })
        .catch(() => {});
    }
    try {
      return { snapshot: await pending.wait(signal), stale: false };
    } catch (e) {
      if (cached && Date.now() - cached.checkedAt <= this.config.bootstrapStaleMs && !signal.aborted)
        return { snapshot: cached, stale: true };
      throw e;
    }
  }

  private authority(query: Query, bootstrap: Bootstrap): string {
    let score = -1;
    const urls = new Set<string>();
    for (const service of array(bootstrap.data.services)) {
      const pair = array(service);
      for (const key of array(pair[0])) {
        if (typeof key !== "string") continue;
        const match = matchKey(query, key.toLowerCase());
        if (match < 0 || match < score) continue;
        if (match > score) {
          score = match;
          urls.clear();
        }
        for (const candidate of array(pair[1])) {
          if (typeof candidate !== "string") continue;
          try {
            const url = checkedUrl(candidate, this.http.config);
            if (!url.search && !url.hash && url.pathname.endsWith("/")) urls.add(url.href);
          } catch {
            /* A secure alternative may exist in the same unordered service set. */
          }
        }
      }
    }
    const selected = [...urls].sort()[0];
    if (!selected) throw new RdapError(score >= 0 ? "no_secure_authority" : "no_authority");
    return selected;
  }

  private put(key: string, entry: Entry): void {
    const old = this.cache.get(key);
    if (old) this.bytes -= old.bytes;
    this.cache.delete(key);
    if (entry.bytes > this.config.cacheBytes || /\bno-store\b/i.test(entry.reply.headers["cache-control"] ?? ""))
      return;
    while (this.cache.size >= this.config.cacheEntries || this.bytes + entry.bytes > this.config.cacheBytes) {
      const oldest = this.cache.keys().next().value;
      if (oldest === undefined) break;
      this.bytes -= this.cache.get(oldest)?.bytes ?? 0;
      this.cache.delete(oldest);
    }
    this.cache.set(key, entry);
    this.bytes += entry.bytes;
  }

  async lookup(input: string | null, options: LookupOptions): Promise<Lookup> {
    const query = classifyQuery(input);
    const result: Lookup = {
      query: input,
      normalized_query: query?.normalized ?? null,
      object_class: query?.object_class ?? null,
      authority_url: null,
      bootstrap_published_at: null,
      bootstrap_stale: false,
      source_url: null,
      http_status: null,
      validation_status: null,
      from_cache: false,
      cache_status: "none",
      fetched_at: null,
      validated_at: null,
      error: null,
      data: {},
    };
    if (!query?.valid) return { ...result, error: input === null ? "null_query" : "invalid_query" };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeout_ms);
    const signal = controller.signal;
    try {
      const boot = await this.bootstrap(registryKind(query), signal);
      const authority = this.authority(query, boot.snapshot);
      result.authority_url = authority;
      result.bootstrap_published_at = text(boot.snapshot.data.publication);
      result.bootstrap_stale = boot.stale;
      const resource = query.object_class === "ip" ? query.normalized : encodeURIComponent(query.normalized ?? "");
      const url = `${authority}${query.object_class}/${resource}`;
      result.source_url = url;
      const cached = this.cache.get(url);
      let entry: Entry;
      if (cached && Date.now() - cached.checkedAt < Math.min(options.ttl_seconds * 1000, cached.maxAge)) {
        this.cache.delete(url);
        this.cache.set(url, cached);
        entry = cached;
        result.cache_status = "hit";
        result.from_cache = true;
      } else {
        let pending = this.inflight.get(url);
        if (pending?.controller.signal.aborted) pending = undefined;
        const shared = pending !== undefined;
        if (!pending) {
          if (this.lookups >= this.config.maxLookups) throw new RdapError("lookup_budget_exhausted");
          this.lookups++;
          pending = new Flight(async (sharedSignal) => {
            const headers: Record<string, string> = {};
            if (cached?.reply.headers.etag) headers["if-none-match"] = cached.reply.headers.etag;
            else if (cached?.reply.headers["last-modified"])
              headers["if-modified-since"] = cached.reply.headers["last-modified"];
            const reply = await this.http.get(url, sharedSignal, headers);
            if (reply.status === 304 && cached) {
              const merged = { ...cached.reply.headers, ...reply.headers };
              const refreshed = {
                ...cached,
                checkedAt: Date.now(),
                maxAge: cacheAge(merged),
                validationStatus: 304,
                reply: { ...cached.reply, headers: merged },
              };
              this.put(url, refreshed);
              return refreshed;
            }
            if (reply.status !== 200 && reply.status !== 404)
              throw new RdapError(`http_${reply.status}`, reply.status, reply.url);
            let data: Obj = {};
            if (reply.status === 200) {
              try {
                data = parseJson(reply.body);
              } catch (e) {
                throw new RdapError(e instanceof RdapError ? e.code : "invalid_json", reply.status, reply.url);
              }
            }
            const expectedClass = query.object_class === "ip" ? "ip network" : query.object_class;
            if (reply.status === 200 && data.objectClassName !== expectedClass)
              throw new RdapError("unexpected_object_class", 200, reply.url);
            const fresh = {
              reply,
              data,
              checkedAt: Date.now(),
              fetchedAt: Date.now(),
              maxAge: cacheAge(reply.headers),
              validationStatus: reply.status,
              bytes: Buffer.byteLength(reply.body) * 3 + 1024,
            };
            this.put(url, fresh);
            return fresh;
          });
          this.inflight.set(url, pending);
          const current = pending;
          void pending.promise
            .finally(() => {
              if (this.inflight.get(url) === current) this.inflight.delete(url);
            })
            .catch(() => {});
        }
        entry = await pending.wait(signal);
        result.cache_status = shared ? "shared" : entry.validationStatus === 304 ? "revalidated" : "miss";
        result.from_cache = result.cache_status === "shared" || result.cache_status === "revalidated";
        result.validation_status = entry.validationStatus;
      }
      result.source_url = entry.reply.url;
      result.http_status = entry.reply.status;
      result.fetched_at = BigInt(entry.fetchedAt) * 1000n;
      result.validated_at = BigInt(entry.checkedAt) * 1000n;
      result.data = entry.data;
      if (entry.reply.status === 404) result.error = "not_found";
      return result;
    } catch (error) {
      const failure = error instanceof RdapError ? error : new RdapError(signal.aborted ? "timeout" : "request_failed");
      return {
        ...result,
        error: failure.code,
        http_status: failure.status,
        source_url: failure.url ?? result.source_url,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async lookupBatch(inputs: (string | null)[], options: LookupOptions): Promise<Lookup[]> {
    const keys = [...new Set(inputs)];
    const values = new Map<string | null, Lookup>();
    let next = 0;
    await Promise.all(
      Array.from({ length: Math.min(this.config.concurrency, keys.length) }, async () => {
        while (next < keys.length) {
          const key = keys[next++] ?? null;
          values.set(key, await this.lookup(key, options));
        }
      }),
    );
    return inputs.map((key) => {
      const result = values.get(key);
      if (!result) throw new Error("missing batch result");
      return result;
    });
  }
}

export const CLIENT = new RdapClient();
