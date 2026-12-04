import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";
import ipaddr from "ipaddr.js";

export class RdapError extends Error {
  constructor(
    public code: string,
    public status: number | null = null,
    public url: string | null = null,
  ) {
    super(code);
  }
}

export function integerEnv(name: string, fallback: number, min: number, max: number): number {
  const value = process.env[name];
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(n) || n < min || n > max)
    throw new Error(`${name} must be an integer from ${min} to ${max}`);
  return n;
}

export type HttpConfig = {
  localOrigins: ReadonlySet<string>;
  intervalMs: number;
  maxBytes: number;
  maxRedirects: number;
};
export function localOrigins(raw: string | undefined): ReadonlySet<string> {
  const result = new Set<string>();
  for (const item of (raw ?? "").split(",").filter(Boolean)) {
    const url = new URL(item.trim());
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (
      !["http:", "https:"].includes(url.protocol) ||
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      url.pathname !== "/" ||
      !(host === "localhost" || (isIP(host) && ipaddr.parse(host).range() === "loopback"))
    )
      throw new Error("RDAP_LOCAL_ORIGINS accepts exact loopback origins only");
    result.add(url.origin);
  }
  return result;
}

export const HTTP_CONFIG: HttpConfig = {
  localOrigins: localOrigins(process.env.RDAP_LOCAL_ORIGINS),
  intervalMs: integerEnv("RDAP_ORIGIN_INTERVAL_MS", 1000, 100, 60000),
  maxBytes: integerEnv("RDAP_MAX_RESPONSE_BYTES", 2 * 1024 * 1024, 1024, 8 * 1024 * 1024),
  maxRedirects: 5,
};

export function publicAddress(address: string): boolean {
  if (!isIP(address)) return false;
  const ip = ipaddr.parse(address);
  // Mapped/translated IPv6, transition networks and reserved ranges are deliberately excluded.
  return ip.range() === "unicast";
}

export function checkedUrl(raw: string, config: HttpConfig): URL {
  if (raw.length > 8192) throw new RdapError("url_too_long");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new RdapError("invalid_url");
  }
  if (url.username || url.password) throw new RdapError("url_credentials");
  if (url.protocol !== "https:" && !config.localOrigins.has(url.origin)) throw new RdapError("https_required");
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new RdapError("unsupported_scheme");
  url.hash = "";
  return url;
}

export async function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  signal.throwIfAborted();
  return new Promise<T>((resolve, reject) => {
    const abort = () => reject(new RdapError("timeout"));
    signal.addEventListener("abort", abort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener("abort", abort));
  });
}

/** Concurrent callers share work, but one caller's deadline cannot cancel the others. */
export class Flight<T> {
  readonly controller = new AbortController();
  readonly promise: Promise<T>;
  private users = 0;
  constructor(work: (signal: AbortSignal) => Promise<T>) {
    const timer = setTimeout(() => this.controller.abort(), 60000);
    this.promise = Promise.resolve().then(() => work(this.controller.signal));
    void this.promise.finally(() => clearTimeout(timer)).catch(() => {});
  }
  async wait(signal: AbortSignal): Promise<T> {
    this.users++;
    try {
      return await abortable(this.promise, signal);
    } finally {
      if (--this.users === 0) this.controller.abort();
    }
  }
}

async function sleep(ms: number, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted();
  await new Promise<void>((resolve, reject) => {
    const abort = () => {
      clearTimeout(timer);
      reject(new RdapError("timeout"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, ms);
    signal.addEventListener("abort", abort, { once: true });
  });
}

type Origin = { tail: Promise<void>; next: number; pending: number };
/** One request at a time per origin, shared by all lookups in this worker process. */
export class Pacer {
  private origins = new Map<string, Origin>();
  private slots = Array.from({ length: 4 }, () => Promise.resolve());
  private nextSlot = 0;
  constructor(private interval: number) {}
  private async limited<T>(signal: AbortSignal, operation: () => Promise<T>): Promise<T> {
    const slot = this.nextSlot++ % this.slots.length;
    const previous = this.slots[slot] ?? Promise.resolve();
    let release = () => {};
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.slots[slot] = previous.then(() => current);
    try {
      await abortable(previous, signal);
      signal.throwIfAborted();
      return await operation();
    } finally {
      release();
    }
  }
  defer(origin: string, ms: number): void {
    const state = this.origins.get(origin);
    if (state) state.next = Math.max(state.next, Math.min(Number.MAX_SAFE_INTEGER, Date.now() + ms));
  }
  async run<T>(origin: string, signal: AbortSignal, operation: () => Promise<T>): Promise<T> {
    let state = this.origins.get(origin);
    if (!state) {
      if (this.origins.size >= 4096) {
        for (const [key, value] of this.origins)
          if (value.pending === 0 && value.next <= Date.now()) this.origins.delete(key);
        if (this.origins.size >= 4096) throw new RdapError("origin_capacity");
      }
      state = { tail: Promise.resolve(), next: 0, pending: 0 };
      this.origins.set(origin, state);
    }
    if (state.pending >= 256) throw new RdapError("origin_queue_full");
    const previous = state.tail;
    let release = () => {};
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    state.tail = previous.then(() => current);
    state.pending++;
    try {
      await abortable(previous, signal);
      while (state.next > Date.now()) await sleep(Math.min(state.next - Date.now(), 60000), signal);
      signal.throwIfAborted();
      return await this.limited(signal, async () => {
        state.next = Date.now() + this.interval;
        return await operation();
      });
    } finally {
      state.pending--;
      release();
    }
  }
}

export function retryAfter(value: string | undefined, now = Date.now()): number | null {
  if (!value) return null;
  if (/^\d+(?:\.\d+)?$/.test(value)) {
    const delay = Number(value) * 1000;
    return Number.isFinite(delay) ? delay : null;
  }
  const date = Date.parse(value);
  return Number.isFinite(date) ? Math.max(0, date - now) : null;
}

export type HttpReply = { status: number; url: string; headers: Record<string, string>; body: string };
export type Resolver = (host: string) => Promise<{ address: string; family: number }[]>;
const resolveHost: Resolver = (host) => dnsLookup(host, { all: true, verbatim: true });

export async function addressesFor(url: URL, config: HttpConfig, signal: AbortSignal, resolver = resolveHost) {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = isIP(host) ? [{ address: host, family: isIP(host) }] : await abortable(resolver(host), signal);
  const local = config.localOrigins.has(url.origin);
  if (
    !addresses.length ||
    addresses.some((entry) =>
      local ? ipaddr.parse(entry.address).range() !== "loopback" : !publicAddress(entry.address),
    )
  )
    throw new RdapError("destination_not_public");
  return addresses.sort((a, b) => a.family - b.family);
}

/** Resolve and validate once, then pin the actual socket to that address (no DNS rebinding gap). */
export async function requestOnce(
  raw: string,
  config: HttpConfig,
  signal: AbortSignal,
  headers: Record<string, string> = {},
  resolver = resolveHost,
): Promise<HttpReply> {
  const url = checkedUrl(raw, config);
  const addresses = await addressesFor(url, config, signal, resolver);
  const chosen = addresses[0];
  if (!chosen) throw new RdapError("dns_error");
  signal.throwIfAborted();
  let abort = () => {};
  try {
    return await new Promise<HttpReply>((resolve, reject) => {
      const request = (url.protocol === "https:" ? httpsRequest : httpRequest)(
        url,
        {
          agent: false,
          family: chosen.family,
          signal,
          method: "GET",
          lookup: (_host, options, callback) => {
            // Bun asks for all answers; return only the already-validated address.
            if (options.all) {
              (callback as unknown as (error: null, addresses: { address: string; family: number }[]) => void)(null, [
                chosen,
              ]);
            } else callback(null, chosen.address, chosen.family);
          },
          headers: {
            accept: "application/rdap+json, application/json",
            "accept-encoding": "gzip, br, deflate",
            "user-agent": "QueryFarm-RDAP/0.1 (+https://query.farm)",
            ...headers,
          },
        },
        (response) => {
          const captured: Record<string, string> = {};
          for (const [key, value] of Object.entries(response.headers))
            if (value !== undefined) captured[key] = Array.isArray(value) ? value.join(", ") : value;
          const status = response.statusCode ?? 0;
          const reply = { status, url: url.href, headers: captured, body: "" };
          if (status !== 200) {
            response.destroy();
            resolve(reply);
            return;
          }
          if (Number(captured["content-length"]) > config.maxBytes) {
            response.destroy();
            reject(new RdapError("response_too_large", status, url.href));
            return;
          }
          const encoding = captured["content-encoding"]?.trim().toLowerCase();
          const decoder =
            encoding === "gzip"
              ? createGunzip()
              : encoding === "br"
                ? createBrotliDecompress()
                : encoding === "deflate"
                  ? createInflate()
                  : null;
          if (encoding && encoding !== "identity" && !decoder) {
            response.destroy();
            reject(new RdapError("unsupported_encoding", status, url.href));
            return;
          }
          const stream = decoder ? response.pipe(decoder) : response;
          let rawBytes = 0;
          response.on("data", (chunk: Buffer) => {
            rawBytes += chunk.length;
            if (rawBytes > config.maxBytes) {
              response.destroy(new RdapError("response_too_large", status, url.href));
              decoder?.destroy(new RdapError("response_too_large", status, url.href));
            }
          });
          response.on("error", (error) => {
            decoder?.destroy(error);
            reject(error);
          });
          void (async () => {
            try {
              const chunks: Buffer[] = [];
              let size = 0;
              for await (const chunk of stream) {
                const bytes = Buffer.from(chunk);
                size += bytes.length;
                if (size > config.maxBytes) throw new RdapError("response_too_large", status, url.href);
                chunks.push(bytes);
              }
              resolve({ ...reply, body: Buffer.concat(chunks).toString("utf8") });
            } catch (e) {
              reject(e);
            } finally {
              response.destroy();
              decoder?.destroy();
            }
          })();
        },
      );
      // Explicit destruction is required on Bun as well as the Node signal option:
      // an aborted response must settle this promise and release the origin permit.
      abort = () => {
        request.destroy(new RdapError("timeout"));
        reject(new RdapError("timeout"));
      };
      signal.addEventListener("abort", abort, { once: true });
      request.on("error", reject);
      request.end();
    });
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

export class HttpClient {
  readonly pacer: Pacer;
  constructor(
    readonly config = HTTP_CONFIG,
    readonly transport = requestOnce,
  ) {
    this.pacer = new Pacer(config.intervalMs);
  }

  async get(url: string, signal: AbortSignal, headers: Record<string, string> = {}): Promise<HttpReply> {
    let current = checkedUrl(url, this.config).href;
    const visited = new Set([current]);
    for (let hop = 0; hop <= this.config.maxRedirects; hop++) {
      let reply: HttpReply | undefined;
      for (let attempt = 0; attempt < 3; attempt++) {
        const origin = new URL(current).origin;
        try {
          reply = await this.pacer.run(origin, signal, async () => {
            const response = await this.transport(current, this.config, signal, current === url ? headers : {});
            if (response.status === 429 || response.status >= 500) {
              const delay = retryAfter(response.headers["retry-after"]) ?? 500 * 2 ** attempt + Math.random() * 250;
              this.pacer.defer(origin, delay);
            }
            return response;
          });
        } catch (e) {
          if (signal.aborted) throw new RdapError("timeout", reply?.status ?? null, current);
          if (e instanceof RdapError) throw e;
          if (attempt === 2) throw new RdapError("network_error", null, current);
          this.pacer.defer(origin, 500 * 2 ** attempt);
          continue;
        }
        if (reply.status !== 429 && reply.status < 500) break;
      }
      if (!reply) throw new RdapError("network_error", null, current);
      if (![301, 302, 303, 307, 308].includes(reply.status)) return reply;
      if (!reply.headers.location) throw new RdapError("missing_location", reply.status, current);
      const next = checkedUrl(new URL(reply.headers.location, current).href, this.config).href;
      if (visited.has(next)) throw new RdapError("redirect_loop", reply.status, current);
      if (hop === this.config.maxRedirects) throw new RdapError("redirect_limit", reply.status, current);
      visited.add(next);
      current = next;
    }
    throw new RdapError("redirect_limit");
  }
}
