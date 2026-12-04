import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { CLIENT_CONFIG, RdapClient } from "../src/client.ts";
import {
  addressesFor,
  checkedUrl,
  HTTP_CONFIG,
  HttpClient,
  localOrigins,
  Pacer,
  publicAddress,
  requestOnce,
  retryAfter,
} from "../src/http.ts";
import { cardValues, entitiesOf, parseJson, recordOf, timestampValue } from "../src/parse.ts";
import { classifyQuery, matchKey } from "../src/query.ts";

test("normalization rejects ambiguous addresses, URLs and malformed domains", () => {
  for (const [raw, expected] of [
    [" AS00064512 ", "64512"],
    ["2001:0DB8::1", "2001:db8::1"],
    ["192.0.2.129/24", "192.0.2.0/24"],
    ["BÜCHER.de.", "xn--bcher-kva.de"],
    ["2001:db8::abcd/48", "2001:db8::/48"],
    ["4294967295", "4294967295"],
  ])
    expect(classifyQuery(raw ?? null)?.normalized).toBe(expected ?? null);
  for (const raw of [
    "",
    "https://example.com",
    "1.2.3.999",
    "127.1",
    "01.2.3.4",
    "fe80::1%eth0",
    "192.0.2.1/33",
    "2001:db8::/129",
    "a..test",
    "-a.test",
    "a-.test",
    "AS4294967296",
    "user@example.com",
  ])
    expect(classifyQuery(raw)?.valid).toBe(false);
  expect(classifyQuery(null)).toBeNull();
});

test("bootstrap matching covers full CIDRs, label boundaries and ASN ranges", () => {
  const q = (s: string) => classifyQuery(s) ?? { object_class: null, normalized: null, valid: false };
  expect(matchKey(q("x.example.test"), "example.test")).toBe(2);
  expect(matchKey(q("notexample.test"), "example.test")).toBe(-1);
  expect(matchKey(q("192.0.2.0/24"), "192.0.2.128/25")).toBe(-1);
  expect(matchKey(q("192.0.2.200"), "192.0.2.128/25")).toBe(25);
  expect(matchKey(q("AS64512"), "64512-65534")).toBeGreaterThan(0);
  expect(matchKey(q("AS64511"), "64512-65534")).toBe(-1);
});

test("network destination policy rejects private, mapped and mixed DNS answers", async () => {
  for (const ip of [
    "127.0.0.1",
    "10.0.0.1",
    "100.64.0.1",
    "169.254.169.254",
    "192.0.2.1",
    "::1",
    "fc00::1",
    "::ffff:127.0.0.1",
    "2002:7f00:1::",
  ])
    expect(publicAddress(ip)).toBe(false);
  expect(publicAddress("8.8.8.8")).toBe(true);
  const signal = AbortSignal.timeout(1000);
  await expect(
    addressesFor(new URL("https://rdap.example/"), HTTP_CONFIG, signal, async () => [
      { address: "8.8.8.8", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ]),
  ).rejects.toThrow("destination_not_public");
  expect(() => checkedUrl("https://user:pass@example.com/", HTTP_CONFIG)).toThrow("url_credentials");
  expect(() => localOrigins("http://192.168.1.1")).toThrow();
  expect(() => localOrigins("http://localhost/path")).toThrow();
  expect(retryAfter("120", 0)).toBe(120000);
  expect(retryAfter("Thu, 01 Jan 1970 00:00:10 GMT", 0)).toBe(10000);
});

test("JSON, jCard and date parsing preserve evidence without inferring identity", () => {
  expect(() => parseJson("[]")).toThrow("invalid_response");
  expect(() => parseJson("{")).toThrow("invalid_json");
  expect(() => parseJson(`{"a":${"[".repeat(70)}0${"]".repeat(70)}}`)).toThrow("response_too_complex");
  const card = [
    "vcard",
    [["email", {}, "text", "first@example.test"], ["email", {}, "text", "second@example.test"], ["fn"]],
  ];
  expect(cardValues(card, "email")).toEqual(["first@example.test", "second@example.test"]);
  expect(timestampValue("2020-01-02T03:04:05.123456Z")).toBe(1577934245123456n);
  expect(timestampValue("not a date")).toBeNull();
  expect(timestampValue("2025-02-29T03:04:05Z")).toBeNull();
  expect(timestampValue("2024-02-30T03:04:05Z")).toBeNull();
  expect(timestampValue("2024-02-29T03:04:05Z")).not.toBeNull();
  expect(recordOf({ entities: [{ roles: ["registrant"] }] }).redaction_declared).toBe(false);
  expect(
    entitiesOf({ entities: [{ handle: "A", entities: [{ handle: "B", vcardArray: card }] }] }).map((e) => [
      e.entity_handle,
      e.parent_handle,
      e.depth,
    ]),
  ).toEqual([
    ["A", null, 0],
    ["B", "A", 1],
  ]);
});

test("pacing has a shared four-request ceiling and serializes each origin", async () => {
  const pacer = new Pacer(10);
  let active = 0;
  let peak = 0;
  const perOrigin = new Map<string, number>();
  await Promise.all(
    Array.from({ length: 12 }, async (_, i) => {
      const key = String(i % 6);
      await pacer.run(key, AbortSignal.timeout(2000), async () => {
        const count = (perOrigin.get(key) ?? 0) + 1;
        perOrigin.set(key, count);
        expect(count).toBe(1);
        peak = Math.max(peak, ++active);
        await Bun.sleep(20);
        active--;
        perOrigin.set(key, count - 1);
      });
    }),
  );
  expect(peak).toBeLessThanOrEqual(4);
});

describe("RDAP over a real local HTTP site", () => {
  let server: ReturnType<typeof Bun.spawn>;
  let base: string;
  let client: RdapClient;
  const options = { ttl_seconds: 3600, timeout_ms: 5000 };
  beforeAll(async () => {
    server = Bun.spawn(["uv", "run", "--no-project", "python", `${import.meta.dir}/../test/mock_api/server.py`], {
      stdout: "pipe",
      stderr: "inherit",
    });
    const reader = (server.stdout as ReadableStream<Uint8Array>).getReader();
    let text = "";
    while (!text.includes("\n")) {
      const part = await reader.read();
      if (part.done) break;
      text += new TextDecoder().decode(part.value);
    }
    reader.releaseLock();
    const port = text.match(/^PORT:(\d+)/)?.[1];
    if (!port) throw new Error("Fixture failed to start");
    base = `http://127.0.0.1:${port}`;
    client = new RdapClient(new HttpClient({ ...HTTP_CONFIG, localOrigins: new Set([base]), intervalMs: 1 }), {
      ...CLIENT_CONFIG,
      bootstrapBase: `${base}/bootstrap/`,
    });
  });
  afterAll(() => server?.kill());
  const requests = async () =>
    (await (await fetch(`${base}/__requests`)).json()) as {
      path: string;
      time: number;
      if_none_match: string | null;
      authorization: string | null;
    }[];

  test("bootstrap discovery for domain, IP, CIDR, IPv6 and full-width ASN", async () => {
    for (const [query, suffix] of [
      ["healthy.test", "/rdap/"],
      ["child.specific.test", "/specific/"],
      ["192.0.2.1", "/rdap/"],
      ["192.0.2.200", "/narrow/"],
      ["192.0.2.129/24", "/rdap/"],
      ["2001:db8::1", "/rdap/"],
      ["AS64512", "/rdap/"],
      ["4294967295", "/wide/"],
    ]) {
      const r = await client.lookup(query ?? null, options);
      expect(r.error).toBeNull();
      expect(r.authority_url).toBe(base + suffix);
    }
  });
  test("cache hit, ETag revalidation and normalized duplicates", async () => {
    const first = await client.lookup("etag.test", options);
    expect(first.cache_status).toBe("miss");
    const hit = await client.lookup("ETAG.TEST.", options);
    expect(hit.cache_status).toBe("hit");
    const checked = await client.lookup("etag.test", { ...options, ttl_seconds: 0 });
    expect(checked.cache_status).toBe("revalidated");
    expect(checked.validation_status).toBe(304);
    expect(checked.fetched_at).toBe(first.fetched_at);
    const seen = (await requests()).filter((r) => r.path === "/rdap/domain/etag.test");
    expect(seen).toHaveLength(2);
    expect(seen[1]?.if_none_match).toBe('"fixture-v1"');
  });
  test("no-store is respected and concurrent batches share one request", async () => {
    await client.lookup("no-store.test", options);
    await client.lookup("no-store.test", options);
    expect((await requests()).filter((r) => r.path === "/rdap/domain/no-store.test")).toHaveLength(2);
    const [a, b] = await Promise.all([client.lookup("shared.test", options), client.lookup("shared.test", options)]);
    expect(a.error).toBeNull();
    expect(b.cache_status).toBe("shared");
    expect((await requests()).filter((r) => r.path === "/rdap/domain/shared.test")).toHaveLength(1);
    expect(await client.lookupBatch([], options)).toEqual([]);
  });
  test("429 retry respects delay, and 503 is bounded to three attempts", async () => {
    expect((await client.lookup("retry.test", options)).error).toBeNull();
    const seen = (await requests()).filter((r) => r.path === "/rdap/domain/retry.test");
    expect(seen).toHaveLength(2);
    expect((seen[1]?.time ?? 0) - (seen[0]?.time ?? 0)).toBeGreaterThanOrEqual(0.14);
    const fail = await client.lookup("always503.test", options);
    expect(fail.error).toBe("http_503");
    expect(fail.http_status).toBe(503);
    expect((await requests()).filter((r) => r.path === "/rdap/domain/always503.test")).toHaveLength(3);
  });
  test("redirects, redaction, gzip, malformed data and blocked destinations remain distinguishable", async () => {
    expect((await client.lookup("redirect.test", options)).source_url).toBe(`${base}/rdap/domain/healthy.test`);
    for (const [query, error] of [
      ["missing.test", "not_found"],
      ["loop.test", "redirect_loop"],
      ["blocked.test", "https_required"],
      ["malformed.test", "invalid_json"],
      ["wrong.test", "unexpected_object_class"],
      ["bomb.test", "response_too_large"],
      ["too-big.test", "response_too_large"],
    ])
      expect((await client.lookup(query ?? null, options)).error).toBe(error ?? null);
    expect((await client.lookup("gzip.test", options)).error).toBeNull();
    const redacted = await client.lookup("redacted.test", options);
    expect(recordOf(redacted.data).redaction_declared).toBe(true);
    expect((await requests()).every((r) => r.authorization === null)).toBe(true);
  });
  test("deadline aborts active requests; invalid and NULL input never fetch", async () => {
    expect((await client.lookup("slow.test", { ...options, timeout_ms: 100 })).error).toBe("timeout");
    expect((await client.lookup(null, options)).error).toBe("null_query");
    expect((await client.lookup("https://example.com", options)).error).toBe("invalid_query");
  });
  test("process lookup budget is explicit and does not count cache hits", async () => {
    const limited = new RdapClient(client.http, {
      ...CLIENT_CONFIG,
      bootstrapBase: `${base}/bootstrap/`,
      maxLookups: 1,
    });
    expect((await limited.lookup("budget.test", options)).error).toBeNull();
    expect((await limited.lookup("budget.test", options)).cache_status).toBe("hit");
    expect((await limited.lookup("other-budget.test", options)).error).toBe("lookup_budget_exhausted");
  });

  test("hostname sockets use the validated DNS result exactly once", async () => {
    const origin = base.replace("127.0.0.1", "localhost");
    let resolutions = 0;
    const reply = await requestOnce(
      `${origin}/rdap/domain/pinned.test`,
      {
        ...HTTP_CONFIG,
        localOrigins: new Set([origin]),
      },
      AbortSignal.timeout(1000),
      {},
      async () => {
        resolutions++;
        return [{ address: "127.0.0.1", family: 4 }];
      },
    );
    expect(reply.status).toBe(200);
    expect(resolutions).toBe(1);
  });

  test("one caller timing out does not cancel another caller sharing its request", async () => {
    const [short, long] = await Promise.all([
      client.lookup("shared-slow.test", { ...options, timeout_ms: 100 }),
      client.lookup("shared-slow.test", { ...options, timeout_ms: 2000 }),
    ]);
    expect(short.error).toBe("timeout");
    expect(long.error).toBeNull();
    expect(long.cache_status).toBe("shared");
    expect((await requests()).filter((r) => r.path === "/rdap/domain/shared-slow.test")).toHaveLength(1);
    expect((await client.lookup("after-shared.test", options)).error).toBeNull();
  });

  test("Age and a new 304 cache policy govern subsequent requests", async () => {
    await client.lookup("aged.test", options);
    expect((await client.lookup("aged.test", options)).cache_status).toBe("revalidated");
    await client.lookup("policy-change.test", options);
    expect((await client.lookup("policy-change.test", { ...options, ttl_seconds: 0 })).validation_status).toBe(304);
    expect((await client.lookup("policy-change.test", options)).cache_status).toBe("miss");
    const seen = (await requests()).filter((r) => r.path === "/rdap/domain/policy-change.test");
    expect(seen).toHaveLength(3);
    expect(seen[2]?.if_none_match).toBeNull();
  });

  test("Retry-After longer than the deadline also delays other requests to that origin", async () => {
    const isolated = new RdapClient(new HttpClient(client.http.config), client.config);
    expect((await isolated.lookup("always429.test", { ...options, timeout_ms: 100 })).error).toBe("timeout");
    expect((await isolated.lookup("after-429.test", { ...options, timeout_ms: 100 })).error).toBe("timeout");
    const seen = await requests();
    expect(seen.filter((r) => r.path === "/rdap/domain/always429.test")).toHaveLength(1);
    expect(seen.filter((r) => r.path === "/rdap/domain/after-429.test")).toHaveLength(0);
  });

  test("bootstrap fallback is flagged and expires; LRU eviction causes a fresh fetch", async () => {
    let unavailable = false;
    const http = new HttpClient(client.http.config, async (url, config, signal, headers) => {
      if (unavailable && url.includes("/bootstrap/"))
        return { status: 503, url, headers: { "retry-after": "0" }, body: "" };
      return requestOnce(url, config, signal, headers);
    });
    const config = { ...client.config, bootstrapTtlMs: 0, bootstrapStaleMs: 10000, cacheEntries: 1 };
    const isolated = new RdapClient(http, config);
    expect((await isolated.lookup("lru-first.test", options)).bootstrap_stale).toBe(false);
    unavailable = true;
    expect((await isolated.lookup("lru-second.test", options)).bootstrap_stale).toBe(true);
    expect((await isolated.lookup("lru-first.test", options)).cache_status).toBe("miss");
    const seen = (await requests()).filter((r) => r.path === "/rdap/domain/lru-first.test");
    expect(seen).toHaveLength(2);
    expect(seen[1]?.if_none_match).toBeNull();
    config.bootstrapStaleMs = 0;
    expect((await isolated.lookup("expired-bootstrap.test", options)).error).toBe("bootstrap_http_503");
  });
});
