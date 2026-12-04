import { RdapError } from "./http.ts";

export type Obj = Record<string, unknown>;
export const object = (value: unknown): Obj =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Obj) : {};
export const text = (value: unknown): string | null => (typeof value === "string" ? value : null);
export const array = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
export const strings = (value: unknown): string[] => array(value).filter((v): v is string => typeof v === "string");
const integer = (value: unknown): number | null =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;

/** Bounded walk after native JSON parsing; never recurse through untrusted object depth. */
export function parseJson(body: string): Obj {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new RdapError("invalid_json");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new RdapError("invalid_response");
  const pending: [unknown, number][] = [[parsed, 0]];
  let nodes = 0;
  while (pending.length) {
    const entry = pending.pop();
    if (!entry) break;
    const [value, depth] = entry;
    if (++nodes > 100000 || depth > 64) throw new RdapError("response_too_complex");
    if (value && typeof value === "object") for (const child of Object.values(value)) pending.push([child, depth + 1]);
  }
  return parsed as Obj;
}

export function timestampValue(value: unknown): bigint | null {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/i.test(value))
    return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const year = Number(value.slice(0, 4));
  const month = Number(value.slice(5, 7));
  const day = Number(value.slice(8, 10));
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day < 1 || day > (days[month - 1] ?? 0) || Number(value.slice(11, 13)) > 23) return null;
  const match = value.match(/\.(\d+)/);
  const remainder = (match?.[1] ?? "").padEnd(6, "0").slice(3, 6);
  return BigInt(Math.trunc(ms)) * 1000n + BigInt(remainder || "0");
}

export function cardValues(card: unknown, name: string): string[] {
  const outer = array(card);
  if (outer[0] !== "vcard") return [];
  const result: string[] = [];
  for (const item of array(outer[1])) {
    const property = array(item);
    if (typeof property[0] !== "string" || property[0].toLowerCase() !== name) continue;
    for (const value of property.slice(3)) {
      if (typeof value === "string") result.push(value);
      else if (Array.isArray(value)) {
        const parts = strings(value);
        if (parts.length) result.push(parts.join("; "));
      }
    }
  }
  return result;
}

export type Entity = {
  entity_handle: string | null;
  parent_handle: string | null;
  depth: number;
  roles: string[];
  full_name: string | null;
  organization: string | null;
  emails: string[];
  phones: string[];
  redaction_declared: boolean;
  raw_jcard: string | null;
};
export type Event = { action: string | null; actor: string | null; event_ts: bigint | null; raw_date: string | null };
export type Nameserver = {
  ldh_name: string | null;
  unicode_name: string | null;
  handle: string | null;
  ipv4: string[];
  ipv6: string[];
};

export function entitiesOf(doc: Obj): Entity[] {
  const pending = array(doc.entities).map((value) => ({ value, parent: text(doc.handle), depth: 0 }));
  const result: Entity[] = [];
  while (pending.length) {
    const item = pending.pop();
    if (!item) break;
    if (result.length >= 4096 || item.depth > 32) throw new RdapError("too_many_entities");
    const entity = object(item.value);
    if (!Object.keys(entity).length) continue;
    const handle = text(entity.handle);
    result.push({
      entity_handle: handle,
      parent_handle: item.parent,
      depth: item.depth,
      roles: strings(entity.roles),
      full_name: cardValues(entity.vcardArray, "fn")[0] ?? null,
      organization: cardValues(entity.vcardArray, "org")[0] ?? null,
      emails: cardValues(entity.vcardArray, "email"),
      phones: cardValues(entity.vcardArray, "tel"),
      redaction_declared: array(entity.redacted).length > 0,
      raw_jcard: Array.isArray(entity.vcardArray) ? JSON.stringify(entity.vcardArray) : null,
    });
    for (const child of array(entity.entities)) pending.push({ value: child, parent: handle, depth: item.depth + 1 });
  }
  return result.sort((a, b) => a.depth - b.depth || (a.entity_handle ?? "").localeCompare(b.entity_handle ?? ""));
}

export function eventsOf(doc: Obj): Event[] {
  return array(doc.events).map((value) => {
    const e = object(value);
    return {
      action: text(e.eventAction),
      actor: text(e.eventActor),
      event_ts: timestampValue(e.eventDate),
      raw_date: text(e.eventDate),
    };
  });
}
export function nameserversOf(doc: Obj): Nameserver[] {
  return array(doc.nameservers).map((value) => {
    const n = object(value);
    const a = object(n.ipAddresses);
    return {
      ldh_name: text(n.ldhName),
      unicode_name: text(n.unicodeName),
      handle: text(n.handle),
      ipv4: strings(a.v4),
      ipv6: strings(a.v6),
    };
  });
}

export function recordOf(doc: Obj) {
  const entities = entitiesOf(doc);
  const events = eventsOf(doc);
  const event = (action: string) => events.find((e) => e.action === action)?.event_ts ?? null;
  // Registration object fields only: country is a registry field, not geolocation.
  return {
    handle: text(doc.handle),
    ldh_name: text(doc.ldhName),
    unicode_name: text(doc.unicodeName),
    network_name: text(doc.name),
    network_type: text(doc.type),
    country: text(doc.country),
    start_address: text(doc.startAddress),
    end_address: text(doc.endAddress),
    ip_version: text(doc.ipVersion),
    asn_start: integer(doc.startAutnum),
    asn_end: integer(doc.endAutnum),
    parent_handle: text(doc.parentHandle),
    statuses: strings(doc.status),
    registration_ts: event("registration"),
    expiration_ts: event("expiration"),
    last_changed_ts: event("last changed"),
    registrar_name: entities.find((e) => e.roles.includes("registrar"))?.full_name ?? null,
    redaction_declared: array(doc.redacted).length > 0 || entities.some((e) => e.redaction_declared),
  };
}
