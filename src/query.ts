import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import ipaddr from "ipaddr.js";

export type Query = { object_class: string | null; normalized: string | null; valid: boolean };
export const INVALID: Query = { object_class: null, normalized: null, valid: false };

export function classifyQuery(input: string | null): Query | null {
  if (input === null) return null;
  const value = input.trim();
  if (!value || value.length > 1024 || value.includes("%")) return { ...INVALID };
  if (/^(?:AS)?\d+$/i.test(value)) {
    const n = Number(value.replace(/^AS/i, ""));
    return Number.isSafeInteger(n) && n >= 0 && n <= 4294967295
      ? { object_class: "autnum", normalized: String(n), valid: true }
      : { ...INVALID };
  }
  const [address, prefix, extra] = value.split("/");
  if (address && isIP(address)) {
    const ip = ipaddr.parse(address);
    const bits = ip.kind() === "ipv4" ? 32 : 128;
    if (extra !== undefined || (prefix !== undefined && (!/^\d+$/.test(prefix) || Number(prefix) > bits)))
      return { ...INVALID };
    let normalized = ip.kind() === "ipv6" ? (ip as ipaddr.IPv6).toRFC5952String() : ip.toString();
    if (prefix !== undefined) {
      const bytes = ip.toByteArray();
      for (let i = 0; i < bytes.length; i++) {
        const keep = Math.max(0, Math.min(8, Number(prefix) - i * 8));
        bytes[i] = (bytes[i] ?? 0) & ((0xff << (8 - keep)) & 0xff);
      }
      const network = ipaddr.fromByteArray(bytes);
      normalized = `${network.kind() === "ipv6" ? (network as ipaddr.IPv6).toRFC5952String() : network.toString()}/${Number(prefix)}`;
    }
    return { object_class: "ip", normalized, valid: true };
  }
  // A host name, never a URL, email address, zone-scoped IP or ambiguous numeric IP.
  if (/[\s/:@?#%\\]/.test(value) || /^[\d.]+$/.test(value)) return { ...INVALID };
  const ascii = domainToASCII(value.replace(/\.$/, "")).toLowerCase();
  const labels = ascii.split(".");
  if (ascii.length > 253 || labels.length < 2 || labels.some((s) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)))
    return { ...INVALID };
  return { object_class: "domain", normalized: ascii, valid: true };
}

export function registryKind(query: Query): string {
  if (query.object_class === "domain") return "dns";
  if (query.object_class === "autnum") return "asn";
  return query.normalized?.includes(":") ? "ipv6" : "ipv4";
}

/** Return the most specific matching bootstrap key; service arrays have no preferred order. */
export function matchKey(query: Query, key: string): number {
  const normalized = query.normalized ?? "";
  if (query.object_class === "domain")
    return key === "" ? 0 : normalized === key || normalized.endsWith(`.${key}`) ? key.split(".").length : -1;
  if (query.object_class === "autnum") {
    const pair = key.split("-");
    const start = Number(pair[0]);
    const end = Number(pair[1] ?? pair[0]);
    if (!/^\d+(?:-\d+)?$/.test(key) || start > end || end > 4294967295) return -1;
    return Number(normalized) >= start && Number(normalized) <= end ? 4294967296 - (end - start) : -1;
  }
  try {
    const [address, length] = normalized.split("/");
    const ip = ipaddr.parse(address ?? "");
    const [network, bits] = ipaddr.parseCIDR(key);
    // A route more specific than the queried network cannot cover the full network.
    if (ip.kind() !== network.kind() || (length !== undefined && bits > Number(length))) return -1;
    return ip.match(network, bits) ? bits : -1;
  } catch {
    return -1;
  }
}
