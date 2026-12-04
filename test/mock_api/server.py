#!/usr/bin/env python3
"""Authored RDAP and IANA-shaped fixture site. No real registration records."""
import contextlib
import gzip
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

REQUESTS = []
LOCK = threading.Lock()


def contact(handle, roles, nested=None):
    return {"objectClassName": "entity", "handle": handle, "roles": roles,
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Example Network Operations"],
                ["org", {}, "text", ["Example Network", "Operations"]],
                ["email", {"type": "work"}, "text", "abuse@example.test"],
                ["email", {}, "text", "security@example.test"],
                ["tel", {}, "uri", "tel:+1-202-555-0100"]]], "entities": nested or []}


def document(kind, resource):
    doc = {"rdapConformance": ["rdap_level_0"], "objectClassName": kind,
           "handle": "EXAMPLE-" + resource, "status": ["active"],
           "events": [{"eventAction": "registration", "eventDate": "2020-01-02T03:04:05.123456Z"},
                      {"eventAction": "last changed", "eventDate": "2026-06-01T01:00:00+01:00"}],
           "entities": [contact("ORG-EXAMPLE", ["registrant"], [contact("ABUSE-EXAMPLE", ["abuse"])])],
           "notices": [{"title": "Synthetic fixture", "description": ["Authored for tests; no real personal records."]}]}
    if kind == "domain":
        doc.update(ldhName=resource, nameservers=[{"objectClassName": "nameserver", "ldhName": "ns1.example.test", "ipAddresses": {"v4": ["192.0.2.53"], "v6": ["2001:db8::53"]}}])
        doc["entities"].append(contact("REGISTRAR-EXAMPLE", ["registrar"]))
        doc["events"].append({"eventAction": "expiration", "eventDate": "2027-01-02T03:04:05Z"})
    elif kind == "ip network":
        v6 = ":" in resource
        doc.update(name="EXAMPLE-NETWORK", type="ALLOCATED", country="ZZ", ipVersion="v6" if v6 else "v4",
                   startAddress="2001:db8::" if v6 else "192.0.2.0", endAddress="2001:db8:ffff:ffff:ffff:ffff:ffff:ffff" if v6 else "192.0.2.255")
    else:
        doc.update(name="EXAMPLE-AS", country="ZZ", startAutnum=int(resource), endAutnum=int(resource))
    if resource == "empty.test": doc.update(entities=[], nameservers=[], events=[])
    if resource == "redacted.test":
        doc["redacted"] = [{"name": {"type": "Registrant Name"}, "method": "removal"}]
        doc["entities"] = [{"objectClassName": "entity", "handle": "PRIVATE", "roles": ["registrant"], "redacted": [{"method": "removal"}]}]
    return doc


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        with contextlib.suppress(BrokenPipeError, ConnectionResetError): super().handle()

    def log_message(self, *_): pass

    def send(self, status, data=b"", headers=None):
        if not isinstance(data, bytes): data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/rdap+json")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items(): self.send_header(key, value)
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError): self.wfile.write(data)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if path == "/__requests":
            with LOCK: records = list(REQUESTS)
            return self.send(200, records)
        with LOCK:
            REQUESTS.append({"path": path, "time": time.monotonic(), "if_none_match": self.headers.get("If-None-Match"), "authorization": self.headers.get("Authorization")})
            hits = sum(r["path"] == path for r in REQUESTS)
        base = "http://127.0.0.1:" + str(self.server.server_address[1])
        if path.startswith("/bootstrap/"):
            kind = path.rsplit("/", 1)[-1].removesuffix(".json")
            keys = {"dns": [(["test"], "/rdap/"), (["specific.test"], "/specific/")],
                    "ipv4": [(["192.0.0.0/8"], "/wide/"), (["192.0.2.0/24"], "/rdap/"), (["192.0.2.128/25"], "/narrow/")],
                    "ipv6": [(["2001:db8::/32"], "/rdap/")],
                    "asn": [(["0-4294967295"], "/wide/"), (["64512-65534"], "/rdap/")]}.get(kind)
            if keys is None: return self.send(404)
            if self.headers.get("If-None-Match") == '"bootstrap-v1"': return self.send(304, headers={"ETag": '"bootstrap-v1"'})
            return self.send(200, {"version": "1.0", "publication": "2026-12-01T00:00:00Z", "services": [[key, [base + suffix]] for key, suffix in keys]}, {"ETag": '"bootstrap-v1"'})
        parts = path.strip("/").split("/", 2)
        if len(parts) != 3 or parts[0] not in ("rdap", "wide", "narrow", "specific"): return self.send(404)
        kind, resource = parts[1:]
        if resource == "missing.test": return self.send(404)
        if resource == "redirect.test": return self.send(302, headers={"Location": "/rdap/domain/healthy.test"})
        if resource in ("loop.test", "loop2.test"): return self.send(302, headers={"Location": "/rdap/domain/" + ("loop2.test" if resource == "loop.test" else "loop.test")})
        if resource == "blocked.test": return self.send(302, headers={"Location": "http://127.0.0.1:9/private"})
        if resource == "retry.test" and hits == 1: return self.send(429, headers={"Retry-After": "0.15"})
        if resource == "always429.test": return self.send(429, headers={"Retry-After": "120"})
        if resource == "always503.test": return self.send(503, headers={"Retry-After": "0"})
        if resource == "slow.test": time.sleep(2)
        if resource == "shared-slow.test": time.sleep(0.35)
        if resource == "malformed.test": return self.send(200, b"{invalid")
        if resource == "bomb.test": return self.send(200, gzip.compress(b"x" * 3000000), {"Content-Encoding": "gzip"})
        if resource == "too-big.test": return self.send(200, b"x" * 3000000)
        if self.headers.get("If-None-Match") == '"fixture-v1"' and resource != "no-store.test":
            return self.send(304, headers={"ETag": '"fixture-v1"', **({"Cache-Control": "no-store"} if resource == "policy-change.test" else {})})
        body = document("ip network" if kind == "ip" else kind, resource)
        if resource == "wrong.test": body["objectClassName"] = "entity"
        headers = {"ETag": '"fixture-v1"', "Cache-Control": "no-store" if resource == "no-store.test" else "max-age=3600"}
        if resource == "aged.test": headers["Age"] = "3600"
        if resource == "gzip.test":
            headers["Content-Encoding"] = "gzip"
            body = gzip.compress(json.dumps(body).encode())
        self.send(200, body, headers)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    print(f"PORT:{server.server_address[1]}", flush=True)
    with contextlib.suppress(KeyboardInterrupt): server.serve_forever()
