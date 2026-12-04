#!/usr/bin/env python3
"""Exercise an isolated compiled artifact with stock DuckDB; no checkout runtime imports."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen

import duckdb

ROOT = Path(__file__).resolve().parents[1]


def quote(value):
    return "'" + str(value).replace("'", "''") + "'"


@contextmanager
def server(command, **kwargs):
    child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kwargs)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=15):
                raise RuntimeError("Server did not advertise a port within 15 seconds")
            line = child.stdout.readline().strip()
        if not line.startswith("PORT:"):
            raise RuntimeError(f"Unexpected startup response: {line!r}")
        yield "http://127.0.0.1:" + str(int(line.removeprefix("PORT:")))
    finally:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        if child.returncode not in (0, -15):
            print(child.stderr.read(), file=sys.stderr)


def check(con, name, sql, expected):
    rows = con.execute(sql).fetchall()
    if rows != expected:
        raise AssertionError(f"{name}: {rows!r} != {expected!r}")
    return {"name": name, "status": "passed", "sql": sql, "rows": rows}


def fixture_checks(con, base):
    checks = []
    def verify(name, sql, expected):
        checks.append(check(con, name, sql, expected))
    verify("typed normalization and null", "SELECT rdap.main.classify('BÜCHER.de.').normalized, rdap.main.classify('192.0.2.129/24').normalized, rdap.main.classify(NULL) IS NULL", [("xn--bcher-kva.de", "192.0.2.0/24", True)])
    verify("exact microseconds and time zones", "SELECT registration_ts::VARCHAR, last_changed_ts::VARCHAR FROM rdap.main.lookup('stock.test')", [("2020-01-02 03:04:05.123456+00", "2026-06-01 00:00:00+00")])
    verify("resident cache shares normalized lookups", "SELECT cache_status, validation_status FROM rdap.main.lookup('STOCK.TEST.')", [("hit", None)])
    verify("ETag revalidation", "SELECT cache_status, http_status, validation_status FROM rdap.main.lookup('stock.test', ttl_seconds := 0)", [("revalidated", 200, 304)])
    verify("full unsigned ASN", "SELECT asn_start, typeof(asn_start) FROM rdap.main.lookup('4294967295')", [(4294967295, "BIGINT")])
    verify("longest prefix covers whole network", "SELECT q, replace(r.authority_url, " + quote(base) + ", 'LOCAL') FROM (VALUES ('192.0.2.200'), ('192.0.2.129/24')) t(q), rdap.main.lookup(t.q) r ORDER BY q", [("192.0.2.129/24", "LOCAL/rdap/"), ("192.0.2.200", "LOCAL/narrow/")])
    verify("correlated child fanout preserves repeated emails", "SELECT t.id, e.depth, e.emails FROM (VALUES ('one', '192.0.2.1'), ('two', 'stock.test')) t(id, resource), rdap.main.entities(t.resource) e WHERE list_contains(e.roles, 'abuse') ORDER BY t.id", [("one", 1, ["abuse@example.test", "security@example.test"]), ("two", 1, ["abuse@example.test", "security@example.test"])])
    verify("events and nameservers", "SELECT n.ldh_name, n.ipv6[1], e.event_ts::VARCHAR FROM rdap.main.nameservers('stock.test') n, rdap.main.events('stock.test') e WHERE e.action='registration'", [("ns1.example.test", "2001:db8::53", "2020-01-02 03:04:05.123456+00")])
    verify("empty child list preserved by left join", "SELECT t.q, e.entity_handle FROM (VALUES ('empty.test')) t(q) LEFT JOIN LATERAL rdap.main.entities(t.q) e ON true", [("empty.test", None)])
    verify("multiple Arrow batches", "SELECT count(*), min(r.error) FROM range(5000) t(i), rdap.main.lookup('invalid:' || i) r", [(5000, "invalid_query")])
    verify("empty input", "SELECT count(*) FROM range(0) t(i), rdap.main.lookup(i::VARCHAR) r", [(0,)])
    verify("invalid, null, and 404 remain distinct", "SELECT r.http_status, r.error FROM (VALUES ('missing.test'), (NULL), ('https://bad.test')) t(q), rdap.main.lookup(t.q) r ORDER BY r.error", [(None, "invalid_query"), (404, "not_found"), (None, "null_query")])
    verify("explicit redaction", "SELECT redaction_declared, full_name, len(emails) FROM rdap.main.entities('redacted.test')", [(True, None, 0)])
    with urlopen(base + "/__requests", timeout=5) as response:
        seen = json.load(response)
    requests = [r for r in seen if r["path"] == "/rdap/domain/stock.test"]
    assert len(requests) == 2 and requests[1]["if_none_match"] == '"fixture-v1"', requests
    checks.append({"name": "cache and child projections do not repeat network requests", "status": "passed", "requests": len(requests)})
    return checks


def live_checks(con):
    results = []
    for query, kind in [("8.8.8.8", "ip"), ("AS15169", "autnum"), ("example.com", "domain")]:
        sql = "SELECT normalized_query, object_class, http_status, source_url, handle, error FROM rdap.main.lookup(" + quote(query) + ", timeout_ms := 30000)"
        rows = con.execute(sql).fetchall()
        assert len(rows) == 1, rows
        row = rows[0]
        assert row[1] == kind and row[2] == 200 and row[3].startswith("https://") and row[5] is None, rows
        results.append({"name": query, "status": "passed", "sql": sql, "rows": rows})
    return results


def execute(worker, directory, base, mode):
    env = {k: v for k, v in os.environ.items() if not k.startswith("RDAP_")}
    env["RDAP_MAX_LOOKUPS_PER_PROCESS"] = "30"
    if base:
        env.update(RDAP_BOOTSTRAP_BASE_URL=base + "/bootstrap/", RDAP_LOCAL_ORIGINS=base, RDAP_ORIGIN_INTERVAL_MS="100")
    with server([str(worker), "--http", "--host", "127.0.0.1", "--port", "0"], cwd=directory, env=env) as endpoint:
        with duckdb.connect(config={"extension_repository_directory": str(directory / "repositories")}) as con:
            con.execute("SET TimeZone='UTC'; SET allow_extension_repositories='allowed'")
            con.execute("CREATE EXTENSION REPOSITORY query_farm WITH PREFIX 'https://duckdb-extensions.query.farm'")
            con.execute("INSTALL vgi FROM query_farm; LOAD vgi FROM query_farm; INSTALL httpfs; LOAD httpfs")
            con.execute(f"ATTACH 'rdap' (TYPE vgi, LOCATION {quote(endpoint)})")
            receipt = {
                "status": "passed", "executed_at": datetime.now(timezone.utc).isoformat(),
                "engine": "stock DuckDB", "engine_version": duckdb.__version__,
                "extension_version": con.execute("SELECT extension_version FROM duckdb_extensions() WHERE extension_name='vgi'").fetchone()[0],
                "extension_repository": "query_farm", "platform": con.execute("PRAGMA platform").fetchone()[0],
                "transport": "resident HTTP", "isolated_compiled_artifact": True,
                "worker_sha256": hashlib.sha256(worker.read_bytes()).hexdigest(),
            }
            if mode == "tutorial":
                spec = importlib.util.spec_from_file_location("article", ROOT / "examples/registration-audit/render.py")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                receipt.update(module.execute(con, receipt))
            else:
                receipt["scope"] = "Three public registration lookups; no contacts retained" if mode == "live" else "Authored offline registration records"
                receipt["checks"] = live_checks(con) if mode == "live" else fixture_checks(con, base)
            print(json.dumps(receipt, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["fixture", "live", "tutorial"], default="fixture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="vgi-rdap-stock-") as tmp:
        directory = Path(tmp)
        worker = directory / "vgi-rdap-worker"
        shutil.copy2(ROOT / "dist/vgi-rdap-worker", worker)
        if args.mode == "live":
            execute(worker, directory, None, args.mode)
        else:
            with server([sys.executable, str(ROOT / "test/mock_api/server.py")], cwd=directory) as base:
                execute(worker, directory, base, args.mode)


if __name__ == "__main__":
    main()
