#!/usr/bin/env python3
"""Verify the actual GitHub release through stock DuckDB's release resolver."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import duckdb

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--tag", required=True)
args = parser.parse_args()
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag):
    raise SystemExit("Expected a stable vX.Y.Z release")
root = Path(__file__).resolve().parents[1]
name = json.loads((root / ".vgi-starter.json").read_text())["name"]
location = f"github-auto://Query-farm/vgi-{name}@{args.tag}"
quote = lambda value: "'" + str(value).replace("'", "''") + "'"
con = duckdb.connect()
con.execute("SET allow_extension_repositories='allowed'")
con.execute("CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm WITH PREFIX 'https://duckdb-extensions.query.farm'")
con.execute("INSTALL vgi FROM query_farm; LOAD vgi FROM query_farm; INSTALL httpfs; LOAD httpfs")
protocol = con.execute("SELECT protocol_version FROM vgi_protocols(?) WHERE protocol_name='vgi.v3'", [location]).fetchone()[0]
assert re.fullmatch(r"3\.4(?:\.[0-9]+)?", protocol), protocol
con.execute(f"ATTACH {quote(name)} (TYPE vgi, LOCATION {quote(location)})")
checks = []
def check(label, sql, expected):
    actual = con.execute(sql).fetchall()
    assert actual == expected, (label, actual, expected)
    checks.append({"name": label, "sql": sql, "rows": actual})
if name == "rdap":
    check("normalize IDN and ASN", "SELECT rdap.main.classify('BÜCHER.de.').normalized, rdap.main.classify('AS15169').normalized", [("xn--bcher-kva.de", "15169")])
    check("preserve invalid input", "SELECT error FROM rdap.main.lookup('https://not-a-query.example')", [("invalid_query",)])
    check("live public allocation", "SELECT http_status, object_class, error FROM rdap.main.lookup('8.8.8.8')", [(200, "ip", None)])
elif name == "sitemap":
    check("preserve repeated URLs", """SELECT loc, count(*) FROM sitemap.main.parse('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.test/a</loc></url><url><loc>https://example.test/a</loc></url></urlset>') GROUP BY loc""", [("https://example.test/a", 2)])
    check("reject DTD", "SELECT error FROM sitemap.main.parse('<!DOCTYPE urlset><urlset/>')", [("doctype_forbidden",)])
else:
    fixture = quote((root / "test/fixtures/legacy.xml.gz").as_posix())
    check("compressed message totals", f"SELECT count(*), sum(message_count), count(DISTINCT report_key) FROM read_blob({fixture}) f, dmarc.main.read_report(f.content) r", [(2, 100, 1)])
    check("separate authentication children", f"SELECT count(*) FROM read_blob({fixture}) f, dmarc.main.read_auth_results(f.content) r", [(6,)])
    check("atomic bad archive", f"SELECT error FROM read_blob({quote((root / 'test/fixtures/corrupt.zip').as_posix())}) f, dmarc.main.read_report(f.content) r", [("zip_crc_mismatch",)])
receipt = {"status": "passed", "checked_at": datetime.now(timezone.utc).isoformat(), "location": location,
           "engine": "stock DuckDB", "engine_version": duckdb.__version__, "protocol": protocol,
           "platform": con.execute("PRAGMA platform").fetchone()[0], "checks": checks}
(root / "release-verification.json").write_text(json.dumps(receipt, indent=2) + "\n")
print(json.dumps(receipt, indent=2))
