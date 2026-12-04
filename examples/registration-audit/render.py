"""Execute this article's SQL, check its claims, and render the captured results."""
import hashlib
import html
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def table(result):
    def escape(value):
        return html.escape("NULL" if value is None else json.dumps(value) if isinstance(value, list) else str(value))
    headings = "".join(f"<th>{escape(c)}</th>" for c in result["columns"])
    rows = "".join("<tr>" + "".join(f"<td>{escape(v)}</td>" for v in row) + "</tr>" for row in result["rows"])
    return f'<div class="scroll"><table><thead><tr>{headings}</tr></thead><tbody>{rows}</tbody></table></div>'


def render(results, receipt):
    sql = lambda file: '<pre><code>' + html.escape((HERE / file).read_text()) + '</code></pre>'
    return f'''<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Join IP traffic to network registrations and abuse contacts in DuckDB</title>
<meta name="description" content="Use RDAP from DuckDB to enrich IP traffic, collect embedded abuse contacts, keep unknown networks visible, and preserve request totals.">
<style>
body{{max-width:1120px;margin:48px auto;padding:0 24px;background:#fafbf9;color:#20352e;font:17px/1.65 system-ui,sans-serif}}
h1,h2{{line-height:1.2}}h1{{font-size:42px;max-width:900px}}h2{{margin-top:40px}}a{{color:#146175}}
pre{{background:#edf2ef;padding:20px;overflow:auto;border-radius:8px;font-size:14px}}code{{font-size:.9em}}
.scroll{{overflow:auto}}table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{text-align:left;padding:10px;border-bottom:1px solid #c7d7cf;vertical-align:top}}
th{{background:#e8efea}}.note{{border-left:4px solid #479479;padding:12px 20px;background:#eff5ef}}.muted{{color:#55665e}}
</style>
<p class="muted">Query.Farm · Executed SQL tutorial · Worker v0.1.0</p>
<h1>Join IP traffic to network registrations and abuse contacts in DuckDB</h1>
<p>An IP address in a log rarely answers the next question: which registry allocation contains it, and does that record publish an abuse contact? RDAP supplies structured registration data, but the query first needs the right registry, then nested entities and repeated jCard fields have to become useful SQL values.</p>
<p>The TypeScript VGI worker discovers the authority through IANA bootstrap data and exposes typed records to DuckDB. This example aggregates traffic before making lookups, collects contact emails into arrays, and reconciles the final counts.</p>
<p class="note"><strong>1,090 requests go in; 1,090 come out.</strong> Two IPs have synthetic network registrations with two abuse emails each. A third has no authority in the fixture and remains visible. All addresses, counts and contacts here are authored test data. These are not measurements of real traffic.</p>
<h2>Start with distinct IPs</h2>
<p>The input has four log rows and three distinct IPs. Aggregate first so hundreds of requests from the same IP do not become hundreds of registration lookups. For real data, replace the inline rows with your log table or Parquet files.</p>
{sql('00_inputs.sql')}
<h2>Keep one observation per IP</h2>
<p><code>lookup</code> returns a typed record or an error row. <code>entities</code> expands embedded entities, including nested abuse contacts. It preserves every embedded email in an array. Collect those arrays before joining traffic counts; expanding each email into a row would multiply the counts.</p>
{sql('01_enrich.sql')}
<p>These temporary tables make the rest of the analysis reuse the same observations. A resident worker also shares its bounded response cache between the record and entity projections. It does not fetch additional entity links; an empty list means no embedded email was available in this response.</p>
<h2>Keep the unknown network in the result</h2>
{sql('02_report.sql')}
{table(results[0])}
<p>The unresolved IP keeps its 40 requests and its <code>no_authority</code> error. The other rows each contain two contact addresses, yet retain 900 and 150 requests. <code>ZZ</code> is a fixture country value; a registry country field is not IP geolocation. Registration data alone does not establish who generated traffic or whether it was abusive.</p>
<h2>Reconcile before using the output</h2>
{sql('03_reconcile.sql')}
{table(results[1])}
<p>The total matches, three IP rows survive, and one lookup remains unresolved. For further investigation, the materialized registration table retains <code>source_url</code> and <code>fetched_at</code>. The worker also exposes response status, bootstrap freshness, cache state and explicit redaction markers. Missing contact data must not be interpreted as proof that a registry has no contact.</p>
<h2>Run it locally</h2>
<pre><code>make example-registration</code></pre>
<p>The command compiles the worker, copies the executable outside the checkout, starts a loopback fixture and a resident HTTP worker, executes these SQL files with stock DuckDB, checks both tables, then regenerates this page. Initial dependency and extension installation uses the network; registration data for this tutorial stays local. See <a href="README.md">the example instructions</a> and <a href="../../README.md">worker setup and limits</a>.</p>
<p>For real registrations, attach the worker with <code>launch:</code> or run one resident HTTP process. Default limits are one request per second per registry origin, four HTTP requests in flight across origins, and 1,000 uncached resource lookups per process. Cache state and those limits are local to a process. Deduplicate and materialize before enriching a large table, and follow the serving registry's usage terms.</p>
<p class="muted">Executed {html.escape(receipt['executed_at'])} · stock DuckDB {html.escape(receipt['engine_version'])} · VGI {html.escape(receipt['extension_version'])}. <a href="results.json">Captured results and source hashes</a>.</p>
</html>'''


def execute(con, receipt):
    for file in ["00_inputs.sql", "01_enrich.sql"]:
        con.execute((HERE / file).read_text())
    results = []
    for file in ["02_report.sql", "03_reconcile.sql"]:
        sql = (HERE / file).read_text()
        cursor = con.execute(sql)
        results.append({"file": file, "sql": sql, "columns": [d[0] for d in cursor.description], "rows": [list(row) for row in cursor.fetchall()]})
    emails = ["abuse@example.test", "security@example.test"]
    assert results[0]["rows"] == [
        ["192.0.2.1", 900, "EXAMPLE-NETWORK", "ZZ", emails, None, None],
        ["192.0.2.200", 150, "EXAMPLE-NETWORK", "ZZ", emails, None, None],
        ["198.51.100.10", 40, None, None, [], "no_authority", "no_authority"],
    ], results[0]
    assert results[1]["rows"] == [[1090, 1090, 3, 1]], results[1]
    captured = {**receipt, "scope": "Authored offline IP traffic and registration records", "results": results,
                "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in [HERE / "render.py", ROOT / "ci/verify-stock.py", ROOT / "test/mock_api/server.py", *sorted(HERE.glob("*.sql"))]}}
    (HERE / "report.html").write_text(render(results, receipt))
    (HERE / "results.json").write_text(json.dumps(captured, indent=2) + "\n")
    return {"report": str(HERE / "report.html"), "result_tables": 2, "ip_rows": 3, "input_requests": 1090, "output_requests": 1090}
