# Join traffic to RDAP registrations

Run `make example-registration` from the worker repository. Requires Bun and uv.
The command uses stock DuckDB 2.0.1 and the signed VGI extension, an isolated
compiled worker, and an authored loopback fixture. Initial installation needs the
network. It checks the results before replacing `report.html` and `results.json`.

Open [the executed article](report.html). The four SQL files can also be run in
order after attaching a worker as `rdap`. For real data, replace `00_inputs.sql`
with your own traffic aggregation and use the normal IANA bootstrap configuration.
Documentation addresses in this fixture are not public registration examples.

The fixture has three IPs and 1,090 requests. One IP has no fixture authority;
two have multiple embedded abuse emails. The result keeps the unknown IP and
preserves the total by collecting contacts before joining request counts.
The article does not send messages to the contacts.

Use a resident `launch:` or HTTP worker so cache and rate limits are shared.
See [worker setup, functions and operational limits](../../README.md).
