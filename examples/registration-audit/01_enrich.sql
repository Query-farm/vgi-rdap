-- Enrich distinct IPs after aggregating traffic. Keep observations for reuse.
CREATE TEMP TABLE registrations AS
SELECT t.ip, t.requests, r.network_name, r.country, r.source_url,
       r.fetched_at, r.error AS registration_error
FROM traffic t, rdap.main.lookup(t.ip) r;

-- Collapse all embedded abuse contacts to one row per IP before joining counts.
CREATE TEMP TABLE contacts AS
SELECT t.ip,
       coalesce(
         list_sort(list_distinct(flatten(
           list(e.emails) FILTER (WHERE list_contains(e.roles, 'abuse'))
         ))), []::VARCHAR[]
       ) AS abuse_emails,
       max(e.error) AS contact_error
FROM traffic t
LEFT JOIN LATERAL rdap.main.entities(t.ip) e ON true
GROUP BY t.ip;
