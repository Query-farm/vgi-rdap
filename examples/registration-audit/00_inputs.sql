-- Authored documentation addresses and counts, not observed traffic.
CREATE TEMP TABLE traffic AS
SELECT ip, sum(requests)::BIGINT AS requests
FROM (VALUES
  ('192.0.2.1', 500),
  ('192.0.2.1', 400),
  ('192.0.2.200', 150),
  ('198.51.100.10', 40)
) logs(ip, requests)
GROUP BY ip;
