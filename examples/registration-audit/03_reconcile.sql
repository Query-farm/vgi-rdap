SELECT (SELECT sum(requests) FROM traffic) AS input_requests,
       sum(r.requests) AS output_requests,
       count(*) AS ip_rows,
       count(*) FILTER (WHERE r.registration_error IS NOT NULL) AS unresolved_ips
FROM registrations r
LEFT JOIN contacts c USING (ip);
