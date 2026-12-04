SELECT r.ip, r.requests, r.network_name, r.country,
       c.abuse_emails, r.registration_error, c.contact_error
FROM registrations r
LEFT JOIN contacts c USING (ip)
ORDER BY r.requests DESC, r.ip;
