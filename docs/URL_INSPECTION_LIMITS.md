# URL inspection boundaries

This portal performs passive client-side URL structure analysis only. It rejects private/reserved IPv4/IPv6 literals, local hostnames, embedded credentials and unsupported schemes. It flags HTTP, direct IPs, punycode, long subdomain chains, known shorteners, non-standard ports, redirect parameters, tracking parameters, sensitive query-key names and encoded path delimiters.

It does not fetch the website, resolve DNS, follow redirects, query reputation feeds, inspect TLS certificates, download files, evaluate JavaScript, inspect page content, classify malware or produce a safe/malicious verdict. Query values are masked in the rendered result. Any future remote fetch requires a separately reviewed SSRF-resistant architecture with DNS rebinding protection, redirect revalidation, response-size/time limits and network egress controls.
