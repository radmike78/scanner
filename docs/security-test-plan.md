# Security acceptance tests

Use the current OWASP Top 10, OWASP API Security Top 10 and ASVS as versioned test baselines. Record applicable controls, test IDs, results, evidence and justified non-applicability. Test only authorized isolated fixtures and deployments.

Cover broken access control and tenant isolation, authentication/session failures, injection (SQL, shell, template, XSS), cryptographic failures, insecure design, misconfiguration, vulnerable dependencies and supply chain, integrity failures, logging/alerting, SSRF, exception handling and resource exhaustion. Include API object/property/function authorization, rate limits and unsafe upstream API consumption.

Scanner-specific: malicious OCI archives, path traversal, symlinks, decompression bombs, malformed scanner output, registry SSRF and credential leakage, untrusted model deserialization, bounded subprocess output and cancellation, cache poisoning, signed feed rollback, report export injection, unauthorized remediation and privilege escalation.

Run unit/regression/fuzz/race tests, static analysis, dependency and image scans, secret scanning and authenticated dynamic tests against an isolated deployment (e.g. OWASP ZAP). Validate rootless Podman and restricted Kubernetes/OpenShift. Record exact commit, tool versions, test scope and findings. Fix and retest release-blocking issues; no missing test treated as passed. Independent penetration testing remains a separate release requirement. Never claim absence of vulnerabilities based solely on automated scans.
