# Review an application response offline

An analyst can review a **previously captured, sanitized** response for a single route. This check makes no request to the application and has no access to browser sessions. It cannot determine whether sign-in, authorization, input handling or security controls actually work. Assess each route and response type separately.

1. In **Project review**, choose **Application · response headers**.
2. Supply one authorized JSON capture. Confirm the review scope and run the preview.
3. Open an item to read its potential impact, recommended change and validation steps. Use **Evidence** to save the review JSON. Keep the source capture separately for comparison with the displayed SHA-256.

## Try a synthetic response

Save this invented example as `response.json`.

```json
{
  "schema": "krino.headers/v1",
  "application": "checkout",
  "transport": "https",
  "status": 200,
  "audience": "browser",
  "captured_at": "2026-12-12T00:00:00Z",
  "complete": true,
  "sensitive": true,
  "headers": [
    {"name": "Content-Type", "value": "text/html"},
    {"name": "Cache-Control", "value": "public"},
    {"name": "Content-Security-Policy-Report-Only", "value": "default-src 'self'"},
    {"name": "Set-Cookie", "value": "redacted=redacted; HttpOnly; SameSite=Lax"}
  ]
}
```

The response declares private content suitable for shared caching and a cookie without the Secure flag. The browser policy only reports violations. Krino also highlights missing HTTPS policy, framing and content sniffing controls. To compare, change the cache setting to `no-store`, add `Secure` to the cookie and review the revised file. This comparison measures declarations only.

## Preparing evidence

Use a controlled export of one final HTTP response to a request that can carry a response body. Do not submit HTTP archive files, URLs of reviewed endpoints, raw traffic, request headers, credentials, tokens, CSP nonce values or bodies. Replace private origins with reserved test names while preserving the scheme. Keep the original export in the authorized environment. Redaction remains the operator's responsibility.

* Use a lowercase application alias of at most 63 letters, digits or internal hyphens. It identifies the file for review only. `transport` is `http` or `https`, `status` is 200 through 599, and `audience` is `browser` or `api`. Optional `captured_at` uses RFC 3339. Optional `sensitive` enables cache checks when true.
* Set `complete` to true only if every occurrence of each supported field present in the same response is represented, including all listed cookie attributes. Set it to false for partial exports. Krino reports the gap and omits conclusions based on absent headers. A partial capture can still show a risky supplied setting.
* Supply an array of objects with `name` and `value` strings. Use one entry per field, preserving order. Field names are case-insensitive. The reader accepts at most 128 fields, 8,192 printable ASCII bytes per value and 128 KiB overall. Unknown fields, duplicate JSON keys, line breaks, empty values, ambiguous singleton repetitions and unsupported quoted separators are rejected without echoing input.
* Replace **each** cookie's name and value with `redacted=redacted`. Retain only Secure, HttpOnly, Partitioned and SameSite (Lax, Strict or None) attributes when present. Remove domains, paths and expiration data. Do not merge cookies into a single field. If a cookie cannot be represented, omit it and mark the capture partial.

| Supported names | Interpretation |
|---|---|
| Content-Type, X-Content-Type-Options | Media declarations and nosniff. Body checks skip 204, 205 and 304. |
| Strict-Transport-Security | Positive max-age for HTTPS browser captures. No certificate validation or preload check. |
| Content-Security-Policy and Content-Security-Policy-Report-Only | Enforcing policy presence on HTML/XHTML. Specific partner framing rules need review. Multiple fields accepted. |
| X-Frame-Options, Referrer-Policy | Framing fallback when frame-ancestors is absent and explicit unsafe-url referrer handling on HTML/XHTML. |
| Cache-Control, Vary | Sensitive caching and origin variation. Multiple fields accepted. |
| Access-Control-Allow-Origin, Access-Control-Allow-Credentials | Wildcards, opaque origins, insecure credentialed origins and cache variation. Use a sanitized HTTP(S) origin, wildcard or null. Supply the credentials field only for the standard true value. |
| Set-Cookie | Aggregated flags across redacted cookies. Multiple fields accepted. |

The result includes only response metadata, the supplied file digest and fixed guidance. **High** marks settings that may warrant prompt action. **Review** identifies deployment-dependent concerns and evidence gaps. Empty findings cannot verify security. No scanner observation, CVE, risk exception or compliance result is created.

References include the [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/), [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) and [MITRE CWE](https://cwe.mitre.org/). The mappings identify related weakness categories only. Reproduce the engineering checks with `go test ./pkg/report -run TestReviewHeaders`.

For application-owned transaction evidence across routes, use [signed route checks](application-routes.md). Keep the original response review separate from test outcomes.
