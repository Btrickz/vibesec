# Runtime scanning

## Behavior and limits

- GET/HEAD only: no destructive requests, payload injection, active exploitation,
  authentication testing, login automation, form submission, or automatic fixes.
  No JavaScript execution or browser automation is used. Cookies are observed but
  not replayed; proxy and credential settings from the environment are not used.
- Crawling follows HTML anchors within the original scheme, hostname, and effective
  port. External redirects are observed but never followed, including HTTP-to-HTTPS
  redirects. Supply the final intended HTTPS origin when appropriate.
- Defaults in `vibesec/config.py`: 10-second HTTP operation timeout, 1 MiB response
  body cap, depth 2, 50 crawl attempts, 5 redirects, and 100 total requests including
  redirects/probes. User-Agent defaults to `VibeSec/0.4.0`.
- TLS verification remains enabled. Truncated bodies are bounded; compressed bodies
  are skipped even if the server ignores `Accept-Encoding: identity`. These skips
  generate warnings. Bodies and cookie values are not retained in scan results.
- Header findings are deduplicated at origin level from successful HTML responses.
  HSTS is evaluated only on HTTPS; CSP `frame-ancestors` can replace X-Frame-Options.
  Header presence alone does not prove that its value is secure.
- Cookie checks focus on session/auth-like names and omit cookie values. A missing
  attribute is a heuristic hardening finding, not proof of session compromise.
- One unauthenticated GET with `Origin: https://vibesec.invalid` observes CORS at
  the supplied URL. Accepting this Origin does not prove arbitrary reflection.
  Wildcard CORS is informational; browsers reject `*` for credentialed CORS.
- Resource checks are limited to `/.env`, `/.git/HEAD`, `/robots.txt`, `/sitemap.xml`,
  `/openapi.json`, and `/swagger.json`. Environment/Git findings require content
  signatures. Robots and sitemaps are not vulnerabilities; valid API schemas are
  informational. No follow-up Git enumeration or directory wordlists are used.
- Common action-like links are skipped, but a poorly designed server can have side
  effects on GET. This lightweight scanner cannot prove every endpoint is harmless.
  DNS/IP pinning, JavaScript links, authenticated content, and comprehensive CORS
  coverage are not supported.

## Privacy, deadlines, and coverage

Runtime results separate original request URLs from public locations. Query data and unknown
path segments (including encoded segments) are masked conservatively; only a small
set of conventional path words is displayed. Hosts remain visible. This policy
can hide harmless paths and cannot recognize every possible secret. Raw URLs,
headers, and bodies are excluded from response object representations; HTTP client
diagnostics are suppressed while requests execute. Custom application logging of
internal objects or attributes remains the caller's responsibility.

Runtime finding IDs use a random per-scan HMAC key. They distinguish resources
even when display URLs are identical and are stable within a scan, not across
scans. Standalone check functions use a process-local key. Static finding identity
and exact deduplication behavior are preserved.

Monotonic deadlines default to 30 seconds per response and 120 seconds per runtime
scan, alongside the existing 10-second operation timeout. Request timeouts are
clamped to the remaining deadline and streaming checks elapsed time between reads.
Synchronous httpcore can cache an operation timeout: an in-flight blocking read
may overshoot the absolute deadline by that operation timeout. DNS resolution and
custom transports cannot always be interrupted. These are cooperative deadlines,
not a guaranteed process-level kill timer. Responses and clients close on exits;
received headers/cookies remain available when body processing fails.

Coverage reports Disabled, Completed within configured limits, Partial, or Failed,
with attempted/completed/failed requests, HTML-page counts, skipped bodies, and
per-check states. Limits, skipped seeds, compressed/unavailable bodies, network
errors, and early termination produce incomplete-coverage warnings. A completed
scan describes only the implemented checks within the configured bounds, never
proof of application security. CLI exit 0 may still accompany partial/failed runtime
coverage while useful static results are preserved.

Tracking parameters are ignored for scheduling and query variants are capped at
five per path; meaningful query values are retained in actual requests. This may
skip relevant variants and is reported. Redirect convergence reuses visited
destinations. Cookies and CORS are examined on already-received probe/resource
responses too. Header findings retain sanitized examples and distinguish observed
policy differences. Cookie checks tolerate Partitioned/unknown attributes, common
session names, deletion, SameSite=None, and Domain/Path scopes. Credential-free
database URLs and recognized public Supabase anon JWTs avoid private-secret
findings; service-role values remain detectable. Git HEAD validation accepts
SHA-1/SHA-256 signatures without claiming repository downloadability.

The new regressions use a loopback-only test network guard in pytest and Python
CLI subprocesses. Comprehensive CSP/cookie browser semantics, DNS/IP pinning,
and compressed-body decoding remain deferred.
