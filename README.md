# VibeSec

VibeSec is an early-stage, open-source Python project aiming to become a security
scanner for AI-built / vibe-coded web applications. **Milestone 3 adds opt-in passive
HTTP runtime analysis. VibeSec is not a replacement for professional penetration
testing. False positives and false negatives are possible.**

Milestone 2.1 improves static scan quality through false-positive reduction,
credential-focused redaction, public Supabase key handling, and exact finding
deduplication. Those static checks remain available without any HTTP requests.

## Current capabilities

- Validate a local project directory and create a shared `ScanContext`.
- Detect Python, JavaScript, and TypeScript using source files and manifests.
- Identify Next.js, React, Express, FastAPI, and Django from dependencies or files.
- Infer npm, yarn, pnpm, or pip and count unique declared direct dependencies.
- Discover Next.js App Router and Pages Router API routes, including `src/` layouts
  and dynamic parameters such as `[id]` normalized to `:id`.
- Detect private-key headers, AWS-style access IDs, GitHub tokens, bearer tokens,
  generic sensitive assignments, Supabase service-role / secret keys, and keys from
  AI providers (OpenAI, Anthropic, OpenRouter, Google, Groq, xAI, Hugging Face,
  Replicate, Perplexity).
- Check environment file presence and sensitive values, excluding safe example
  placeholders from credential findings.
- Flag sensitive browser-exposed variables (`NEXT_PUBLIC_`, `NUXT_PUBLIC_`, `VITE_`,
  `EXPO_PUBLIC_`, `REACT_APP_`) and secret references in likely client code, including
  `.vue`, `.svelte`, and `.html` files. Public Supabase URLs, Supabase anon keys, and
  Firebase web API keys are allowed.
- Display typed findings with severity, confidence, file paths and line positions,
  remediation, redacted evidence, and severity counts using Rich.
- Optionally perform bounded same-origin crawling, security-header and session-cookie
  attribute checks, basic CORS observation, and six allowlisted resource checks.

## Installation

Requires Python 3.11 or newer. From the repository root:

```sh
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows PowerShell instead:
# .venv\Scripts\Activate.ps1
pip install -e .
```

## Usage

```sh
vibesec --version
vibesec scan ./some-project
python -m vibesec scan ./some-project
vibesec scan .
vibesec scan . --url https://example.com
python -m vibesec scan . --url https://example.com
```

The project path is required. Omitting `--url` runs static checks only. Use runtime
scanning only against systems you are authorized to test. Only HTTP(S) URLs without
embedded credentials are accepted. Reports mask query parameter values.

## Milestone 3.1 improvements

Version 0.3.1 checkpoints the completed Milestone 3.1 improvements. Runtime results
now separate original request URLs from public locations. Query data and unknown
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

## Passive runtime behavior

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
  coverage are outside this milestone.

Example summary:

```text
VibeSec

Scanning: C:\Projects\example-app

Project Discovery
Language:         TypeScript
Framework:        Next.js
Package Manager:  npm
Dependencies:     32
Routes:           6

Runtime: enabled
Target: https://example.com/
Pages Crawled: 12

Security Findings

HIGH: Potential hardcoded secret
Source: static
File: server/config.ts
Source position: 1
Confidence: LIKELY
Evidence: ghp_****9876
Remediation: Remove the sensitive value from source/client code, rotate it if exposed,
and store it in server-side secret configuration.

MEDIUM: Content-Security-Policy header missing
Source: runtime
URL: https://example.com/
Confidence: POTENTIAL

Summary
Critical: 0
High: 1
Medium: 1
Low: 0
Info: 0
```

Missing directories and unreadable or malformed manifests produce an error and
exit code 1. CLI usage errors use exit code 2. A completed scan uses exit code 0,
even when findings exist; this does **not** mean that the project is secure.
Invalid runtime URLs also exit 1. A failed runtime request produces a warning while
preserving static findings and exit code 0; inspect warnings for incomplete coverage.

## Development

```sh
pip install -e ".[dev]"
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

GitHub Actions runs lint, format checks, and tests on pushes and pull requests
using Python 3.11 and 3.12.

## Architecture

`cli.py` parses arguments and connects orchestration to reporting. `core/scanner.py`
validates the path, creates the context, and orchestrates project discovery, route
discovery, the three static checks, and optional runtime checks. `discovery/` reads project metadata;
`static/` produces findings; `reporting/` displays results; `utils/filesystem.py`
holds shared filesystem helpers. `findings/` contains models only. No application
code is imported or executed. `runtime/client.py` enforces HTTP scope and bounds;
`runtime/scanner.py` streams observations through the runtime check modules.

## Heuristics and limitations

- Source-file counts determine the main language; ties prefer TypeScript, then
  JavaScript, then Python. With no source files, TypeScript configuration or its
  package declaration takes precedence, followed by JS and Python manifests.
- Common virtual environment, dependency, build, and cache directories are
  excluded from source counting, and directory symlinks are not traversed.
  Custom ignore rules and `.gitignore` parsing are not implemented.
- Metadata is read from the selected root only, not individual monorepo packages.
  A single language, framework, and package manager are reported.
- Framework precedence is Next.js, React, Express, FastAPI, Django, followed by
  a `manage.py` fallback for Django. This is heuristic, not proof of actual usage.
- Package manager precedence is pnpm, yarn, npm lockfiles, then the `packageManager`
  field, then npm for `package.json`, then pip for a Python manifest. pip is a
  fallback assumption; Poetry, uv, and other Python managers are not identified.
- JS dependencies include runtime, development, peer, and optional declarations.
  Python dependencies come from `[project].dependencies` in `pyproject.toml` and
  standard named requirements in `requirements.txt`. Names are deduplicated;
  Python names are normalized. Markers are not evaluated. No transitive resolution,
  lockfile dependency parsing, Python extras groups, Poetry tables, recursive
  requirements includes, pip options, or bare URL/path requirements are supported.
- Security checks are heuristic and currently optimized for early
  JavaScript/TypeScript/Next.js support. They are not a Gitleaks replacement.
- Route discovery uses conventional file paths only: no HTTP method parsing,
  rewrites, base paths, or route reachability checks. Catch-all segments become
  `:name`; optionality is not modeled. Non-API pages are not discovered.
- camelCase names such as `apiKey` need a value with a digit and no spaces, which
  avoids UI text and routes but can miss unusual credentials. Google API keys are
  POTENTIAL because private and intentionally public keys share one format.
- Client detection uses `use client`, `components/`, `public/`, `.client.` filenames,
  and `.vue`, `.svelte`, or `.html` extensions. Import graphs, actual build-time exposure, and server boundaries are
  not analyzed. Components may be server-only; review findings in context.
- Credential validity is never tested. JWT role claims are decoded locally without
  signature verification. Bearer JWTs with both `iss: "supabase"` and `role: "anon"`
  are treated as public; `service_role` remains a secret indicator. Private-key
  headers alone do not prove a valid key exists.
- Environment findings mean a file exists in the scanned tree, not that Git tracks
  it or that it is publicly accessible. Ignored local `.env` files are still checked.
- Environment-file presence alone is INFO/POTENTIAL. Generic credential assignments
  and unknown bearer tokens use POTENTIAL confidence. Common comments/docstrings,
  UI-label names, and narrowly recognized placeholders are excluded. This is a
  lightweight lexer, not an AST parser; complex templates, regex literals, and
  multiline credentials can be missed. Test paths are not blanket-excluded.
- Checks inspect selected source/config extensions and `.env*` files. Binary,
  non-UTF-8, unreadable, and files larger than 1 MiB are skipped. Generated directories
  and dependency lockfile contents are skipped. Malformed root manifests fail safely.
- Directory ignores are case-insensitive. Extensionless `id_rsa`, `id_dsa`,
  `id_ecdsa`, and `id_ed25519` are checked when they contain readable text.
- Static checks share each file read without retaining repository contents in memory.
  Metadata discovery still performs its own traversal/manifest reads.
- Duplicate normalized routes retain the first discovered file in sorted traversal.
  Route-group removal applies only to App Router paths; Pages Router names are preserved.
- Different checks may report the same value for distinct risks (hardcoding,
  environment storage, and client exposure). Exact duplicates collapse; distinct
  categories, locations, and rule/column IDs remain separate. Finding IDs contain
  no credential values. Findings store redacted evidence only;
  full source lines and credentials are never included in generated reports.
- No active exploitation, automatic fixes, AI integrations, database integrations,
  or external security tools are performed. Runtime requests require `--url`.
  No secrets or environment variables are required to run VibeSec.

## Milestone 4.1: optional integration infrastructure

The infrastructure is implemented; Milestone 4.2 adds optional Gitleaks below.
Milestone 4.3 adds optional Semgrep CE. Milestone 4.4A prepares an offline Nuclei adapter.
EXTERNAL_SCANNERS defaults to an empty tuple; execution requires explicit opt-in.
Existing commands continue unchanged.

The integration package defines a trusted adapter contract, status models, explicit
registry, and shared process runner. Only reviewed Python adapters may register;
there is no plugin discovery, downloading, remote rule fetching, or automatic install.
The internal opt-in orchestration hook runs selected static adapters after built-in
checks; failures preserve built-in findings. Runtime adapters are always skipped.

Execution uses argument arrays and shell=False, validated working directories,
closed stdin, and a minimal environment excluding keys, proxy credentials, HOME,
PYTHONPATH, and inherited tool settings. Executables resolve outside the scanned
tree; relative PATH entries, implicit Windows cwd lookup, batch/PowerShell wrappers,
and shebang scripts are rejected. Prefer administrator-trusted absolute binary paths.
PATH directories remain trusted inputs; resolution does not authenticate binaries
or eliminate replacement races. Adapters must disable project hooks and unsafe
tool-specific configuration execution.

Defaults: 30-second process timeout, 1 MiB stdout, 256 KiB stderr. Concurrent bounded
readers enforce limits during collection. Timeout/overflow terminates the process;
cleanup can add several seconds. POSIX uses a new process group; Windows uses
absolute System32 taskkill with tree termination and direct-child kill fallback.
Detached descendants, or children whose parent already exited, can escape cleanup.
Windows Job Objects are not implemented. An escaped child holding a pipe can leave
a daemon reader waiting until that pipe closes. OS startup and trusted output
parsing are not governed by a strict process-level deadline.

Public results contain status, exit code, duration, bounded byte counts, generic
warnings, sanitized findings, and coverage limitations. Bounded raw bytes reach
only trusted adapter parsing callbacks. Each adapter must interpret exit codes,
validate output schemas, and sanitize every finding field, warning, and optional
version string. Nonzero scanner findings codes are preserved, not automatically
classified as execution failure. Generic redaction of arbitrary tool output is
not promised; existing privacy helpers remain available to adapters.

Subprocesses provide no sandbox or network isolation and do not inherit VibeSec's
HTTP origin controls. Future runtime adapters require explicit target, argument,
redirect, and network restrictions. The optional static adapters are described below.
Tests use controlled Python processes, mocks, and loopback fixtures. Environment
isolation fixtures intentionally omit PYTHONPATH and run only fixed local test
code; the existing pytest/CLI network guard remains intact. Windows validation
does not establish Linux behavior; POSIX group cleanup has a platform-specific test.

## Optional Gitleaks integration

Run `vibesec scan . --external gitleaks`; repeat `--external` for named trusted
scanners. Disabled by default; arbitrary executables/arguments are rejected.
Only native **Gitleaks 8.24.3** is supported. Install it manually outside the
scanned project using [official releases](https://github.com/gitleaks/gitleaks/releases/tag/v8.24.3).
No install/download or legacy fallback occurs. Missing/unsupported/failed tools
retain built-in findings; inspect external statuses even if CLI exit is 0.

The adapter uses the shared runner for `version`, then `dir` on a private temporary
copy of VibeSec's safe UTF-8 text inventory (1 MiB per file, existing extensions and
directory exclusions). Binary, unreadable, generated, lockfile, unsupported and
oversized content is omitted. This is reduced directory coverage, not Git history.
Temporary files are cleaned and use restrictive permissions where supported;
Windows relies on inherited temp ACLs. Snapshot payload is capped at 10,000 files and 64 MiB, with a cooperative
10-second preparation deadline. These defaults bound typical source snapshots
while leaving room for small web projects. Filesystem metadata and directory
space add overhead. These are internal configurable defaults in config.py.

Trusted config extends built-in rules via `useDefault=true`. Repository Gitleaks
config/ignore files are excluded; inline allow comments are overridden. Built-in
rule allowlists remain. Environment overrides are removed by the shared runner.
No archive extraction, baseline, remote rules, hooks, or decoding is enabled.
Flags include `--redact=100 --ignore-gitleaks-allow --no-banner --no-color
--verbose=false --log-level=error --max-decode-depth=0 --exit-code=10
--report-format=json --report-path=- --follow-symlinks=false`.
JSON is bounded during stdout collection, with no report file. Code 0 requires an
empty report, code 10 requires findings; other codes/diagnostics mean failure.

Tool text and metadata are untrusted: raw Secret/Match/Description/Fingerprint and
commit fields are never copied. Findings use only validated manifest paths, or opaque
aliases with `--private-paths`. IDs are per-scan keyed fingerprints. Duplicate
records collapse; distinct columns/credentials remain separate. Cross-scanner
merging is deferred because redacted data does not reliably prove equality.
Findings use HIGH/POTENTIAL and do not establish credential validity. Runtime and
frontend risks remain separate. No external credential validation occurs.

Command/schema policy was verified against official pinned sources:
[command flags/config](https://github.com/gitleaks/gitleaks/blob/v8.24.3/cmd/root.go),
[directory execution](https://github.com/gitleaks/gitleaks/blob/v8.24.3/cmd/directory.go),
[finding schema](https://github.com/gitleaks/gitleaks/blob/v8.24.3/report/finding.go).
The normal pytest suite uses mocked process results and synthetic reports. A real
Windows x64 Gitleaks 8.24.3 smoke test also passed: its official archive matched the
published SHA-256 checksum
`3f1a35578631dbfe633cc5b49e6c906e55ff14a4bfd7336a10fb27fe33b6dcd2`.
Direct findings exit 10, clean exit 0, adapter normalization, both CLI fixture scans,
public-output privacy, snapshot cleanup, and missing-tool preservation were checked.
No compatibility changes were needed.

## Optional Semgrep Community Edition integration

Use `vibesec scan . --external semgrep`, or combine it with
`--external gitleaks`. Both are optional and disabled by default. Only CE **1.189.0**
is accepted initially. Manually install from [official Semgrep sources](https://github.com/semgrep/semgrep/releases/tag/v1.189.0)
using a supported platform; VibeSec does not install it. Native launchers outside
the project are supported. Shebang/console script layouts are unsupported and reported as unavailable.
The incompatible Python module fallback has been removed. Use a trusted native
launcher outside the scanned tree. Native Windows CE 1.189.0 was previously
validated manually. Actual POSIX engine compatibility remains unverified.


The runner checks the exact version, then executes `scan --config <trusted-local-json>
--json --oss-only --metrics=off --disable-version-check --disable-nosem --no-git-ignore
--no-rewrite-rule-ids --no-autofix --strict --error --quiet --jobs=1 --timeout=5`
with a 2 MiB tool target cap on the existing 1 MiB snapshot inventory. Only
`.js`, `.jsx`, `.ts`, and `.tsx` are copied, through the shared snapshot helper.
Repository config, `.semgrepignore`, `.gitignore`, and inline nosemgrep suppressions
cannot select rules or silently suppress the trusted policy. An empty trusted
ignore file replaces default ignore lists; files omitted by the inventory or engine
remain a coverage limitation. Temporary HOME/settings isolate user configuration;
the runner permits only explicit adapter environment keys. No cloud, token, CI,
remote rules, dependency analysis, local builds, Pro engine, or automatic fixes.
Metrics/version checks are disabled by verified flags and environment settings;
these are not OS-level network isolation. Shared process/deadline/cleanup and
temporary snapshot disk limitations still apply.

Seven original Apache-2.0 rules are bundled as JSON (a local YAML-compatible rule
format) and included in wheels:

| Rule | Indicator | CWE |
| --- | --- | --- |
| request-eval | Direct request-query input to eval | 95 |
| request-innerhtml | Direct request-query input assigned to innerHTML | 79 |
| request-sql-concat | Query input concatenated into a query call | 89 |
| request-shell-concat | Query input concatenated into child_process.exec | 78 |
| tls-agent-disabled | HTTPS Agent with rejectUnauthorized false | 295 |
| weak-hash-md5 | crypto.createHash selecting MD5 | 328 |
| request-redirect | Direct request-query redirect destination | 601 |

Rules are intentionally narrow syntactic indicators; they do not prove exploitable
data flow. Medium/POTENTIAL is used, except low/POTENTIAL for MD5 (which may serve
non-security purposes). Each has trusted explanation/remediation metadata and
annotated positive/negative fixtures. Broader SQL/shell patterns, framework-wide
taint tracking, sanitizer reasoning, and other crypto rules were omitted to avoid
overclaiming accuracy. No third-party rules are redistributed; originals use the
project's Apache-2.0 license. Manual real-engine validation confirmed all seven expected positive rule categories;
negative-fixture accuracy remains a separate check.

Bounded stdout JSON is schema/path/rule validated. Only bundled metadata creates
findings; excerpts, metavariables, traces, fingerprints, diagnostics and arbitrary
messages are discarded. Paths come from the validated manifest (or per-scan aliases with
`--private-paths`), and keyed
rule/location IDs deduplicate exact matches without collapsing distinct risks.
Exit 0 means no findings and exit 1 means findings (`--error`); code 3 or report
errors/skipped/missing targets produces Partial with usable normalized findings.
Compilation/configuration and other execution errors fail; malformed output is
Invalid output, and timeout/overflow retain their runner states. One adapter failure
preserves built-in and other adapter results. Review statuses, not just CLI exit 0.

Flags/schema were checked against pinned official
[CLI source](https://github.com/semgrep/semgrep/blob/v1.189.0/src/osemgrep/cli_scan/Scan_CLI.ml),
[JSON formatter](https://github.com/semgrep/semgrep/blob/v1.189.0/cli/src/semgrep/formatter/json.py), and
[exit codes](https://github.com/semgrep/semgrep/blob/v1.189.0/cli/src/semgrep/error.py).
Real Windows validation selected 1.189.0 because PyPI publishes a native Windows
x64 wheel for it and none for 1.100.0. It was installed in an isolated environment
outside this repository, after all 68 downloaded wheels matched their PyPI SHA-256
hashes. VibeSec's mandatory dependencies were not changed.

User-performed validation in normal, non-administrator Windows PowerShell succeeded
with CE 1.189.0: the minimal eval fixture produced one finding at line 7, no errors,
and exit 1 with --error. VibeSec's real subprocess runner completed with availability
available, seven normalized findings (six Medium, one Low), and CLI exit 0. All
seven expected categories appeared. This validates real engine/rule loading and
normalization, but is not an exhaustive rule-accuracy evaluation.

Codex-local execution previously failed during socketpair initialization. The error
did not recur manually outside Codex, strongly suggesting an environment-specific
issue; its exact cause is not established. It was not bypassed by changing Windows
security settings. Earlier real failure-path tests preserved Gitleaks/built-in
results, privacy and cleanup. Successful combined Gitleaks/Semgrep execution,
negative-fixture accuracy, and a successful clean zero-Semgrep-findings scan remain
unverified as part of that milestone. After 4.5B1, both native adapter regression
commands were run manually on Windows without reported errors. Precise fixture
counts and clean-case results were not recorded in that follow-up.


1. **Milestone 1 (complete):** project architecture, local discovery, typed models, CLI.
2. **Milestone 2 / 2.1 (complete):** Next.js API routes, static checks, and quality cleanup.
3. **Milestone 3 (complete):** passive, bounded HTTP runtime analysis.
4. Future: structured reports and broader framework coverage (not implemented).

## Experimental Nuclei infrastructure

Nuclei network scanning is disabled. The CLI still offers only Gitleaks and
Semgrep. The internal Nuclei adapter supports native executable discovery and an
explicit version-only probe. Its exact pin is **3.11.1**. Installation is optional.
For the Windows probe, verify the official x64 archive against the published
SHA-256, extract the executable outside the scanned project, and add its directory
to the session PATH. The Windows archive used for validation matched
`bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2`.
The adapter discovered the binary and detected its version. The shared runner
also timed out a separate version probe and cleaned up both temporary working
directories. No community templates are needed.
[Release assets](https://github.com/projectdiscovery/nuclei/releases/expanded_assets/v3.11.1) ·
[CLI source](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/cmd/nuclei/main.go) ·
[ResultEvent schema](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/output/output.go)

The installed wheel includes two original informational templates. Both require
HTTP 200 at the fixture root. `vibesec-fixture-marker` specifies GET and the body
word `VIBESEC_FIXTURE_MARKER_44B`. `vibesec-diagnostic-marker` specifies HEAD
and the header word `VIBESEC_PUBLIC_DIAGNOSTIC_44B`. The loader verifies each
resource against its exact local definition. Only these bundled IDs are eligible.
The proposed profile uses one
explicit HTTP origin at literal `127.0.0.1` or `[::1]`, one request at a time,
one request per second, zero retries and a two-second request timeout. It
disables redirects, stdin, host probing, update checks and Interactsh.
Authentication, cloud uploads, remote templates, other protocols and executable
template features are outside this profile.

Offline parser tests cover bounded JSONL, private fields, malformed records and
incomplete runs. Findings use local metadata, masked paths and per-scan keyed
IDs. A clean exit with empty output requires independent coverage confirmation
before it can count as a completed check.

The built-in HTTP client's origin checks apply only to requests it makes.
The subprocess runner bounds time and output but provides no OS network
isolation. A reported match on loopback says nothing about earlier requests.
The available Windows runner cannot restrict all child connections to the fixture
port or enforce a total HTTP request count. VibeSec therefore skips the adapter
before launching a scan. A rate limit only bounds requests per unit time.
[Pinned engine options](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/cmd/nuclei/main.go)

The matching, clean and redirect fixtures each observed one Python-client GET
and one HEAD at the root, with zero requests to the redirect sentinel. Nuclei
made zero fixture requests. Engine template compilation, actual match and empty
JSONL reports, redirect behavior and request counts remain unverified. Running
the same scan in ordinary PowerShell would still require process containment.

## License

Apache License 2.0; see [LICENSE](LICENSE).

## Milestone 4.5B1 snapshot reliability

Source reads verify regular-file identity before reading bounded bytes. Windows
opens reparse points directly, validates handle paths and holds directory handles
with delete sharing denied. POSIX traverses held directory descriptors using
O_NOFOLLOW and compares file identities. Unsafe, changed and unreadable eligible
files are skipped with aggregate counts. Built-in checks use the same verified
reader. Snapshot writes use fresh exclusive files under verified staging directories.
The exact eligible bytes, including BOM and line endings, are staged from that read.

Preparation stops at 10,000 staged files, 64 MiB payload or 10 seconds. Unsafe/read
failures and exhausted budgets make a successful tool run partial while retaining
its findings. An empty eligible inventory is skipped, or partial when reads failed.
Binary/encoding, size, policy and directory exclusions have separate aggregate counts.

The deadline is cooperative. Blocking filesystem operations can exceed it. Handle
checks protect the accessed objects but cannot freeze a hostile live filesystem.
POSIX file contents can be edited in place; metadata changes during reading cause
rejection, but this is no transactional filesystem snapshot. Windows inherited temp
ACLs and best-effort process cleanup still apply. A process with the same filesystem
privileges may tamper with staging between writes and scanner execution. No filesystem
sandbox or strict wall-clock termination is provided. Windows file-link/junction
creation was denied in Codex; those real-link tests need a capable host. POSIX
handle behavior needs validation on POSIX. Nuclei scanning remains disabled.

## Source locations and scan coverage

Findings show repository-relative file paths. Use `--private-paths` before sharing a
report to replace them with opaque `source/<alias>` names. A path that itself contains
a recognizable credential is always replaced.

To save a private location map, which also turns on private paths, run:

```sh
vibesec scan . --external gitleaks --external semgrep --location-map locations.json
```

The optional JSON file has a `format` of `vibesec-location-map`, a numeric
`version` of 1, and a `files` object mapping each reported `source/<alias>` to
its repository-relative filename. Read the position printed with the alias to
locate the finding. The map contains no source excerpts or environment values.
A fresh key gives the same verified source path the same alias across scanners
within one run. Keep the map that belongs to that run.

VibeSec creates a new JSON file in an existing directory and declines existing
destinations, including links. POSIX creation uses mode 0600. On Windows the
file inherits the destination directory's ACL. Choose a directory accessible
only to intended readers. Maps can contain sensitive filenames. Keep them out of
shared reports and commits. The default example filename is ignored by Git.
The verified source reader recognizes the format marker and excludes generated
maps from built-in content scans and future snapshots, including renamed maps.
The map provides filenames only. VibeSec does not open files from the map.

The console omits the absolute project root. Findings preserve scanner source,
category, severity, confidence, remediation, and available source positions.
Within each external scanner, equivalent spellings of one verified snapshot
path share a canonical identity. Identical observations at the same validated
span collapse. Different end positions, risk categories, or credentials remain
distinct. Built-in and external observations remain separate because redacted
reports and different rule semantics cannot establish issue equivalence.

The summary reports whether requested checks completed, and names incomplete
checks beside the finding totals. Unrequested scanners and disabled Nuclei are
listed separately. Exit 0 means the CLI produced a report. Findings and incomplete
checks can both appear with exit 0. CI consumers should inspect reported status
and coverage. Invalid input or location-map creation failure returns 1.

CI defines Ubuntu and Windows jobs for Python 3.11 and 3.12. Normal tests use
controlled processes, synthetic reports, and loopback fixtures. The workflow
requires no scanner installation. GitHub Actions run #13 passed all four
combinations on commit `2363a19`.
Earlier manual Windows snapshot validation passed 19 cases, including a junction
check, with one privileged file-symlink case skipped. Actual POSIX engine
compatibility remains unverified.
