# Changelog

This records completed work using repository history and the implementation.
Earlier milestones are development checkpoints, not retrospectively invented tags.

## Unreleased

- Added a check for values inserted as raw HTML without visible sanitizing in React, Vue,
  Svelte, and plain JavaScript.
- Added a Supabase check for tables without row-level security and always-true write
  policies, based on SQL files. `.sql` files are now also checked for secrets and included
  in Gitleaks snapshots.
- Reduced false secret findings seen in ten public projects: references, translations,
  invented values, and Supabase's local development keys. Generic credentials in test
  files are now LOW.
- Findings now show repository-relative file paths. `--private-paths` restores opaque
  aliases, and `--location-map` implies it. Paths containing a recognizable credential
  are always aliased, and control characters in file names are escaped.
- Added detection of AI provider keys, camelCase names such as `apiKey`, and sensitive
  `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, and `NUXT_PUBLIC_` variables.
- Added `.vue`, `.svelte`, `.html`, and `.htm` files to built-in checks and Gitleaks
  snapshots.
- Shortened the README and moved technical detail into `docs/`.
- Firebase web API keys and more placeholder forms no longer produce secret findings.

## 0.4.0 — 2026-12-12

- Added optional external scanner infrastructure with trusted executable resolution,
  bounded subprocess execution, and independent scanner statuses.
- Added Gitleaks 8.24.3 directory scanning and Semgrep CE 1.189.0 with seven
  original bundled JavaScript and TypeScript rules. Use a supported native
  executable outside the project. The Semgrep Python module fallback was removed.
- Added verified snapshot reads, bounded staging, and source-byte fidelity.
  Snapshots preserve line endings and byte offsets, with preparation limits of
  10,000 files, 64 MiB and a cooperative 10 seconds.
- Added optional private source location maps and per-scan keyed public aliases.
  Equivalent records from the same scanner deduplicate. Observations with
  uncertain cross-scanner equivalence remain separate.
- Added explicit incomplete-coverage reporting while preserving the CLI exit
  behavior for findings and incomplete requested checks.
- Added Ubuntu and Windows CI for Python 3.11 and 3.12. All four jobs passed
  in run #13 at `2363a19`. Earlier manual Windows checks covered native Gitleaks
  and Semgrep, seven fixture location mappings, and junction rejection.
  Native Linux engine execution remains unverified. Node.js 20 action warnings
  are tracked as maintenance.
- Included experimental Nuclei 3.11.1 infrastructure and two bundled fixture
  templates. Live execution stays disabled pending destination containment
  and total request-budget enforcement.

## 0.3.1 — 2026-12-12

Milestone 3.1: runtime hardening and reliability

Version metadata and HTTP User-Agent aligned to 0.3.1 for this local checkpoint.
Strict wall-clock termination is not guaranteed.

- Conservative public URL path/query masking, safe response representations,
  sanitized HTTP diagnostics, and per-scan keyed opaque runtime finding IDs.
- Monotonic response/scan deadlines, preserved partial response metadata, explicit
  body states, and coverage counters/statuses with incomplete-scan warnings.
- Tracking/query budgets, common action-link variants, redirect convergence, and
  observation reuse across crawl, CORS probe, and resource responses.
- Targeted ineffective HSTS/framing checks; sanitized affected examples with
  origin-level deduplication that retains differing policy observations.
- Common session cookie names, modern attributes, deletion recognition,
  SameSite/Secure caveats, and separate Domain/Path cookie identities.
- Runtime public Supabase and credential-free database URL classification;
  multiline environment parsing, stricter Git refs, detached SHA-256 support.
- Regression tests for privacy, deadlines, partial metadata, navigation bounds,
  cookie/header/exposure accuracy, and parent/subprocess test network isolation.
- Validation: 249 tests pass on Python 3.12, including both CLI entry points on
  controlled loopback fixtures and static-only CLI checks. Ruff lint, formatting,
  and diff whitespace checks pass. Original static regressions remain passing.
- Remaining limits: synchronous operations can overshoot cooperative deadlines
  by a blocking operation timeout; DNS/custom transports may not be interruptible.
  Redaction is conservative, not universal secret recognition. No authenticated
  testing, browser execution, compressed-body decoding, DNS pinning, or external
  scanner integrations are added. VibeSec remains an early-stage heuristic tool,
  not a replacement for professional penetration testing.

## 0.3.0 — 2026-12-09

Milestone 3: passive runtime security analysis. Local versioned checkpoint; no
GitHub release or push is performed by this checkpoint operation.

### Added

- Optional `--url` for both `vibesec scan` and `python -m vibesec scan`; omitting
  it retains static-only scanning. A local project path remains required.
- Shared httpx client, bounded HTML anchor crawler, response metadata, runtime
  orchestration, and combined static/runtime Rich reporting.
- Defensive-header observations, session-like cookie attribute checks, one
  harmless CORS Origin probe, and six explicit exposed-resource checks:
  `/.env`, `/.git/HEAD`, `/robots.txt`, `/sitemap.xml`, `/openapi.json`, `/swagger.json`.
- Content signatures for environment/Git exposure; informational API schema
  findings. Robots and sitemap presence alone produce no vulnerability finding.

### Safety and behavior

- GET/HEAD only, no forms, login automation, authentication testing, payloads,
  exploitation, destructive methods, JavaScript execution, or automatic fixes.
- Original scheme/hostname/effective-port boundary enforced on requests and
  redirects. External destinations are never followed. Obvious action URLs are skipped.
- TLS verification enabled; environment proxies/credentials disabled; cookies
  observed without replay. Recognizable `VibeSec/0.3.0` User-Agent.
- Defaults: 10-second HTTP operation timeout, 1 MiB body limit, crawl depth 2,
  50 crawl attempts, 5 redirects, and 100 total runtime requests.
- Compressed bodies skipped; oversized bodies truncated with warnings. Response
  bodies are not retained in scan context. Findings omit cookie values, redact
  detected secrets, and mask URL query values.
- Origin-level header deduplication; conservative severity/confidence; wildcard
  CORS is not treated as proof of credential theft. Runtime failures preserve
  useful static results and appear as warnings.

### Validation

- Complete suite: 196 tests passed on the local Python 3.12 environment.
- Ruff lint and formatting checks passed.
- Deterministic MockTransport and loopback HTTP fixtures exercise scope boundaries,
  redirects, limits, redaction, offline behavior, and both CLI entry points.
- Static-only CLI and local runtime CLI validation succeeded; tests do not depend
  on external services. No claim is made that this local run tested every Python version.

### Checkpoint maintenance

- Project metadata, HTTP User-Agent, and README version reference aligned to 0.3.0.
- Retained the formatting-only normalization of the comment from `7c3b796` so
  the checkpoint passes lint/format checks. No security detection logic changed
  during checkpoint preparation.

### Known limitations

- Heuristic static/runtime analysis can have false positives and false negatives;
  VibeSec is not a replacement for professional penetration testing.
- No authenticated coverage, browser execution, DNS/IP pinning, exhaustive CORS
  checks, or advanced route/import-graph analysis. Compressed bodies are skipped.
- Header presence does not validate header policy; cookie names only suggest
  sensitivity. A single CORS probe does not establish arbitrary reflection.
- GET can have side effects on poorly designed servers; action-name filtering
  cannot guarantee endpoint safety. Scan only systems you are authorized to test.
- Runtime warnings can mean incomplete coverage even when the CLI exits 0.
- Milestone 3.1 and Milestone 4 are not implemented.

## Earlier completed milestones

### Milestones 2 and 2.1 — `df30787`

The commit titled "Milestone 2.1: improve static scan accuracy and deduplication"
contains both the initial static-analysis functionality and its cleanup:

- Next.js API route discovery and typed findings; local secret, environment-file,
  and frontend exposure checks with redacted evidence.
- Placeholder/comment/UI-label false-positive reduction; public Supabase anon
  handling versus service-role indicators; conservative confidence and env wording.
- Exact finding deduplication, stable rule/location IDs, shared source reads,
  case-insensitive directory ignores, extensionless key inspection, and route fixes.
- Regression tests and documentation. No separate v0.2.0/v0.2.1 tag is asserted.

`7c3b796` ("Update filesystem.py") subsequently added a nonfunctional comment.

### Milestone 1 — `789a63c`

- Python 3.11+ package structure, pyproject metadata, both CLI entry points,
  modular orchestration, ScanContext and Finding models, and Rich reporting.
- Python/JavaScript/TypeScript, framework, package-manager, and dependency discovery.
- pytest, Ruff, GitHub Actions, installation/usage documentation.

### Repository initialization — `b968511`

- Initial README, Apache 2.0 license, Git attributes, and ignore rules.
