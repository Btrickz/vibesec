# Changelog

This records completed work using repository history and the implementation.
Earlier milestones are development checkpoints, not retrospectively invented tags.

## Unreleased — Milestone 4.5B2 source locations and reporting

- Added optional JSON location maps with exclusive creation and per-scan aliases
  shared by built-in checks, Gitleaks, and Semgrep. Public findings hide source
  paths and retain scanner attribution and available position information.
- Canonicalized external records through the snapshot manifest. Same-scanner
  duplicates collapse at matching positions. Cross-scanner findings remain
  separate where the available evidence cannot establish equivalence.
- Added a coverage summary for completed and incomplete requested checks.
  Default finding and scanner exit behavior is preserved.
- Added Windows to the Ubuntu Python test matrix and a POSIX descendant heartbeat
  assertion. Hosted workflow results remain pending. Previously reported Windows
  snapshot and native scanner checks were manual. Nuclei remains disabled.

## Unreleased — Milestone 4.5B1 integration and snapshot fixes

- Removed the incompatible Semgrep Python module fallback. Native launchers remain
  supported, with unsupported installation layouts reported as unavailable.
- Added handle-based source reads and contained exclusive snapshot writes, shared
  with built-in inventory. Byte-preserved staging keeps line endings, BOM and UTF-8.
- Added internal 10,000-file, 64 MiB payload and cooperative 10-second preparation
  budgets, sanitized omission counts, partial coverage and empty-inventory handling.
- Added deterministic identity-replacement, fidelity, budget and adapter cleanup
  regressions. Real Windows file-symlink/junction creation is unavailable in the
  Codex environment. POSIX execution and native engine regressions remain pending.

## Unreleased — Milestone 4.4B local Nuclei validation

- Bundled two informational HTTP 200 marker templates for synthetic local
  fixtures, verified their exact definitions and loaded both from an installed wheel.
- Verified the official Windows x64 3.11.1 archive, executable discovery, version
  probe, forced probe timeout and temporary directory cleanup. The real binary
  emits an ANSI-colored log prefix during version detection.
- Added local GET/HEAD fixture checks and synthetic report regressions. Nuclei
  scan execution remains disabled because the runner cannot confine egress to
  the authorized port and enforce a total request count. Real-engine matching,
  clean reports and redirect behavior remain pending.

## Unreleased — Milestone 4.4A restricted Nuclei infrastructure

- Added an unregistered runtime adapter with native executable discovery, an
  exact Nuclei 3.11.1 version probe and an offline loopback-only profile.
- Added an empty trusted template catalog and bounded JSONL normalization with
  trusted metadata, opaque identities and explicit incomplete-result statuses.
- Added deterministic policy, privacy and failure regressions. Network execution
  stays disabled pending real-engine, coverage and containment validation in 4.4B.

## Unreleased — Milestone 4.3: Semgrep Community Edition integration

- Optional registered CE 1.189.0 adapter (replaces the mock-only 1.100.0 pin); existing repeated named CLI option accepts
  Semgrep and Gitleaks together. Optional scanner only; no Nuclei or project version change.
- Shared runner and snapshot inventory; explicit local bundled rules, isolated
  settings/HOME, metrics/version-check off, CE-only engine, suppression overrides.
- Seven original Apache-2.0 JS/TS rules with positive/negative fixtures, trusted
  normalization metadata, CWE references, and wheel package data.
- Schema/path validation, opaque aliases/keyed IDs, partial-result coverage status,
  sanitized errors, and preservation of other scanners' findings.
- Manual real-engine Windows PowerShell validation passed outside Codex (normal
  non-admin session): CE 1.189.0, eval line 7/one match/no errors/exit 1, and VibeSec
  completed with seven normalized matches (six Medium, one Low), available, exit 0.
- The Codex-local socketpair failure did not recur manually; an environment-specific
  cause is suggested but not established. No OS security changes or rule weakening.
- Negative-fixture accuracy, clean zero-finding scan, and successful real combined
  Gitleaks/Semgrep execution remain pending manual validation before committing.
- Existing mocked/failure-path regressions, wheel resources, privacy, cleanup and
  preservation checks remain applicable.

## Unreleased — Milestone 4.2: Gitleaks integration

- Explicit named CLI opt-in; Gitleaks 8.24.3 only. No installation or Git history.
- Shared runner, trusted temporary safe-text snapshot/config, suppression overrides,
  bounded stdout JSON, explicit findings exit 10, and conservative failure handling.
- Untrusted metadata validation, opaque file aliases/keyed IDs, generic evidence;
  no raw tool fields in reports. Uncertain cross-scanner duplicates remain distinct.
- Mocked synthetic report and CLI regressions, plus real Windows x64 8.24.3 smoke
  validation using the checksum-verified official archive. Direct vulnerable/clean
  exits, normalization, CLI output privacy, snapshot cleanup, and missing-tool
  preservation passed. No adapter compatibility changes required. File aliases
  protected paths in the initial integration.
- Reduced text inventory coverage and snapshot disk use documented; no sandbox claim.
- Version stays 0.3.1; no commit, tag, push, Semgrep, or Nuclei integration.

## Unreleased — Milestone 4.1: external scanner infrastructure

- Optional trusted-adapter contract, public execution/result models, and explicit
  empty-by-default registry. No Gitleaks, Semgrep, or Nuclei adapters or installs.
- Shared process runner with shell-free argument lists, safe executable lookup,
  controlled environment, bounded concurrent stdout/stderr collection, timeout,
  sanitized diagnostics, and best-effort process-tree termination.
- Raw bounded output available only to trusted parser callbacks. Adapters interpret
  exit codes and sanitize output into existing Finding objects.
- Opt-in internal orchestration and reporting; built-in results survive adapter
  failure. Runtime adapters remain blocked pending their own scope controls.
- Controlled subprocess and adapter regressions; no real scanner or remote service
  dependency. Existing static/runtime CLI fixtures remain included.
- Validation: 273 tests passed on Windows/Python 3.12; one POSIX-specific process
  group test skipped. Ruff and formatting passed. Static-only installed CLI and
  both loopback runtime CLI entry points validated.
- Limitations: no sandbox/network isolation, no binary authenticity/TOCTOU guarantee,
  no hard deadline for OS startup or trusted parsing, and detached descendants may
  escape process-group/taskkill cleanup. Windows validation does not prove POSIX behavior.
- Version remains 0.3.1; no commit, tag, push, or Milestone 4.2 implementation.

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
