# VibeSec

VibeSec is an early-stage, open-source Python project aiming to become a security
scanner for AI-built / vibe-coded web applications. **Milestone 2.1 refines heuristic
static security checks. VibeSec is not a replacement for professional penetration
testing. False positives and false negatives are possible.**

Milestone 2.1 improves static scan quality through false-positive reduction,
credential-focused redaction, public Supabase key handling, and exact finding
deduplication. It retains the existing static-only scope.

## Current capabilities

- Validate a local project directory and create a shared `ScanContext`.
- Detect Python, JavaScript, and TypeScript using source files and manifests.
- Identify Next.js, React, Express, FastAPI, and Django from dependencies or files.
- Infer npm, yarn, pnpm, or pip and count unique declared direct dependencies.
- Discover Next.js App Router and Pages Router API routes, including `src/` layouts
  and dynamic parameters such as `[id]` normalized to `:id`.
- Detect private-key headers, AWS-style access IDs, GitHub tokens, bearer tokens,
  generic sensitive assignments, and Supabase service-role / secret keys.
- Check environment file presence and sensitive values, excluding safe example
  placeholders from credential findings.
- Flag sensitive `NEXT_PUBLIC_` variables and secret references in likely client code.
  Normal public Supabase URLs and anon keys are allowed.
- Display typed findings with severity, confidence, relative file/line locations,
  remediation, redacted evidence, and severity counts using Rich.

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
vibesec scan ./some-project
python -m vibesec scan ./some-project
vibesec scan .
```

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

Security Findings

HIGH: Potential hardcoded secret
File: server/config.ts:1
Confidence: LIKELY
Evidence: ghp_****9876
Remediation: Remove the sensitive value from source/client code, rotate it if exposed,
and store it in server-side secret configuration.

Summary
Critical: 0
High: 1
Medium: 0
Low: 0
Info: 0
```

Missing directories and unreadable or malformed manifests produce an error and
exit code 1. CLI usage errors use exit code 2. A completed scan uses exit code 0,
even when findings exist; this does **not** mean that the project is secure.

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
discovery, and the three static checks. `discovery/` reads project metadata;
`static/` produces findings; `reporting/` displays results; `utils/filesystem.py`
holds shared filesystem helpers. `findings/` contains models only. No application
code is imported or executed.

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
- Client detection uses `use client`, `components/`, `public/`, and `.client.`
  filenames. Import graphs, actual build-time exposure, and server boundaries are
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
- No runtime scanning, crawling, HTTP requests, active exploitation, automatic fixes,
  AI integrations, database integrations, or external security tools are performed.
  No secrets or environment variables are required to run VibeSec.

## Roadmap

1. **Milestone 1 (complete):** project architecture, local discovery, typed models, CLI.
2. **Milestone 2 / 2.1 (current):** Next.js API routes, static checks, and quality cleanup.
3. Add structured report formats and broaden framework coverage.
4. Evaluate optional external-tool and runtime integrations in later milestones.

## License

Apache License 2.0; see [LICENSE](LICENSE).
