# VibeSec

VibeSec is an early-stage, open-source Python project aiming to become a security
scanner for AI-built / vibe-coded web applications. **Milestone 1 provides project
discovery and a CLI skeleton only. It does not perform security checks and is not
a replacement for a professional penetration test.**

## Current capabilities

- Validate a local project directory and create a shared `ScanContext`.
- Detect Python, JavaScript, and TypeScript using source files and manifests.
- Identify Next.js, React, Express, FastAPI, and Django from dependencies or files.
- Infer npm, yarn, pnpm, or pip and count unique declared direct dependencies.
- Display a concise Rich console summary.
- Provide typed `Finding`, `Severity`, and `Confidence` models for future checks.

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

Security checks: Not implemented yet.
```

Missing directories and unreadable or malformed manifests produce an error and
exit code 1. CLI usage errors use exit code 2. Successful discovery uses exit code
0; this does **not** mean that the project is secure.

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
validates the path, creates the context, and orchestrates discovery. `discovery/`
reads project metadata; `reporting/` displays results; `utils/filesystem.py` holds
shared filesystem helpers. `findings/` contains models only. No application code
is imported or executed during discovery.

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
- No vulnerability detection, runtime scanning, network probes, AI integrations,
  or external security tools are implemented. No secrets or environment variables
  are required.

## Roadmap

1. **Milestone 1 (current):** project architecture, local discovery, typed models, CLI.
2. Add focused static security checks and populate findings.
3. Add structured report formats and broaden framework coverage.
4. Evaluate optional external-tool and runtime integrations in later milestones.

## License

Apache License 2.0; see [LICENSE](LICENSE).
