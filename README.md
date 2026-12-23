# VibeSec

A security scanner for AI-built ("vibe-coded") web apps. It checks your project for
leaked secrets and risky configuration, and can also check your running site.

VibeSec is at an early stage. It can miss problems and raise false alarms, and it does
not replace a professional security review.

## Install

Requires Python 3.11 or newer.

```sh
git clone https://github.com/Btrickz/vibesec.git
cd vibesec
python -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
```

## Use

```sh
vibesec scan ./my-app                               # check local files only
vibesec scan ./my-app --url https://example.com     # also check the running site
vibesec scan ./my-app --external gitleaks           # also run an installed scanner
vibesec scan ./my-app --private-paths               # hide file names before sharing
```

Only use `--url` on sites you are authorized to test. Without it, the built-in checks
make no network requests.

Example finding:

```text
HIGH: Potential hardcoded secret
Source: static
Category: secrets
File: app/api/users/route.ts
Source position: 3
Confidence: LIKELY
Evidence: sk-p****xY5z
```

The command exits with code 0 even when it finds problems, so read the report rather
than relying on the exit code. See [exit codes](docs/reports.md#exit-codes).

## What it checks

| Area | Checks |
| --- | --- |
| Secrets in code | Private keys; AWS, GitHub, Stripe, Supabase and AI provider keys; hardcoded passwords and tokens |
| Environment files | `.env` files in the project and real-looking secrets inside them |
| Supabase tables | Tables without row-level security and policies that let anyone change every row, based on your SQL files |
| Browser exposure | Secrets in client code or in variables such as `NEXT_PUBLIC_` and `VITE_` |
| Unsafe HTML | Values inserted into pages as raw HTML with no visible sanitizing (React, Vue, Svelte, plain JavaScript) |
| Running site (`--url`) | Security headers, session cookies, CORS, and exposed files such as `/.env` |
| Optional scanners (`--external`) | [Gitleaks](docs/external-scanners.md#gitleaks) 8.24.3 and [Semgrep CE](docs/external-scanners.md#semgrep-community-edition) 1.189.0, installed separately |

Reports mask the secrets they find. Runtime checks send only GET and HEAD requests,
within set limits.

## What it does not check

- Missing login or permission checks on API routes
- The live Supabase database: row-level security is checked only from your SQL files
- Vulnerable dependencies
- Pages that require signing in

SQL injection is covered only by a few narrow Semgrep rules. A clean report does not
mean the app is secure.

## Documentation

- [Checks and limitations](docs/limitations.md)
- [Runtime scanning](docs/runtime-scanning.md)
- [External scanners](docs/external-scanners.md)
- [Reports, private paths, and exit codes](docs/reports.md)
- [Development and architecture](docs/development.md)
- [Changelog](CHANGELOG.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
