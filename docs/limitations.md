# Checks and limitations

## Checks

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
- Replay `.sql` files in Supabase projects to find `public` tables without row-level
  security, and update, delete, or all-command policies whose condition is always true.
- Flag values passed to `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `innerHTML`,
  `insertAdjacentHTML`, and `document.write` without visible sanitizing.
- Display typed findings with severity, confidence, file paths and line positions,
  remediation, redacted evidence, and severity counts using Rich.
- Optionally perform bounded same-origin crawling, security-header and session-cookie
  attribute checks, basic CORS observation, and six allowlisted resource checks.

## Limitations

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
- Generic credentials in test files are LOW because they are usually invented; known key
  formats stay HIGH there. Translation catalogs are checked for known key formats only.
- References such as `env(NAME)` and `$(command)`, values without digits that contain
  words like `fake` or `test`, runs of six or more `x`, and Supabase's published local
  development keys are not reported.
- camelCase names such as `apiKey` need a value with a digit and no spaces, which
  avoids UI text and routes but can miss unusual credentials. Google API keys are
  POTENTIAL because private and intentionally public keys share one format.
- Client detection uses `use client`, `components/`, `public/`, `.client.` filenames,
  and `.vue`, `.svelte`, or `.html` extensions. Import graphs, actual build-time
  exposure, and server boundaries are not analyzed. Components may be server-only; review findings in context.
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
- No active exploitation, automatic fixes, AI integrations, or database integrations
  are performed. External scanners run only with `--external`, and runtime requests
  only with `--url`.
  No secrets or environment variables are required to run VibeSec.
- Supabase projects are recognized by a `supabase/` directory, a Supabase dependency in
  the root manifest, or SQL that uses `auth.uid()`, `auth.jwt()`, or `auth.users`.
- SQL files are applied in name order per directory by a small statement reader, not a
  database. The live database is never contacted, so changes made in the dashboard are
  not seen. If no table definitions exist, the report says the check did not run.
- A table without row-level security is LIKELY when the SQL grants API roles access and
  POTENTIAL otherwise. Newer Supabase projects need an explicit grant before the API can
  reach a table; older ones granted access automatically.
- Only the `public` schema is checked. Views, functions, storage buckets, other exposed
  schemas, and policies that are weak but not literally `true` are not. Open read and
  insert policies are not reported because they are often intended.
- Rollback (`.down.sql`) files and SQL under test or `ci/` directories are ignored.
- The raw HTML check follows variables, state, and helper functions only within one file.
  Values sanitized in another file, on the server, or before storage are still reported
  as MEDIUM. Values taken directly from the URL or request are HIGH.
- Fixed text, translations, `JSON.stringify` output, code highlighters, upper-case
  imported constants, chart `<style>` tags, tests, stories, and `.min.js` files are not
  reported. A function whose name contains `sanitize`, `purify`, or `escape` is trusted
  without checking what it does. Variables with the same name in one file are not
  separated by scope.
