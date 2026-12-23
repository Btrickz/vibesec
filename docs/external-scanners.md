# External scanners

## Gitleaks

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

## Semgrep Community Edition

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
messages are discarded. Paths come from the validated manifest (or
per-scan aliases with `--private-paths`), and keyed rule/location IDs deduplicate exact matches without collapsing distinct risks.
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
unverified in that validation. Later, both native adapter regression
commands were run manually on Windows without reported errors. Precise fixture
counts and clean-case results were not recorded in that follow-up.

## How external tools are run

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
redirect, and network restrictions. The optional static adapters are described above.
Tests use controlled Python processes, mocks, and loopback fixtures. Environment
isolation fixtures intentionally omit PYTHONPATH and run only fixed local test
code; the existing pytest/CLI network guard remains intact. Windows validation
does not establish Linux behavior; POSIX group cleanup has a platform-specific test.

## Source snapshots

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

## Nuclei (experimental, disabled)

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
