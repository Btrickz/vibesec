# Reports, private paths, and exit codes

## File locations and coverage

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

## Exit codes

Missing directories and unreadable or malformed manifests produce an error and
exit code 1. CLI usage errors use exit code 2. A completed scan uses exit code 0,
even when findings exist; this does **not** mean that the project is secure.
Invalid runtime URLs also exit 1. A failed runtime request produces a warning while
preserving static findings and exit code 0; inspect warnings for incomplete coverage.
