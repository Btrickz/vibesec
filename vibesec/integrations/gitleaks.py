"""Gitleaks 8.24.3 directory adapter; repository policy never controls execution."""

import json
import re
import tempfile
import time
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.locations import current_locations, manifest_path
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.integrations.base import ScannerAdapter
from vibesec.integrations.models import IntegrationResult, Status
from vibesec.integrations.runner import ProcessRunner, resolve_executable
from vibesec.integrations.snapshot import SnapshotCoverage, populate_snapshot, private_root
from vibesec.runtime.privacy import Identities

SUPPORTED = "8.24.3"
LIMITATIONS = [
    "Directory-only safe text snapshot: ignored/generated, binary, unreadable, large and "
    "unsupported files omitted.",
    "Repository Gitleaks config/ignore files and inline allow comments overridden; "
    "built-in rule allowlists remain.",
    "No Git history, credential validation, archive traversal, or recursive decoding.",
    "No filesystem sandbox; built-in and Gitleaks findings remain distinct when "
    "correlation is uncertain.",
]


class GitleaksAdapter(ScannerAdapter):
    scanner_id = "gitleaks"
    name = "Gitleaks"
    scan_type = "static"
    executable = "gitleaks"

    def arguments(self, project_path: Path) -> list[str]:
        # Called only with the private staging root, never the user project.
        return [
            "dir",
            str(project_path / "source"),
            "--config",
            str(project_path / "trusted.toml"),
            "--gitleaks-ignore-path",
            str(project_path / "empty.ignore"),
            "--ignore-gitleaks-allow",
            "--redact=100",
            "--no-banner",
            "--no-color",
            "--log-level=error",
            "--verbose=false",
            "--max-decode-depth=0",
            "--max-target-megabytes=2",
            "--exit-code=10",
            "--report-format=json",
            "--report-path=-",
            "--follow-symlinks=false",
        ]

    def version(self, runner: ProcessRunner, project_path: Path) -> str | None:
        versions = []

        def consume(out: bytes, err: bytes, code: int) -> None:
            match = re.fullmatch(rb"v?(8\.24\.3)\s*", out)
            if code != 0 or not match or err.strip():
                raise ValueError("Unsupported version")
            versions.append(match.group(1).decode("ascii"))

        result = runner.run(
            self.executable, ["version"], project_path=project_path, consume=consume
        )
        self._version_status = result.status
        return versions[0] if result.status == Status.COMPLETED and versions else None

    def parse(self, stdout: bytes, stderr: bytes, exit_code: int) -> list[Finding]:
        raise ValueError("Parsing requires a private snapshot manifest")

    def _parse(
        self,
        stdout: bytes,
        stderr: bytes,
        exit_code: int,
        source: Path,
        manifest: dict[str, Path],
        identities: Identities,
    ) -> list[Finding]:
        if exit_code not in {0, 10} or stderr.strip():
            raise ValueError("Incomplete tool execution")
        data = json.loads(stdout)
        # Gitleaks may encode a nil finding slice as null.
        if data is None:
            data = []
        if not isinstance(data, list) or bool(data) != (exit_code == 10):
            raise ValueError("Invalid report")
        findings = {}
        locations = current_locations()
        for item in data:
            if not isinstance(item, dict):
                raise ValueError("Invalid finding")
            file = item.get("File")
            rule = item.get("RuleID")
            line = item.get("StartLine")
            column = item.get("StartColumn")
            if (
                not isinstance(file, str)
                or "\x00" in file
                or not isinstance(rule, str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,100}", rule)
                or type(line) is not int
                or line < 1
                or type(column) is not int
                or column < 1
            ):
                raise ValueError("Invalid metadata")
            path = manifest_path(file, source, manifest)
            end_line, end_column = item.get("EndLine"), item.get("EndColumn")
            if end_line is not None or end_column is not None:
                if (
                    type(end_line) is not int
                    or type(end_column) is not int
                    or end_line < line
                    or end_column < 1
                    or (end_line == line and end_column < column)
                ):
                    raise ValueError("Invalid end position")
            key = identities.fingerprint(
                path.as_posix(),
                rule,
                str(line),
                str(column),
                str(end_line),
                str(end_column),
                str(item.get("Secret", "")),
                str(item.get("Match", "")),
            )
            findings[key] = Finding(
                id="gitleaks:" + key,
                title="Potential hardcoded secret (Gitleaks)",
                description="A Gitleaks pattern matched. Credential validity and "
                "exploitability are unverified.",
                category="secrets",
                severity=Severity.HIGH,
                confidence=Confidence.POTENTIAL,
                source="gitleaks",
                file=locations.alias(path),
                line=line,
                column=column,
                end_line=end_line,
                end_column=end_column,
                evidence="Credential and tool-provided text withheld.",
                remediation="Review the local source, remove hardcoded credentials and "
                "rotate if exposed.",
            )
        return list(findings.values())

    def execute(self, runner: ProcessRunner, project_path: Path) -> IntegrationResult:
        start = time.monotonic()
        result = IntegrationResult(self.scanner_id, Status.FAILED, limitations=list(LIMITATIONS))
        try:
            binary = resolve_executable(self.executable, project_path)
            result.available = binary is not None
            if binary is None:
                result.status = Status.UNAVAILABLE
                result.warnings.append(
                    "Gitleaks executable unavailable; external scan did not run."
                )
                return result
            # Pin the resolved executable across version and scan calls.
            adapter = GitleaksAdapter()
            adapter.executable = str(binary)
            with tempfile.TemporaryDirectory(prefix="vibesec-gitleaks-") as directory:
                root = private_root(directory, project_path)
                if root.is_relative_to(project_path.resolve()):
                    raise ValueError("Temporary directory must be outside the project")
                if adapter.version(runner, root) != SUPPORTED:
                    result.status = adapter._version_status
                    if result.status == Status.COMPLETED:
                        result.status = Status.INVALID_OUTPUT
                    result.warnings.append(
                        "Version check failed or unsupported; only Gitleaks 8.24.3 is supported."
                    )
                    return result
                source = root / "source"
                coverage = SnapshotCoverage()
                manifest = populate_snapshot(project_path, source, coverage=coverage)
                result.warnings.extend(coverage.messages())
                if not manifest:
                    result.status = Status.PARTIAL if coverage.incomplete else Status.SKIPPED
                    result.warnings.append("No eligible snapshot files; external scan did not run.")
                    return result
                (root / "trusted.toml").write_text(
                    "[extend]\nuseDefault = true\n", encoding="utf-8"
                )
                (root / "empty.ignore").touch(mode=0o600)
                normalized = []
                identities = Identities()
                tool_failed = False

                def consume(out: bytes, err: bytes, code: int) -> None:
                    nonlocal tool_failed
                    tool_failed = code not in {0, 10} or bool(err.strip())
                    normalized.extend(adapter._parse(out, err, code, source, manifest, identities))

                execution = runner.run(
                    str(binary), adapter.arguments(root), project_path=root, consume=consume
                )
                result.status = Status.FAILED if tool_failed else execution.status
                result.warnings.extend(execution.warnings)
                if execution.status == Status.COMPLETED:
                    result.findings = normalized
                    if coverage.incomplete:
                        result.status = Status.PARTIAL
        except Exception:
            result.status = Status.FAILED
            result.warnings.append(
                "Gitleaks scan could not complete; sensitive diagnostics withheld."
            )
        finally:
            result.duration = time.monotonic() - start
        return result
