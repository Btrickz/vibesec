"""Pinned local CE adapter; all public match metadata comes from bundled original rules."""

import json
import tempfile
import time
from importlib.resources import files
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.integrations.base import ScannerAdapter
from vibesec.integrations.models import IntegrationResult, Status
from vibesec.integrations.runner import ProcessRunner, resolve_executable
from vibesec.integrations.snapshot import SnapshotCoverage, populate_snapshot, private_root
from vibesec.runtime.privacy import Identities

SUPPORTED = "1.189.0"


def rule_definitions() -> dict[str, dict]:
    return {
        rule["id"]: rule
        for rule in json.loads(
            files("vibesec.integrations").joinpath("rules", "vibesec.json").read_text("utf-8")
        )["rules"]
    }


class SemgrepAdapter(ScannerAdapter):
    scanner_id = "semgrep"
    name = "Semgrep Community Edition"
    scan_type = "static"
    executable = "semgrep"

    def launch(self, project: Path) -> tuple[str, list[str]] | None:
        native = resolve_executable(self.executable, project)
        if native:
            return str(native), []
        # Shell/shebang installations have no supported native launch path.
        return None

    def available(self, project_path: Path) -> bool:
        try:
            return self.launch(project_path) is not None
        except (OSError, ValueError, ImportError):
            return False

    def arguments(self, project_path: Path) -> list[str]:
        return [
            "scan",
            "--config",
            str(project_path / "vibesec.json"),
            "--json",
            "--oss-only",
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--no-rewrite-rule-ids",
            "--no-autofix",
            "--strict",
            "--error",
            "--quiet",
            "--jobs=1",
            "--timeout=5",
            "--max-target-bytes=2097152",
            str(project_path / "source"),
        ]

    def version(self, runner: ProcessRunner, project_path: Path) -> str | None:
        launch = self.launch(project_path)
        if launch is None:
            self._version_status = Status.UNAVAILABLE
            return None
        versions = []

        def consume(out: bytes, err: bytes, code: int) -> None:
            if code or out.strip() != SUPPORTED.encode():
                raise ValueError("Unsupported version")
            versions.append(SUPPORTED)

        result = runner.run(
            launch[0],
            launch[1] + ["--version", "--metrics=off", "--disable-version-check"],
            project_path=project_path,
            consume=consume,
            environment=self.environment(project_path),
        )
        self._version_status = result.status
        return versions[0] if result.status == Status.COMPLETED and versions else None

    @staticmethod
    def environment(root: Path) -> dict[str, str]:
        return {
            "SEMGREP_SETTINGS_FILE": str(root / "settings.yml"),
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "SEMGREP_SEND_METRICS": "off",
            "HOME": str(root),
            "USERPROFILE": str(root),
            "XDG_CONFIG_HOME": str(root),
        }

    def parse(self, stdout: bytes, stderr: bytes, exit_code: int) -> list[Finding]:
        raise ValueError("A private snapshot manifest is required")

    def normalize(
        self, out: bytes, code: int, source: Path, manifest: dict[str, Path], identities: Identities
    ) -> tuple[list[Finding], bool]:
        data = json.loads(out)
        if (
            not isinstance(data, dict)
            or data.get("version") != SUPPORTED
            or not isinstance(data.get("results"), list)
            or not isinstance(data.get("errors"), list)
            or not isinstance(data.get("paths"), dict)
            or not isinstance(data["paths"].get("scanned"), list)
        ):
            raise ValueError("Unsupported report schema")
        if code not in {0, 1, 3}:
            raise ValueError("Tool execution failed")
        rules = rule_definitions()
        findings = {}
        scanned = set()

        def validated(value: object) -> Path:
            if not isinstance(value, str) or "\x00" in value:
                raise ValueError("Invalid report path")
            path = Path(value.replace("\\", "/"))
            if path.is_absolute():
                path = path.relative_to(source)
            if ".." in path.parts or path.as_posix() not in manifest:
                raise ValueError("Out-of-scope path")
            return path

        for value in data["paths"]["scanned"]:
            scanned.add(validated(value).as_posix())
        for item in data["results"]:
            if not isinstance(item, dict) or item.get("check_id") not in rules:
                raise ValueError("Unknown rule")
            path = validated(item.get("path"))
            start = item.get("start", {})
            end = item.get("end", {})
            if not isinstance(start, dict) or not isinstance(end, dict):
                raise ValueError("Invalid position")
            line, column = start.get("line"), start.get("col")
            if type(line) is not int or line < 1 or type(column) is not int or column < 1:
                raise ValueError("Invalid position")
            end_line, end_column = end.get("line"), end.get("col")
            if (
                type(end_line) is not int
                or type(end_column) is not int
                or end_column < 1
                or end_line < line
                or (end_line == line and end_column < column)
            ):
                raise ValueError("Invalid end position")
            key = identities.fingerprint(
                path.as_posix(),
                item["check_id"],
                str(line),
                str(column),
                str(end.get("line")),
                str(end.get("col")),
            )
            rule = rules[item["check_id"]]
            metadata = rule["metadata"]
            findings[key] = Finding(
                "semgrep:" + key,
                metadata["title"],
                rule["message"] + " Static pattern match only; exploitability is unverified.",
                metadata["category"],
                Severity(metadata["vibesec-severity"]),
                Confidence.POTENTIAL,
                "semgrep",
                file=Path("semgrep-files") / identities.fingerprint(path.as_posix())[:24],
                line=line,
                evidence="Source excerpts and tool-provided metadata withheld.",
                remediation=metadata["remediation"],
            )
        partial = bool(
            data["errors"] or data["paths"].get("skipped") or code == 3 or scanned != set(manifest)
        )
        if code == 1 and not findings and not partial:
            raise ValueError("Findings exit without findings")
        if code == 0 and findings and not partial:
            raise ValueError("Unexpected findings exit code")
        return list(findings.values()), partial

    def execute(self, runner: ProcessRunner, project_path: Path) -> IntegrationResult:
        start = time.monotonic()
        result = IntegrationResult(
            "semgrep",
            Status.FAILED,
            limitations=[
                "JS/TS safe text snapshot only; no interfile analysis or credential validation.",
                "Static indicators only; fixture validation does not establish exploitability.",
                "No sandbox/network isolation; opaque file aliases lack source lookup.",
            ],
        )
        try:
            launch = self.launch(project_path)
            result.available = launch is not None
            if launch is None:
                result.status = Status.UNAVAILABLE
                result.warnings.append(
                    "Semgrep unavailable or installation layout unsupported; "
                    "native CE 1.189.0 required."
                )
                return result
            with tempfile.TemporaryDirectory(prefix="vibesec-semgrep-") as directory:
                root = private_root(directory, project_path)
                if root.is_relative_to(project_path.resolve()):
                    raise ValueError("Snapshot must be outside project")
                # Pin the already-resolved launch for version and scan.
                # No mutation: pass launch to a small local version consumer.
                version_ok = []

                def version_consume(out: bytes, err: bytes, code: int) -> None:
                    if code or out.strip() != SUPPORTED.encode():
                        raise ValueError("Unsupported version")
                    version_ok.append(True)

                version_result = runner.run(
                    launch[0],
                    launch[1] + ["--version", "--metrics=off", "--disable-version-check"],
                    project_path=root,
                    consume=version_consume,
                    environment=self.environment(root),
                )
                if version_result.status != Status.COMPLETED or not version_ok:
                    result.status = (
                        version_result.status
                        if version_result.status != Status.COMPLETED
                        else Status.INVALID_OUTPUT
                    )
                    result.warnings.append("Version check failed; only CE 1.189.0 is supported.")
                    return result
                coverage = SnapshotCoverage()
                manifest = populate_snapshot(
                    project_path, root / "source", javascript_only=True, coverage=coverage
                )
                result.warnings.extend(coverage.messages())
                if not manifest:
                    result.status = Status.PARTIAL if coverage.incomplete else Status.SKIPPED
                    result.warnings.append("No eligible snapshot files; external scan did not run.")
                    return result
                (root / "vibesec.json").write_text(
                    files("vibesec.integrations")
                    .joinpath("rules", "vibesec.json")
                    .read_text("utf-8"),
                    encoding="utf-8",
                )
                (root / ".semgrepignore").write_text("", encoding="utf-8")
                normalized = []
                partial = False
                failed = False
                identities = Identities()

                def consume(out: bytes, err: bytes, code: int) -> None:
                    nonlocal partial, failed
                    failed = code not in {0, 1, 3}
                    items, partial = self.normalize(
                        out, code, root / "source", manifest, identities
                    )
                    normalized.extend(items)

                execution = runner.run(
                    launch[0],
                    launch[1] + self.arguments(root),
                    project_path=root,
                    consume=consume,
                    environment=self.environment(root),
                )
                result.status = Status.FAILED if failed else execution.status
                result.warnings.extend(execution.warnings)
                if execution.status == Status.COMPLETED:
                    result.findings = normalized
                    if coverage.incomplete:
                        result.status = Status.PARTIAL
                    if partial:
                        result.status = Status.PARTIAL
                        result.warnings.append(
                            "Semgrep coverage incomplete: errors or skipped targets."
                        )
        except Exception:
            result.status = Status.FAILED
            result.warnings.append("Semgrep could not complete; sensitive diagnostics withheld.")
        finally:
            result.duration = time.monotonic() - start
        return result
