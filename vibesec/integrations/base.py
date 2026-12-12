"""Contract for explicitly implemented, reviewed adapters only."""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Literal

from vibesec.findings.models import Finding
from vibesec.integrations.models import IntegrationResult, Status
from vibesec.integrations.runner import ProcessRunner, resolve_executable


class ScannerAdapter(ABC):
    scanner_id: str
    name: str
    scan_type: Literal["static", "runtime"]
    executable: str

    def available(self, project_path: Path) -> bool:
        try:
            return resolve_executable(self.executable, project_path) is not None
        except (OSError, ValueError):
            return False

    def version(self, runner: ProcessRunner, project_path: Path) -> str | None:
        """Optional; future adapters must use runner and sanitize any returned version."""
        return None

    @abstractmethod
    def arguments(self, project_path: Path) -> list[str]:
        """Fixed/validated adapter arguments; never execute commands from scanned files."""

    @abstractmethod
    def parse(self, stdout: bytes, stderr: bytes, exit_code: int) -> list[Finding]:
        """Interpret tool exit codes, validate schema, sanitize every Finding field."""

    def execute(self, runner: ProcessRunner, project_path: Path) -> IntegrationResult:
        if self.scan_type != "static":
            return IntegrationResult(
                self.scanner_id,
                Status.SKIPPED,
                limitations=["Runtime adapter execution is disabled."],
            )
        findings: list[Finding] = []

        def consume(stdout: bytes, stderr: bytes, code: int) -> None:
            parsed = self.parse(stdout, stderr, code)
            if not isinstance(parsed, list) or not all(
                isinstance(item, Finding) for item in parsed
            ):
                raise ValueError("Unsupported adapter output")
            findings.extend(parsed)

        result = runner.run(
            self.executable,
            self.arguments(project_path),
            project_path=project_path,
            consume=consume,
        )
        return IntegrationResult(
            self.scanner_id,
            result.status,
            findings if result.status == Status.COMPLETED else [],
            list(result.warnings),
            result.duration,
            ["Subprocess execution provides no sandbox or network isolation."],
        )
