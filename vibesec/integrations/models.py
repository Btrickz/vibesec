"""Public results contain no command arguments, environment, or raw tool output."""

from dataclasses import dataclass, field
from enum import StrEnum

from vibesec.findings.models import Finding


class Status(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    TIMED_OUT = "timed-out"
    FAILED = "failed"
    INVALID_OUTPUT = "invalid-output"
    OUTPUT_LIMIT = "output-limit"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class ProcessResult:
    status: Status
    exit_code: int | None = None
    duration: float = 0.0
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    warnings: tuple[str, ...] = ()


@dataclass
class IntegrationResult:
    scanner_id: str
    status: Status
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    duration: float = 0.0
    limitations: list[str] = field(default_factory=list)
    available: bool | None = None
