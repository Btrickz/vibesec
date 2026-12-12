from dataclasses import dataclass
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.severity import Severity


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    description: str
    category: str
    severity: Severity
    confidence: Confidence
    source: str
    file: Path | None = None
    line: int | None = None
    url: str | None = None
    evidence: str | None = None
    remediation: str | None = None
    column: int | None = None
    end_line: int | None = None
    end_column: int | None = None
