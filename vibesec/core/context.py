from dataclasses import dataclass, field
from pathlib import Path

from vibesec.discovery.routes import Route
from vibesec.findings.models import Finding


@dataclass
class ScanContext:
    project_path: Path
    language: str | None = None
    framework: str | None = None
    package_manager: str | None = None
    dependencies: dict[str, str] = field(default_factory=dict)
    routes: list[Route] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    target_url: str | None = None
    runtime_enabled: bool = False
    discovered_urls: list[str] = field(default_factory=list)
    runtime_warnings: list[str] = field(default_factory=list)
