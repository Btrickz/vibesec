from dataclasses import dataclass, field
from pathlib import Path

from vibesec.discovery.routes import Route
from vibesec.findings.models import Finding
from vibesec.integrations.models import IntegrationResult
from vibesec.runtime.coverage import RuntimeCoverage


@dataclass
class ScanContext:
    project_path: Path = field(repr=False)
    language: str | None = None
    framework: str | None = None
    package_manager: str | None = None
    dependencies: dict[str, str] = field(default_factory=dict, repr=False)
    routes: list[Route] = field(default_factory=list, repr=False)
    static_warnings: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    target_url: str | None = field(default=None, repr=False)
    runtime_enabled: bool = False
    discovered_urls: list[str] = field(default_factory=list)
    runtime_warnings: list[str] = field(default_factory=list)
    runtime_coverage: RuntimeCoverage = field(default_factory=RuntimeCoverage)
    integration_results: list[IntegrationResult] = field(default_factory=list)
    static_incomplete: bool = False
