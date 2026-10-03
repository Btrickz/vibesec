from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ScanContext:
    project_path: Path
    language: str | None = None
    framework: str | None = None
    package_manager: str | None = None
    dependencies: dict[str, str] = field(default_factory=dict)
