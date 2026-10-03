from pathlib import Path

from vibesec.core.context import ScanContext
from vibesec.core.exceptions import VibeSecError
from vibesec.discovery.project import discover_project
from vibesec.utils.filesystem import validate_directory


def scan(project_path: Path) -> ScanContext:
    """Orchestrate metadata discovery; no security checks run in Milestone 1."""
    try:
        context = ScanContext(project_path=validate_directory(project_path))
        discover_project(context)
        return context
    except (OSError, UnicodeError, ValueError) as exc:
        raise VibeSecError(f"Could not discover project: {exc}") from exc
