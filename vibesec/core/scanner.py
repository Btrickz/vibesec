from pathlib import Path

from vibesec.core.context import ScanContext
from vibesec.core.exceptions import VibeSecError
from vibesec.discovery.project import discover_project
from vibesec.discovery.routes import discover_routes
from vibesec.findings.deduplication import deduplicate_findings
from vibesec.static.env_files import scan_env_files
from vibesec.static.frontend_exposure import scan_frontend_exposure
from vibesec.static.secrets import scan_secrets
from vibesec.utils.filesystem import iter_source_files, validate_directory


def scan(project_path: Path) -> ScanContext:
    """Orchestrate local discovery and static checks only."""
    try:
        context = ScanContext(project_path=validate_directory(project_path))
        discover_project(context)
        context.routes = discover_routes(context.project_path)
        # Stream one bounded file at a time through all checks; do not retain the tree's contents.
        for source in iter_source_files(context.project_path):
            for check in (scan_secrets, scan_env_files, scan_frontend_exposure):
                context.findings.extend(check(context.project_path, sources=(source,)))
        context.findings = deduplicate_findings(context.findings)
        return context
    except (OSError, UnicodeError, ValueError) as exc:
        # Parser exceptions may contain source values: never echo their raw message.
        raise VibeSecError("Could not scan project: unreadable or malformed project data.") from exc
