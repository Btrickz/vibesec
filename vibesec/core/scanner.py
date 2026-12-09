from pathlib import Path

import httpx

from vibesec.core.context import ScanContext
from vibesec.core.exceptions import VibeSecError
from vibesec.discovery.project import discover_project
from vibesec.discovery.routes import discover_routes
from vibesec.findings.deduplication import deduplicate_findings
from vibesec.runtime.client import normalize_url
from vibesec.runtime.scanner import scan_runtime
from vibesec.static.env_files import scan_env_files
from vibesec.static.frontend_exposure import scan_frontend_exposure
from vibesec.static.secrets import scan_secrets
from vibesec.utils.filesystem import iter_source_files, validate_directory


def scan(
    project_path: Path,
    target_url: str | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
) -> ScanContext:
    """Orchestrate static checks and optional bounded runtime observation."""
    if target_url is not None:
        try:
            target_url = normalize_url(target_url)
        except ValueError as exc:
            raise VibeSecError(
                "Invalid target URL: use HTTP(S) without embedded credentials."
            ) from exc
    try:
        context = ScanContext(
            project_path=validate_directory(project_path),
            target_url=target_url,
            runtime_enabled=target_url is not None,
        )
        discover_project(context)
        context.routes = discover_routes(context.project_path)
        # Stream one bounded file at a time through all checks; do not retain the tree's contents.
        for source in iter_source_files(context.project_path):
            for check in (scan_secrets, scan_env_files, scan_frontend_exposure):
                context.findings.extend(check(context.project_path, sources=(source,)))
    except (OSError, UnicodeError, ValueError) as exc:
        # Parser exceptions may contain source values: never echo their raw message.
        raise VibeSecError("Could not scan project: unreadable or malformed project data.") from exc
    if context.runtime_enabled:
        try:
            scan_runtime(context, transport=transport)
        except (httpx.HTTPError, OSError, ValueError):
            context.runtime_warnings.append(
                "Runtime analysis was incomplete; static results are retained."
            )
    context.findings = deduplicate_findings(context.findings)
    return context
