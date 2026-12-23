from collections import Counter
from pathlib import Path

import httpx

from vibesec import config
from vibesec.core.context import ScanContext
from vibesec.core.exceptions import VibeSecError
from vibesec.discovery.project import discover_project
from vibesec.discovery.routes import discover_routes
from vibesec.findings.deduplication import deduplicate_findings
from vibesec.findings.locations import source_locations
from vibesec.integrations.registry import ScannerRegistry, trusted_registry
from vibesec.runtime.client import normalize_url, report_url
from vibesec.runtime.scanner import scan_runtime
from vibesec.static.env_files import scan_env_files
from vibesec.static.frontend_exposure import scan_frontend_exposure
from vibesec.static.secrets import scan_secrets
from vibesec.static.supabase_rls import SupabaseRlsCheck
from vibesec.static.unsafe_html import scan_unsafe_html
from vibesec.utils.filesystem import iter_source_files, validate_directory


def scan(
    project_path: Path,
    target_url: str | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    external_scanners: tuple[str, ...] = config.EXTERNAL_SCANNERS,
    registry: ScannerRegistry | None = None,
    location_map: Path | None = None,
    private_paths: bool = False,
) -> ScanContext:
    """Run the scan; private paths or a location map replace file names with aliases."""
    with source_locations(collect=location_map is not None, private=private_paths) as locations:
        context = _scan(project_path, target_url, transport, external_scanners, registry)
        if location_map is not None:
            try:
                locations.write(location_map, context.findings)
            except FileExistsError:
                raise VibeSecError("Location map already exists. Choose a new file.") from None
            except (OSError, ValueError, RuntimeError):
                raise VibeSecError("Could not create the private location map.") from None
        return context


def _scan(
    project_path: Path,
    target_url: str | None,
    transport: httpx.BaseTransport | None,
    external_scanners: tuple[str, ...],
    registry: ScannerRegistry | None,
) -> ScanContext:
    """Orchestrate static checks and optional bounded runtime observation."""
    if target_url is not None:
        try:
            target_url = normalize_url(target_url)
        except ValueError:
            raise VibeSecError(
                "Invalid target URL: use HTTP(S) without embedded credentials."
            ) from None
    try:
        context = ScanContext(
            project_path=validate_directory(project_path),
            target_url=report_url(target_url) if target_url is not None else None,
            runtime_enabled=target_url is not None,
        )
        discover_project(context)
        context.routes = discover_routes(context.project_path)
        # Stream one bounded file at a time through all checks; do not retain the tree's contents.
        skipped: Counter[str] = Counter()
        rls = SupabaseRlsCheck()
        for source in iter_source_files(context.project_path, counts=skipped):
            for check in (scan_secrets, scan_env_files, scan_frontend_exposure, scan_unsafe_html):
                context.findings.extend(check(context.project_path, sources=(source,)))
            rls.add(*source)
        rls_findings, rls_warnings = rls.finish(context.dependencies)
        context.findings.extend(rls_findings)
        context.static_warnings.extend(rls_warnings)
        context.static_warnings.extend(
            f"Static inventory omitted {count} entries ({reason})."
            for reason, count in sorted(skipped.items())
            if count
        )
        context.static_incomplete = bool(skipped["unsafe_or_unreadable"])
    except (OSError, UnicodeError, ValueError) as exc:
        # Parser exceptions may contain source values: never echo their raw message.
        raise VibeSecError("Could not scan project: unreadable or malformed project data.") from exc
    if context.runtime_enabled:
        try:
            scan_runtime(context, target_url=target_url, transport=transport)
        except (httpx.HTTPError, OSError, ValueError):
            context.runtime_warnings.append(
                "Runtime analysis was incomplete; static results are retained."
            )
            context.runtime_coverage.incomplete = True
            context.runtime_coverage.finish()
    if external_scanners:
        context.integration_results = (registry or trusted_registry()).execute(
            external_scanners, context.project_path
        )
        for result in context.integration_results:
            context.findings.extend(result.findings)
    context.findings = deduplicate_findings(context.findings)
    return context
