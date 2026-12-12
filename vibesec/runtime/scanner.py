"""Stream all response observations through checks, preserving partial coverage."""

from urllib.parse import urlsplit

import httpx

from vibesec.core.context import ScanContext
from vibesec.runtime.client import RuntimeClient, RuntimePage, report_url
from vibesec.runtime.cookies import check_cookies
from vibesec.runtime.cors import PROBE_ORIGIN, check_cors
from vibesec.runtime.crawler import crawl
from vibesec.runtime.exposure import EXPOSURE_PATHS, check_exposure, scan_exposure
from vibesec.runtime.headers import check_headers


def scan_runtime(
    context: ScanContext,
    *,
    target_url: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> None:
    internal_url = target_url or context.target_url
    assert internal_url is not None
    context.target_url = report_url(internal_url)
    seen_exposures: set[str] = set()

    with RuntimeClient(internal_url, transport=transport) as client:
        context.runtime_coverage = client.coverage

        def observe(page: RuntimePage) -> None:
            # Redirect responses are observed individually, not replayed from history.
            metadata = RuntimePage(
                page.url,
                page.status_code,
                page.headers,
                body_state=page.body_state,
                identities=page.identities,
            )
            context.findings.extend(check_headers(metadata))
            context.findings.extend(check_cookies(metadata))
            context.findings.extend(check_cors(metadata, probe_sent=page.probe_sent))
            client.coverage.checks["cookies"] = "Completed"
            if 200 <= page.status_code < 300 and page.content_type in {
                "text/html",
                "application/xhtml+xml",
            }:
                client.coverage.checks["headers"] = "Completed"

        client.observer = observe
        try:
            for page in crawl(client):
                context.discovered_urls.append(report_url(page.url))
                path = urlsplit(page.url).path
                # Query-specific resources are not a substitute for the exact allowlisted URL.
                if (
                    path in EXPOSURE_PATHS
                    and not urlsplit(page.url).query
                    and page.body_state == "available"
                    and 200 <= page.status_code < 500
                ):
                    seen_exposures.add(path)
                    context.findings.extend(check_exposure(page, path))
            client.coverage.checks["crawl"] = (
                "Partial" if client.coverage.incomplete else "Completed"
            )
            if context.discovered_urls:
                probe = client.request(client.target_url, headers={"Origin": PROBE_ORIGIN})
                client.coverage.checks["cors"] = "Completed" if probe is not None else "Skipped"
                context.findings.extend(scan_exposure(client, seen=seen_exposures))
            else:
                client.warn("No usable seed response; CORS probe and exposure checks were skipped.")
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, AssertionError):
            client.warn("Runtime observation ended early; existing results are retained.")
        finally:
            if client.coverage.incomplete:
                for name, status in client.coverage.checks.items():
                    if status == "Completed":
                        client.coverage.checks[name] = "Partial"
            client.coverage.finish()
            context.runtime_warnings.extend(client.warnings)
