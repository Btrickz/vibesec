"""Stream runtime observations into findings, retaining no response bodies."""

import httpx

from vibesec.core.context import ScanContext
from vibesec.runtime.client import RuntimeClient, report_url
from vibesec.runtime.cookies import check_cookies
from vibesec.runtime.cors import PROBE_ORIGIN, check_cors
from vibesec.runtime.crawler import crawl
from vibesec.runtime.exposure import scan_exposure
from vibesec.runtime.headers import check_headers


def scan_runtime(context: ScanContext, *, transport: httpx.BaseTransport | None = None) -> None:
    assert context.target_url is not None
    with RuntimeClient(context.target_url, transport=transport) as client:
        for page in crawl(client):
            context.discovered_urls.append(report_url(page.url))
            context.findings.extend(check_headers(page))
            context.findings.extend(check_cookies(page))
        if context.discovered_urls:
            probe = client.request(client.target_url, headers={"Origin": PROBE_ORIGIN})
            if probe is not None:
                context.findings.extend(check_cors(probe, probe_sent=True))
            context.findings.extend(scan_exposure(client))
        context.runtime_warnings.extend(client.warnings)
