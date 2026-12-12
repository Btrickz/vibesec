"""Small presence/effectiveness checks, not a complete CSP policy engine."""

import re
from urllib.parse import urlsplit

from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.runtime.client import RuntimePage
from vibesec.runtime.models import finding


def check_headers(page: RuntimePage) -> list[Finding]:
    if not 200 <= page.status_code < 300 or page.content_type not in {
        "text/html",
        "application/xhtml+xml",
    }:
        return []
    parsed = urlsplit(page.url)
    base = f"{parsed.scheme}://{parsed.netloc}/"
    observations: list[tuple[str, str, Severity]] = []
    for name, severity in {
        "Content-Security-Policy": Severity.MEDIUM,
        "X-Content-Type-Options": Severity.LOW,
        "Referrer-Policy": Severity.LOW,
        "Permissions-Policy": Severity.INFO,
    }.items():
        if not page.headers.get(name, "").strip():
            observations.append((name, "missing", severity))
    csp = page.headers.get("content-security-policy", "")
    frame_policies = [
        part.strip().split()[1:]
        for part in csp.split(";")
        if part.strip() and part.strip().split()[0].lower() == "frame-ancestors"
    ]
    xfo = page.headers.get("x-frame-options", "").strip().upper()
    if frame_policies:
        # Multiple CSP header composition/grammar is outside this small check.
        sources = frame_policies[0]
        if not sources or any(
            source in {"*", "http:", "https:"}
            or (
                source not in {"'none'", "'self'"}
                and not re.fullmatch(
                    r"(?:https?://)?(?:\*\.)?[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[^,;]*)?", source
                )
            )
            for source in sources
        ):
            observations.append(("Framing policy", "permissive or unverified", Severity.LOW))
    elif xfo not in {"DENY", "SAMEORIGIN"}:
        observations.append(("X-Frame-Options", "missing" if not xfo else "invalid", Severity.LOW))
    if parsed.scheme == "https":
        hsts = page.headers.get("strict-transport-security", "").strip()
        max_age = re.findall(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?=;|$)", hsts, re.I)
        if not hsts:
            observations.append(("Strict-Transport-Security", "missing", Severity.LOW))
        elif len(max_age) != 1 or not max_age[0].strip("0"):
            observations.append(("Strict-Transport-Security", "disabled or invalid", Severity.LOW))
    return [
        finding(
            f"header-{name.lower().replace(' ', '-')}-{state.replace(' ', '-')}",
            page.url,
            f"{name} header {state}",
            "headers",
            "Observed on the affected HTML example. This is a hardening observation, "
            "not proof of exploitability or an application-wide policy. An enforcing CSP "
            "frame-ancestors policy takes precedence over X-Frame-Options.",
            severity=severity,
            remediation=f"Review {name} for the intended application behavior.",
            identities=page.identities,
            resource=base,
            identifier=(
                repr((csp, xfo)) if name == "Framing policy" else page.headers.get(name, "")
            ),
        )
        for name, state, severity in observations
    ]
