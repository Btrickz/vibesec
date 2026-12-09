"""Application-level hardening observations on successful HTML responses."""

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
    rules = {
        "Content-Security-Policy": Severity.MEDIUM,
        "X-Content-Type-Options": Severity.LOW,
        "Referrer-Policy": Severity.LOW,
        "Permissions-Policy": Severity.INFO,
    }
    csp = page.headers.get("content-security-policy", "")
    directives = {
        directive.strip().split()[0].lower() for directive in csp.split(";") if directive.strip()
    }
    if "frame-ancestors" not in directives:
        rules["X-Frame-Options"] = Severity.LOW
    if parsed.scheme == "https":
        rules["Strict-Transport-Security"] = Severity.LOW
    return [
        finding(
            f"missing-{name.lower()}",
            base,
            f"{name} header missing",
            "headers",
            "A successful HTML response lacked this defensive header. This is a "
            "hardening observation, not proof of exploitability or absence on every page.",
            severity=severity,
            remediation=f"Review and configure {name} as appropriate.",
        )
        for name, severity in rules.items()
        if not page.headers.get(name, "").strip()
    ]
