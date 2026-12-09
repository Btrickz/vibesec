"""Small runtime finding factory; response values never enter evidence implicitly."""

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.runtime.client import report_url


def finding(
    rule: str,
    url: str,
    title: str,
    category: str,
    description: str,
    severity: Severity = Severity.LOW,
    confidence: Confidence = Confidence.POTENTIAL,
    evidence: str | None = None,
    remediation: str = "Review the server configuration.",
    identifier: str = "",
) -> Finding:
    safe_url = report_url(url)
    return Finding(
        id=f"{rule}:{safe_url}:{identifier}",
        title=title,
        category=category,
        description=description,
        severity=severity,
        confidence=confidence,
        source="runtime",
        url=safe_url,
        evidence=evidence,
        remediation=remediation,
    )
