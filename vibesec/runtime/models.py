"""Runtime findings separate opaque request identity from sanitized public location."""

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.runtime.privacy import DEFAULT_IDENTITIES, Identities, report_url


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
    identities: Identities = DEFAULT_IDENTITIES,
    resource: str | None = None,
) -> Finding:
    return Finding(
        id=f"runtime:{rule}:{identities.fingerprint(resource or url, identifier)}",
        title=title,
        category=category,
        description=description,
        severity=severity,
        confidence=confidence,
        source="runtime",
        url=report_url(url),
        evidence=evidence,
        remediation=remediation,
    )
