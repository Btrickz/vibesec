"""Observe a harmless Origin probe without cookies or authentication."""

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.runtime.client import RuntimePage
from vibesec.runtime.models import finding

PROBE_ORIGIN = "https://vibesec.invalid"


def check_cors(page: RuntimePage, *, probe_sent: bool = False) -> list[Finding]:
    allowed = page.headers.get("access-control-allow-origin", "").strip()
    credentials = page.headers.get("access-control-allow-credentials", "").strip() == "true"
    if allowed == "*":
        description = (
            "Wildcard CORS allows unauthenticated cross-origin reading. This can be "
            "intentional for public resources and does not establish credential theft."
        )
        if credentials:
            description += " Browsers reject wildcard origins for credentialed CORS requests."
        return [
            finding(
                "cors-wildcard",
                page.url,
                "Wildcard CORS policy observed",
                "cors",
                description,
                severity=Severity.INFO,
            )
        ]
    if probe_sent and allowed == PROBE_ORIGIN:
        return [
            finding(
                "cors-probe",
                page.url,
                "Untrusted test Origin accepted by CORS",
                "cors",
                "The response accepted the supplied test Origin. A single probe does not prove "
                "all origins are reflected; authenticated access and data sensitivity "
                "were not tested.",
                severity=Severity.MEDIUM if credentials else Severity.LOW,
                confidence=Confidence.LIKELY,
                evidence=f"Test Origin accepted; credentials allowed: {credentials}",
            )
        ]
    return []
