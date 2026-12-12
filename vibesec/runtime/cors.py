"""Bounded, unauthenticated observations; no application-wide exploitability claims."""

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.runtime.client import RuntimePage
from vibesec.runtime.models import finding

PROBE_ORIGIN = "https://vibesec.invalid"


def check_cors(page: RuntimePage, *, probe_sent: bool = False) -> list[Finding]:
    allowed = page.headers.get("access-control-allow-origin", "").strip()
    credentials = page.headers.get("access-control-allow-credentials", "").strip() == "true"
    context = (
        f"HTTP status {page.status_code} at the displayed endpoint. "
        "This response does not establish an application-wide policy. "
    )
    if allowed == "*":
        description = context + (
            "Wildcard CORS allows unauthenticated cross-origin reading and may be intentional "
            "for public resources. This does not establish credential theft."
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
                identities=page.identities,
            )
        ]
    if probe_sent and allowed == PROBE_ORIGIN:
        return [
            finding(
                "cors-probe",
                page.url,
                "Untrusted test Origin accepted by CORS",
                "cors",
                context + "The supplied test Origin was accepted. A single probe does not prove "
                "arbitrary reflection; authenticated access and sensitivity were not tested.",
                severity=Severity.MEDIUM if credentials else Severity.LOW,
                confidence=Confidence.LIKELY,
                identities=page.identities,
                evidence=f"Test Origin accepted; credentials allowed: {credentials}",
            )
        ]
    return []
