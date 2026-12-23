from rich.console import Console
from rich.table import Table
from rich.text import Text

from vibesec.core.context import ScanContext
from vibesec.findings.severity import Severity
from vibesec.integrations.models import Status
from vibesec.runtime.client import report_url


def printable(value: str) -> str:
    """Escape control characters so file names cannot forge or restyle terminal output."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode() for char in value
    )


def print_summary(context: ScanContext, console: Console | None = None) -> None:
    output = console if console is not None else Console()
    output.print("VibeSec", style="bold cyan")
    output.print("\nScanning local project")
    output.print("\nProject Discovery", style="bold")
    table = Table.grid(padding=(0, 2))
    for label, value in (
        ("Language", context.language or "Unknown"),
        ("Framework", context.framework or "Unknown"),
        ("Package Manager", context.package_manager or "Unknown"),
        ("Dependencies", str(len(context.dependencies))),
        ("Routes", str(len(context.routes))),
    ):
        table.add_row(Text(f"{label}:"), Text(value))
    output.print(table)
    for message in context.static_warnings:
        output.print(Text(message))
    output.print(
        "\nRuntime: " + ("enabled" if context.runtime_enabled else "disabled"), style="bold"
    )
    if context.runtime_enabled and context.target_url:
        output.print(Text(f"Target: {report_url(context.target_url)}"))
        coverage = context.runtime_coverage
        output.print(Text(f"Status: {coverage.status}"))
        output.print(f"Pages Crawled: {coverage.html_pages_crawled} (HTML)")
        output.print(
            f"HTTP requests: {coverage.requests_attempted} attempted, "
            f"{coverage.requests_completed} completed, {coverage.failed_requests} failed"
        )
        output.print(f"Skipped/truncated bodies: {coverage.skipped_responses}")
        for check, status in coverage.checks.items():
            output.print(Text(f"{check.title()} checks: {status}"))
        for warning in context.runtime_warnings:
            output.print(Text(f"Warning: {warning}", style="yellow"))
    if context.integration_results:
        output.print("\nExternal scanners", style="bold")
        for result in context.integration_results:
            output.print(Text(f"{result.scanner_id}: {result.status.value}"))
            output.print(f"Normalized findings: {len(result.findings)}")
            availability = (
                "not checked"
                if result.available is None
                else "available"
                if result.available
                else "unavailable"
            )
            output.print(Text(f"Availability: {availability}"))
            for message in [*result.warnings, *result.limitations]:
                output.print(Text(message))
    else:
        output.print("\nExternal scanning: disabled (no scanners requested)")
    selected = {result.scanner_id for result in context.integration_results}
    unrequested = sorted({"gitleaks", "semgrep"} - selected)
    if unrequested:
        output.print(Text("External scanners not requested: " + ", ".join(unrequested)))
    output.print("Nuclei: disabled")
    output.print("\nSecurity Findings", style="bold")
    for finding in context.findings:
        output.print(Text(f"\n{finding.severity.name}: {finding.title}", style="bold"))
        output.print(Text(f"Source: {finding.source}"))
        output.print(Text(f"Category: {finding.category}"))
        if finding.file is not None:
            output.print(Text(f"File: {printable(finding.file.as_posix())}"), soft_wrap=True)
            if finding.line is not None:
                position = str(finding.line)
                if finding.column is not None:
                    position += f":{finding.column}"
                if finding.end_line is not None:
                    position += f" to {finding.end_line}:{finding.end_column}"
                output.print(Text(f"Source position: {position}"))
        if finding.url:
            output.print(Text(f"URL: {report_url(finding.url)}"))
        output.print(Text(f"Confidence: {finding.confidence.name}"))
        output.print(Text(f"Details: {finding.description}"))
        if finding.evidence:
            output.print(Text(f"Evidence: {finding.evidence}"))
        output.print(Text(f"Remediation: {finding.remediation}"))
    output.print("\nSummary", style="bold")
    incomplete = [
        f"{result.scanner_id} ({result.status.value})"
        for result in context.integration_results
        if result.status != Status.COMPLETED
    ]
    if context.static_incomplete:
        incomplete.insert(0, "static (partial)")
    runtime_status = context.runtime_coverage.status
    if context.runtime_enabled and runtime_status != "Completed within configured limits":
        incomplete.insert(0, f"runtime ({runtime_status.lower()})")
    if incomplete:
        output.print(
            Text("Requested checks incomplete: " + ", ".join(incomplete), style="bold yellow")
        )
        if not context.findings:
            output.print("No findings reported from available coverage.")
    elif context.findings:
        output.print("Requested checks completed within configured limits. Findings reported.")
    else:
        output.print("Requested checks completed within configured limits. No findings reported.")
    for severity in reversed(Severity):
        count = sum(finding.severity == severity for finding in context.findings)
        output.print(f"{severity.value.title()}: {count}")
