from rich.console import Console
from rich.table import Table
from rich.text import Text

from vibesec.core.context import ScanContext
from vibesec.findings.severity import Severity


def print_summary(context: ScanContext, console: Console | None = None) -> None:
    output = console if console is not None else Console()
    output.print("VibeSec", style="bold cyan")
    output.print(Text(f"\nScanning: {context.project_path}"))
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
    output.print("\nSecurity Findings", style="bold")
    for finding in context.findings:
        output.print(Text(f"\n{finding.severity.name}: {finding.title}", style="bold"))
        location = str(finding.file) + (f":{finding.line}" if finding.line else "")
        output.print(Text(f"File: {location}\nConfidence: {finding.confidence.name}"))
        if finding.evidence:
            output.print(Text(f"Evidence: {finding.evidence}"))
        output.print(Text(f"Remediation: {finding.remediation}"))
    if not context.findings:
        output.print("No findings from the implemented heuristic checks.")
    output.print("\nSummary", style="bold")
    for severity in reversed(Severity):
        count = sum(finding.severity == severity for finding in context.findings)
        output.print(f"{severity.value.title()}: {count}")
