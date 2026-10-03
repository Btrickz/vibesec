from rich.console import Console
from rich.table import Table
from rich.text import Text

from vibesec.core.context import ScanContext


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
    ):
        table.add_row(Text(f"{label}:"), Text(value))
    output.print(table)
    output.print("\nSecurity checks: Not implemented yet.", style="dim")
