"""Command-line argument parsing and application entry point."""

import argparse
from collections.abc import Sequence
from importlib.metadata import version
from pathlib import Path

from rich.console import Console

from vibesec.core.exceptions import VibeSecError
from vibesec.core.scanner import scan
from vibesec.integrations.registry import trusted_registry
from vibesec.reporting.console import print_summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibesec", description="VibeSec project discovery")
    parser.add_argument("--version", action="version", version=f"VibeSec {version('vibesec')}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="Discover a local project's metadata")
    scan_parser.add_argument("path", type=Path, help="Project directory")
    scan_parser.add_argument("--url", help="Enable passive HTTP(S) runtime checks for this target")
    scan_parser.add_argument(
        "--private-paths",
        action="store_true",
        help="Replace file paths in the report with opaque aliases",
    )
    scan_parser.add_argument(
        "--location-map",
        type=Path,
        help="Create a new private JSON alias-to-source map (implies --private-paths)",
    )
    scan_parser.add_argument(
        "--external",
        action="append",
        default=[],
        choices=[item.scanner_id for item in trusted_registry().list()],
        help="Enable a named trusted scanner (repeatable)",
    )
    args = parser.parse_args(argv)
    try:
        context = scan(
            args.path,
            target_url=args.url,
            external_scanners=tuple(args.external),
            location_map=args.location_map,
            private_paths=args.private_paths,
        )
    except VibeSecError as exc:
        Console(stderr=True).print(f"Error: {exc}", style="red", markup=False)
        return 1
    print_summary(context)
    return 0
