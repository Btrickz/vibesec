from collections import Counter
from pathlib import Path

from vibesec.core.context import ScanContext
from vibesec.discovery.dependencies import detect_package_manager, read_dependencies
from vibesec.discovery.frameworks import detect_framework
from vibesec.utils.filesystem import iter_project_files, read_json


def detect_language(project_path: Path) -> str | None:
    """Use source counts; resolve ties consistently, then fall back to manifests."""
    suffixes = {
        ".py": "Python",
        ".js": "JavaScript",
        ".jsx": "JavaScript",
        ".mjs": "JavaScript",
        ".cjs": "JavaScript",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".mts": "TypeScript",
        ".cts": "TypeScript",
    }
    counts = Counter(
        suffixes[path.suffix.lower()]
        for path in iter_project_files(project_path)
        if path.suffix.lower() in suffixes
    )
    if counts:
        return max(("TypeScript", "JavaScript", "Python"), key=lambda name: counts[name])
    package = read_json(project_path / "package.json")
    if (project_path / "tsconfig.json").is_file() or any(
        "typescript" in package.get(section, {}) for section in ("dependencies", "devDependencies")
    ):
        return "TypeScript"
    if (project_path / "package.json").is_file():
        return "JavaScript"
    if any((project_path / name).is_file() for name in ("requirements.txt", "pyproject.toml")):
        return "Python"
    return None


def discover_project(context: ScanContext) -> None:
    context.dependencies = read_dependencies(context.project_path)
    context.language = detect_language(context.project_path)
    context.framework = detect_framework(context.project_path, context.dependencies)
    context.package_manager = detect_package_manager(context.project_path)
