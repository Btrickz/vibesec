"""File-path based Next.js API route discovery."""

from dataclasses import dataclass
from pathlib import Path

from vibesec.utils.filesystem import iter_project_files


@dataclass(frozen=True)
class Route:
    path: str
    file: Path
    framework: str = "Next.js"
    dynamic_parameters: tuple[str, ...] = ()


def discover_routes(root: Path) -> list[Route]:
    routes: list[Route] = []
    seen: set[str] = set()
    for file in iter_project_files(root):
        relative = file.relative_to(root)
        parts = list(relative.parts)
        if parts[0] == "src":
            parts = parts[1:]
        if len(parts) < 3 or file.suffix not in {".js", ".jsx", ".ts", ".tsx"}:
            continue
        app_router = parts[0] == "app"
        if app_router and file.stem == "route":
            segments = [
                part for part in parts[1:-1] if not (part.startswith("(") and part.endswith(")"))
            ]
            if not segments or segments[0] != "api":
                continue
        elif parts[:2] == ["pages", "api"] and not file.name.endswith(".d.ts"):
            segments = parts[1:-1] + ([] if file.stem == "index" else [file.stem])
        else:
            continue
        normalized: list[str] = []
        parameters: list[str] = []
        for segment in segments:
            if segment.startswith("[") and segment.endswith("]"):
                name = segment.strip("[]").removeprefix("...")
                parameters.append(name)
                segment = f":{name}"
            normalized.append(segment)
        normalized_path = "/" + "/".join(normalized)
        if normalized_path not in seen:
            seen.add(normalized_path)
            routes.append(Route(normalized_path, relative, dynamic_parameters=tuple(parameters)))
    return routes
