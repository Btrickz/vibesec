"""Private source inventory shared by adapters; no repository policy files copied."""

from pathlib import Path

from vibesec.utils.filesystem import iter_source_files


def populate_snapshot(
    project: Path, source: Path, *, javascript_only: bool = False
) -> dict[str, Path]:
    source.mkdir(mode=0o700)
    manifest = {}
    for path, text in iter_source_files(project):
        if path.name.lower() in {".gitleaks.toml", ".gitleaksignore", ".semgrepignore"}:
            continue
        if javascript_only and path.suffix not in {".js", ".jsx", ".ts", ".tsx"}:
            continue
        target = source / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        target.chmod(0o600)
        manifest[path.as_posix()] = path
    return manifest
