"""Small shared discovery defaults."""

IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        "dist",
        "build",
        ".tox",
    }
)
