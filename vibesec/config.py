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
        ".cache",
        "cache",
        "coverage",
        ".mypy_cache",
        ".nuxt",
        "out",
    }
)

MAX_SOURCE_BYTES = 1024 * 1024

HTTP_TIMEOUT = 10.0
HTTP_RESPONSE_DEADLINE = 30.0
RUNTIME_SCAN_DEADLINE = 120.0
MAX_QUERY_VARIANTS = 5
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_CRAWL_DEPTH = 2
MAX_CRAWL_PAGES = 50
MAX_REDIRECTS = 5
MAX_RUNTIME_REQUESTS = 100
USER_AGENT = "VibeSec/0.3.1"
