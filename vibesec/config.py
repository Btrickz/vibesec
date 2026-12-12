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
USER_AGENT = "VibeSec/0.4.0"

EXTERNAL_PROCESS_TIMEOUT = 30.0
EXTERNAL_STDOUT_BYTES = 1024 * 1024
EXTERNAL_STDERR_BYTES = 256 * 1024
# Empty selection means disabled. Only reviewed, explicitly registered adapters may run.
EXTERNAL_SCANNERS: tuple[str, ...] = ()

SNAPSHOT_MAX_FILES = 10000
SNAPSHOT_MAX_BYTES = 64 * 1024 * 1024
SNAPSHOT_SECONDS = 10.0
