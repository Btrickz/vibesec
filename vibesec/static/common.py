"""Shared credential heuristics; never put raw source in a Finding."""

import base64
import json
import re
from collections.abc import Iterator
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.locations import active_locations, standalone_static_id
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.utils.patterns import TOKEN_PREFIX

ASSIGNMENT = re.compile(
    # A quoted name must be quoted on both sides, unlike: x ? 'New password' : 'Password'
    r"""(?P<name_quote>["']?)\b(?P<name>[A-Za-z_]\w*)(?P=name_quote)\s*[:=]\s*"""
    r"""(?:(?P<quote>["'])(?P<quoted>(?:\\.|(?!(?P=quote))[^\r\n])*)(?P=quote)"""
    r"|(?P<bare>[^\s,;#]+))"
)
SENSITIVE_NAME = re.compile(
    r"^(?:[A-Z][A-Z0-9]*_)*(?:PASSWORD|PASSWD|API_KEY|API_TOKEN|SECRET|SECRET_KEY|"
    r"PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|SERVICE_ROLE_KEY|DATABASE_URL)$",
    re.I,
)
# Build tools copy variables with these prefixes into browser code.
PUBLIC_PREFIX = r"(?:NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|REACT_APP|VITE)"
SAFE_PUBLIC = re.compile(
    PUBLIC_PREFIX + r"_(?:SUPABASE_(?:URL|ANON_KEY)|FIREBASE_(?:WEB_)?API_KEY)"
)
SECRET_REMEDIATION = (
    "Remove the sensitive value from source/client code, rotate it if exposed, "
    "and store it in server-side secret configuration."
)
CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
TEST_DIRECTORIES = frozenset({"test", "tests", "__tests__", "__mocks__", "e2e", "fixtures"})
TEST_FILE = re.compile(r"(?:.+\.(?:test|spec)\.\w+|test_.+\.py|.+_test\.\w+|conftest\.py)", re.I)
LOCALE_DIRECTORIES = frozenset(
    {"locale", "locales", "i18n", "lang", "langs", "messages", "translations"}
)
# Words that mark a value without digits as invented, as in "fake_stripe_api_key".
INVENTED_WORDS = frozenset(
    {"fake", "mock", "dummy", "test", "testing", "example", "sample", "placeholder", "fixture"}
)
LABEL_WORDS = re.compile(r"\b(?:passwords?|secrets?|tokens?|keys?)\b")
MARKUP = frozenset({".vue", ".svelte", ".html", ".htm"})


def is_test_path(file: Path) -> bool:
    return bool(TEST_FILE.fullmatch(file.name)) or any(
        part.lower() in TEST_DIRECTORIES for part in file.parts[:-1]
    )


def is_translation(file: Path) -> bool:
    """Translation catalogs map names such as "password" to words shown to users."""
    return file.suffix.lower() in {".json", ".yaml", ".yml"} and any(
        part.lower() in LOCALE_DIRECTORIES for part in file.parts[:-1]
    )


def snake_name(name: str) -> str:
    return CAMEL_BOUNDARY.sub("_", name)


def sensitive_assignment(name: str, value: str) -> bool:
    """Judge a quoted source assignment by its name and value."""
    if SENSITIVE_NAME.fullmatch(name):
        return credential_like(value)
    # camelCase names often label UI text, routes, or storage keys: also require a
    # digit and no spaces. Known token formats are recognized regardless of name.
    return (
        bool(SENSITIVE_NAME.fullmatch(snake_name(name)))
        and credential_like(value)
        and any(char.isdigit() for char in value)
        and not any(char.isspace() for char in value)
    )


def is_firebase_web_key(name: str, value: str, text: str) -> bool:
    """Firebase web API keys identify a project and are public by design."""
    if not value.startswith("AIza"):
        return False
    if SAFE_PUBLIC.fullmatch(name):
        return True
    return snake_name(name).upper() == "API_KEY" and "authDomain" in text


def is_placeholder(value: str) -> bool:
    lower = value.strip().lower()
    lower = TOKEN_PREFIX.sub("", lower)
    return (
        not lower
        or lower
        in {
            "example",
            "changeme",
            "password",
            "secret",
            "test",
            "testing",
            "dummy",
            "placeholder",
            "change_me",
            "your_api_key_here",
            "your-secret",
            "your_value_here",
            "replace_me",
            "replace-this",
            "current-password",
            "new-password",
            "none",
            "null",
            "undefined",
            "true",
            "false",
        }
        or lower.startswith(
            (
                "process.env",
                "os.environ",
                "import.meta.env",
                "${",
                "$(",
                "env(",
            )
        )
        or bool(re.fullmatch(r"\$\w+", lower))
        # Text between two strings, as in log("API_KEY:", value, "set").
        or bool(re.match(r"\s*[,)]\s", lower))
        or bool(re.search(r"x{6,}|\*{6,}", lower))
        # Interface text, as in password: "Choose a new password".
        or (
            not any(char.isdigit() for char in lower)
            and any(char.isspace() for char in lower.strip())
            and bool(LABEL_WORDS.search(lower))
            and "-----begin" not in lower
        )
        or (
            not any(char.isdigit() for char in lower)
            and not INVENTED_WORDS.isdisjoint(re.split(r"[\s_.-]+", lower))
        )
        or bool(re.fullmatch(r"<(?:token|secret|password|api[_-]?key)>", lower))
        or bool(re.fullmatch(r"(?:your|replace)(?:[_-](?:[a-z]+|\d{1,3}))+", lower))
        or bool(re.fullmatch(r"[x*._-]+", lower))
    )


def credential_like(value: str) -> bool:
    return len(value) >= 8 and not is_placeholder(value)


def redact(value: str) -> str:
    return f"{value[:4]}****{value[-4:]}" if len(value) >= 16 else "[redacted]"


def jwt_claims(value: str) -> dict[str, object]:
    """Decode claims for classification only; not authentication or validation."""
    parts = value.split(".")
    if len(parts) != 3 or len(parts[1]) > 16384:
        return {}
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return payload if isinstance(payload, dict) else {}
    except (ValueError, UnicodeError, RecursionError):
        return {}


def is_public_supabase(value: str) -> bool:
    claims = jwt_claims(value)
    # Every local Supabase install shares the published "supabase-demo" keys.
    return claims.get("iss") == "supabase-demo" or (
        claims.get("role") == "anon" and claims.get("iss") == "supabase"
    )


def is_service_role(value: str) -> bool:
    return (value.startswith("sb_secret_") and len(value) > 24 and credential_like(value)) or (
        jwt_claims(value).get("role") == "service_role" and not is_public_supabase(value)
    )


def code_lines(file: Path, text: str) -> Iterator[tuple[int, str]]:
    """Remove common comments/docstrings, preserving strings, columns and line numbers.

    This small lexer is deliberately not an AST parser; JS regex literals and
    complex template interpolation are not modeled.
    """
    slash_comments = file.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    sql = file.suffix.lower() == ".sql"
    hash_comments = file.suffix.lower() in {
        ".py",
        ".sh",
        ".toml",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
    } or file.name.startswith(".env")
    markup = file.suffix.lower() in MARKUP
    block_end: str | None = None
    for number, line in enumerate(text.splitlines(), 1):
        result = list(line)
        # Markup mixes prose, URLs, and scripts, so only whole-line // comments are safe.
        if markup and block_end is None and line.lstrip().startswith("//"):
            yield number, " " * len(line)
            continue
        quote: str | None = None
        index = 0
        while index < len(line):
            if block_end:
                end = line.find(block_end, index)
                stop = len(line) if end < 0 else end + len(block_end)
                result[index:stop] = " " * (stop - index)
                index = stop
                if end >= 0:
                    block_end = None
            elif quote:
                if line[index] == "\\":
                    index += 2
                elif line[index] == quote:
                    quote = None
                    index += 1
                else:
                    index += 1
            elif (slash_comments or sql) and line.startswith("/*", index):
                block_end = "*/"
            elif markup and line.startswith("<!--", index):
                block_end = "-->"
            elif file.suffix == ".py" and line[index : index + 3] in {'"""', "'''"}:
                block_end = line[index : index + 3]
                result[index : index + 3] = "   "
                index += 3
            elif (
                (slash_comments and line.startswith("//", index))
                or (hash_comments and line[index] == "#")
                or (sql and line.startswith("--", index))
            ):
                result[index:] = " " * (len(line) - index)
                break
            elif line[index] in "\"'`":
                quote = line[index]
                index += 1
            else:
                index += 1
        yield number, "".join(result)


def make_finding(
    rule: str,
    file: Path,
    line: int | None,
    title: str,
    category: str,
    description: str,
    evidence: str | None = None,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.LIKELY,
    identifier: str = "",
    remediation: str = SECRET_REMEDIATION,
) -> Finding:
    locations = active_locations()
    return Finding(
        id=(
            locations.static_id(rule, file, line, identifier)
            if locations is not None
            else standalone_static_id(rule, file, line, identifier)
        ),
        title=title,
        description=description,
        category=category,
        severity=severity,
        confidence=confidence,
        source="static",
        file=locations.alias(file) if locations is not None else file,
        line=line,
        evidence=evidence,
        remediation=remediation,
    )
