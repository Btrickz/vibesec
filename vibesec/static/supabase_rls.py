"""Replay SQL files to find Supabase tables left open by row-level security (RLS).

This is a small statement reader, not a SQL parser. Files are never executed and only
the schema Supabase exposes by default, ``public``, is considered.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.locations import active_locations
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.static.common import is_test_path, make_finding
from vibesec.utils.filesystem import iter_source_files
from vibesec.utils.patterns import TOKEN

IDENT = r'(?:"(?:[^"]|"")+"|[A-Za-z_][\w$]*)'
NAME = rf"{IDENT}(?:\s*\.\s*{IDENT})?"
NAMES = rf"{NAME}(?:\s*,\s*{NAME})*"

LEXEME = re.compile(r"--[^\n]*|/\*|\b[eE]'|'|\"|\$(?:[A-Za-z_]\w*)?\$|;")
ENABLE_RLS = re.compile(r"\benable\s+row\s+level\s+security\b", re.I)
BLANK = re.compile(r"\s*")
DO = re.compile(r"\s*do\b", re.I)
# Longest statement prefix read, so malformed files cannot cause repeated full scans.
MAX_STATEMENT = 4000
KEYWORD = re.compile(r"\b(?:create|alter|drop|grant|revoke)\b", re.I)


def _statement(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I | re.S)


CREATE_TABLE = _statement(
    rf"create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?P<table>{NAME})"
)
ALTER_TABLE = _statement(
    rf"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?P<table>{NAME})\s+(?P<rest>[^;]*)"
)
DROP_TABLE = _statement(rf"drop\s+table\s+(?:if\s+exists\s+)?(?P<tables>{NAMES})")
DROP_SCHEMA = _statement(r"drop\s+schema\s+(?:if\s+exists\s+)?\"?public\b")
POLICY = _statement(
    rf"(?P<verb>create|alter|drop)\s+policy\s+(?:if\s+exists\s+)?(?P<policy>{IDENT})"
    rf"\s+on\s+(?P<table>{NAME})(?P<rest>[^;]*)"
)
GRANT = _statement(
    r"(?P<verb>grant|revoke)\s+[\w\s,()]{1,300}?\s+on\s+"
    rf"(?:(?P<all>all\s+tables\s+in\s+schema\s+\"?public\"?|tables)|(?:table\s+)?(?P<tables>{NAMES}))"
    r"\s+(?:to|from)\s+(?P<roles>[^;]+)"
)
RLS_ACTION = re.compile(r"\b(enable|disable)\s+row\s+level\s+security\b", re.I)
RENAME = re.compile(rf"\brename\s+to\s+({IDENT})", re.I)
SET_SCHEMA = re.compile(rf"\bset\s+schema\s+({IDENT})", re.I)
API_ROLE = re.compile(r"\b(?:anon|authenticated|public)\b", re.I)
POLICY_ROLES = re.compile(r"\bto\s+(.+?)(?=\busing\b|\bwith\s+check\b|$)", re.I | re.S)
POLICY_COMMAND = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)
ALWAYS = r"\s*\(\s*\(?\s*true\s*\)?\s*\)"
USING_TRUE = re.compile(r"\busing" + ALWAYS, re.I)
CHECK = re.compile(r"\bwith\s+check\b", re.I)
CHECK_TRUE = re.compile(r"\bwith\s+check" + ALWAYS, re.I)

RLS_REMEDIATION = (
    "Run ALTER TABLE ... ENABLE ROW LEVEL SECURITY for this table, then add policies that "
    "allow only the access your app needs."
)
POLICY_REMEDIATION = (
    "Replace the always-true condition with an ownership check such as "
    "(select auth.uid()) = user_id. Server code using a service-role key needs no policy."
)


def executable_sql(text: str) -> tuple[str, bool]:
    """Blank comments, strings, and function bodies, keeping every offset and newline.

    DO blocks run immediately, so their bodies stay. The flag reports RLS being enabled
    from generated SQL, where the affected tables cannot be known.
    """
    pieces: list[str] = []
    copied = position = statement = 0
    do_tag: str | None = None
    is_do = False
    generated = False

    def blank(start: int, end: int) -> None:
        nonlocal copied
        pieces.append(text[copied:start])
        pieces.append(re.sub(r"[^\n]", " ", text[start:end]))
        copied = end

    while match := LEXEME.search(text, position):
        token, start, position = match.group(), match.start(), match.end()
        # Text since the last boundary; comments before DO have already moved it on.
        is_do = is_do or bool(DO.match(text, statement, start))
        if token == ";":
            statement, is_do = position, False
        elif token == '"':
            end = text.find('"', position)
            position = len(text) if end < 0 else end + 1
        elif token.startswith("--"):
            blank(start, position)
            if BLANK.match(text, statement).end() >= start:
                statement = position
        elif token == "/*":
            depth = 1
            while depth and (edge := re.compile(r"/\*|\*/").search(text, position)):
                depth += 1 if edge.group() == "/*" else -1
                position = edge.end()
            position = len(text) if depth else position
            blank(start, position)
            if BLANK.match(text, statement).end() >= start:
                statement = position
        elif token.endswith("'"):
            closing = r"(?:[^'\\]|\\.|'')*'" if len(token) == 2 else r"(?:[^']|'')*'"
            end_match = re.compile(closing, re.S).match(text, position)
            position = end_match.end() if end_match else len(text)
            generated |= bool(ENABLE_RLS.search(text, start, position))
            blank(start, position)
        elif token == do_tag:
            do_tag = None
            blank(start, position)
        elif do_tag is None and is_do:
            do_tag, statement, is_do = token, position, False
            blank(start, position)
        else:
            end = text.find(token, position)
            position = len(text) if end < 0 else end + len(token)
            generated |= bool(ENABLE_RLS.search(text, start, position))
            blank(start, position)
    pieces.append(text[copied:])
    return "".join(pieces), generated


def _identifier(raw: str) -> str:
    # PostgreSQL folds unquoted names to lower case.
    return raw[1:-1].replace('""', '"') if raw.startswith('"') else raw.lower()


def _table(raw: str) -> str | None:
    """Return the table name when it lives in the public schema."""
    parts = [_identifier(part) for part in re.findall(IDENT, raw)]
    return parts[-1] if len(parts) == 1 or parts[0] == "public" else None


@dataclass
class _Table:
    file: Path
    line: int
    created: bool = False
    rls: bool | None = None
    granted: bool = False
    # Policy name to (file, line, open to signed-out visitors).
    open_policies: dict[str, tuple[Path, int, bool]] = field(default_factory=dict)


class _Database:
    """The state left behind by one directory of SQL files, applied in name order."""

    def __init__(self) -> None:
        self.tables: dict[str, _Table] = {}
        self.granted = False

    def apply(self, file: Path, sql: str) -> None:
        line = 1
        counted = 0
        following = 0
        while keyword := KEYWORD.search(sql, following):
            position, following = keyword.span()
            line += sql.count("\n", counted, position)
            counted = position
            end = position + MAX_STATEMENT
            if match := CREATE_TABLE.match(sql, position, end):
                if name := _table(match["table"]):
                    table = self._table(name, file, line)
                    if not table.created:
                        table.file, table.line, table.created = file, line, True
            elif match := ALTER_TABLE.match(sql, position, end):
                self._alter(match, file, line)
                following = match.end()
            elif match := DROP_TABLE.match(sql, position, end):
                for raw in re.findall(NAME, match["tables"]):
                    if name := _table(raw):
                        self.tables.pop(name, None)
            elif DROP_SCHEMA.match(sql, position, end):
                self.tables.clear()
            elif match := POLICY.match(sql, position, end):
                self._policy(match, file, line)
                following = match.end()
            elif match := GRANT.match(sql, position, end):
                self._grant(match, file, line)

    def _table(self, name: str, file: Path, line: int) -> _Table:
        return self.tables.setdefault(name, _Table(file, line))

    def _alter(self, match: re.Match[str], file: Path, line: int) -> None:
        name = _table(match["table"])
        rest = match["rest"]
        if name is None:
            return
        for action in RLS_ACTION.findall(rest):
            table = self._table(name, file, line)
            table.rls = action.lower() == "enable"
            if not table.rls:
                table.file, table.line = file, line
        if name in self.tables:
            if schema := SET_SCHEMA.search(rest):
                if _identifier(schema[1]) != "public":
                    del self.tables[name]
            elif renamed := RENAME.search(rest):
                self.tables[_identifier(renamed[1])] = self.tables.pop(name)

    def _policy(self, match: re.Match[str], file: Path, line: int) -> None:
        name = _table(match["table"])
        if name is None:
            return
        rest = match["rest"]
        policies = self._table(name, file, line).open_policies
        policy = _identifier(match["policy"])
        verb = match["verb"].lower()
        if verb == "drop" or (verb == "alter" and re.search(r"\busing\b", rest, re.I)):
            policies.pop(policy, None)
        if verb != "create" or re.search(r"\bas\s+restrictive\b", rest, re.I):
            return
        command = POLICY_COMMAND.search(rest)
        # Open reads and inserts are often intended: public content, contact forms.
        if command and command[1].lower() in {"select", "insert"}:
            return
        if not USING_TRUE.search(rest) or (CHECK.search(rest) and not CHECK_TRUE.search(rest)):
            return
        roles = POLICY_ROLES.search(rest)
        if roles and not API_ROLE.search(roles[1]):
            return
        anonymous = roles is None or bool(re.search(r"\b(?:anon|public)\b", roles[1], re.I))
        policies[policy] = (file, line, anonymous)

    def _grant(self, match: re.Match[str], file: Path, line: int) -> None:
        if not API_ROLE.search(match["roles"]):
            return
        granted = match["verb"].lower() == "grant"
        if match["all"]:
            self.granted = granted
            for table in self.tables.values():
                table.granted = granted
            return
        for raw in re.findall(NAME, match["tables"]):
            if name := _table(raw):
                self._table(name, file, line).granted = granted


def _is_supabase_path(file: Path) -> bool:
    return "supabase" in (part.lower() for part in file.parts[:-1])


def _named(kind: str, name: str) -> str | None:
    locations = active_locations()
    if (locations is not None and locations.private) or TOKEN.search(name):
        return None
    return f"{kind}: {name}" if re.fullmatch(r"[\w .$-]{1,63}", name) else None


class SupabaseRlsCheck:
    """Collect SQL one file at a time, then report the resulting table state."""

    def __init__(self) -> None:
        self._databases: dict[Path, _Database] = {}
        self._supabase = False
        self._generated = False

    def add(self, file: Path, text: str) -> None:
        if _is_supabase_path(file):
            self._supabase = True
        name = file.name.lower()
        if file.suffix.lower() != ".sql" or name == "down.sql" or name.endswith(".down.sql"):
            return
        if is_test_path(file) or "ci" in (part.lower() for part in file.parts[:-1]):
            return
        sql, generated = executable_sql(text)
        self._generated |= generated
        if re.search(r"\bauth\s*\.\s*(?:uid\s*\(|jwt\s*\(|users\b)", sql, re.I):
            self._supabase = True
        self._databases.setdefault(file.parent, _Database()).apply(file, sql)

    def finish(self, dependencies: Iterable[str] = ()) -> tuple[list[Finding], list[str]]:
        """Return findings and warnings, or nothing when the project is not on Supabase."""
        if not self._supabase and not any(
            name == "supabase" or name.startswith("@supabase/") for name in dependencies
        ):
            return [], []
        if not any(
            table.created
            for database in self._databases.values()
            for table in database.tables.values()
        ):
            return [], [
                "Supabase is used, but no table definitions were found in SQL files. "
                "Row-level security was not checked; review Security Advisor in Supabase."
            ]
        # Projects often keep a schema copy beside migrations; RLS in either one counts.
        protected = {
            name
            for database in self._databases.values()
            for name, table in database.tables.items()
            if table.rls
        }
        findings = []
        reported = set()
        for database in self._databases.values():
            for name, table in database.tables.items():
                exposed = table.rls is False or (
                    table.created and table.rls is None and name not in protected
                )
                if exposed and name not in reported:
                    reported.add(name)
                    findings.append(self._missing_rls(name, table, database.granted))
                if table.rls or name in protected:
                    findings.extend(self._open_policies(name, table))
        return findings, []

    def _missing_rls(self, name: str, table: _Table, all_granted: bool) -> Finding:
        granted = table.granted or all_granted
        certain = granted and not (self._generated and table.rls is None)
        return make_finding(
            "supabase-rls",
            table.file,
            table.line,
            "Supabase table without row-level security",
            "access-control",
            "Row-level security is off for this table in the project's SQL files. If the "
            "Supabase API can reach the table, anyone with the app's public key can read or "
            "change its rows. "
            + (
                "The SQL files grant API access to it."
                if granted
                else "No API grant was found, but older projects granted access automatically."
            )
            + " The live database was not checked.",
            _named("Table", name),
            confidence=Confidence.LIKELY if certain else Confidence.POTENTIAL,
            identifier=name,
            remediation=RLS_REMEDIATION,
        )

    def _open_policies(self, name: str, table: _Table) -> Iterable[Finding]:
        for policy, (file, line, anonymous) in table.open_policies.items():
            who = "anyone, including signed-out visitors," if anonymous else "every signed-in user"
            yield make_finding(
                "supabase-open-policy",
                file,
                line,
                "Supabase policy lets users change every row",
                "access-control",
                f"This policy's condition is always true, so {who} can change or delete rows "
                "that belong to others if API access is granted. The live database was not "
                "checked.",
                _named("Table", name),
                severity=Severity.HIGH if anonymous else Severity.MEDIUM,
                identifier=f"{name}\0{policy}",
                remediation=POLICY_REMEDIATION,
            )


def scan_supabase_rls(
    root: Path,
    *,
    sources: Iterable[tuple[Path, str]] | None = None,
    dependencies: Iterable[str] = (),
) -> tuple[list[Finding], list[str]]:
    check = SupabaseRlsCheck()
    for file, text in iter_source_files(root) if sources is None else sources:
        check.add(file, text)
    return check.finish(dependencies)
