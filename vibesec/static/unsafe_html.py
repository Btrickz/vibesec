"""Find values inserted into pages as raw HTML without visible sanitizing.

Expressions are followed through definitions in the same file by a small reader, not a
JavaScript parser. Anything it cannot show to be safe is reported for review.
"""

import re
from collections.abc import Iterable, Iterator
from itertools import islice
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.static.common import MARKUP, code_lines, is_test_path, make_finding
from vibesec.utils.filesystem import iter_source_files

SCRIPTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
REMEDIATION = (
    "Show the value as plain text, or sanitize it immediately before use, for example with "
    "DOMPurify.sanitize(value). Markdown renderers usually do not sanitize on their own."
)

REACT = re.compile(r"\b__html\s*:")
VUE = re.compile(r"\bv-html\s*=\s*(?P<quote>[\"'])(?P<value>.*?)(?P=quote)", re.S)
SVELTE = re.compile(r"\{@html\s+")
DOM_PROPERTY = re.compile(r"\.(?:inner|outer)HTML\s*\+?=(?!=)")
DOM_CALL = re.compile(r"\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(")

NAME = r"[A-Za-z_$][\w$]*"
STRING = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'")
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*")
CALL = re.compile(rf"(?:new\s+)?(?P<callee>{NAME}(?:\s*\??\.\s*{NAME})*)\s*(?:<[^<>()]*>)?\s*\(")
PATH = re.compile(rf"(?P<root>{NAME})(?:\s*!?\??\.\s*{NAME}|\s*!?(?:\?\.)?\[[^\[\]]*\])*")
FUNCTION = re.compile(rf"(?:async\s+)?(?:\([^()]*\)|{NAME})\s*(?::[^=]+)?=>\s*")
TS_SUFFIX = re.compile(r"\s+(?:as|satisfies)\s+[\w.<>\[\]| ]+$|!$")

SANITIZER = re.compile(
    r"(?<![A-Za-z])(?!un)\w*(?:sanitiz|purif)\w*$|(?:^|\.)(?:escape\w*|xss|filterXSS)$", re.I
)
# Results that cannot carry markup chosen by someone else, and escaping highlighters.
SAFE_CALL = re.compile(
    r"(?:^|\.)(?:stringify|codeToHtml|highlight|highlightAuto|renderToString|"
    r"renderToStaticMarkup|encodeURI|encodeURIComponent|Number|parseInt|parseFloat|toFixed|"
    r"toLocale\w*String|toISOString)$"
)
TRANSLATION = re.compile(r"(?:.*\.)?\$?t(?:\.(?:raw|rich|markup|html))?|.*\.formatMessage")
WRAPPER = re.compile(
    r"(?:React\.)?(?:useMemo|useState|ref|shallowRef|computed)|\$(?:state|derived(?:\.by)?)"
)
ESCAPED = re.compile(r"\.replace(?:All)?\(\s*(?:/<|[\"']<).*?&lt;", re.S)
SAFE_PATH = re.compile(r"(?:process|import\.meta)\.env\b|.*\.length$")
REQUEST = re.compile(
    r"\b(?:searchParams|location\.(?:search|hash|href)|(?:req|request)\.(?:query|body|params)|"
    r"(?:router|\$?route)\.(?:query|params)|\$page\.(?:url|params)|document\.referrer)\b",
    re.I,
)

MAX_EXPRESSION = 20_000
# Limits for generated or malformed files; past them, values count as unknown.
MAX_SINKS = 200
MAX_DEFINITIONS = 50
MAX_DEPTH = 8
OPEN, CLOSE = "([{", ")]}"
REGEX_MAY_FOLLOW = frozenset({"", *"(,=:[!&|?{;"})


def _previous(text: str, index: int) -> str:
    """Return the closest character before index that is not a space."""
    while index > 0 and text[index - 1].isspace():
        index -= 1
    return text[index - 1] if index > 0 else ""


def _literal_end(text: str, index: int, level: int = 0) -> int:
    """Return the end of a string, template, comment, or regex at index, else index."""
    char = text[index]
    if char in "\"'":
        match = STRING.match(text, index)
        return match.end() if match else index + 1
    if char == "/":
        if match := COMMENT.match(text, index):
            return match.end()
        if _previous(text, index) in REGEX_MAY_FOLLOW:
            match = REGEX.match(text, index)
            return match.end() if match else index
        return index
    if char == "`":
        for start, end in _placeholders(text, index, level):
            if start < 0:
                return end
        return len(text)
    return index


def _placeholders(text: str, index: int, level: int = 0) -> Iterator[tuple[int, int]]:
    """Yield each ${...} span in the template at index, then (-1, end of template)."""
    index += 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
        elif text[index] == "`":
            yield -1, index + 1
            return
        elif text.startswith("${", index):
            if level >= MAX_DEPTH:
                return
            end = _expression_end(text, index + 2, "}", level + 1)
            yield index + 2, end
            index = end + 1
        else:
            index += 1


def _top_level(text: str, index: int = 0, level: int = 0) -> Iterator[tuple[int, str]]:
    """Yield code characters outside literals and nested brackets."""
    depth = 0
    while index < len(text):
        end = _literal_end(text, index, level)
        if end > index:
            index = end
            continue
        char = text[index]
        if char in CLOSE:
            if depth == 0:
                yield index, char
                return
            depth -= 1
        else:
            if depth == 0:
                yield index, char
            if char in OPEN:
                depth += 1
        index += 1


def _expression_end(text: str, index: int, stops: str = ",;", level: int = 0) -> int:
    for position, char in _top_level(text, index, level):
        if char in CLOSE or char in stops:
            return position
        if char == "\n" and "\n" in stops:
            following = re.compile(r"\s*").match(text, position).end()
            before = _previous(text, position)
            if (
                text[index:position].strip()
                and before not in tuple("=+?:|&(,.")
                and text[following : following + 1] not in tuple(".?:+|&")
            ):
                return position
    return len(text)


def _read(text: str, index: int, stops: str = ",;") -> str:
    window = text[index : index + MAX_EXPRESSION]
    return window[: _expression_end(window, 0, stops)]


def _alternatives(expression: str) -> list[str]:
    """Split on ternary, logical, and + operators, dropping conditions."""
    parts: list[str] = []
    start = 0
    question = False
    skip = -1
    for index, char in _top_level(expression):
        if index <= skip:
            continue
        pair = expression[index : index + 2]
        if pair in {"||", "??", "&&"}:
            if pair != "&&":
                parts.append(expression[start:index])
            start, skip = index + 2, index + 1
        elif char == "?" and pair != "?.":
            parts.clear()
            start, question = index + 1, True
        elif (char == ":" and question) or char == "+":
            parts.append(expression[start:index])
            start = index + 1
    return [*parts, expression[start:]]


class _File:
    """Follow expressions through definitions in one file."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._known: dict[str, list[str] | None] = {}

    def unsafe_parts(self, expression: str) -> list[str]:
        """Return the parts not shown to be safe; empty means the expression is fine."""
        return self._check(expression, frozenset(), 0)

    def _check(self, expression: str, seen: frozenset[str], depth: int) -> list[str]:
        value = self._trim(expression)
        if not value or re.fullmatch(r"[\d.]+|true|false|null|undefined", value):
            return []
        if depth > MAX_DEPTH:
            return [value]
        parts = _alternatives(value)
        if len(parts) > 1 or parts[0] != value:
            return [bad for part in parts for bad in self._check(part, seen, depth + 1)]
        if STRING.fullmatch(value):
            return []
        if value[0] == "`":
            return [
                bad
                for start, end in _placeholders(value, 0)
                if start >= 0
                for bad in self._check(value[start:end], seen, depth + 1)
            ]
        if SAFE_PATH.match(value) or ESCAPED.search(value):
            return []
        if call := CALL.match(value):
            return self._call(value, call, seen, depth)
        if PATH.fullmatch(value):
            return self._path(value, seen, depth)
        return [] if self._is_fixed_data(value) else [value]

    @staticmethod
    def _trim(expression: str) -> str:
        value = expression.strip()
        while True:
            shorter = TS_SUFFIX.sub("", re.sub(r"^(?:await|return)\s+", "", value)).strip()
            if shorter.startswith("(") and _expression_end(shorter, 1, "") == len(shorter) - 1:
                shorter = shorter[1:-1].strip()
            if shorter == value:
                return value
            value = shorter

    def _call(self, value: str, call: re.Match[str], seen: frozenset[str], depth: int) -> list[str]:
        callee = re.sub(r"[\s?]", "", call["callee"])
        if SANITIZER.search(callee) or SAFE_CALL.search(callee) or TRANSLATION.fullmatch(callee):
            return []
        argument = _read(value, call.end(), ",")
        if WRAPPER.fullmatch(callee):
            return self._function(argument, seen, depth)
        if callee == "String":
            return self._check(argument, seen, depth + 1)
        if "." not in callee and callee not in seen and self._local_function_sanitizes(callee):
            return []
        return [value]

    def _function(self, value: str, seen: frozenset[str], depth: int) -> list[str]:
        value = value.strip()
        arrow = FUNCTION.match(value)
        body = value[arrow.end() :] if arrow else value
        if arrow and body.startswith("{"):
            results = [
                _read(body, match.end(), ";\n") for match in re.finditer(r"\breturn\b", body)
            ]
            return [bad for item in results for bad in self._check(item, seen, depth + 1)]
        return self._check(body, seen, depth + 1)

    def _local_function_sanitizes(self, name: str) -> bool:
        definition = re.search(
            rf"\bfunction\s+{re.escape(name)}\s*\(|\bconst\s+{re.escape(name)}\s*=\s*"
            rf"(?=(?:async\s*)?(?:\(|{NAME}\s*=>))",
            self.text,
        )
        if definition is None:
            return False
        body = self.text[definition.start() : definition.start() + MAX_EXPRESSION]
        brace = re.compile(r"(?:\)|=>)[^;{}()]*\{").search(body)
        body = body[: _expression_end(body, brace.end(), "")] if brace else body.split("\n\n")[0]
        returned = [_read(body, match.end(), ";\n") for match in re.finditer(r"\breturn\b", body)]
        local = _File(body)
        return bool(returned) and all(
            not local._check(item, frozenset({name}), 1) for item in returned
        )

    def _path(self, value: str, seen: frozenset[str], depth: int) -> list[str]:
        path = PATH.fullmatch(value)
        assert path is not None
        root = path["root"]
        if root in seen:
            return []  # The other definitions of a self-referencing value decide.
        seen = seen | {root}
        if value in {root, f"{root}.value"}:
            definitions = self._definitions(root)
            if definitions is None:
                return [value]
            if definitions:
                return [bad for item in definitions for bad in self._check(item, seen, depth + 1)]
            # Imported constants such as THEME_SCRIPT are written by the developer.
            return [] if re.fullmatch(r"[A-Z][A-Z0-9_]+", root) else [value]
        sources = [root, *self._loop_sources(root)]
        for source in sources:
            definitions = self._definitions(source)
            if definitions and all(self._is_fixed_data(item) for item in definitions):
                return []
        return [value]

    def _definitions(self, name: str) -> list[str] | None:
        """Return every value given to name, or None when some cannot be seen."""
        if name not in self._known:
            found = list(islice(self._find_definitions(name), MAX_DEFINITIONS + 1))
            hidden = len(found) > MAX_DEFINITIONS or None in found
            self._known[name] = None if hidden else [item for item in found if item is not None]
        return self._known[name]

    def _find_definitions(self, name: str) -> Iterator[str | None]:
        escaped = re.escape(name)
        assignment = re.compile(
            rf"(?<![\w$.])(?:{escaped}(?:\.value)?|{escaped}\s*:\s*[\w<>\[\]|. ]+)\s*\+?=(?![=>])"
        )
        for match in assignment.finditer(self.text):
            # Skip JSX and HTML attributes such as <Alert context="...">.
            line = self.text[self.text.rfind("\n", 0, match.start()) + 1 : match.start()]
            if re.search(r"<[A-Za-z][^>]*$", line) or self.text.startswith("{", match.end()):
                if not re.search(r"\b(?:const|let|var)\s+$", line):
                    continue
            yield _read(self.text, match.end(), ",;\n")
        state = re.search(rf"\[\s*{escaped}\s*,\s*({NAME})\s*\]\s*=\s*", self.text)
        if state:
            yield _read(self.text, state.end(), ";\n")
            for setter in re.finditer(rf"(?<![\w$]){re.escape(state[1])}\b", self.text):
                called = re.compile(r"\s*\(").match(self.text, setter.end())
                if called:
                    yield _read(self.text, called.end(), ",")
                elif setter.start() != state.start(1):
                    yield None  # Handed to other code, which can store anything.

    def _loop_sources(self, name: str) -> list[str]:
        escaped = re.escape(name)
        patterns = (
            rf"\{{#each\s+({NAME})\s+as\s+{escaped}\b",
            rf"\b({NAME})\s*\.\s*(?:map|forEach)\(\s*\(?\s*{escaped}\b",
            rf"v-for=[\"']\(?\s*{escaped}\b[^\"']*?\s(?:in|of)\s+({NAME})",
            rf"\bfor\s*\(\s*(?:const|let)\s+{escaped}\s+of\s+({NAME})\s*\)",
        )
        return [match for pattern in patterns for match in re.findall(pattern, self.text)]

    @staticmethod
    def _is_fixed_data(value: str) -> bool:
        """Return whether an array or object is written out entirely in literals."""
        value = _File._trim(value)
        if value[:1] not in {"[", "{"}:
            return False
        code: list[str] = []
        index = 0
        while index < len(value):
            end = _literal_end(value, index)
            if end > index:
                if value[index] == "`" and "${" in value[index:end]:
                    return False
                code.append('""' if value[index] in "\"'`" else " ")
                index = end
            else:
                code.append(value[index])
                index += 1
        rest = re.sub(rf"(?:{NAME}|\"\")\s*:", "", "".join(code))
        return not re.search(r"\b(?!(?:true|false|null|undefined)\b)[A-Za-z_$]", rest)


def _sinks(file: Path, code: str, text: str) -> Iterator[tuple[int, str, str]]:
    """Yield position, sink name, and inserted expression."""
    suffix = file.suffix.lower()
    for match in REACT.finditer(code):
        tag = re.findall(r"<([A-Za-z][\w.]*)", code[max(0, match.start() - 600) : match.start()])
        if not (tag and tag[-1] == "style"):
            yield match.start(), "dangerouslySetInnerHTML", _read(text, match.end())
    if suffix in {".vue", ".html", ".htm"}:
        for match in VUE.finditer(code):
            yield match.start(), "v-html", match["value"]
    if suffix == ".svelte":
        for match in SVELTE.finditer(code):
            yield match.start(), "{@html}", _read(text, match.end(), "")
    for match in DOM_PROPERTY.finditer(code):
        if re.search(r"style\w*$", code[max(0, match.start() - 60) : match.start()], re.I):
            continue
        yield match.start(), "innerHTML", _read(text, match.end(), ",;\n")
    for match in DOM_CALL.finditer(code):
        first = _read(text, match.end(), ",")
        if match.group().startswith("document"):
            yield match.start(), "document.write", first
        else:
            yield match.start(), "insertAdjacentHTML", _read(text, match.end() + len(first) + 1)


def scan_unsafe_html(
    root: Path, *, sources: Iterable[tuple[Path, str]] | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    for file, raw in iter_source_files(root) if sources is None else sources:
        if file.suffix.lower() not in SCRIPTS | MARKUP or is_test_path(file):
            continue
        if file.name.lower().endswith(".min.js") or ".stories." in file.name.lower():
            continue
        if not re.search(r"__html|v-html|@html|(?:inner|outer|Adjacent)HTML|document\.write", raw):
            continue
        # Same offsets in both: comments are blanked only where sinks are searched.
        text = "\n".join(raw.splitlines())
        code = "\n".join(line for _, line in code_lines(file, raw))
        source = _File(text)
        for position, sink, expression in islice(_sinks(file, code, text), MAX_SINKS):
            unsafe = source.unsafe_parts(expression)
            if not unsafe:
                continue
            requested = any(REQUEST.search(part) for part in unsafe)
            findings.append(
                make_finding(
                    "unsafe-html",
                    file,
                    text.count("\n", 0, position) + 1,
                    "Content inserted as raw HTML",
                    "html-injection",
                    (
                        "A value from the page address or request is inserted as HTML. A crafted "
                        "link could run scripts in a visitor's browser."
                        if requested
                        else "A value is inserted as HTML with no sanitizing visible in this file. "
                        "If users can influence it, they could run scripts in other people's "
                        "browsers. It may be sanitized elsewhere."
                    ),
                    f"Inserted with: {sink}",
                    severity=Severity.HIGH if requested else Severity.MEDIUM,
                    confidence=Confidence.LIKELY if requested else Confidence.POTENTIAL,
                    identifier=str(position),
                    remediation=REMEDIATION,
                )
            )
    return findings
