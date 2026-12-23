"""Raw HTML insertion, based on patterns found in public projects."""

import time
from pathlib import Path

import pytest

from vibesec.core.scanner import scan
from vibesec.findings.confidence import Confidence
from vibesec.findings.severity import Severity
from vibesec.static.unsafe_html import scan_unsafe_html


def check(text, name="Page.tsx"):
    return scan_unsafe_html(Path(), sources=[(Path(name), text)])


def react(expression, before=""):
    return (
        f"{before}\nconst A = () => <p dangerouslySetInnerHTML={{{{ __html: {expression} }}}} />;"
    )


@pytest.mark.parametrize(
    "expression",
    [
        "comment.content",
        "comment.content!",
        "tool?.description as string",
        "html",
        "marked(post.body)",
        "'<b>' + name + '</b>'",
        "`<b>${name}</b>`",
        "ok ? '' : comment.body",
        "comment.body || ''",
        "unsanitized(comment.body)",
        "unescape(comment.body)",
        "comment.body.replace(/a/g, 'b')",
    ],
)
def test_unsafe_react(expression):
    (finding,) = check(react(expression))
    assert finding.severity is Severity.MEDIUM and finding.confidence is Confidence.POTENTIAL
    assert finding.line == 2 and "DOMPurify" in finding.remediation


@pytest.mark.parametrize(
    "expression",
    [
        "'<b>fixed</b>'",
        "`\n  window.x = '//a.test/b';\n`",
        "DOMPurify.sanitize(comment.body as string)",
        "DOMPurify.sanitize(marked(comment.body)).trim()",
        "sanitizeHtml(comment.body, { allowedTags: ['b'] })",
        "JSON.stringify(schema)",
        "`<b>${escapeHtml(name)}</b>`",
        "comment ? DOMPurify.sanitize(comment.body) : ''",
        "THEME_BOOT_SCRIPT",
        "t('pinHint')",
        "t.raw('step1')",
        "`gtag('config', '${process.env.NEXT_PUBLIC_GA_ID}')`",
        "text.replace(/&/g, '&amp;').replace(/</g, '&lt;')",
        "(await codeToHtml(code, { theme }))",
    ],
)
def test_safe_react(expression):
    assert check(react(expression)) == []


@pytest.mark.parametrize(
    ("before", "expression", "count"),
    [
        ("const html = DOMPurify.sanitize(raw)", "html", 0),
        ("const html: string = marked(raw);", "html", 1),
        ("const html = useMemo(() => DOMPurify.sanitize(raw), [raw]);", "html", 0),
        ("const html = useMemo(() => { return marked(raw); }, [raw]);", "html", 1),
        ("const [h, setH] = useState('');\nsetH(await codeToHtml(raw));", "h", 0),
        ("const [h, setH] = useState<string>('');\nsetH(data.body);", "h", 1),
        ("const [h, setH] = useState('');\n<Editor onChange={setH} />", "h", 1),
        ("let html = '';\nhtml += '<p>';\nhtml = data.body;", "html", 1),
        ("function clean(x) {\n  return DOMPurify.sanitize(x);\n}", "clean(raw)", 0),
        ("const clean = (x) => {\n  return x.trim();\n}", "clean(raw)", 1),
        ("const icons = [{ svg: '<path/>' }, { svg: `<g/>` }];\nicons.map((i) => i)", "i.svg", 0),
        ("const icons = [{ svg: load() }];\nicons.map((i) => i)", "i.svg", 1),
        ("const HTML = data.body;", "HTML", 1),
    ],
)
def test_definitions_are_followed(before, expression, count):
    assert len(check(react(expression, before))) == count


@pytest.mark.parametrize(
    "expression",
    ["searchParams.get('q')", "router.query.q as string", "req.query.name", "`<b>${q}</b>`"],
)
def test_request_values_are_high(expression):
    (finding,) = check(react(expression, "const q = new URL(location.href).searchParams.get('q');"))
    assert finding.severity is Severity.HIGH and finding.confidence is Confidence.LIKELY


@pytest.mark.parametrize(
    ("name", "text", "count"),
    [
        ("A.vue", '<p v-html="post.body"></p>', 1),
        ("A.vue", "<p v-html=\"$t('intro')\"></p>", 0),
        ("A.vue", '<p v-html="html"/><script setup>\nconst html = computed(() => md.render(x))', 1),
        ("A.vue", '<p v-html="h"/><script setup>\nconst h = ref("")\nh.value = sanitize(x)\n', 0),
        ("A.svelte", "{@html post.body}", 1),
        (
            "A.svelte",
            "<script>const s = `<script>${JSON.stringify(d) + '<'}/script>`</script>\n{@html s}",
            0,
        ),
        (
            "A.svelte",
            "<script>const fs = [{ i: '<g/>' }];</script>{#each fs as f}{@html f.i}{/each}",
            0,
        ),
        ("a.js", "el.innerHTML = data.body;", 1),
        ("a.js", "el.innerHTML = '';\nif (el.innerHTML === x) {}", 0),
        ("a.js", "el.insertAdjacentHTML('beforeend', row);", 1),
        ("a.js", "el.insertAdjacentHTML('beforeend', '<hr>');", 0),
        ("a.js", "styleEl.innerHTML = css;", 0),
        ("a.js", "document.write(location.hash)", 1),
        ("index.html", "<p>Don't</p><script>\nel.innerHTML = data.body\n</script>", 1),
        ("a.py", "el.innerHTML = data.body", 0),
        ("a.min.js", "el.innerHTML = data.body", 0),
        ("a.test.tsx", "el.innerHTML = data.body", 0),
        ("a.js", "// el.innerHTML = data.body", 0),
    ],
)
def test_other_sinks(name, text, count):
    assert len(check(text, name)) == count


def test_chart_styles_are_ignored():
    text = "<style dangerouslySetInnerHTML={{ __html: Object.entries(THEMES).map(x).join('') }} />"
    assert check(text) == []


def test_scan_reports_the_sink_without_source_text(tmp_path):
    (tmp_path / "A.tsx").write_text(react("privateThing.body"))
    (finding,) = scan(tmp_path).findings
    assert finding.evidence == "Inserted with: dangerouslySetInnerHTML"
    assert "privateThing" not in repr(finding)


@pytest.mark.parametrize(
    "unit",
    [
        "`${",
        "(",
        "a+",
        "a?",
        "'",
        "/",
        "__html: a, ",
        "__html: `${",
        "x = y;\n",
        "x = x + y;\n",
        "<a ",
    ],
)
def test_malformed_input_is_fast(unit):
    text = "const x = y;\nel.innerHTML = x + " + unit * (100_000 // len(unit))
    started = time.monotonic()
    check(text, "a.js")
    assert time.monotonic() - started < 5
