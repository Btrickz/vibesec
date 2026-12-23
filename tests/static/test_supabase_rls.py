"""Row-level security state is replayed from SQL files, never from a live database."""

import time
from pathlib import Path

import pytest

from vibesec.cli import main
from vibesec.core.scanner import scan
from vibesec.findings.confidence import Confidence
from vibesec.findings.severity import Severity
from vibesec.static.secrets import scan_secrets
from vibesec.static.supabase_rls import SupabaseRlsCheck, scan_supabase_rls

TABLE = "create table profiles (id uuid, email text);\n"
ENABLE = "alter table profiles enable row level security;\n"
OPEN = 'create policy "p" on profiles for all using (true)'


def check(root, *migrations, folder="supabase/migrations"):
    directory = root / folder
    directory.mkdir(parents=True, exist_ok=True)
    for number, sql in enumerate(migrations):
        (directory / f"{number:03}_step.sql").write_text(sql)
    return scan_supabase_rls(root)[0]


def test_table_without_rls(tmp_path):
    (finding,) = check(tmp_path, "-- users\n\n" + TABLE)
    assert finding.title == "Supabase table without row-level security"
    assert finding.severity is Severity.HIGH and finding.confidence is Confidence.POTENTIAL
    assert finding.line == 3 and finding.evidence == "Table: profiles"
    assert "ENABLE ROW LEVEL SECURITY" in finding.remediation


@pytest.mark.parametrize(
    "grant",
    [
        "grant select, insert on profiles to anon;",
        "GRANT ALL ON TABLE public.profiles TO authenticated;",
        "grant all on all tables in schema public to anon, authenticated;",
        "alter default privileges in schema public grant all on tables to anon;",
    ],
)
def test_api_grant_raises_confidence(tmp_path, grant):
    (finding,) = check(tmp_path, TABLE + grant)
    assert finding.confidence is Confidence.LIKELY


@pytest.mark.parametrize(
    "grant",
    [
        "grant all on profiles to service_role;",
        "grant usage on schema public to anon;",
        "grant all on profiles to anon; revoke all on profiles from anon;",
    ],
)
def test_other_grants_do_not_raise_confidence(tmp_path, grant):
    (finding,) = check(tmp_path, TABLE + grant)
    assert finding.confidence is Confidence.POTENTIAL


@pytest.mark.parametrize(
    "later",
    [
        ENABLE,
        'ALTER TABLE ONLY "public"."profiles" ENABLE ROW LEVEL SECURITY;',
        "alter table if exists public.profiles\n  enable row level security;",
        "drop table if exists other, profiles cascade;",
        "alter table profiles set schema private;",
        "alter table profiles rename to members; alter table members enable row level security;",
        "do $$ begin alter table profiles enable row level security; end $$;",
        "-- note\ndo $x$ begin if true then alter table profiles enable row level security;"
        " end if; end $x$;",
        "drop schema public cascade;",
    ],
)
def test_later_migration_resolves_the_table(tmp_path, later):
    assert check(tmp_path, TABLE, later) == []


@pytest.mark.parametrize(
    "later",
    [
        "-- alter table profiles enable row level security;",
        "/* outer /* inner */ alter table profiles enable row level security; */",
        "comment on table profiles is 'alter table profiles enable row level security;';",
        "create function f() returns void as $$ alter table profiles enable row level security; $$"
        " language sql;",
        "alter table profiles force row level security;",
        "alter table private.profiles enable row level security;",
        ENABLE + "alter table profiles disable row level security;",
        ENABLE + "drop table profiles;" + TABLE,
    ],
)
def test_table_stays_open(tmp_path, later):
    (finding,) = check(tmp_path, TABLE, later)
    assert finding.title == "Supabase table without row-level security"


def test_disabling_is_reported_where_it_happens(tmp_path):
    (finding,) = check(
        tmp_path, TABLE + ENABLE, "\nalter table profiles disable row level security;"
    )
    assert finding.file.name == "001_step.sql" and finding.line == 2


@pytest.mark.parametrize(
    "sql",
    [
        "create temp table profiles (id int);",
        "create table private.profiles (id int);",
        "create function f() returns void as $$ create table profiles (id int); $$ language sql;",
        "select 'create table profiles (id int);';",
        "select E'it\\'s create table profiles (id int);';",
    ],
)
def test_unexposed_tables(tmp_path, sql):
    assert check(tmp_path, sql) == []


def test_quoted_names_are_case_sensitive(tmp_path):
    findings = check(
        tmp_path, 'create table "Users" (id int); alter table users enable row level security;'
    )
    assert [finding.evidence for finding in findings] == ["Table: Users"]


def test_generated_sql_lowers_confidence(tmp_path):
    loop = (
        "do $$ declare t text; begin for t in select tablename from pg_tables loop "
        "execute format('alter table %I enable row level security', t); end loop; end $$;"
    )
    (finding,) = check(tmp_path, TABLE + "grant all on profiles to anon;", loop)
    assert finding.confidence is Confidence.POTENTIAL


def test_schema_copy_beside_migrations(tmp_path):
    (tmp_path / "schema.sql").write_text(TABLE)
    assert check(tmp_path, TABLE + ENABLE) == []


@pytest.mark.parametrize(
    ("policy", "severity"),
    [
        (OPEN, Severity.HIGH),
        ('create policy "p" on profiles using (true) with check (true)', Severity.HIGH),
        ("create policy p on public.profiles for delete to anon using ((true))", Severity.HIGH),
        ("create policy p on profiles for update to authenticated using (true)", Severity.MEDIUM),
    ],
)
def test_open_policies(tmp_path, policy, severity):
    (finding,) = check(tmp_path, TABLE + ENABLE + policy + ";")
    assert finding.title == "Supabase policy lets users change every row"
    assert finding.severity is severity and finding.line == 3


@pytest.mark.parametrize(
    "policy",
    [
        "create policy p on profiles for select using (true)",
        "create policy p on profiles for insert with check (true)",
        "create policy p on profiles for all to service_role using (true)",
        "create policy p on profiles for all using (auth.uid() = id)",
        "create policy p on profiles for update using (true) with check (auth.uid() = id)",
        "create policy p on profiles as restrictive for all using (true)",
        OPEN + '; drop policy if exists "p" on profiles',
        OPEN + '; alter policy "p" on profiles using (auth.uid() = id)',
    ],
)
def test_acceptable_policies(tmp_path, policy):
    assert check(tmp_path, TABLE + ENABLE + policy + ";") == []


def test_only_supabase_projects_are_checked(tmp_path):
    assert check(tmp_path, TABLE, folder="db") == []
    assert len(scan_supabase_rls(tmp_path, dependencies=["@supabase/supabase-js"])[0]) == 1
    (tmp_path / "db/001_step.sql").write_text(
        "create policy p on profiles for select using (auth.uid() = id);"
    )
    assert len(scan_supabase_rls(tmp_path)[0]) == 1


@pytest.mark.parametrize("name", ["migrations/001.down.sql", "tests/rls.sql"])
def test_rollback_and_test_files_are_ignored(tmp_path, name):
    path = tmp_path / "supabase" / name
    path.parent.mkdir(parents=True)
    path.write_text(TABLE)
    assert scan_supabase_rls(tmp_path)[0] == []


def test_missing_sql_is_reported_as_unchecked(tmp_path, capsys):
    (tmp_path / "package.json").write_text('{"dependencies": {"@supabase/supabase-js": "2"}}')
    assert main(["scan", str(tmp_path)]) == 0
    assert "Row-level security was not checked" in " ".join(capsys.readouterr().out.split())


def test_scan_reports_and_private_paths_hide_table_names(tmp_path, capsys):
    check(tmp_path, TABLE)
    assert main(["scan", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "File: supabase/migrations/000_step.sql" in output and "Table: profiles" in output
    (finding,) = scan(tmp_path, private_paths=True).findings
    assert "profiles" not in repr(finding) and "000_step" not in repr(finding)


def test_unusual_table_names_are_not_echoed(tmp_path):
    (finding,) = check(tmp_path, 'create table "a[2J" (id int);')
    assert finding.evidence is None


def test_sql_secrets_and_comments(tmp_path):
    key = "sk-proj-" + "aB3dE5fG7hJ9" * 3
    (tmp_path / "seed.sql").write_text(f"-- '{key}'\nselect '{key}';")
    (finding,) = scan_secrets(tmp_path)
    assert finding.line == 2


@pytest.mark.parametrize(
    "unit",
    [
        "create table t ",
        "alter table t ",
        "create policy p on t ",
        "grant a, ",
        "drop table a, ",
        "do $a$ ",
        "'a', ",
        "/* */ ",
        "'",
        "$$",
        "/*",
        '"',
    ],
)
def test_large_malformed_input_is_fast(unit):
    # Time the parser alone: antivirus can delay opening odd files.
    text = unit * (200_000 // len(unit))
    started = time.monotonic()
    SupabaseRlsCheck().add(Path("supabase/schema.sql"), text)
    assert time.monotonic() - started < 5
