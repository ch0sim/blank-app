import pytest

from conftest import load_dir
from detector.findings import SourceFile
from detector.scanner import scan


@pytest.mark.parametrize("path,code", [
    (".env", "VITE_OPENAI_API_KEY=sk-x"),
    (".env.local", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=ey"),
    ("src/a.js", "fetch(u,{headers:{k: import.meta.env.VITE_STRIPE_SECRET_KEY}})"),
    ("src/a.js", "process.env.REACT_APP_TOSS_SECRET_KEY"),
    ("app.config.js", "extra: { key: process.env.EXPO_PUBLIC_ANTHROPIC_KEY }"),
])
def test_public_secret_env(path, code):
    hits = [f for f in scan([SourceFile(path, code, "zip")]).findings if f.rule_id == "env.public_secret"]
    assert hits and hits[0].severity == "critical"


def test_public_non_secret_env_ok():
    r = scan([SourceFile(".env", "VITE_SUPABASE_URL=https://x.supabase.co\nVITE_SUPABASE_ANON_KEY=ey\nVITE_STRIPE_PUBLISHABLE_KEY=pk", "zip")])
    assert not [f for f in r.findings if f.rule_id == "env.public_secret"]


def test_same_env_var_in_many_places_grouped():
    files = [SourceFile(".env", "VITE_OPENAI_API_KEY=sk-x", "zip"),
             SourceFile("src/a.js", "import.meta.env.VITE_OPENAI_API_KEY", "zip"),
             SourceFile("src/b.js", "import.meta.env.VITE_OPENAI_API_KEY", "zip")]
    hits = [f for f in scan(files).findings if f.rule_id == "env.public_secret"]
    assert len(hits) == 1 and len(hits[0].extra_locations) == 2


def test_env_not_gitignored():
    files = [SourceFile(".env", "OPENAI_API_KEY=sk", "zip")]
    assert any(f.rule_id == "env.not_gitignored" for f in scan(files).findings)
    files.append(SourceFile(".gitignore", ".env*\nnode_modules", "zip"))
    assert not any(f.rule_id == "env.not_gitignored" for f in scan(files).findings)


def test_env_example_not_flagged_for_gitignore():
    assert not any(f.rule_id == "env.not_gitignored" for f in scan([SourceFile(".env.example", "A=", "zip")]).findings)


def test_env_value_masked():
    r = scan([SourceFile(".env", "VITE_OPENAI_API_KEY=sk-proj-" + "a" * 40, "zip")])
    assert all("a" * 40 not in f.snippet for f in r.findings)


def test_fixture_vite_supabase():
    ids = {f.rule_id for f in scan(load_dir("vite_supabase_points")).findings}
    assert {"env.public_secret", "env.not_gitignored", "logic.client_db_write"} <= ids
