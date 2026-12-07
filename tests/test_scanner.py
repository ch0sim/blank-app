from conftest import jwt, load_dir
from detector.findings import SourceFile
from detector.scanner import has_critical_secret, scan


def test_same_key_many_files_grouped():
    key = "sk-proj-" + "a" * 40
    r = scan([SourceFile(f"src/f{i}.js", f"k='{key}'", "zip") for i in range(3)])
    hits = [f for f in r.findings if f.rule_id == "secret.openai"]
    assert len(hits) == 1 and len(hits[0].extra_locations) == 2


def test_grouped_key_representative_is_most_severe():
    key = "sk-proj-" + "a" * 40
    r = scan([SourceFile("api/a.js", f"k='{key}'", "zip"), SourceFile("src/b.js", f"k='{key}'", "zip")])
    hits = [f for f in r.findings if f.rule_id == "secret.openai"]
    assert len(hits) == 1 and hits[0].severity == "critical" and hits[0].file == "src/b.js"
    assert hits[0].extra_locations == ["api/a.js:1"]


def test_sorted_by_severity_then_file():
    files = [
        SourceFile("a.js", "createClient(u, '" + jwt({"role": "anon"}) + "')", "zip"),
        SourceFile("b.js", "k='sk-proj-" + "a" * 40 + "'", "zip"),
    ]
    assert [f.severity for f in scan(files).findings][:2] == ["critical", "info"]


def test_files_scanned_count_and_kinds():
    r = scan([SourceFile("api/a.js", "x", "zip"), SourceFile("src/App.jsx", "useState", "zip")])
    assert r.files_scanned == 2 and r.kinds == {"api/a.js": "server", "src/App.jsx": "client"}


def test_has_critical_secret():
    assert has_critical_secret(scan([SourceFile("src/a.js", "k='sk-proj-" + "a" * 40 + "'", "zip")]))
    assert not has_critical_secret(scan([SourceFile("firestore.rules", "allow read, write: if true;", "zip")]))


def test_fixtures():
    assert any(f.rule_id == "secret.openai" for f in scan(load_dir("vanilla_game")).findings)
    assert not [f for f in scan(load_dir("safe_app")).findings if f.severity == "critical"]
