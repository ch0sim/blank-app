import io
import zipfile

import pytest

from detector.loader import (
    MAX_FILE_BYTES,
    MAX_ZIP_BYTES,
    LoaderError,
    load_paste,
    load_uploads,
    load_zip,
)


def make_zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_zip_skips_node_modules_keeps_dist():
    r = load_zip(make_zip({"node_modules/a/index.js": "x", "dist/app.js": "y", "src/main.js": "z", "logo.png": b"\x89PNG"}))
    assert sorted(f.path for f in r.files) == ["dist/app.js", "src/main.js"]
    assert all(f.origin == "zip" for f in r.files)


def test_env_files_included():
    r = load_zip(make_zip({".env": "A=1", ".env.local": "B=2", ".gitignore": "node_modules"}))
    assert {f.path for f in r.files} == {".env", ".env.local", ".gitignore"}


def test_large_and_binary_files_skipped_with_reason():
    r = load_zip(make_zip({"big.js": "a" * (MAX_FILE_BYTES + 1), "bin.js": b"\x00\x01\x02"}))
    assert r.files == []
    assert {p for p, _ in r.skipped} == {"big.js", "bin.js"}


def test_cp949_and_bad_zip():
    r = load_zip(make_zip({"a.js": "점수".encode("cp949")}))
    assert len(r.files) == 1
    with pytest.raises(LoaderError):
        load_zip(b"not a zip")


def test_zip_path_traversal_ignored():
    r = load_zip(make_zip({"../evil.js": "x", "ok.js": "y"}))
    assert [f.path for f in r.files] == ["ok.js"]


def test_zip_too_large():
    with pytest.raises(LoaderError):
        load_zip(b"0" * (MAX_ZIP_BYTES + 1))


def test_uploads_and_paste():
    r = load_uploads([("index.html", b"<script>let s=1</script>"), ("game.js", b"x")])
    assert [f.origin for f in r.files] == ["upload", "upload"]
    assert load_paste("const k=1").files[0].path == "pasted.js"


def test_single_top_folder_is_kept_in_path():
    r = load_zip(make_zip({"mygame/src/main.js": "z", "mygame/node_modules/x.js": "q"}))
    assert [f.path for f in r.files] == ["mygame/src/main.js"]


def test_zip_total_uncompressed_size_capped(monkeypatch):
    import detector.loader as loader
    monkeypatch.setattr(loader, "MAX_TOTAL_BYTES", 2500)
    r = load_zip(make_zip({f"f{i}.js": "a" * 1000 for i in range(5)}))
    assert len(r.files) == 2
    assert any("전체" in why for _, why in r.skipped)
