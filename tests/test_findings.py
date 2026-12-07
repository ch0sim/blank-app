from detector.findings import mask, snippet_at


def test_mask():
    assert mask("sk-proj-ABCDEFGHIJKLXz") == "sk-p" + "•" * 16 + "Xz"
    assert mask("short") == "•••••"


def test_snippet_masks_and_lines():
    text = "a\nb\nconst k='sk-ant-SECRET123456'\nd\ne\nf"
    s = text.index("sk-ant")
    e = s + len("sk-ant-SECRET123456")
    line, col, snip = snippet_at(text, s, e, ["sk-ant-SECRET123456"])
    assert line == 3 and col is None
    assert "SECRET123456" not in snip and "sk-a" in snip
    assert snip.count("\n") == 4


def test_snippet_near_file_start():
    line, col, snip = snippet_at("k='abc'\nx", 0, 1, [])
    assert line == 1 and snip.startswith("k='abc'")


def test_minified_snippet_window():
    text = "x" * 2_000_000 + "sk-ant-SECRET123456" + "y" * 1000
    s = 2_000_000
    line, col, snip = snippet_at(text, s, s + 19, ["sk-ant-SECRET123456"])
    assert line == 1 and col == 2_000_001 and len(snip) <= 120 * 2 + 40
    assert "SECRET123456" not in snip
