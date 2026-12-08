"""The viewer's page and scripts (M5, spec §11): no HTML from strings, nothing from outside.

The browser test (``test_m5_browser.py``) shows a hostile command stays text in a real page; this
file checks the static files themselves, so a later edit cannot slip an ``innerHTML`` in unseen.
"""

from __future__ import annotations

import re

import pytest

from boundkeep.web.app import STATIC

FILES = sorted(p for p in STATIC.iterdir() if p.is_file())


def test_the_static_files_are_the_three_expected() -> None:
    assert [p.name for p in FILES] == ["app.css", "app.js", "index.html"]


@pytest.mark.parametrize(
    "pattern",
    [
        r"\binnerHTML\b",
        r"\bouterHTML\b",
        r"\binsertAdjacentHTML\b",
        r"\bdocument\.write",
        r"\beval\s*\(",
        r"\bnew\s+Function\b",
        r"\bsetTimeout\s*\(\s*['\"`]",
        r"\bcreateContextualFragment\b",
        r"\bDOMParser\b",
        r"\bsrcdoc\b",
        r"\.setAttribute\(\s*['\"](?:on|style|href|src)",
    ],
)
def test_the_script_never_turns_text_into_html_or_code(pattern: str) -> None:
    script = (STATIC / "app.js").read_text("utf-8")
    assert re.search(pattern, script) is None, pattern


def test_nothing_is_loaded_from_outside() -> None:
    for path in FILES:
        text = path.read_text("utf-8")
        assert re.search(r"(?i)https?://", text) is None, path.name
        assert re.search(r"(?i)\burl\(\s*['\"]?(?!/static/)", text) is None or path.suffix != ".css"
        assert "//cdn" not in text


def test_the_page_has_no_inline_script_or_style_and_loads_only_its_own() -> None:
    page = (STATIC / "index.html").read_text("utf-8")
    assert re.search(r"<script(?![^>]*\bsrc=)", page) is None  # every script has a src
    assert "<style" not in page
    assert re.search(r"\sstyle\s*=", page) is None
    assert re.search(r"\son[a-z]+\s*=", page) is None  # no inline event handlers
    sources = re.findall(r'(?:src|href)="([^"]+)"', page)
    assert sources
    assert all(s.startswith(("/static/", "#")) for s in sources), sources
