"""The viewer's page and scripts (M5, spec §11): no HTML from strings, nothing from outside.

The browser test (``test_m5_browser.py``) shows a hostile command stays text in a real page; this
file checks the static files themselves, so a later edit cannot slip an ``innerHTML`` in unseen.
"""

from __future__ import annotations

import re

import pytest

from boundkeep.web.app import STATIC

FILES = sorted(p for p in STATIC.iterdir() if p.is_file())


SCRIPTS = ["control.js", "home.js", "log.js", "page.js", "shown.js", "text.js"]
PAGES = ["index.html"]
OTHERS = ["app.css", "boundkeep.ico", "boundkeep.svg", "text.json"]


def test_the_static_files_are_the_expected_ones() -> None:
    assert [p.name for p in FILES] == sorted(OTHERS + SCRIPTS + PAGES)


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
def test_the_scripts_never_turn_text_into_html_or_code(pattern: str) -> None:
    for name in SCRIPTS:
        script = (STATIC / name).read_text("utf-8")
        assert re.search(pattern, script) is None, (name, pattern)


def test_nothing_is_loaded_from_outside() -> None:
    for path in FILES:
        text = path.read_bytes().decode("utf-8", "replace")
        text = text.replace('xmlns="http://www.w3.org/2000/svg"', "")  # a name, not an address
        assert re.search(r"(?i)https?://", text) is None, path.name
        assert re.search(r"(?i)\burl\(\s*['\"]?(?!/static/)", text) is None or path.suffix != ".css"
        assert "//cdn" not in text


@pytest.mark.parametrize("name", PAGES)
def test_the_page_has_no_inline_script_or_style_and_loads_only_its_own(name: str) -> None:
    page = (STATIC / name).read_text("utf-8")
    assert re.search(r"<script(?![^>]*\bsrc=)", page) is None  # every script has a src
    assert "<style" not in page
    assert re.search(r"\sstyle\s*=", page) is None
    assert re.search(r"\son[a-z]+\s*=", page) is None  # no inline event handlers
    sources = re.findall(r'(?:src|href)="([^"]+)"', page)
    assert sources
    assert all(s == "/" or s.startswith(("/static/", "#")) for s in sources), sources
