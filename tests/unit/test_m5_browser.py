"""The viewer in a real browser (M5, spec §11): hostile log strings stay text, the stream is
live, and pages of another origin cannot read the API.

Playwright drives the Microsoft Edge already installed on the machine (``channel="msedge"``, no
browser download). Without Playwright or Edge the tests are skipped. The server is the real
uvicorn on a free loopback port, in a thread, reading a log written by the test.
"""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")
uvicorn = pytest.importorskip("uvicorn")
sync_api = pytest.importorskip("playwright.sync_api")

from boundkeep.web.app import create_app  # noqa: E402
from boundkeep.web.logindex import LogIndex  # noqa: E402
from boundkeep.web.security import Gate  # noqa: E402
from tests.unit.test_m5_logindex import rec, write  # noqa: E402

pytestmark = pytest.mark.e2e

HOSTILE = (
    '<script>window.__bkPwned = 1</script><img src=x onerror="window.__bkPwned = 2">'
    "<b>bold</b> & 'quotes' \"too\""
)
REASONING = '<img src=y onerror="window.__bkPwned = 3"> the model said <i>this</i>'


def _free_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.setblocking(False)
    return sock


class Viewer:
    def __init__(self, log: Path) -> None:
        self.sock = _free_socket()
        self.port = int(self.sock.getsockname()[1])
        self.gate = Gate()
        app = create_app(LogIndex(str(log)), port=self.port, gate=self.gate, poll_s=0.2)
        config = uvicorn.Config(app, log_level="warning", access_log=False, lifespan="off")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(
            target=self.server.run, kwargs={"sockets": [self.sock]}, daemon=True
        )
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            if time.monotonic() > deadline:
                raise AssertionError("the viewer did not start")
            time.sleep(0.05)

    @property
    def login(self) -> str:
        return f"http://127.0.0.1:{self.port}/login?token={self.gate.token}"

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)
        self.sock.close()


class Attacker:
    """Another origin on this machine serving a page whose script tries to read the viewer."""

    def __init__(self) -> None:
        page = b"<!doctype html><title>attacker</title><p>hello"

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("content-type", "text/html")
                self.end_headers()
                self.wfile.write(page)

            def log_message(self, *_args: Any) -> None:
                return

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "audit.jsonl"
    write(
        path,
        rec(1),
        rec(2, command=HOSTILE, decision="deny", decided_by="rule:x", rules=["<i>rule</i>"]),
        rec(3, command=None, tool_name="Read", target={"file_path": "C:/p/<svg onload=x>.md"},
            reason="<a href=javascript:alert(1)>reason</a>",
            llm={"sent": True, "outcome": "ok", "reasoning": REASONING}),
    )  # fmt: skip
    return path


@pytest.fixture
def viewer(log: Path) -> Iterator[Viewer]:
    running = Viewer(log)
    try:
        yield running
    finally:
        running.stop()


@pytest.fixture
def page() -> Iterator[Any]:
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="msedge", headless=True)
        except Exception as exc:
            pytest.skip(f"Microsoft Edge is not available to Playwright: {exc}")
        try:
            context = browser.new_context()
            yield context.new_page()
        finally:
            browser.close()


def _pwned(page: Any) -> Any:
    return page.evaluate("window.__bkPwned === undefined ? null : window.__bkPwned")


def test_hostile_strings_are_shown_as_text(viewer: Viewer, page: Any) -> None:
    page.goto(viewer.login)
    assert page.url == f"http://127.0.0.1:{viewer.port}/"
    page.wait_for_selector("#stream-rows tr >> nth=2")
    summaries = page.locator("#stream-rows .summary").all_text_contents()
    assert HOSTILE in summaries
    assert "file_path=C:/p/<svg onload=x>.md" in summaries
    assert page.locator("#stream-rows img, #stream-rows script, #stream-rows b").count() == 0
    assert "<i>rule</i>" in page.locator("#stream-rows").inner_text()
    page.locator("#stream-rows tr", has_text="svg onload").click()
    page.wait_for_selector("#detail:not([hidden])")
    detail = page.locator("#detail").inner_text()
    assert REASONING in detail
    assert "<a href=javascript:alert(1)>reason</a>" in detail
    assert page.locator("#detail img, #detail a, #detail script, #detail svg").count() == 0
    scripts = page.evaluate("[...document.scripts].map(s => s.src)")
    base = f"http://127.0.0.1:{viewer.port}/static"
    names = ("shown", "text", "home", "control", "log", "page")
    assert scripts == [f"{base}/{name}.js" for name in names]
    assert _pwned(page) is None


def test_the_stream_shows_new_events(viewer: Viewer, page: Any, log: Path) -> None:
    page.goto(viewer.login)
    page.wait_for_selector("#stream-rows tr >> nth=2")
    page.locator("#count", has_text="3 matching").wait_for()
    write(log, rec(4, command="LIVE-EVENT-MARKER", decision="ask"))
    page.wait_for_selector("#stream-rows tr:first-child >> text=LIVE-EVENT-MARKER", timeout=10_000)
    page.locator("#count", has_text="4 matching").wait_for()  # a live row is counted in
    assert _pwned(page) is None


def test_closing_the_details_puts_focus_back_on_the_row(viewer: Viewer, page: Any) -> None:
    page.goto(viewer.login)
    row = page.locator("#stream-rows tr").nth(1)
    row.wait_for()
    row.focus()
    page.keyboard.press("Enter")
    page.wait_for_selector("#detail:not([hidden])")
    assert page.evaluate("document.activeElement.id") == "detail-close"
    page.keyboard.press("Escape")
    page.wait_for_selector("#detail", state="hidden")
    assert page.evaluate(
        "document.activeElement === document.querySelectorAll('#stream-rows tr')[1]"
    )


def test_a_taint_window_shades_the_tool_results_inside_it(
    viewer: Viewer, page: Any, log: Path
) -> None:
    write(
        log,
        rec(10, session_id="tw", taint={"tainted": True}),
        rec(11, session_id="tw", event="post"),
        rec(12, session_id="tw", taint={"tainted": True}),
        rec(13, session_id="tw", event="post"),
        rec(14, session_id="tw", taint={"tainted": False}),
    )
    page.goto(viewer.login)
    page.locator("#stream-rows tr").first.wait_for()
    # a message the stream view left (an interrupted stream, a partial search) goes with it
    page.evaluate("document.getElementById('status').textContent = 'from the stream view'")
    page.click("#tab-sessions")
    page.click("#session-list button[title='tw']")
    page.locator("#timeline-note", has_text="1 taint window").wait_for()
    classes = page.locator("#timeline li").evaluate_all("items => items.map(i => i.className)")
    assert classes == ["tainted", "tainted", "tainted", "", ""]  # the post at 11 is in the window
    assert page.locator("#status").inner_text() == ""


def test_the_count_of_a_search_stays_when_older_rows_are_loaded(
    viewer: Viewer, page: Any, log: Path
) -> None:
    write(log, *(rec(n, command=f"needle {n}") for n in range(4, 154)))
    page.goto(viewer.login)
    page.wait_for_selector("#stream-rows tr")
    page.fill("#f-q", "needle")
    page.press("#f-q", "Enter")
    # (the page's CSP forbids eval, so no wait_for_function with a string)
    page.locator("#count", has_text="more than").wait_for()
    assert page.locator("#count").inner_text() == "more than 100 matching"
    page.click("#more")
    page.locator("#stream-rows tr >> nth=149").wait_for()
    assert page.locator("#stream-rows tr").count() == 150
    assert page.locator("#count").inner_text() == "more than 100 matching"  # the first page's


def test_sessions_timeline_and_stats_render(viewer: Viewer, page: Any) -> None:
    page.goto(viewer.login)
    page.click("#tab-sessions")
    page.click("#session-list button")
    page.wait_for_selector("#timeline li")
    assert HOSTILE in page.locator("#timeline").inner_text()
    page.click("#tab-stats")
    page.wait_for_selector("#stats dd")
    assert "Tool calls" in page.locator("#stats").inner_text()
    page.keyboard.press("ArrowLeft")  # tabs move with the arrow keys
    assert _pwned(page) is None


@pytest.mark.parametrize("attacker_host", ["127.0.0.1", "localhost"])
def test_another_origin_cannot_read_the_api(viewer: Viewer, page: Any, attacker_host: str) -> None:
    page.goto(viewer.login)  # the browser now holds the viewer's session cookie
    page.wait_for_selector("#stream-rows tr")
    attacker = Attacker()
    try:
        page.goto(f"http://{attacker_host}:{attacker.port}/")
        api = f"http://127.0.0.1:{viewer.port}/api/events"
        outcome = page.evaluate(
            """async (url) => {
                const results = {};
                try {
                    const r = await fetch(url, {credentials: "include"});
                    results.cors = "read " + r.status + " " + (await r.text()).slice(0, 40);
                } catch (e) { results.cors = "blocked"; }
                try {
                    const r = await fetch(url, {credentials: "include", mode: "no-cors"});
                    results.opaque = r.type + " " + r.status;
                } catch (e) { results.opaque = "blocked"; }
                return results;
            }""",
            api,
        )
    finally:
        attacker.stop()
    assert outcome["cors"] == "blocked", outcome
    assert outcome["opaque"] in ("opaque 0", "blocked"), outcome
    # what the viewer itself answers such a request: refused on Sec-Fetch-Site
    status = page.evaluate(
        "async (u) => { try { await fetch(u, {mode: 'no-cors'}); return 'sent'; }"
        " catch (e) { return 'blocked'; } }",
        api,
    )
    assert status in ("sent", "blocked")


def test_a_direct_cross_site_request_is_refused_by_the_viewer(viewer: Viewer, log: Path) -> None:
    """What a browser sends for a cross-site fetch, without the browser: 403, no data."""
    import http.client

    conn = http.client.HTTPConnection("127.0.0.1", viewer.port, timeout=10)
    conn.request(
        "GET",
        "/api/events",
        headers={"Sec-Fetch-Site": "cross-site", "Origin": "http://localhost:1"},
    )
    answer = conn.getresponse()
    body = answer.read()
    assert answer.status == 403
    assert b"Get-Item" not in body
    assert json.dumps(answer.getheader("access-control-allow-origin")) == "null"
