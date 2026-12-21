"""The one page of boundkeep web in a real browser (spec revision 75, §11): home, questions, rules,
log; Chinese and English; the questions in segments. The words themselves are checked without a
browser."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")
pytest.importorskip("uvicorn")
sync_api = pytest.importorskip("playwright.sync_api")

from boundkeep.apptext import Say  # noqa: E402
from boundkeep.daemon import webconsole  # noqa: E402
from boundkeep.web import command, control  # noqa: E402
from boundkeep.web.app import STATIC  # noqa: E402
from tests.helpers.console import HookProcess, Rig  # noqa: E402
from tests.unit.test_m6_browser import Polling, wait_until  # noqa: E402

TABLE = json.loads((STATIC / "text.json").read_text(encoding="utf-8"))
HOSTILE = '<img src=x onerror="window.__bkPwned=1"><b>E:\\x\u202egnp.exe</b>'


def state(name: str = "on", **more: Any) -> dict[str, Any]:
    mode = {"on": "enforce", "audit-only": "audit-only"}.get(name)
    install = {"scope": "user", "path": "C:\\s.json", "folder": None, "state": name}
    reasons = more.pop("reasons", [])
    return {
        "state": name, "reasons": reasons, "installs": [{**install, "reasons": reasons}],
        "stale": [], "notes": [], "mode": mode, "version": "0", **more,
    }  # fmt: skip


class Site:
    """The whole application on a real port, with a home page the test makes up."""

    def __init__(self, home: Path, monkeypatch: pytest.MonkeyPatch, lang: str) -> None:
        self.sock = command._socket("127.0.0.1", 0)
        self.rig = Rig(home, monkeypatch, port=int(self.sock.getsockname()[1]))
        self.rig.start()
        self.home = state()
        self.stop = threading.Event()
        self.pollers: list[Polling] = []
        app = self.rig.app(home=lambda: self.home, lang=lang)
        closing = self.rig.control.closing
        self.server: list[Any] = []
        self.thread = threading.Thread(
            target=command.run_server,
            args=(app, self.sock, self.stop),
            kwargs={"closing": closing, "watch": self.server.append},
            daemon=True,
        )
        self.thread.start()
        threading.Thread(target=self._beat, daemon=True).start()

    def _beat(self) -> None:
        while not self.stop.wait(0.5):
            self.rig.daemon._web.tick()
            self.rig.control.beat()

    def log(self, **record: Any) -> None:
        import datetime

        now = datetime.datetime.now(datetime.UTC).isoformat(timespec="milliseconds")
        base = {"ts": now, "event": "pre", "mode": "enforce", "session_id": "s", "latency_ms": 1.0}
        self.rig.log.append({**base, **record})

    @property
    def link(self) -> str:
        return f"http://127.0.0.1:{self.rig.port}/login?token={self.rig.gate.token}"

    def polling(self, hook: HookProcess) -> Polling:
        """A question's hook polling beside the page; it stops when the site ends."""
        made = Polling(hook, self.stop)
        self.pollers.append(made)
        return made

    def end(self) -> None:
        self.rig.control.closing.set()
        if self.server:
            self.server[0].should_exit = True
        self.thread.join(10)
        self.stop.set()  # the beat, and the pollers nobody waited for
        for poller in self.pollers:
            poller.thread.join(timeout=10)
        left = [p for p in self.pollers if p.thread.is_alive()]
        assert not left, f"{len(left)} poller thread(s) did not stop"


@pytest.fixture
def lang() -> str:
    return "zh"


@pytest.fixture
def site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lang: str) -> Iterator[Site]:
    made = Site(tmp_path / "home", monkeypatch, lang)
    yield made
    made.end()


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    with sync_api.sync_playwright() as p:
        try:
            made = p.chromium.launch(channel="msedge", headless=True)
        except Exception as exc:
            pytest.skip(f"Microsoft Edge is not available to Playwright: {exc}")
        yield made
        made.close()


@pytest.fixture
def page(browser: Any) -> Iterator[Any]:
    context = browser.new_context(viewport={"width": 1180, "height": 820})
    made = context.new_page()
    made.set_default_timeout(15_000)
    errors: list[str] = []
    made.on("pageerror", lambda error: errors.append(str(error)))
    yield made
    context.close()
    assert errors == []


def unlock(site: Site, page: Any) -> None:
    page.locator("#unlock:enabled").click()
    page.wait_for_selector("#code-box:not([hidden])")
    site.rig.type(page.locator("#code").inner_text())
    page.wait_for_selector("#lock:enabled")


# --------------------------------------------------------------------------- the words


def test_the_two_languages_match() -> None:
    for key, texts in TABLE["texts"].items():
        assert set(texts) == {"en", "zh"}, key
        names = [set(re.findall(r"\{(\w+)\}", texts[lang])) for lang in ("en", "zh")]
        assert names[0] == names[1], key
        assert re.search(r"[\u3000-\u9fff\uff00-\uffef]", texts["zh"]), key
        assert not re.search(r"[\u3000-\u9fff\uff00-\uffef]", texts["en"]), key


def test_every_text_is_used_and_exists() -> None:
    scripts = "".join(p.read_text(encoding="utf-8") for p in STATIC.glob("*.js"))
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    on_page = set(re.findall(r'data-t(?:-title|-label)?="([^"]+)"', page))
    # put together in the script from a code the server gives
    made_up = ("r-", "n-", "state-", "tag-", "end-", "author-", "fact-", "v-", "e-", "l-", "s-",
               "d-", "level-", "today-")  # fmt: skip
    for key in TABLE["texts"]:
        assert key in on_page or f'"{key}"' in scripts or key.startswith(made_up), key
    assert on_page <= set(TABLE["texts"])
    for key in re.findall(r'\bt\("([^"]+)"', scripts) + re.findall(
        r'\bsay\("[^"]+", "([^"]+)"', scripts
    ):
        assert key in TABLE["texts"] or key.endswith("-"), key


def _server_sentences() -> list[str]:
    """What the daemon and the console say that the page and the terminal show."""
    said = []
    for name in ("", "X", "mcp__playwright__click", "mcp__terminal__write", "mcp__x__y"):
        records: list[dict[str, Any]] = []

        def log(record: dict[str, Any], records: list[dict[str, Any]] = records) -> bool:
            records.append(record)
            return True

        web = webconsole.WebConsole(log)
        opened = web.open(5000)
        assert web.unlock(opened["console"], opened["epoch"], opened["terminal_seq"])["ok"]
        if name.startswith("mcp__"):
            web.saw("pre", {"tool_name": name, "session_id": "s", "tool_use_id": "u"})
        else:
            web.unread("pre", {"tool_name": name} if name else {})
        said.append(str(records[-1]["reason"]))
    blocks = list(webconsole.BLOCK_TEXT.values())
    return [
        *control.WHY.values(), control.GONE, *control.GONE_WHY.values(), *blocks,
        webconsole.GRAY_WHY, *said,
    ]  # fmt: skip


def test_what_the_server_says_is_translated() -> None:
    say = Say("zh")
    sentences = _server_sentences()
    assert len(sentences) > 25
    for english in sentences:
        chinese = say.phrase(english)
        assert chinese != english, english
        assert "{" not in chinese, english
    assert "mcp__x__y" in say.phrase(sentences[-1])
    assert say.phrase("nobody translated this") == "nobody translated this"
    assert Say("en").phrase(sentences[0]) == sentences[0]
    for phrase in TABLE["phrases"]:
        numbers = [sorted(re.findall(r"\{\d\}", phrase[lang])) for lang in ("en", "zh")]
        assert numbers[0] == numbers[1], phrase["en"]


# --------------------------------------------------------------------------- the tabs


def test_four_tabs_and_the_lock_above_all_of_them(site: Site, page: Any) -> None:
    site.log(tool_name="Bash", command="git status", decision="none", decided_by="rule:x")
    page.goto(site.link)
    page.wait_for_selector("#hero.state-on")
    assert page.locator("#tabs [role=tab]:visible").count() == 4
    unlock(site, page)
    for name in ("questions", "policy", "log", "home"):
        page.locator(f"#tab-{name}").click()
        assert page.locator(f"#view-{name}").is_visible()
        assert page.locator("main > section:visible").count() == 1
        assert page.locator("#lock").is_enabled()  # the write token is still there
        assert page.locator("#lock-state").is_visible()
    page.locator("#tab-home").focus()
    page.keyboard.press("ArrowLeft")
    assert page.locator("#tab-log").get_attribute("aria-selected") == "true"
    page.keyboard.press("ArrowRight")
    assert page.locator("#view-home").is_visible()


def test_a_question_is_announced_at_home(site: Site, page: Any) -> None:
    page.goto(site.link)
    unlock(site, page)
    hook = site.polling(site.rig.ask({"command": "npm test"}))
    page.wait_for_selector("#waiting-go:not([hidden])")
    assert page.locator("#badge").inner_text() == "1"
    assert page.title() == "(1) boundkeep"
    page.locator("#waiting-go").click()
    page.locator(".approve:enabled").click()
    assert hook.result() == "allow"
    page.locator("#tab-home").click()
    wait_until(lambda: page.locator("#badge").is_hidden())
    assert page.locator("#waiting-go").is_hidden()


def test_reading_only_there_are_two_tabs(tmp_path: Path, page: Any) -> None:
    from boundkeep.web.app import create_app
    from boundkeep.web.logindex import LogIndex
    from boundkeep.web.security import Gate

    sock = command._socket("127.0.0.1", 0)
    gate, closing = Gate(), threading.Event()
    port = int(sock.getsockname()[1])
    app = create_app(
        LogIndex(str(tmp_path / "none.jsonl")), port=port, gate=gate, home=state, closing=closing
    )
    box: list[Any] = []
    thread = threading.Thread(
        target=command.run_server,
        args=(app, sock, threading.Event()),
        kwargs={"closing": closing, "watch": box.append},
        daemon=True,
    )
    thread.start()
    page.goto(f"http://127.0.0.1:{port}/login?token={gate.token}")
    page.wait_for_selector("#hero.state-on")
    shown = page.locator("#tabs [role=tab]:visible")
    assert [shown.nth(i).get_attribute("id") for i in range(shown.count())] == [
        "tab-home", "tab-log",
    ]  # fmt: skip
    assert page.locator("#pinned").is_hidden()
    assert page.locator("#tile-waiting").is_hidden()
    closing.set()
    box[0].should_exit = True
    thread.join(10)


# --------------------------------------------------------------------------- the home page


@pytest.mark.parametrize(
    "name", ["on", "audit-only", "asks", "unsure", "off", "something-new", None]
)
def test_protected_is_said_only_when_it_is(site: Site, page: Any, name: str | None) -> None:
    site.home = state(name or "x")
    if name is None:
        del site.home["state"]
    page.goto(site.link)
    known = name if name in ("on", "audit-only", "asks", "unsure", "off") else "unsure"
    page.wait_for_selector(f"#hero.state-{known}")
    title = page.locator("#state-title").inner_text()
    assert title == TABLE["texts"][f"state-{known}"]["zh"]
    good = TABLE["texts"]["state-on"]["zh"]
    assert (good in page.locator("#view-home").inner_text()) is (known == "on")
    assert page.locator("#hero .mark.yes").is_visible() is (known == "on")


def test_a_home_page_that_gets_no_answer_is_not_sure(site: Site, page: Any) -> None:
    page.goto(site.link)
    page.wait_for_selector("#hero.state-on")
    page.route("**/api/home", lambda route: route.abort())
    page.locator("#tab-log").click()
    page.locator("#tab-home").click()
    page.wait_for_selector("#hero.state-unsure")


def test_a_home_page_that_waits_for_its_answer_is_not_sure(site: Site, page: Any) -> None:
    """Review MH-8: a request that hung left the last "protected" standing for as long."""
    page.goto(site.link)
    page.wait_for_selector("#hero.state-on")
    held: list[Any] = []
    page.route("**/api/home", lambda route: held.append(route))
    page.locator("#tab-log").click()
    page.locator("#tab-home").click()
    page.wait_for_selector("#hero.state-unsure", timeout=9_000)
    assert held
    assert (
        TABLE["texts"]["home-no-answer"]["zh"].format(count=5)
        in page.locator("#state-text").inner_text()
    )
    page.unroute("**/api/home")
    page.locator("#tab-log").click()
    page.locator("#tab-home").click()
    page.wait_for_selector("#hero.state-on")


def test_todays_numbers_and_the_last_check(site: Site, page: Any) -> None:
    page.goto(site.link)
    # the page draws "#recent li" (nothing yet) as soon as its texts are in, before the log's
    # answer that fills "#last-text" arrives (the Ubuntu runner read it empty every time)
    none = TABLE["texts"]["last-none"]["zh"]
    wait_until(lambda: none in page.locator("#last-text").inner_text())
    site.log(tool_name="Bash", command="git status", decision="none", decided_by="rule:x")
    site.log(tool_name="Bash", command="npm publish", decision="ask", decided_by="gray")
    site.log(tool_name="Write", decision="deny", decided_by="rule:no", rules=["no-secret"])
    site.log(
        ts="2020-01-01T00:00:00+00:00", tool_name="Old", decision="deny", decided_by="rule:old"
    )
    page.locator("#tab-log").click()
    page.locator("#tab-home").click()
    wait_until(lambda: page.locator("#today dd").all_inner_texts() == ["1", "1", "1"])
    assert "no-secret" in page.locator("#recent").inner_text()


def test_only_writing_down_does_not_claim_to_have_stopped(site: Site, page: Any) -> None:
    site.home = state("audit-only")
    site.log(
        tool_name="Bash", command="rm -rf /", decision="none", decided_by="audit-only",
        mode="audit-only", would_be="deny",
    )  # fmt: skip
    page.goto(site.link)
    page.wait_for_selector("#recent .summary")
    texts = TABLE["texts"]
    assert page.locator("#recent-title").inner_text() == texts["recent-would-title"]["zh"]
    assert page.locator("#today-note").inner_text() == texts["today-would"]["zh"]
    assert page.locator("#today dd").all_inner_texts() == ["1", "0", "0"]


def test_names_of_others_stay_text(site: Site, page: Any) -> None:
    project = {"scope": "project", "path": HOSTILE, "folder": HOSTILE, "state": "off"}
    site.home = state(
        "off",
        reasons=[{"code": HOSTILE, "command": HOSTILE}],
        stale=[{**project, "command": HOSTILE}],
        notes=[{"code": "icon-changed", "path": HOSTILE, "command": None}],
    )
    site.home["installs"].append({**project, "reasons": [{"code": "__proto__", "command": None}]})
    site.log(tool_name=HOSTILE, command=HOSTILE, decision="deny", decided_by=HOSTILE)
    page.goto(site.link)
    page.wait_for_selector("#recent .summary")
    assert page.locator("main img").count() == 0
    assert page.locator("#view-home b").count() == 0
    assert page.evaluate("window.__bkPwned") is None
    shown = page.locator("#view-home").inner_text()
    assert "\u202e" not in shown
    assert shown.count("U+202E") >= 6


# --------------------------------------------------------------------------- the language


def test_the_language_can_be_changed(site: Site, page: Any) -> None:
    site.log(tool_name="Bash", command="npm publish", decision="ask", decided_by="gray")
    page.goto(site.link)
    page.wait_for_selector("#hero.state-on")
    unlock(site, page)
    site.polling(site.rig.ask({"command": "npm test"}))
    page.locator("#tab-questions").click()
    page.locator(".approve:enabled").wait_for()
    assert page.evaluate("document.documentElement.lang") == "zh-CN"
    page.locator("#lang").click()
    assert page.evaluate("document.documentElement.lang") == "en"
    assert page.locator(".approve").inner_text() == "Approve once"
    assert page.locator(".approve").is_disabled()  # the words changed under the mouse
    page.locator(".approve:enabled").wait_for()
    for name in ("home", "questions", "policy", "log"):
        page.locator(f"#tab-{name}").click()
        if name == "policy":
            page.wait_for_selector("#rules tr")
        left = re.findall(r"[\u4e00-\u9fff]+", page.locator("body").inner_text())
        assert left == ["\u4e2d\u6587"], (name, left)  # the button that leads back
    page.reload()
    page.wait_for_selector("#hero.state-on")
    assert page.locator("#tab-home").inner_text() == "Home"  # kept for this window


def test_the_reason_inside_a_sentence_is_translated_too(site: Site, page: Any) -> None:
    """The daemon says why in English; the page puts it into a sentence of its own language."""
    page.goto(site.link)
    unlock(site, page)
    site.rig.send("pre", site.rig.call("mcp__helper__press", {}))
    page.wait_for_selector("#lock-state:has-text('mcp__helper__press')")
    said = page.locator("#lock-state").inner_text()
    (phrase,) = [
        p for p in TABLE["phrases"] if p["en"].startswith("an MCP tool boundkeep does not")
    ]
    assert phrase["zh"].format("mcp__helper__press") in said
    assert "boundkeep does not know" not in said


@pytest.mark.parametrize("where", ["home", "stream"])
def test_the_chosen_session_survives_a_change_of_language(
    site: Site, page: Any, where: str
) -> None:
    """The title of its timeline went back to the plain word when the language was changed while
    the sessions were not on the screen."""
    site.log(session_id="chosen-session", tool_name="Bash", decision="none", command="ls")
    page.goto(site.link)
    page.locator("#tab-log").click()
    page.locator("#tab-sessions").click()
    page.locator("#session-list button").click()
    page.wait_for_selector("#timeline-title:has-text('chosen-session')")
    page.locator("#tab-home" if where == "home" else "#tab-stream").click()
    page.locator("#lang").click()
    page.locator("#tab-log" if where == "home" else "#tab-sessions").click()
    title = TABLE["texts"]["timeline-of"]["en"]
    page.wait_for_selector(f"#timeline-title:has-text('{title} chosen-session')")


def test_a_late_timeline_does_not_replace_the_one_chosen_after_it(site: Site, page: Any) -> None:
    for name in ("first-session", "second-session"):
        site.log(session_id=name, tool_name="Bash", decision="none", command="ls")
    page.goto(site.link)
    page.locator("#tab-log").click()
    page.locator("#tab-sessions").click()
    held: list[Any] = []
    first = re.compile(r"/api/timeline\?session=first-session$")
    page.route(first, lambda route: held.append(route))
    with page.expect_request(first):
        page.locator("#session-list button[title='first-session']").click()
    page.locator("#session-list button[title='second-session']").click()
    page.wait_for_selector("#timeline-title:has-text('second-session')")
    with page.expect_response(first):
        held[0].continue_()
    page.wait_for_timeout(300)
    assert "second-session" in page.locator("#timeline-title").inner_text()


@pytest.mark.parametrize("lang", ["en", "zh"])
@pytest.mark.parametrize("width", [380, 1180])
def test_nothing_sticks_out_of_the_window(site: Site, page: Any, width: int) -> None:
    long = "E:\\" + "a-long-folder-name\\" * 12
    site.home = state(
        "off",
        reasons=[{"code": code, "command": f"boundkeep init --project-dir '{long}'"}
                 for code in ("hooks-missing", "hook-files-changed", "managed-unreadable")],
        notes=[{"code": "icon-changed", "path": long, "command": None},
               {"code": "llm-paused", "command": None}],
    )  # fmt: skip
    site.log(tool_name="Bash", command="x" * 900, decision="deny", decided_by="rule:" + "y" * 90)
    page.set_viewport_size({"width": width, "height": 800})
    page.goto(site.link)
    page.wait_for_selector("#recent .summary")
    unlock(site, page)
    site.polling(site.rig.ask({"command": "z" * 700}, cwd=long, project_dir=long))
    for name in ("home", "questions", "policy", "log"):
        page.locator(f"#tab-{name}").click()
        if name == "questions":
            page.locator(".card").wait_for()
        page.wait_for_timeout(300)
        wide = page.evaluate("document.documentElement.scrollWidth - innerWidth")
        assert wide <= 0, (name, wide)


# --------------------------------------------------------------------------- the segments


def test_questions_stand_under_their_session(site: Site, page: Any) -> None:
    page.goto(site.link)
    unlock(site, page)
    page.locator("#tab-questions").click()

    def ask(session: str, text: str) -> Any:
        site.polling(site.rig.ask({"command": text}, session_id=session))
        page.locator(".card", has_text=text).wait_for()
        return page.evaluate(
            "[...document.querySelectorAll('#cards > li')].map(n => n.className.split(' ')[0])"
        )

    assert ask("alpha", "echo-1") == ["segment", "card"]
    assert ask("alpha", "echo-2") == ["segment", "card", "card"]
    first = page.locator(".card", has_text="echo-1").locator(".approve")
    second = page.locator(".card", has_text="echo-2").locator(".approve")
    places = [first.bounding_box(), second.bounding_box()]
    assert ask("bravo", "echo-3") == ["segment", "card", "card", "segment", "card"]
    # one more of the first session: a segment of its own at the end, and nothing above it moves
    assert ask("alpha", "echo-4")[-2:] == ["segment", "card"]
    assert [first.bounding_box(), second.bounding_box()] == places
    headings = page.locator(".segment").all_inner_texts()
    assert [next(s for s in ("alpha", "bravo") if s in text) for text in headings] == [
        "alpha", "bravo", "alpha",
    ]  # fmt: skip
    # each is answered by itself, and a heading goes with its last card
    page.locator(".card", has_text="echo-3").locator(".refuse:enabled").click()
    page.wait_for_selector(".card.over")
    page.locator("#clear").click()
    assert page.locator(".segment").count() == 2
    assert page.locator(".card").count() == 3
