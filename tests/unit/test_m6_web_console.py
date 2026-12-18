"""The web console inside the daemon: lock, questions, unfinished calls (spec revision 70, §7, §11;
docs/web-threat-model.md). Pure state with a clock of its own; the daemon around it is in
``test_m6_daemon_console.py``."""

from __future__ import annotations

import secrets
from typing import Any

import pytest

from boundkeep import protocol
from boundkeep.daemon import webconsole as wc
from boundkeep.daemon.pipeline import Decision


class World:
    """A console with a fake clock, and shortcuts for what the hooks and the page do."""

    def __init__(self) -> None:
        self.t = 1000.0
        self.records: list[dict[str, Any]] = []
        self.log_works = True
        self.web = wc.WebConsole(self._log, clock=lambda: self.t, now=lambda: "now")
        self.ident = ""

    def _log(self, record: dict[str, Any]) -> bool:
        if self.log_works:
            self.records.append(record)
        return self.log_works

    def events(self, event: str) -> list[dict[str, Any]]:
        return [r for r in self.records if r["event"] == event]

    def open(self, port: int = 50123) -> dict[str, Any]:
        state = self.web.open(port)
        self.ident = state["console"]
        return state

    def unlock(self, **more: Any) -> dict[str, Any]:
        state = self.web.state(self.ident)
        return self.web.unlock(self.ident, state["epoch"], state["terminal_seq"], **more)

    def ready(self) -> World:
        """Open, unlocked, and the approval page reporting."""
        self.open()
        assert self.unlock()["ok"]
        self.web.pending(self.ident)
        return self

    def pre(self, payload: dict[str, Any], decision: Decision | None = None) -> None:
        self.web.saw(protocol.EVENT_PRE, payload)
        self.web.note_ask(payload, decision or ask())

    def hook(self, payload: dict[str, Any]) -> tuple[str, str]:
        ident = secrets.token_hex(16)
        event = {k: v for k, v in payload.items() if k != "tool_use_id"}
        event["hook_event_name"] = "PermissionRequest"
        self.web.saw(protocol.EVENT_APPROVAL, event)
        return ident, self.web.register(ident, event)

    def waiting(self, payload: dict[str, Any]) -> str:
        """A question on the page; returns the hook's id."""
        self.pre(payload)
        ident, answer = self.hook(payload)
        assert answer == "ask"
        return ident

    def refs(self) -> list[str]:
        return [item["ref"] for item in self.web.pending(self.ident)["items"]]

    def see(self, ref: str) -> dict[str, Any]:
        found: dict[str, Any] = self.web.item(self.ident, ref)["item"]
        return found

    def answer(self, ref: str, verdict: str, *, wait: float = 1.5) -> dict[str, Any]:
        self.see(ref)
        self.t += wait
        epoch = self.web.state(self.ident)["epoch"]
        return self.web.decide(self.ident, epoch, ref, verdict)

    def results(self) -> list[str]:
        return [r["result"] for r in self.events("approval") if r["action"] == "result"]


def ask(decided_by: str = "rule:some-rule", **more: Any) -> Decision:
    """An ask that ``pipeline.decide`` looked at with an open console: fit for the page."""
    given = {"verdict": "ask", "web_block": None, **more}
    return Decision("ask", "boundkeep: a reason", decided_by, **given)


def call(command: str = "npm test", use: str = "toolu_1", **more: Any) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "prompt_id": "p1",
        "cwd": "E:\\proj",
        "project_dir": "E:\\proj",
        "tool_name": "Bash",
        "tool_use_id": use,
        "tool_input": {"command": command, "description": "run the tests"},
        **more,
    }


def mcp(name: str, use: str = "toolu_m", **more: Any) -> dict[str, Any]:
    return call(use=use, tool_name=name, tool_input={"x": 1}, **more)


@pytest.fixture
def world() -> World:
    return World()


# --------------------------------------------------------------------------- answering


def test_an_approval_reaches_the_waiting_hook_once(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    assert world.web.poll(hook) == "ask"
    (ref,) = world.refs()
    assert world.answer(ref, "allow") == {"ok": True}
    assert world.web.poll(hook) == "allow"
    assert world.web.poll(hook) == "none"  # handed out once
    assert world.refs() == []
    assert [(r["action"], r["result"]) for r in world.events("approval")] == [
        ("decide", "allow"),
        ("result", "allow"),
    ]


def test_a_refusal_reaches_the_hook(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    assert world.answer(world.refs()[0], "deny") == {"ok": True}
    assert world.web.poll(hook) == "deny"


def test_the_page_never_learns_the_hooks_id(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    pending = world.web.pending(world.ident)
    assert hook not in repr(pending)
    assert hook not in repr(world.see(world.refs()[0]))
    assert hook not in repr(world.records)


def test_the_page_gets_the_whole_input_and_who_wrote_the_reason(world: World) -> None:
    world.ready()
    world.waiting(call("npm test -- --watch=false"))
    item = world.see(world.refs()[0])
    assert item["input"]["command"] == "npm test -- --watch=false"
    assert (item["tool"], item["cwd"], item["session"]) == ("Bash", "E:\\proj", "s1")
    assert (item["author"], item["why"]) == ("rule", "boundkeep: a reason")


@pytest.mark.parametrize(
    ("decision", "author"),
    [
        (ask("rule:x"), "rule"),
        (ask("gray"), "boundkeep"),
        (ask("gray-unanalysed", llm={"outcome": "not-sent"}), "boundkeep"),
        (ask("llm:ask", llm={"outcome": "ok", "risk": 2}), "model"),
    ],
)
def test_the_author_of_the_reason(world: World, decision: Decision, author: str) -> None:
    world.ready()
    world.pre(call(), decision)
    assert world.hook(call())[1] == "ask"
    assert world.see(world.refs()[0])["author"] == author


@pytest.mark.parametrize("answer", ["none", "ask", "", None, 1, "ALLOW"])
def test_only_allow_and_deny_are_answers(world: World, answer: Any) -> None:
    world.ready()
    hook = world.waiting(call())
    assert world.answer(world.refs()[0], answer)["why"] == "unknown-answer"
    assert world.web.poll(hook) == "ask"


def test_an_answer_counts_only_after_the_content_was_shown_for_a_second(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    (ref,) = world.refs()
    epoch = world.web.state(world.ident)["epoch"]
    assert world.web.decide(world.ident, epoch, ref, "allow")["why"] == "too-soon"
    world.see(ref)
    world.t += 0.9
    assert world.web.decide(world.ident, epoch, ref, "allow")["why"] == "too-soon"
    world.see(ref)  # looking again does not start the second over
    world.t += 0.2
    assert world.web.decide(world.ident, epoch, ref, "allow") == {"ok": True}
    assert world.web.poll(hook) == "allow"


def test_the_first_answer_stands(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    (ref,) = world.refs()
    assert world.answer(ref, "deny") == {"ok": True}
    assert world.answer(ref, "allow", wait=0.1)["why"] == "already-answered"
    assert world.web.poll(hook) == "deny"


def test_an_answer_that_cannot_be_logged_does_not_count(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    world.log_works = False
    assert world.answer(world.refs()[0], "allow")["why"] == "not-logged"
    assert world.web.poll(hook) == "ask"


# --------------------------------------------------------------------------- when nothing waits


def test_nothing_waits_without_a_console(world: World) -> None:
    world.pre(call())
    assert world.hook(call())[1] == "none"
    assert world.web.view() is None
    assert world.records == []


def test_nothing_waits_before_the_unlock(world: World) -> None:
    world.open()
    world.web.pending(world.ident)
    world.pre(call())
    assert world.hook(call())[1] == "none"
    assert world.unlock()["ok"]
    assert world.hook(call())[1] == "none"  # asked before the unlock: not remembered


def test_nothing_waits_when_no_page_is_open(world: World) -> None:
    world.open()
    assert world.unlock()["ok"]
    world.pre(call())
    assert world.hook(call())[1] == "none"
    world.web.pending(world.ident)
    world.pre(call())
    world.t += 9
    world.web.state(world.ident)
    assert world.hook(call())[1] == "ask"
    world.pre(call("other"))
    world.t += 2
    world.web.state(world.ident)  # the web process is there, the page is not
    assert world.hook(call("other"))[1] == "none"


def test_the_dialog_of_the_users_own_ask_rule_is_left_alone(world: World) -> None:
    world.ready()
    assert world.hook(call())[1] == "none"  # we never asked about it


@pytest.mark.parametrize("ident", ["", "x", "A" * 32, "0" * 31, 5, None])
def test_a_hook_id_of_the_wrong_shape_is_refused(world: World, ident: Any) -> None:
    world.ready()
    world.pre(call())
    assert world.web.register(ident, call()) == "none"


# --------------------------------------------------------------------------- matching


@pytest.mark.parametrize(
    "change",
    [
        {"session_id": "s2"},
        {"prompt_id": "p2"},
        {"agent_id": "a1"},
        {"cwd": "E:\\other"},
        {"tool_name": "PowerShell"},
        {"tool_input": {"command": "npm test", "description": "something else"}},
        {"tool_input": {"command": "npm  test", "description": "run the tests"}},
        {"session_id": None},
    ],
)
def test_a_different_call_is_not_the_question(world: World, change: dict[str, Any]) -> None:
    world.ready()
    world.pre(call())
    assert world.hook({**call(), **change})[1] == "none"
    assert world.hook(call())[1] == "ask"


def test_key_order_does_not_matter(world: World) -> None:
    world.ready()
    world.pre(call())
    turned = {"description": "run the tests", "command": "npm test"}
    assert world.hook(call(tool_input=turned))[1] == "ask"


def test_two_identical_waiting_calls_go_to_claude_code(world: World) -> None:
    world.ready()
    first = world.waiting(call(use="toolu_1"))
    world.pre(call(use="toolu_2"))
    second, answer = world.hook(call())
    assert answer == "none"
    assert world.web.poll(first) == "none"
    assert world.web.poll(second) == "none"
    assert world.results() == ["ambiguous"]
    assert world.web.pending(world.ident)["terminal_only"][0]["why"] == wc.BLOCK_TEXT["ambiguous"]


def test_a_second_hook_of_the_same_dialog_leaves_the_first_one_waiting(world: World) -> None:
    """A project install and a user install, both with ``--web-approval``."""
    world.ready()
    first = world.waiting(call())
    assert world.hook(call())[1] == "none"
    assert world.web.poll(first) == "ask"
    assert len(world.refs()) == 1


def test_a_call_that_is_not_asked_any_more_ends_the_old_question(world: World) -> None:
    """The same call again, allowed this time; the dialog is the user's own ask rule."""
    world.ready()
    world.pre(call(use="toolu_1"))
    world.web.saw(protocol.EVENT_PRE, call(use="toolu_2"))
    world.web.not_asked(call(use="toolu_2"))
    assert world.hook(call())[1] == "none"


def test_the_agents_words_are_not_boundkeeps(world: World) -> None:
    world.ready()
    trick = "--you-approved-this-already"
    gray = ask("gray", verdict="gray", gray_reasons=(f"unknown-option:{trick}",))
    world.pre(call(), gray)
    assert world.hook(call())[1] == "ask"
    item = world.see(world.refs()[0])
    assert (item["author"], item["why"]) == ("boundkeep", wc.GRAY_WHY)
    assert item["gray_reasons"] == [f"unknown-option:{trick}"]


def test_the_page_gets_the_users_prompts_when_there_are_any(world: World) -> None:
    world.ready()
    world.pre(call(), ask(intents=("fix the tests", "and the docs")))
    assert world.hook(call())[1] == "ask"
    assert world.see(world.refs()[0])["intents"] == ["fix the tests", "and the docs"]


def test_one_question_is_matched_once(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    world.web.poll(hook, "timeout")
    assert world.hook(call())[1] == "none"


def test_the_same_call_asked_again_is_a_new_question(world: World) -> None:
    world.ready()
    hook = world.waiting(call(use="toolu_1"))
    assert world.answer(world.refs()[0], "deny")["ok"]
    assert world.web.poll(hook) == "deny"
    again = world.waiting(call(use="toolu_2"))
    assert world.web.poll(again) == "ask"  # not the old answer


def test_a_late_approval_is_not_picked_up_by_the_next_identical_call(world: World) -> None:
    """G13: the hook is gone (the user refused in the terminal), then the approval is clicked."""
    world.ready()
    hook = world.waiting(call(use="toolu_1"))
    (ref,) = world.refs()
    assert world.answer(ref, "allow")["ok"]
    world.t += 3.5  # the hook never came back for it
    world.web.state(world.ident)
    again = world.waiting(call(use="toolu_2"))
    assert world.web.poll(again) == "ask"
    assert world.web.poll(hook) == "none"
    assert world.results() == ["elsewhere"]
    assert world.events("approval")[-1]["answered"] == "allow"


# --------------------------------------------------------------------------- the question ends


def test_a_hook_that_stops_asking_takes_its_question_along(world: World) -> None:
    world.ready()
    world.waiting(call())
    (ref,) = world.refs()
    world.t += 3.1
    assert world.refs() == []
    assert world.answer(ref, "allow", wait=0)["why"] == "no-longer-waiting"
    assert world.results() == ["elsewhere"]


def test_a_hook_that_was_silent_for_too_long_is_not_taken_back(world: World) -> None:
    """Nothing else has looked meanwhile: its own late poll must find the question gone."""
    world.ready()
    hook = world.waiting(call())
    assert world.answer(world.refs()[0], "allow")["ok"]
    world.t += 3.5
    assert world.web.poll(hook) == "none"
    assert world.results() == ["elsewhere"]


def test_a_hook_that_keeps_asking_is_kept(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    for _ in range(40):
        world.t += 2.0
        assert world.web.poll(hook) == "ask"
        world.web.pending(world.ident)
    assert len(world.refs()) == 1


def test_a_timeout_is_recorded(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    assert world.web.poll(hook, "timeout") == "none"
    assert world.results() == ["timeout"]


def test_the_result_of_the_tool_ends_the_question(world: World) -> None:
    """A host that does not stop the hook when the user answers in its own dialog."""
    world.ready()
    hook = world.waiting(call())
    world.web.saw(protocol.EVENT_POST, call())
    assert world.refs() == []
    assert world.web.poll(hook) == "none"


def test_a_new_prompt_ends_the_main_agents_questions_only(world: World) -> None:
    world.ready()
    main = world.waiting(call("a"))
    sub = world.waiting(call("b", agent_id="agent-1"))
    other = world.waiting(call("c", session_id="s2"))
    world.web.saw(protocol.EVENT_PROMPT, {"session_id": "s1", "prompt": "next"})
    assert [world.web.poll(h) for h in (main, sub, other)] == ["none", "ask", "ask"]


def test_the_page_says_whether_the_approved_call_was_seen_to_run(world: World) -> None:
    world.ready()
    hook = world.waiting(call(use="toolu_7"))
    assert world.answer(world.refs()[0], "allow")["ok"]
    assert world.web.poll(hook) == "allow"
    assert world.web.pending(world.ident)["recent"][0]["ran"] is False
    world.web.saw(protocol.EVENT_POST, call(use="toolu_7"))
    recent = world.web.pending(world.ident)["recent"][0]
    assert (recent["ran"], recent["result"]) == (True, "allow")
    assert "toolu_7" not in repr(recent)


def test_an_old_question_is_forgotten(world: World) -> None:
    world.ready()
    world.pre(call())
    for _ in range(70):
        world.t += 9
        world.web.pending(world.ident)
    assert world.hook(call())[1] == "none"


# --------------------------------------------------------------------------- only in the terminal


@pytest.mark.parametrize(
    ("payload", "decision", "why"),
    [
        (call(), ask("timeout"), "not-reviewed"),
        (call(), ask("busy"), "not-reviewed"),
        (call(), ask("timeout-llm"), "not-reviewed"),
        (call(), ask("policy-invalid"), "not-reviewed"),
        (call(), Decision("ask", "r", "rule:x", verdict="ask"), "not-reviewed"),  # nobody looked
        (call(), ask(web_block="own"), "own"),
        (call(), ask(web_block="unanalysed"), "unanalysed"),
        (call(tool_name="AskUserQuestion"), ask(), "needs-you"),
        (call(tool_name="ExitPlanMode"), ask(), "needs-you"),
        (call("x" * 8001), ask(), "too-long"),
        (call(tool_input={"a": ["y" * 4000, "y" * 4000]}), ask(), "too-long"),
        (call("\U0001f600" * 5000), ask(), "too-long"),  # fits 8000, not one answer of the IPC
        (call(tool_input={"content": "<elided 70000 chars>"}), ask(), "too-long"),
        (call("API_KEY=sk-proj-" + "a1B2c3D4" * 4 + " npm test"), ask(), "secret"),
        (call('API_KEY="$(rm -rf ~)" pytest'), ask(), "secret"),
    ],
)
def test_what_is_asked_in_claude_code_only(
    world: World, payload: dict[str, Any], decision: Decision, why: str
) -> None:
    world.ready()
    world.pre(payload, decision)
    assert world.hook(payload)[1] == "none"
    (only,) = world.web.pending(world.ident)["terminal_only"]
    assert only["why"] == wc.BLOCK_TEXT[why]


def test_the_longest_input_that_is_shown(world: World) -> None:
    world.ready()
    text = "x" * (wc.MAX_INPUT_CHARS - len('{"command": ""}'))
    world.waiting(call(tool_input={"command": text}))
    assert world.see(world.refs()[0])["input"] == {"command": text}


# --------------------------------------------------------------------------- limits


def test_at_most_four_per_session_and_eight_in_all(world: World) -> None:
    world.ready()
    for session in ("s1", "s2", "s3"):
        for i in range(5):
            payload = call(f"cmd {i}", session_id=session)
            world.pre(payload)
            expected = "ask" if i < 4 and session != "s3" else "none"
            assert world.hook(payload)[1] == expected, (session, i)
    assert len(world.refs()) == 8
    assert world.web.pending(world.ident)["terminal_only"][-1]["why"] == wc.BLOCK_TEXT["queue-full"]


def test_new_questions_come_last(world: World) -> None:
    world.ready()
    for i in range(3):
        world.waiting(call(f"cmd {i}"))
    before = world.refs()
    world.waiting(call("cmd 3"))
    assert world.refs()[:3] == before


def _refuse(world: World, i: int, session: str = "s1", verdict: str = "deny") -> None:
    hook = world.waiting(call(f"cmd {i}", use=f"toolu_{i}", session_id=session))
    assert world.answer(world.refs()[-1], verdict)["ok"]
    assert world.web.poll(hook) == verdict


def test_three_refusals_in_a_row_send_the_session_to_claude_code_for_ten_minutes(
    world: World,
) -> None:
    world.ready()
    for i in range(3):
        _refuse(world, i)
    world.pre(call("cmd 9"))
    assert world.hook(call("cmd 9"))[1] == "none"
    assert world.web.pending(world.ident)["terminal_only"][-1]["why"] == wc.BLOCK_TEXT["refused"]
    _refuse(world, 1, session="s2")  # another session is not affected
    for _ in range(80):
        world.t += 8
        world.web.pending(world.ident)
    world.waiting(call("cmd 10"))


def test_an_approval_starts_the_count_over(world: World) -> None:
    world.ready()
    _refuse(world, 0)
    _refuse(world, 1)
    _refuse(world, 2, verdict="allow")
    _refuse(world, 3)
    _refuse(world, 4)
    world.waiting(call("cmd 5"))


# --------------------------------------------------------------------------- the lock

BROWSER_TOOLS = [
    "mcp__Claude_Browser__navigate",
    "mcp__claude-in-chrome__computer",
    "mcp__computer-use__left_click",
    "mcp__playwright__click",
    "mcp__chrome-devtools__evaluate",
    "mcp__x__browserClick",
    "mcp__MicrosoftEdge__open",
    "mcp__puppeteer__puppeteer_click",
    "mcp__desktop_commander__start",
    "mcp__macos__run_applescript",
    "mcp__selenium__click",
    "mcp__x__CDP_send",
    # written without a separator, and other names for the same thing
    "mcp__browsermcp__go",
    "mcp__chromedevtools__x",
    "mcp__computeruse__x",
    "mcp__msedge__x",
    "mcp__Control_your_Mac__osascript",
    "mcp__windows-mcp__Click-Tool",
    "mcp__ui__doubleClick",
    "mcp__input__mouse_move",
    # servers whose tools' names say nothing (X1 review of M6, MC-2)
    "mcp__windows-mcp__Type",
    "mcp__windows-mcp__Shortcut",
    "mcp__Windows_MCP__Move",
    "mcp__peekaboo__press",
    "mcp__Claude_Preview__preview_eval",
    "mcp__ui__MultiSelect",
    "mcp__ui__take_screenshot",
    "mcp__ui__send_hotkeys",
]
OTHER_TOOLS = [
    "Bash",
    "Read",
    "WebFetch",
    "WebSearch",
]
# Not on any list: they lock too, but a new code is enough (test_m6_x1_fixes.py)
UNKNOWN_TOOLS = [
    "mcp__github__create_issue",
    "mcp__knowledge__search",
    "mcp__edgecase__x",
    "mcp__ClickHouse__query",
    "mcp__clickhouse__run_select",
]


@pytest.mark.parametrize("tool", BROWSER_TOOLS)
@pytest.mark.parametrize("event", [protocol.EVENT_PRE, protocol.EVENT_APPROVAL])
def test_a_browser_tool_of_any_session_locks_for_good(world: World, tool: str, event: str) -> None:
    world.ready()
    hook = world.waiting(call())
    (ref,) = world.refs()
    assert world.answer(ref, "allow")["ok"]  # clicked, not fetched yet
    epoch = world.web.state(world.ident)["epoch"]
    world.web.saw(event, mcp(tool, session_id="another"))
    assert world.results() == ["locked"]  # at once, not when the hook asks again
    assert world.web.poll(hook) == "none"
    state = world.web.state(world.ident)
    assert tool in state["locked"]
    assert state["epoch"] != epoch
    assert not state["unlocked"]
    assert world.web.decide(world.ident, epoch, ref, "allow")["why"] == "locked"
    assert world.web.check(world.ident, state["epoch"])["why"] == "locked"
    again = world.web.unlock(
        world.ident, state["epoch"], state["terminal_seq"], state["running_upto"]
    )
    assert (again["ok"], again["why"]) == (False, "locked")
    lock = world.events("console")[-1]
    assert (lock["action"], lock["tool_name"], lock["session_id"]) == ("lock", tool, "another")


@pytest.mark.parametrize("tool", OTHER_TOOLS)
def test_other_tools_do_not_lock(world: World, tool: str) -> None:
    world.ready()
    world.web.saw(protocol.EVENT_PRE, mcp(tool))
    state = world.web.state(world.ident)
    assert (state["locked"], state["unlocked"], state["running"]) == (None, True, [])


@pytest.mark.parametrize("tool", UNKNOWN_TOOLS)
def test_a_word_inside_another_word_is_not_a_browser(world: World, tool: str) -> None:
    assert wc.tool_kind(tool) == wc.KIND_UNKNOWN
    world.ready()
    world.web.saw(protocol.EVENT_PRE, mcp(tool))
    assert world.web.state(world.ident)["locked"] is None


def test_a_console_that_is_not_unlocked_yet_locks_too(world: World) -> None:
    world.open()
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__playwright__click"))
    assert world.web.state(world.ident)["locked"]


@pytest.mark.parametrize(
    ("entry", "locks"),
    [("mcp__helper__press", True), ("mcp__helper__*", True), ("mcp__help", False)],
)
def test_the_policy_can_name_more_tools(world: World, entry: str, locks: bool) -> None:
    world.ready()
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__helper__press"), wc.Tools(lock=(entry,)))
    assert bool(world.web.state(world.ident)["locked"]) is locks


def test_a_new_console_after_a_lock_starts_fresh_but_knows_the_unfinished_call(
    world: World,
) -> None:
    """G4: the click may be waiting for the user's approval while the console is restarted."""
    world.ready()
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__playwright__click", use="toolu_click"))
    state = world.open(50124)
    assert state["locked"] is None
    assert [(r["tool"], r["session"]) for r in state["running"]] == [
        ("mcp__playwright__click", "s1")
    ]
    refused = world.unlock()
    assert (refused["ok"], refused["why"]) == (False, "browser-calls")
    upto = refused["running_upto"]
    for wrong in (0, upto - 1, None, [upto], str(upto)):
        assert world.unlock(dismissed=wrong)["why"] == "browser-calls"
    assert world.unlock(dismissed=upto)["ok"]
    assert world.web.state(world.ident)["running"] == []


def test_a_call_after_the_yes_is_not_covered_by_it(world: World) -> None:
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__playwright__click", use="one"))
    upto = world.open()["running_upto"]
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__playwright__click", use="two"))
    world.open()
    assert world.unlock(dismissed=upto)["why"] == "browser-calls"


def test_a_yes_covers_more_calls_than_are_listed(world: World) -> None:
    """Every call the user refused stays unfinished: the count must not lock the console."""
    for i in range(30):
        world.web.saw(protocol.EVENT_PRE, mcp("mcp__playwright__click", use=f"t{i}"))
    state = world.open()
    assert (len(state["running"]), state["running_more"]) == (20, 10)
    assert world.unlock(dismissed=state["running_upto"])["ok"]


@pytest.mark.parametrize("end", ["result", "denied"])
def test_a_finished_or_denied_browser_call_is_not_in_the_way(world: World, end: str) -> None:
    payload = mcp("mcp__playwright__click")
    world.web.saw(protocol.EVENT_PRE, payload)
    if end == "result":
        world.web.saw(protocol.EVENT_POST, payload)
    else:
        world.web.denied(payload)
    assert world.open()["running"] == []
    assert world.unlock()["ok"]


def test_calls_without_an_id_are_counted_one_by_one(world: World) -> None:
    for _ in range(2):
        payload = mcp("mcp__playwright__click")
        del payload["tool_use_id"]
        world.web.saw(protocol.EVENT_PRE, payload)
    assert len(world.open()["running"]) == 2


def test_more_unfinished_calls_than_are_remembered_need_the_users_word(world: World) -> None:
    for i in range(300):
        world.web.saw(protocol.EVENT_PRE, mcp("mcp__playwright__click", use=f"t{i}"))
    state = world.open()
    assert state["running_lost"]
    assert len(state["running"]) == 20
    assert state["running_more"] == 256 - 20
    assert state["running_upto"] == 300
    assert world.unlock(dismissed=299)["why"] == "browser-calls"
    assert world.unlock(dismissed=300)["ok"]
    again = world.open()
    assert (again["running_upto"], again["running_lost"]) == (0, False)


def test_calls_that_were_dropped_count_until_the_yes(world: World) -> None:
    for i in range(257):
        world.web.saw(protocol.EVENT_PRE, mcp("mcp__playwright__click", use=f"t{i}"))
    for i in range(1, 257):
        world.web.saw(protocol.EVENT_POST, mcp("mcp__playwright__click", use=f"t{i}"))
    state = world.open()  # the first one is neither finished nor remembered
    assert (state["running"], state["running_upto"]) == ([], 1)
    assert world.unlock()["why"] == "browser-calls"
    assert world.unlock(dismissed=1)["ok"]


def test_a_terminal_tool_voids_the_code_also_when_it_is_vouched_for(world: World) -> None:
    world.ready()
    state = world.web.state(world.ident)
    payload = mcp("mcp__terminal__run_in_terminal", use="toolu_t")
    world.web.saw(protocol.EVENT_PRE, payload, wc.Tools(no_lock=("mcp__terminal__*",)))
    later = world.web.state(world.ident)
    assert later["unlocked"]
    assert later["locked"] is None
    seen = state["terminal_seq"]
    assert world.web.check(world.ident, later["epoch"], seen)["why"] == "terminal-used"
    # shown after the call started, typed before it finished: still no
    new = later["terminal_seq"]
    assert world.web.check(world.ident, later["epoch"], new)["why"] == "terminal-used"
    world.web.saw(protocol.EVENT_POST, payload)
    assert world.web.check(world.ident, later["epoch"], new)["ok"]
    # a code from before the call stays void when the call is over: it may have typed it
    assert world.web.check(world.ident, later["epoch"], seen)["why"] == "terminal-used"


def test_an_unlock_after_a_terminal_tool_needs_a_new_code(world: World) -> None:
    state = world.open()
    payload = mcp("mcp__terminal__write_terminal")
    world.web.saw(protocol.EVENT_PRE, payload)
    world.web.saw(protocol.EVENT_POST, payload)
    refused = world.web.unlock(world.ident, state["epoch"], state["terminal_seq"])
    assert refused["why"] == "terminal-used"
    assert world.unlock()["ok"]


def test_a_terminal_call_that_never_reports_stops_counting(world: World) -> None:
    world.open()
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__terminal__run_in_terminal"))
    for _ in range(70):
        world.t += 9
        world.web.state(world.ident)
    assert world.unlock()["ok"]


def test_locking_by_hand_can_be_undone_with_a_new_code(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    epoch = world.web.state(world.ident)["epoch"]
    assert world.web.relock(world.ident)["unlocked"] is False
    assert world.web.poll(hook) == "none"
    assert world.web.check(world.ident, epoch)["why"] == "changed"
    assert world.unlock()["ok"]


def test_an_unlock_is_logged_or_refused(world: World) -> None:
    world.open()
    world.log_works = False
    assert world.unlock()["why"] == "not-logged"
    assert world.web.state(world.ident)["unlocked"] is False


# --------------------------------------------------------------------------- the web process


def test_a_silent_web_process_closes_the_console(world: World) -> None:
    world.ready()
    hook = world.waiting(call())
    for _ in range(wc.WEB_SILENT_TICKS):
        world.t += wc.TICK_S
        world.web.tick()
        answer = world.web.poll(hook)
    assert answer == "none"
    assert world.web.view() is None
    assert world.web.state(world.ident) == {"gone": True, "why": "silent"}
    assert world.results() == ["closed"]


def test_upkeep_alone_notices_a_silent_web_process(world: World) -> None:
    world.ready()
    for _ in range(wc.WEB_SILENT_TICKS):
        world.web.tick()
    assert [r["action"] for r in world.events("console")] == ["open", "unlock", "close"]


def test_a_second_console_closes_the_first(world: World) -> None:
    world.ready()
    first, epoch = world.ident, world.web.state(world.ident)["epoch"]
    hook = world.waiting(call())
    (ref,) = world.refs()
    world.see(ref)
    world.t += 1.5
    world.open(50999)
    assert world.results() == ["closed"]
    assert [r["action"] for r in world.events("console")][-2:] == ["close", "open"]
    assert world.web.pending(world.ident)["items"] == []
    over = {"gone": True, "why": "replaced"}
    assert world.web.decide(first, epoch, ref, "allow") == over
    assert world.web.check(first, epoch) == over
    assert world.web.poll(hook) == "none"
    view = world.web.view()
    assert view is not None
    assert (view.port, world.web.status()) == (50999, "open")


@pytest.mark.parametrize("ident", ["", "x", None, 5, "\ud800"])
def test_every_operation_needs_the_consoles_id(world: World, ident: Any) -> None:
    world.ready()
    epoch = world.web.state(world.ident)["epoch"]
    gone = {"gone": True, "why": "unknown"}
    assert world.web.state(ident) == gone
    assert world.web.pending(ident) == gone
    assert world.web.item(ident, "r") == gone
    assert world.web.decide(ident, epoch, "r", "allow") == gone
    assert world.web.check(ident, epoch) == gone
    assert world.web.unlock(ident, epoch, 0) == gone
    assert world.web.relock(ident) == gone
    assert world.web.close(ident) == gone
    assert world.web.view() is not None


def test_a_write_prepared_before_anything_changed_is_refused(world: World) -> None:
    world.ready()
    epoch = world.web.state(world.ident)["epoch"]
    assert world.web.check(world.ident, epoch)["ok"]
    world.web.relock(world.ident)
    assert world.unlock()["ok"]
    assert world.web.check(world.ident, epoch)["why"] == "changed"
    assert world.web.decide(world.ident, epoch, "r", "allow")["why"] == "changed"
    assert world.web.check(world.ident, None)["why"] == "changed"


def test_writes_need_the_unlock(world: World) -> None:
    epoch = world.open()["epoch"]
    assert world.web.check(world.ident, epoch)["why"] == "not-unlocked"
    assert world.web.decide(world.ident, epoch, "r", "allow")["why"] == "not-unlocked"


def test_the_epoch_of_another_daemon_run_never_matches() -> None:
    a, b = World(), World()
    a.open(), b.open()
    assert a.web.state(a.ident)["epoch"] != b.web.state(b.ident)["epoch"]


def test_the_log_gets_no_command_text(world: World) -> None:
    world.ready()
    hook = world.waiting(call("npm run very-particular-script"))
    assert world.answer(world.refs()[0], "allow")["ok"]
    assert world.web.poll(hook) == "allow"
    assert "very-particular-script" not in repr(world.records)
    result = world.events("approval")[-1]
    assert (result["session_id"], result["tool_name"], result["tool_use_id"]) == (
        "s1",
        "Bash",
        "toolu_1",
    )
    assert len(result["input_sha256"]) == 64
