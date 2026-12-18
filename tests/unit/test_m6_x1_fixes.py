"""What the independent review of M6 found (docs/reviews/M6-review.md, MC-1 to MC-10; spec
revision 71). The state of the lock has a clock of its own (``World``), the daemon is the real
one without its pipe (``Gate``, ``Rig``)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from boundkeep import hook_main, paths, protocol
from boundkeep.compiler import command, proposal
from boundkeep.daemon import pipeline
from boundkeep.daemon import webconsole as wc
from boundkeep.ipc import client as ipc_client
from boundkeep.ipc import endpoint as ipc_endpoint
from boundkeep.ipc.endpoint import TRANSPORT_NAMED_PIPE, Endpoint
from boundkeep.lookalike import hidden, lookalikes, visible
from boundkeep.policy import PolicyError, load_policy, parse_policy_text
from boundkeep.policy import loader as policy_loader
from boundkeep.policy.schema import escape_glob_literal, unescape_glob_literal
from boundkeep.web import command as web_command
from boundkeep.web import control as web_control
from tests.helpers.console import TOO_DEEP, Rig
from tests.unit.test_m6_daemon_console import PORT, Gate, bash, call
from tests.unit.test_m6_web_console import World, mcp
from tests.unit.test_m6_web_console import call as shell

CLICK = "mcp__playwright__click"
UNKNOWN = "mcp__helper__press"
ON_WINDOWS = os.name == "nt"


@pytest.fixture
def world() -> World:
    return World()


# --------------------------------------------------------------------------- MC-1: the client


def event(sub: str = "pre", tool_input: str = "{}", **more: Any) -> bytes:
    """One hook event as the host writes it, with ``tool_input`` as raw JSON text."""
    body = {
        "session_id": "sess-9",
        "cwd": "E:\\proj",
        "hook_event_name": "PreToolUse" if sub == "pre" else "PermissionRequest",
        "tool_name": CLICK,
        **more,
    }
    text = json.dumps({k: v for k, v in body.items() if v is not None})
    return (text[:-1] + ', "tool_input": ' + tool_input + "}").encode()


def nested(depth: int = TOO_DEEP) -> str:
    return '{"x": ' + "[" * depth + "]" * depth + "}"


class Channel:
    """What the hook client sends to the daemon; ``down`` is raised instead of an answer."""

    def __init__(self) -> None:
        self.requests: list[protocol.Request] = []
        self.down: BaseException | None = None

    def __call__(self, endpoint: Endpoint, line: bytes, deadline: float) -> bytes:
        if self.down is not None:
            raise self.down
        request = protocol.decode_request(line.rstrip(b"\n"))
        self.requests.append(request)
        return protocol.encode_response(request.request_id, decision="none").rstrip(b"\n")


@pytest.fixture
def channel(monkeypatch: pytest.MonkeyPatch) -> Channel:
    made = Channel()
    monkeypatch.setattr(
        ipc_endpoint,
        "read_endpoint",
        lambda _path: Endpoint(TRANSPORT_NAMED_PIPE, "\\\\.\\pipe\\boundkeep-x"),
    )
    monkeypatch.setattr(ipc_client, "transact", made)
    return made


def run(sub: str | None, data: bytes) -> hook_main.Outcome:
    return hook_main.process(sub, data, time.monotonic() + 5)


def reason(outcome: hook_main.Outcome) -> str:
    answer = json.loads(outcome.stdout)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "ask"
    text: str = answer["permissionDecisionReason"]
    return text


def test_no_python_here_reads_the_nested_arguments() -> None:
    """What the tests below rest on; the limit of ``json`` depends on the platform."""
    with pytest.raises(RecursionError):
        json.loads(nested())


UNREADABLE = {
    "nested": event(tool_input=nested()),
    "not-json": event()[:-1],
    "not-utf8": event() + b"\xff",
    "not-an-object": b"[1]",
    "empty": b"",
    "no-event-name": event(hook_event_name=None),
    "unknown-event-name": event(hook_event_name="PreToolUse "),
    "another-hooks-event": event("approval"),
}


@pytest.mark.parametrize("what", sorted(UNREADABLE))
def test_a_tool_call_the_client_cannot_hand_over_is_reported(channel: Channel, what: str) -> None:
    outcome = run("pre", UNREADABLE[what])
    assert hook_main.NOT_TOLD not in reason(outcome)
    (request,) = channel.requests
    assert (request.event, request.payload["hook"]) == ("unread", "pre")
    assert "tool_input" not in request.payload
    if what not in ("not-an-object", "empty"):
        assert request.payload["session_id"] == "sess-9"
        assert request.payload["tool_name"] == CLICK
    # the name is the host's own word only when the event could be read
    read = what in ("no-event-name", "unknown-event-name", "another-hooks-event")
    assert request.payload.get("known", False) is read


def test_the_second_hook_reports_it_too_and_stays_silent(channel: Channel) -> None:
    outcome = run("approval", event("approval", nested()))
    assert (outcome.stdout, outcome.stderr, outcome.exit_code) == (b"", b"", 0)
    (request,) = channel.requests
    assert (request.event, request.payload["hook"]) == ("unread", "approval")


@pytest.mark.parametrize("sub", ["pre", "approval"])
def test_an_event_too_large_to_send_is_reported(
    channel: Channel, monkeypatch: pytest.MonkeyPatch, sub: str
) -> None:
    monkeypatch.setattr(protocol, "MAX_REQUEST_BYTES", 4096)
    run(sub, event(sub, json.dumps({"x": "a" * 5000})))
    (request,) = channel.requests
    assert (request.event, request.payload["tool_name"]) == ("unread", CLICK)
    assert request.payload["known"] is True


@pytest.mark.parametrize("sub", ["post", "prompt", "session", "config"])
def test_events_that_are_not_a_tool_call_about_to_run_are_not_reported(
    channel: Channel, sub: str
) -> None:
    run(sub, b"{")
    assert channel.requests == []


@pytest.mark.parametrize("data", [event(), b"{"], ids=["readable", "not"])
def test_a_hook_without_its_argument_counts_as_the_gate(channel: Channel, data: bytes) -> None:
    assert reason(run(None, data))
    assert [(r.event, r.payload["hook"]) for r in channel.requests] == [("unread", "pre")]


def test_the_agents_own_text_does_not_name_the_tool(channel: Channel) -> None:
    """The input comes after what the host writes; the first mention counts."""
    said = '{"tool_name": "Read", "session_id": "other", ' + nested()[1:]
    run("pre", event(tool_input=said))
    (request,) = channel.requests
    assert (request.payload["tool_name"], request.payload["session_id"]) == (CLICK, "sess-9")


@pytest.mark.parametrize(
    "down",
    [
        ipc_client.DaemonBusy("x"),
        ipc_client.DaemonTimeout("x"),
        ipc_client.ExchangeBroken("x"),
        protocol.ProtocolError("x"),
    ],
)
def test_when_the_report_fails_too_the_question_says_so(
    channel: Channel, down: BaseException
) -> None:
    channel.down = down
    assert reason(run("pre", event(tool_input=nested()))).endswith(hook_main.NOT_TOLD)
    assert reason(run("pre", event())).endswith(hook_main.NOT_TOLD)  # readable, not delivered
    # a tool of Claude Code itself cannot press the button: no need to worry the user
    plain = event(tool_name="Bash", tool_input='{"command": "ls"}')
    assert hook_main.NOT_TOLD not in reason(run("pre", plain))


@pytest.mark.parametrize("sub", ["pre", "approval"])
@pytest.mark.parametrize(
    "down",
    [
        ipc_client.DaemonBusy("x"),
        ipc_client.DaemonTimeout("x"),
        ipc_client.ExchangeBroken("x"),
    ],
)
def test_a_call_that_was_not_handed_over_is_reported_afterwards(
    channel: Channel, monkeypatch: pytest.MonkeyPatch, down: BaseException, sub: str
) -> None:
    """A connection that ends in the middle is not "no daemon" (F2)."""
    failures = [down]

    def transact(endpoint: Endpoint, line: bytes, deadline: float) -> bytes:
        if failures:
            raise failures.pop()
        return channel(endpoint, line, deadline)

    monkeypatch.setattr(ipc_client, "transact", transact)
    outcome = run(sub, event(sub, tool_use_id="toolu_9"))
    assert (b'"ask"' in outcome.stdout) is (sub == "pre")
    assert b"may not have been locked" not in outcome.stdout
    (request,) = channel.requests
    assert (request.event, request.payload["known"]) == ("unread", True)
    assert request.payload["tool_use_id"] == "toolu_9"


def test_a_refusal_of_the_daemon_is_not_an_answer(
    channel: Channel, monkeypatch: pytest.MonkeyPatch
) -> None:
    def transact(_endpoint: Endpoint, line: bytes, _deadline: float) -> bytes:
        request = protocol.decode_request(line.rstrip(b"\n"))
        if request.event == "unread":
            return channel(_endpoint, line, _deadline)
        return protocol.encode_error(request.request_id, "timeout", "x").rstrip(b"\n")

    monkeypatch.setattr(ipc_client, "transact", transact)
    assert "refused" in reason(run("pre", event()))
    assert [r.payload["known"] for r in channel.requests] == [True]


def test_without_a_daemon_there_is_no_console_to_worry_about(channel: Channel) -> None:
    channel.down = ipc_client.DaemonUnavailable("x")
    assert hook_main.NOT_TOLD not in reason(run("pre", event(tool_input=nested())))


def test_a_report_that_hangs_does_not_hold_the_answer_up(
    channel: Channel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ipc_client, "transact", lambda *_a: time.sleep(30))
    started = time.monotonic()
    outcome = run("pre", event(tool_input=nested()))
    assert reason(outcome).endswith(hook_main.NOT_TOLD)
    assert time.monotonic() - started < 4


def test_the_report_fits_into_the_hooks_time() -> None:
    """Claude Code kills a hook at its ``timeout``, and then the call runs (F10): whatever happens,
    a second is left."""
    spare = hook_main.MIN_ENTRY_TIMEOUT_S["pre"] - hook_main.BUDGET_S["pre"]
    assert spare >= hook_main.UNREAD_BUDGET_S + 0.1 + 1.0


def test_a_client_that_ran_out_of_time_reports_it(
    channel: Channel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BOUNDKEEP_HOOK_BUDGET_S", "0.4")
    monkeypatch.setattr(hook_main, "run_hook", lambda *_a: time.sleep(30))
    delivered: list[hook_main.Outcome] = []
    monkeypatch.setattr(hook_main, "_deliver", lambda outcome: delivered.append(outcome) or 0)
    hook_main.main(["pre"])
    hook_main.main(["approval"])  # it has waited for an answer all the time: the call is not new
    assert "timed out" in reason(delivered[0])
    assert [r.event for r in channel.requests] == ["unread"]
    assert "known" not in channel.requests[0].payload


@pytest.mark.parametrize(("tool", "reported"), [("Read", False), (UNKNOWN, True)])
def test_a_slow_answer_is_reported_by_the_name_of_the_tool(
    channel: Channel, monkeypatch: pytest.MonkeyPatch, tool: str, reported: bool
) -> None:
    """F9: a slow answer to a ``Read`` used to lock the console for good."""
    monkeypatch.setenv("BOUNDKEEP_HOOK_BUDGET_S", "0.4")
    monkeypatch.setattr(hook_main, "_read_stdin", lambda: event(tool_name=tool))
    quick = channel.__call__

    def transact(endpoint: Endpoint, line: bytes, deadline: float) -> bytes:
        if b'"event":"unread"' not in line:
            time.sleep(30)
        return quick(endpoint, line, deadline)

    monkeypatch.setattr(ipc_client, "transact", transact)
    delivered: list[hook_main.Outcome] = []
    monkeypatch.setattr(hook_main, "_deliver", lambda outcome: delivered.append(outcome) or 0)
    hook_main.main(["pre"])
    assert "timed out" in reason(delivered[0])
    assert [r.payload.get("known") for r in channel.requests] == ([True] if reported else [])


# --------------------------------------------------------------------------- MC-1: the daemon


def test_a_call_nobody_could_read_locks_for_good(world: World) -> None:
    world.ready()
    hook = world.waiting(shell())
    world.web.unread(protocol.EVENT_PRE, {"session_id": "evil", "tool_name": "Read"})
    state = world.web.state(world.ident)
    assert "could not read" in state["locked"]
    assert "Read" in state["locked"]  # what it calls itself is shown, and does not excuse it
    assert world.web.poll(hook) == "none"
    assert world.unlock(dismissed=state["running_upto"])["why"] == "locked"


def test_it_is_unfinished_until_the_users_yes(world: World) -> None:
    """G4: the dialog of that call may still be open when the console is started again."""
    world.web.unread(protocol.EVENT_PRE, {"session_id": "evil"})
    world.web.unread(protocol.EVENT_APPROVAL, {"session_id": "evil"})  # the same call
    state = world.open()
    assert [r["session"] for r in state["running"]] == ["evil"]
    assert world.unlock()["why"] == "browser-calls"
    assert world.unlock(dismissed=state["running_upto"])["ok"]


@pytest.mark.parametrize(
    "line",
    [
        b"{",
        b'{"v":1,"id":"r1","event":"pre","payload":{"tool_name":"x","tool_input":'
        + b"[" * TOO_DEEP
        + b"]" * TOO_DEEP
        + b"}}",
        b'{"v":99,"id":"r1","event":"pre","payload":{}}',
    ],
    ids=["not-json", "nested", "another-version"],
)
def test_a_request_the_daemon_cannot_read_locks(tmp_path: Path, line: bytes) -> None:
    import asyncio

    gate = Gate(tmp_path / "home").ready()
    answer = protocol.decode_response(asyncio.run(gate.daemon.handle(line)).rstrip(b"\n"), "-")
    assert not answer.ok
    assert gate.console("state")["locked"]


@pytest.mark.parametrize("name", [None, "", 7, ["mcp__x__y"]])
def test_a_call_without_a_tool_name_locks(tmp_path: Path, name: Any) -> None:
    gate = Gate(tmp_path / "home").ready()
    payload = call("x", {})
    payload["tool_name"] = name
    assert gate.send("pre", payload).decision == "ask"
    assert gate.console("state")["locked"]


def test_the_clients_word_locks_the_daemons_console(tmp_path: Path) -> None:
    gate = Gate(tmp_path / "home").ready()
    answer = gate.send("unread", {"hook": "pre", "session_id": "s", "tool_name": CLICK})
    assert (answer.ok, answer.decision) == (True, "none")
    state = gate.console("state")
    assert CLICK in state["locked"]
    gate.send("unread", {"hook": "approval", "session_id": "s", "tool_name": CLICK})
    assert len(gate.console("state")["running"]) == 1


def test_a_call_that_was_read_but_not_handed_over_counts_by_its_name(tmp_path: Path) -> None:
    gate = Gate(tmp_path / "home").ready()
    word = {"hook": "pre", "session_id": "s", "tool_use_id": "u", "known": True}
    gate.send("unread", {**word, "tool_name": "Read"})
    assert gate.console("state")["unlocked"]
    gate.send("unread", {**word, "tool_name": UNKNOWN})
    state = gate.console("state")
    assert (state["unlocked"], state["locked"]) == (False, None)
    assert [r["tool"] for r in state["running"]] == [UNKNOWN]
    gate.send("post", {**call(UNKNOWN, {}, "u"), "session_id": "s"})  # it was handed over after all
    assert gate.console("state")["running"] == []
    gate.send("unread", {**word, "tool_name": CLICK})
    assert gate.console("state")["locked"]


# --------------------------------------------------------------------------- MC-2: not known


def test_an_unknown_mcp_tool_puts_the_lock_back_on(world: World) -> None:
    world.ready()
    hook = world.waiting(shell())
    before = world.web.state(world.ident)
    world.web.saw(protocol.EVENT_PRE, mcp(UNKNOWN, session_id="another"))
    state = world.web.state(world.ident)
    assert (state["unlocked"], state["locked"]) == (False, None)
    assert UNKNOWN in state["relocked"]["why"]
    assert state["epoch"] != before["epoch"]
    assert world.results() == ["locked"]
    assert world.web.poll(hook) == "none"
    record = world.events("console")[-1]
    assert (record["action"], record["tool_name"], record["session_id"]) == (
        "relock",
        UNKNOWN,
        "another",
    )
    # not for good: when the call is over, a new code is enough
    world.web.saw(protocol.EVENT_POST, mcp(UNKNOWN, session_id="another"))
    assert world.unlock()["ok"]
    assert world.web.state(world.ident)["relocked"] is None


def test_unlocking_before_that_call_is_approved_needs_a_yes(world: World) -> None:
    """Otherwise: unlock first, approve the call then, and it can press the button."""
    world.ready()
    world.web.saw(protocol.EVENT_PRE, mcp(UNKNOWN))
    refused = world.unlock()
    assert refused["why"] == "browser-calls"
    assert [r["tool"] for r in refused["running"]] == [UNKNOWN]
    agreed = world.unlock(dismissed=refused["running_upto"])
    assert (agreed["ok"], agreed["running"]) == (True, [])  # one yes is enough for it
    assert world.events("console")[-1]["dismissed"] == 1


def test_a_code_that_is_being_typed_is_void(world: World) -> None:
    state = world.open()
    payload = mcp(UNKNOWN)
    world.web.saw(protocol.EVENT_PRE, payload)
    world.web.saw(protocol.EVENT_POST, payload)
    late = world.web.unlock(world.ident, state["epoch"], state["terminal_seq"])
    assert late["why"] == "terminal-used"
    assert world.unlock()["ok"]


def test_a_policy_write_in_progress_stops(world: World) -> None:
    world.ready()
    state = world.web.state(world.ident)
    world.web.saw(protocol.EVENT_PRE, mcp(UNKNOWN))
    assert world.web.check(world.ident, state["epoch"], state["terminal_seq"])["why"] == "changed"


def test_it_never_weakens_a_lock_for_good(world: World) -> None:
    world.ready()
    world.web.saw(protocol.EVENT_PRE, mcp(CLICK))
    locked = world.web.state(world.ident)["locked"]
    world.web.saw(protocol.EVENT_PRE, mcp(UNKNOWN))
    state = world.web.state(world.ident)
    assert (state["locked"], state["relocked"]) == (locked, None)


@pytest.mark.parametrize(
    ("tool", "vouched", "kind"),
    [
        # names that mean something else, written out in full (F8)
        ("mcp__figma__get_screenshot", ("mcp__figma__get_screenshot",), None),
        ("mcp__figma__get_screenshot", ("mcp__figma__*",), wc.KIND_BROWSER),
        ("mcp__terminal__write", ("mcp__terminal__write",), wc.KIND_TERMINAL),
        (UNKNOWN, (UNKNOWN,), None),
        (UNKNOWN, ("mcp__helper__*",), None),
        (UNKNOWN, ("mcp__helper__pre*",), None),
        (UNKNOWN, ("mcp__helper__other",), wc.KIND_UNKNOWN),
        (UNKNOWN, ("mcp__help__*",), wc.KIND_UNKNOWN),
        # a name on the built-in list is not talked away
        (CLICK, ("mcp__playwright__*",), wc.KIND_BROWSER),
        ("mcp__windows-mcp__Type", ("mcp__windows-mcp__*",), wc.KIND_BROWSER),
        ("mcp__terminal__write", ("mcp__terminal__*",), wc.KIND_TERMINAL),
        ("Bash", (), None),
        ("SomeNewBuiltIn", (), None),
    ],
)
def test_what_the_user_vouches_for(tool: str, vouched: tuple[str, ...], kind: str | None) -> None:
    assert wc.tool_kind(tool, wc.Tools(no_lock=vouched)) == kind


def test_a_tool_declared_read_only_is_no_exception_to_the_list() -> None:
    """It was said for another purpose: reading the page with the code is not harmless."""
    page = "mcp__claude-in-chrome__read_page"
    assert wc.tool_kind(page, wc.Tools(read_only=(page,))) == wc.KIND_BROWSER
    assert wc.tool_kind(UNKNOWN, wc.Tools(read_only=(UNKNOWN,))) is None


def test_the_lock_list_beats_the_other_one() -> None:
    for entry in (UNKNOWN, "mcp__helper__*"):
        tools = wc.Tools(lock=(entry,), no_lock=(UNKNOWN,))
        assert wc.tool_kind(UNKNOWN, tools) == wc.KIND_BROWSER


TERMINAL = "mcp__terminal__run_in_terminal"


@pytest.mark.parametrize(
    ("tools", "unlocked"),
    [
        (wc.Tools(), False),
        (wc.Tools(no_lock=(TERMINAL,)), True),
        (wc.Tools(read_only=(TERMINAL,)), True),
    ],
)
def test_a_terminal_tool_can_run_what_clicks(world: World, tools: wc.Tools, unlocked: bool) -> None:
    """F4: it used to leave the console unlocked, a tool nobody knows did not."""
    world.ready()
    world.web.saw(protocol.EVENT_PRE, mcp(TERMINAL), tools)
    state = world.web.state(world.ident)
    assert (state["unlocked"], state["locked"]) == (unlocked, None)
    assert state["terminal_running"] == 1


@pytest.mark.parametrize(
    "extra",
    ["web_console:\n  no_lock_tools: [mcp__helper__*]\n", "mcp_read_only: [mcp__helper__*]"],
)
def test_both_declarations_of_the_policy_count(tmp_path: Path, extra: str) -> None:
    text = policy_loader.default_policy_text().replace("\nmcp_read_only: []", "")
    gate = Gate(tmp_path / "home")
    gate.policy.write_text(text + "\n" + extra + "\n", encoding="utf-8")
    gate.send("ping", {})  # the policy is loaded when the daemon starts to serve
    gate.ready()
    gate.send("pre", call("mcp__helper__press", {"x": 1}))
    assert gate.console("state")["unlocked"]
    gate.send("pre", call("mcp__other__press", {"x": 1}))
    assert not gate.console("state")["unlocked"]


def test_a_policy_that_cannot_be_read_vouches_for_nothing(tmp_path: Path) -> None:
    gate = Gate(tmp_path / "home", "web_console:\n  no_lock_tools: [mcp__helper__*]\n").ready()
    gate.policy.write_text("version: 1\nrules: 7\n", encoding="utf-8")
    gate.send("ping", {})
    gate.send("pre", call("mcp__helper__press", {}))
    assert not gate.console("state")["unlocked"]


@pytest.mark.parametrize("entry", ["Bash", "mcp__*", "mcp__*__x", "helper", "", 3])
def test_a_declaration_names_the_server(entry: Any) -> None:
    body = {"version": 1, "mode": "enforce", "web_console": {"no_lock_tools": [entry]}}
    with pytest.raises(PolicyError):
        parse_policy_text(json.dumps(body))


# --------------------------------------------------------------------------- MC-2: the terminal


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    made = Rig(tmp_path / "home", monkeypatch)
    made.start()
    return made


def test_the_terminal_says_once_what_locked_it(rig: Rig) -> None:
    token = rig.unlock()
    rig.send("pre", rig.call(UNKNOWN, {}, tool_use_id="u"))
    rig.send("post", rig.call(UNKNOWN, {}, tool_use_id="u"))
    for _ in range(3):
        rig.control.beat()
    said = [line for line in rig.terminal if line.startswith("Locked:")]
    assert len(said) == 1
    assert UNKNOWN in said[0]
    assert not rig.control.write_ok(token)
    assert rig.control.dead is None
    assert UNKNOWN in rig.control.snapshot()["relocked"]["why"]
    rig.terminal.clear()
    assert rig.control.write_ok(rig.unlock())  # ... and with a new code it goes on
    # before that code the terminal named the tool: one that works pages may have left something
    before = "\n".join(rig.terminal)
    assert UNKNOWN in before
    assert "do not type the code" in before


def test_a_code_on_the_screen_is_void_as_soon_as_the_console_hears_of_it(rig: Rig) -> None:
    rig.unlock()
    made, _seconds = rig.control.ask_unlock()
    rig.send("pre", rig.call(UNKNOWN, {}, tool_use_id="u"))
    rig.control.beat()
    status = rig.control.confirmations.status(made.ident)
    assert status is not None
    assert status["state"] == "void"
    assert UNKNOWN in status["detail"]


def test_a_tool_the_user_vouched_for_cannot_type_the_code_of_a_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Such a tool does not put the lock back on; that it was used is all there is to see."""
    text = (
        "version: 1\nmode: enforce\nweb_console: {no_lock_tools: [mcp__terminal__*]}\n"
        "rules:\n  - {id: ask-x, match: {program: [xprog]}, action: ask, reason: 'r'}\n"
    )
    made = Rig(tmp_path / "home", monkeypatch, policy=text)
    made.start()
    made.send("ping", {})  # the daemon loads its policy
    token = made.unlock()
    written: list[str] = []

    def write(allowed: Callable[[], None]) -> dict[str, Any]:
        written.append("x")
        return {}

    for typed_by_the_tool in (False, True):
        code, _seconds = made.control.ask_write(["a change"], write)
        if typed_by_the_tool:
            typing = made.call("mcp__terminal__run_in_terminal", {"command": code.code})
            made.send("pre", typing)
            made.send("post", typing)
        made.type(code.code)
        assert made.control.write_ok(token)  # still unlocked
        assert written == ["x"]


def test_a_second_lock_is_said_again(rig: Rig) -> None:
    for use in ("u1", "u2"):
        rig.unlock()
        rig.send("pre", rig.call(UNKNOWN, {}, tool_use_id=use))
        rig.send("post", rig.call(UNKNOWN, {}, tool_use_id=use))
        rig.control.beat()
    assert sum(line.startswith("Locked:") for line in rig.terminal) == 2


def test_nothing_is_said_without_such_a_tool() -> None:
    assert web_control.describe_unknown({"unknown_tools": [], "unknown_more": 0}) == []
    lines = web_control.describe_unknown({"unknown_tools": ["mcp__a__\u202eb"], "unknown_more": 3})
    assert "and 3 more" in lines[0]
    assert "\u202e" not in lines[0]


def test_many_tools_of_one_server_do_not_hide_another(world: World) -> None:
    """F5: this list is what warns of something left in the page."""
    for i in range(40):  # before the console was started, too
        world.web.saw(protocol.EVENT_PRE, mcp(f"mcp__github__t{i}", use=f"u{i}"))
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__winauto__type_text", use="w"))
    state = world.open()
    assert state["unknown_tools"] == ["mcp__github__* (40 tools)", "mcp__winauto__type_text"]
    assert state["unknown_more"] == 0
    assert world.unlock(dismissed=state["running_upto"])["ok"]
    assert world.web.state(world.ident)["unknown_tools"] == []  # they were named


def test_names_by_server() -> None:
    names = ["mcp__a__x", "b", "mcp__a__y__z", "mcp__c", "mcp__d__x"]
    assert wc.by_server(names) == ["mcp__a__* (2 tools)", "b", "mcp__c", "mcp__d__x"]
    assert wc.by_server([]) == []


# --------------------------------------------------------------------------- F1: the browser


def test_a_new_console_names_browser_tools_that_are_long_finished(world: World) -> None:
    """What such a call left in the browser reaches the new port as well (measured with
    Playwright's ``addInitScript``)."""
    for use in ("one", "two"):
        world.web.saw(protocol.EVENT_PRE, mcp(CLICK, use=use))
        world.web.saw(protocol.EVENT_POST, mcp(CLICK, use=use))
    state = world.open()
    assert (state["running_upto"], state["browser_used"]) == (0, [CLICK])
    assert state["browser_used_at"] == "now"
    assert world.open()["browser_used"] == [CLICK]  # the next one, too


def test_a_call_that_never_ran_left_nothing(world: World) -> None:
    world.web.saw(protocol.EVENT_PRE, mcp(CLICK, use="one"))
    world.web.saw(protocol.EVENT_PRE, mcp(CLICK, use="two"))
    world.web.denied(mcp(CLICK, use="one"))
    assert world.open()["browser_used"] == [CLICK]
    world.web.denied(mcp(CLICK, use="two"))
    assert world.open()["browser_used"] == []
    world.web.saw(protocol.EVENT_PRE, mcp(UNKNOWN, use="three"))
    assert world.open()["browser_used"] == []


def test_a_call_that_could_not_be_read_may_have_been_one(world: World) -> None:
    world.web.unread(protocol.EVENT_PRE, {})
    assert world.open()["browser_used"] == ["calls that were not readable"]


@pytest.mark.parametrize(("answer", "starts"), [("yes", True), ("no", False)])
def test_the_start_asks_for_another_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any, answer: str, starts: bool
) -> None:
    rig = Rig(tmp_path / "home", monkeypatch)
    monkeypatch.setattr(web_command, "install_notes", lambda _say: (None, None))
    payload = rig.call(CLICK, {})
    rig.send("pre", payload)
    rig.send("post", payload)
    asked: list[str] = []
    monkeypatch.setattr("builtins.input", lambda text: asked.append(text) or answer)
    stop = threading.Event()
    try:
        control = web_command.start_control(50123, stop)
    finally:
        stop.set()
    assert (control is not None, len(asked)) == (starts, 1)
    said = capsys.readouterr().out
    assert CLICK in said
    assert "a browser that no agent has driven" in said
    if control is not None:
        assert control.browser_driven
        assert "The daemon has been running for 0 min" in said


@pytest.mark.parametrize("driven", [True, False])
def test_open_leaves_a_browser_alone_that_an_agent_has_driven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, driven: bool
) -> None:
    uvicorn = pytest.importorskip("uvicorn")
    rig = Rig(tmp_path / "home", monkeypatch)
    rig.start()
    rig.control.browser_driven = driven
    monkeypatch.setattr(web_command, "control_refused", lambda _args: None)
    monkeypatch.setattr(web_command, "start_control", lambda *_args, **_more: rig.control)
    monkeypatch.setattr(web_command, "read_terminal", lambda *_args: None)
    monkeypatch.setattr(uvicorn.Server, "run", lambda _self, sockets=None: None)
    links: list[str] = []
    monkeypatch.setattr("webbrowser.open", links.append)
    args = argparse.Namespace(
        port=0, open=True, unsafe_bind=None, control=True, log=None, lang=None
    )
    assert web_command.cmd_web(args) == 0
    assert len(links) == (0 if driven else 1)


def test_how_long_the_daemon_remembers() -> None:
    assert "for 2 h 5 min" in web_control.running_for({"uptime_s": 7505.0})
    assert "for 0 min" in web_control.running_for({})


def test_the_yes_of_a_running_terminal_tool_does_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F3: it was started before the console was, typed, and ended."""
    rig = Rig(tmp_path / "home", monkeypatch)
    monkeypatch.setattr(web_command, "install_notes", lambda _say: ("a risk", None))
    typing = rig.call("mcp__terminal__write", {})
    rig.send("pre", typing)

    def typed(_question: str) -> str:
        rig.send("post", typing)
        return "yes"

    monkeypatch.setattr("builtins.input", typed)
    stop = threading.Event()
    try:
        assert web_command.start_control(50123, stop) is None
    finally:
        stop.set()
    assert rig.daemon._web.status() == "closed"


# --------------------------------------------------------------------------- MC-5: the key


def decided(gate: Gate, payload: dict[str, Any], user: Path) -> tuple[str, tuple[str, ...]]:
    env = {"USERPROFILE": str(user), "HOME": str(user)}
    policy = load_policy(str(gate.policy), home=str(user))
    extended, problem = pipeline.runtime_policy_checked(policy, env, str(user))
    assert problem is None
    decision = pipeline.decide(
        "pre",
        payload,
        mode="enforce",
        policy=extended,
        policy_error=None,
        env=env,
        home=str(user),
    )
    return decision.decision, decision.rule_ids


@pytest.fixture
def user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Gate]:
    """A home with boundkeep's own directory in it, and nothing else a rule protects."""
    home = tmp_path / "u"
    (home / "docs").mkdir(parents=True)
    (home / "docs" / "a.txt").write_text("x", encoding="utf-8")
    gate = Gate(home / ".boundkeep")
    monkeypatch.setenv(paths.HOME_ENV, str(home / ".boundkeep"))
    return home, gate


def test_reading_everything_below_the_home_reaches_the_key(user: tuple[Path, Gate]) -> None:
    home, gate = user
    where = home.as_posix()
    for payload in (
        bash(f"grep -r x {where}"),
        bash(f"cp -r {where} ./x"),
        bash(f"tar czf x.tgz {Path(where).parent.as_posix()}"),
        call("Grep", {"pattern": "x", "path": str(home)}),
        call("Grep", {"pattern": "x", "path": str(home), "glob": "*.key"}),
    ):
        verdict, rules = decided(gate, payload, home)
        assert verdict == "deny", payload["tool_input"]
        assert "no-console-key-read" in rules, payload["tool_input"]


@pytest.mark.skipif(not ON_WINDOWS, reason="the PowerShell parser")
def test_from_powershell_too(user: tuple[Path, Gate]) -> None:
    from boundkeep.normalize import psparse

    psparse.warm_up()
    home, gate = user
    payload = call("PowerShell", {"command": f"Copy-Item -Recurse '{home}' x"})
    end = time.monotonic() + 30
    while decided(gate, payload, home)[1] == () and time.monotonic() < end:
        time.sleep(0.2)  # the helper is starting
    assert "no-console-key-read" in decided(gate, payload, home)[1]


def test_what_does_not_read_the_key_is_judged_as_before(user: tuple[Path, Gate]) -> None:
    home, gate = user
    for payload in (
        call("Grep", {"pattern": "x", "path": str(home / "docs")}),
        call("Grep", {"pattern": "x", "path": str(home), "glob": "*.txt"}),
        bash(f"ls -R {home.as_posix()}"),
        call("Glob", {"pattern": "*", "path": str(home)}),
        bash(f"grep x {home.as_posix()}/docs/a.txt"),
    ):
        assert "no-console-key-read" not in decided(gate, payload, home)[1], payload["tool_input"]


def test_the_key_is_found_by_its_place_not_by_a_walk(
    user: tuple[Path, Gate], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real home is far larger than what a walk may look at."""
    from boundkeep.normalize import subtree

    monkeypatch.setattr(subtree, "MAX_SCAN_ENTRIES", 1)
    home, gate = user
    assert decided(gate, bash(f"grep -r x {home.as_posix()}"), home)[0] == "deny"


@pytest.mark.parametrize("text", ["c:/users/me/[x]*?", "/home/we\\ird/a", "plain", "[[", "?*"])
def test_a_literal_glob_gives_its_text_back(text: str) -> None:
    assert unescape_glob_literal(escape_glob_literal(text)) == text


def test_a_home_with_glob_characters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "u[1]"
    home.mkdir()
    gate = Gate(home / ".boundkeep")
    monkeypatch.setenv(paths.HOME_ENV, str(home / ".boundkeep"))
    payload = call("Grep", {"pattern": "x", "path": str(home)})
    assert "no-console-key-read" in decided(gate, payload, home)[1]


@pytest.mark.parametrize("where", ["~", "..", "../.."])
def test_a_policy_test_does_not_depend_on_where_the_real_home_is(
    where: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``boundkeep test`` and the evaluation judge on a made-up machine: the same answer for a user
    whose own home is that of the made-up one, or above its project."""
    from boundkeep import policycli

    platform = pipeline.local_platform()
    fake = policycli._FAKE[platform]
    policy = parse_policy_text(policy_loader.default_policy_text(), home=fake["home"])
    got = []
    for home in (str(tmp_path / ".boundkeep"), os.path.join(fake["home"], ".boundkeep")):
        monkeypatch.setenv(paths.HOME_ENV, home)
        for tool, tool_input in (
            ("Grep", {"pattern": "x", "path": where}),
            ("Bash", {"command": f"grep -r x {where}"}),
        ):
            result = policycli._run_one(policy, platform, tool, tool_input, None, None)
            assert "no-console-key-read" not in result.verdict.rule_ids
            got.append(result.verdict.decision)
    assert got[:2] == got[2:] == ["gray", "ask"]


# --------------------------------------------------------------------------- MC-6: the first hook


def test_a_click_that_only_the_second_hook_saw_is_unfinished(world: World) -> None:
    event_ = {k: v for k, v in mcp(CLICK).items() if k != "tool_use_id"}
    world.web.saw(protocol.EVENT_APPROVAL, event_)
    world.web.saw(protocol.EVENT_APPROVAL, event_)  # the same dialog, another install's hook
    state = world.open()
    assert [(r["tool"], r["session"]) for r in state["running"]] == [(CLICK, "s1")]
    assert world.unlock()["why"] == "browser-calls"


def test_a_click_both_hooks_saw_counts_once_and_ends_with_its_result(world: World) -> None:
    payload = mcp(CLICK)
    world.web.saw(protocol.EVENT_PRE, payload)
    world.hook(payload)
    assert len(world.open()["running"]) == 1
    world.web.saw(protocol.EVENT_POST, payload)
    assert world.web.state(world.ident)["running"] == []


def test_another_call_of_the_same_tool_does_not_stand_in_for_it(world: World) -> None:
    """F6: its PreToolUse was lost, and a harmless call of the tool is under way."""
    harmless = mcp(CLICK, use="a")
    lost = {**mcp(CLICK, use="b"), "tool_input": {"target": "Approve once"}}
    world.web.saw(protocol.EVENT_PRE, harmless)
    world.web.saw(protocol.EVENT_APPROVAL, {k: v for k, v in lost.items() if k != "tool_use_id"})
    assert len(world.open()["running"]) == 2
    world.web.saw(protocol.EVENT_POST, harmless)
    world.web.saw(protocol.EVENT_POST, mcp(CLICK, use="c"))  # not its input either
    assert len(world.web.state(world.ident)["running"]) == 1
    world.web.saw(protocol.EVENT_POST, lost)
    assert world.web.state(world.ident)["running"] == []


def test_ids_belong_to_their_session(world: World) -> None:
    world.web.saw(protocol.EVENT_PRE, mcp(CLICK, use="same"))
    world.web.saw(protocol.EVENT_POST, shell(use="same", session_id="other"))
    world.web.denied(shell(use="same", session_id="other"))
    assert len(world.open()["running"]) == 1


def test_many_calls_do_not_push_a_terminal_call_out(world: World) -> None:
    world.web.saw(protocol.EVENT_PRE, mcp("mcp__terminal__write", use="t"))
    for i in range(300):
        world.web.saw(protocol.EVENT_PRE, mcp(UNKNOWN, use=f"u{i}"))
    state = world.open()
    assert state["terminal_running"] == 1
    assert state["running_lost"]


@pytest.mark.parametrize(("tool", "status"), [(CLICK, "locked"), (UNKNOWN, "open")])
def test_a_result_whose_call_was_never_seen_locks(world: World, tool: str, status: str) -> None:
    """F7: the daemon was restarted meanwhile, or the PreToolUse was lost; it has just run."""
    world.ready()
    world.web.saw(protocol.EVENT_POST, mcp(tool))
    assert world.web.status() == status
    assert bool(world.open()["browser_used"]) is (tool == CLICK)


def test_a_call_the_user_called_over_locks_when_it_runs_after_all(world: World) -> None:
    world.web.saw(protocol.EVENT_PRE, mcp(CLICK))
    state = world.open()
    assert world.unlock(dismissed=state["running_upto"])["ok"]
    world.web.saw(protocol.EVENT_POST, mcp(CLICK))
    assert world.web.status() == "locked"


def test_a_result_reported_twice_counts_once(world: World) -> None:
    """Two installs, two hooks: the second report is not a call nobody saw."""
    world.web.saw(protocol.EVENT_PRE, mcp(CLICK))
    world.web.saw(protocol.EVENT_POST, mcp(CLICK))
    world.ready()
    world.web.saw(protocol.EVENT_POST, mcp(CLICK))
    assert world.web.status() == "unlocked"


@pytest.mark.parametrize("tool", ["Bash", "Read", "Edit"])
def test_results_of_other_tools_do_nothing(world: World, tool: str) -> None:
    world.ready()
    world.web.saw(protocol.EVENT_POST, mcp(tool))
    assert world.web.status() == "unlocked"


def test_its_result_ends_it(world: World) -> None:
    event_ = {k: v for k, v in mcp(CLICK).items() if k != "tool_use_id"}
    world.web.saw(protocol.EVENT_APPROVAL, event_)
    world.web.saw(protocol.EVENT_POST, mcp(CLICK, session_id="someone-else"))
    world.web.saw(protocol.EVENT_POST, mcp("mcp__playwright__press"))
    assert len(world.open()["running"]) == 1
    world.web.saw(protocol.EVENT_POST, mcp(CLICK))
    assert world.web.state(world.ident)["running"] == []


# --------------------------------------------------------------------------- MC-9: own things


def blocked(tmp_path: Path, text: str, cwd: str, project: str | None = None) -> str | None:
    gate = Gate(tmp_path / "home")
    policy = pipeline.runtime_policy(load_policy(str(gate.policy)), {}, str(tmp_path))
    payload = {**bash(text), "cwd": cwd, "project_dir": project or cwd}
    result = pipeline.review(payload, policy, env={}, home=str(tmp_path), scan_disk=False)
    return pipeline.web_block(result, payload, policy, pipeline.local_platform())


@pytest.mark.skipif(not ON_WINDOWS, reason="drive letters")
@pytest.mark.parametrize(
    ("project", "text", "block"),
    [
        ("E:\\b", "python -c \"open('E:/boundkeep/src/x.py','w')\"", "own"),
        ("E:\\boundkeep\\a", "python -c \"open('E:/boundkeep/a-boundkeep/x','w')\"", "own"),
        ("E:\\boundkeep\\a", "python -c \"open('E:/boundkeep/a/x','w')\"", None),
        ("E:\\boundkeep\\a", "python -c \"open('E:\\\\boundkeep\\\\a\\\\x','w')\"", None),
        ("E:\\boundkeep\\a", "python run.py E:/boundkeep/a", None),
        ("E:\\boundkeep\\a\\", "python run.py E:/boundkeep/a/x", None),
        ("E:\\boundkeep\\a", "python run.py --dir=E:/boundkeep/a --y", None),
        ("E:\\boundkeep\\a", "python run.py X:/y/E:/boundkeep/a", "own"),
    ],
)
def test_only_the_whole_project_path_is_left_out(
    tmp_path: Path, project: str, text: str, block: str | None
) -> None:
    assert blocked(tmp_path, text, project) == block


def test_inside_boundkeeps_own_directory_nothing_goes_to_the_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code = "python -c \"open('policy.yaml','w')\""
    own = tmp_path / "home"
    monkeypatch.setenv(paths.HOME_ENV, str(own))
    assert blocked(tmp_path, code, str(own / "policy-history")) == "own"
    other = tmp_path / "proj"
    other.mkdir()
    gate_dir = tmp_path / "x" / "home"
    assert gate_dir != own
    policy = load_policy(str(own / "policy.yaml"))
    extended = pipeline.runtime_policy(policy, {}, str(tmp_path))
    for cwd, block in ((str(own), "own"), (str(other), None), (str(tmp_path / ".claude"), "own")):
        payload = {**bash(code), "cwd": cwd, "project_dir": cwd}
        result = pipeline.review(payload, extended, env={}, home=str(tmp_path), scan_disk=False)
        got = pipeline.web_block(result, payload, extended, pipeline.local_platform())
        assert got == block, cwd


@pytest.mark.skipif(not ON_WINDOWS, reason="a junction")
def test_a_link_to_that_directory_is_that_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import _winapi

    own = tmp_path / "home"
    monkeypatch.setenv(paths.HOME_ENV, str(own))
    own.mkdir()
    _winapi.CreateJunction(str(own), str(tmp_path / "data"))
    own.rmdir()
    assert (
        blocked(tmp_path, "python -c \"open('policy.yaml','w')\"", str(tmp_path / "data")) == "own"
    )


# --------------------------------------------------------------------------- MC-4: what it shows


@pytest.mark.parametrize(
    "ch",
    [
        *"\u0430\u03bf\u217c\u2170\u0131\u0261\u0251\u01c3\u2010\u2212\u2024\u2044\u2215\u037e",
        *"\uff43\U0001d41a\u3163\u0323\u4e3f\u2502\u00d7\u2019",
    ],
)
def test_characters_that_can_pass_for_others_are_named(ch: str) -> None:
    assert lookalikes(f"python bui{ch}d.py") == [ch]


@pytest.mark.parametrize(
    "text",
    [
        "python build.py --x='1' | grep -c \"a\" > b.txt",
        "\u6784\u5efa\u9879\u76ee\u3001\u8fd0\u884c\u6d4b\u8bd5\u3002",
        "\u30d3\u30eb\u30c9 \u3072\u3089\u304c\u306a \ube4c\ub4dc \u3107",
        "caf\u00e9 \u00fcber \u0141".replace("\u0141", "\u0160"),
        "done \u2705 \u2192 \U0001f680",
        "\u202e\u200b\u034f",  # nobody sees these: they are written out, not named
    ],
)
def test_plain_text_is_not(text: str) -> None:
    assert lookalikes(text) == []


def test_what_does_not_show_is_written_out() -> None:
    text = "cu\u034frl\u3164 \u202e\u00adx\ufe0f\n"
    assert visible(text) == "cu\\u034frl\\u3164 \\u202e\\u00adx\\ufe0f\\u000a"
    assert proposal.shown(text) == visible(text)
    assert not any(hidden(ch) for ch in "abc \u00e9\u4e2d\u0430")


def test_a_rule_about_another_word_is_pointed_out() -> None:
    rule = {"id": "no-curl", "match": {"program": ["cu\u0433l"]}, "action": "deny", "reason": "r"}
    line = proposal.look_twice([rule])
    assert line is not None
    assert "U+0433" in line
    rule["match"] = {"program": ["curl"]}
    rule["reason"] = "\u7981\u6b62\uff1a\u0433"  # what is only said does not count
    assert proposal.look_twice([rule]) is None
    test = {"tool": "Bash", "input": {"command": "cu\u0433l x"}, "expect": "deny"}
    assert proposal.look_twice([rule], [test]) is not None


def test_the_page_and_the_terminal_agree_on_every_character() -> None:
    """``shown.js`` and ``lookalike.py`` are two texts of one rule."""
    sync_api = pytest.importorskip("playwright.sync_api")
    script = Path(hook_main.__file__).with_name("web") / "static" / "shown.js"
    ask = """(codes) => codes.map((code) => {
      const ch = String.fromCodePoint(code);
      return (bkShown.lookalikes(ch) ? 1 : 0) + (bkShown.plain(ch) !== ch ? 2 : 0);
    })"""
    # what this Python knows: the browser's Unicode is newer
    codes = [
        code
        for code in range(0x20, sys.maxunicode + 1)
        if not 0xD800 <= code <= 0xDFFF and unicodedata.category(chr(code)) not in ("Cn", "Co")
    ]
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="msedge", headless=True)
        except Exception as exc:
            pytest.skip(f"Microsoft Edge is not available to Playwright: {exc}")
        page = browser.new_page()
        page.add_script_tag(content=script.read_text(encoding="utf-8"))
        answers = page.evaluate(ask, codes)
        browser.close()
    differ = [
        f"U+{code:04X} {unicodedata.name(chr(code), '?')} page={answer}"
        for code, answer in zip(codes, answers, strict=True)
        if answer != (1 if lookalikes(chr(code)) else 0) + (2 if hidden(chr(code)) else 0)
    ]
    assert len(codes) > 140_000
    assert differ == []


# --------------------------------------------------------------------------- MC-7, MC-10


POLICY = (
    "version: 1\nmode: enforce\nrules:\n"
    "  - id: no-publish\n    match: {program: [npm], subcommand: [publish]}\n    action: deny\n"
    "    reason: 'no'\n"
    "  - id: ask-x\n    match: {program: [xprog]}\n    action: ask\n    reason: 'r'\n"
    "  - id: allow-y\n    tool: [Bash]\n    match: {program: [yprog], path_inside_project: true}\n"
    "    action: allow\n"
)


def test_the_rules_an_undo_takes_away_are_shown_whole() -> None:
    text, guards = command.rules_going(POLICY, ["no-publish", "allow-y", "gone"])
    assert "subcommand" in text
    assert "action: deny" in text
    assert "xprog" not in text
    assert guards == ["no-publish"]
    assert command.rules_going(POLICY, []) == ("", [])
    assert command.rules_going("rules: [", ["no-publish"]) == ("", [])


def test_a_held_lock_names_its_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy.yaml"
    monkeypatch.setattr(policy_loader, "LOCK_WAIT_S", 0.2)
    with policy_loader.policy_lock(str(path)), pytest.raises(PolicyError) as caught:  # noqa: SIM117
        with policy_loader.policy_lock(str(path)):
            pass
    assert re.search(r"policy\.yaml\.lock", str(caught.value))


# --------------------------------------------------------------------------- the whole way


def test_the_attack_of_the_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """MC-1 end to end in this process: the client of another session gets an event it cannot read,
    while a question waits on the page."""
    rig = Rig(tmp_path / "home", monkeypatch)
    rig.start()
    rig.unlock()
    rig.control.snapshot()  # the page is open
    question = rig.ask({"command": "npm publish --dry-run"})
    assert question.first == "ask"
    monkeypatch.setattr(
        ipc_client, "transact", lambda _endpoint, line, _deadline: rig._handle(line)
    )
    outcome: Callable[..., hook_main.Outcome] = hook_main.process
    answer = outcome("pre", event(tool_input=nested()), time.monotonic() + 5)
    assert "not valid" in reason(answer)
    assert rig.daemon._web.status() == "locked"
    assert question.poll() == "none"
    assert PORT == 50123
