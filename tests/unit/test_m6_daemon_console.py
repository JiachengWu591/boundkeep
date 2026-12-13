"""The daemon around the web console: the console channel and its key, the approval requests of the
hook, and what an open console changes in the decisions (spec revision 70)."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

import pytest

from boundkeep import fsperm, paths, protocol
from boundkeep.audit.auditor import Auditor
from boundkeep.daemon import pipeline
from boundkeep.daemon.server import Daemon
from boundkeep.daemon.webconsole import GRAY_WHY
from boundkeep.ipc import client as ipc_client
from boundkeep.ipc.endpoint import TRANSPORT_NAMED_PIPE, Endpoint, new_endpoint
from boundkeep.logstore import AuditLog
from boundkeep.policy import set_mode, write_default_policy

ENDPOINT = Endpoint(TRANSPORT_NAMED_PIPE, "\\\\.\\pipe\\boundkeep-unit-test")
PORT = 50123
LLM = (
    "llm_audit:\n  backend: openai_compatible\n  send_task_intent: false\n"
    "  openai_compatible:\n    base_url: http://127.0.0.1:9\n    model: x\n"
    "    api_key_env: BK_TEST_NO_SUCH_KEY\n"
)


class Gate:
    """A daemon without a transport, with the console channel open."""

    def __init__(self, home: Path, policy_extra: str = "", **kwargs: Any) -> None:
        self.home = home
        home.mkdir(parents=True)
        self.policy = Path(paths.policy_file(str(home)))
        write_default_policy(str(self.policy))
        if policy_extra:
            text = self.policy.read_text(encoding="utf-8")
            self.policy.write_text(text + "\n" + policy_extra, encoding="utf-8")
        self.messages: list[str] = []
        self.log = AuditLog(paths.audit_log_file(str(home)))
        self.daemon = Daemon(
            ENDPOINT, home=str(home), log=self.log, report=self.messages.append, **kwargs
        )
        self.daemon._open_console_channel()
        self.key = Path(paths.console_key_file(str(home))).read_text(encoding="ascii")
        self.ident = ""

    def send(self, event: str, payload: dict[str, Any]) -> protocol.Response:
        line = protocol.encode_request(event, payload, "r1").rstrip(b"\n")
        raw = asyncio.run(self.daemon.handle(line))
        return protocol.decode_response(raw.rstrip(b"\n"), "r1")

    def console(self, op: str, **more: Any) -> dict[str, Any]:
        body = {"key": self.key, "op": op, "console": self.ident, **more}
        response = self.send(protocol.EVENT_CONSOLE, body)
        assert response.ok, (response.error, response.detail)
        assert response.data is not None
        return response.data

    def open(self) -> dict[str, Any]:
        state = self.console("open", port=PORT)
        self.ident = state["console"]
        return state

    def ready(self) -> Gate:
        state = self.open()
        unlocked = self.console(
            "unlock", epoch=state["epoch"], terminal_seq=state["terminal_seq"], dismissed=0
        )
        assert unlocked["ok"]
        self.console("pending")
        return self

    def hook(self, payload: dict[str, Any], ident: str | None = None) -> tuple[str, str]:
        ident = ident or secrets.token_hex(16)
        event = {k: v for k, v in payload.items() if k != "tool_use_id"}
        event["hook_event_name"] = "PermissionRequest"
        answer = self.send("approval", {"approval_id": ident, "event": event})
        assert answer.ok
        return ident, answer.decision

    def poll(self, ident: str, **more: Any) -> str:
        return self.send("approval", {"approval_id": ident, **more}).decision

    def records(self, event: str) -> list[dict[str, Any]]:
        return [r for r in self.log.tail(1000) if r.get("event") == event]


@pytest.fixture
def gate(tmp_path: Path) -> Gate:
    return Gate(tmp_path / "home")


def call(tool: str, tool_input: dict[str, Any], use: str = "toolu_1") -> dict[str, Any]:
    cwd = "E:\\proj" if os.name == "nt" else "/proj"
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "sess-1",
        "prompt_id": "p1",
        "cwd": cwd,
        "project_dir": cwd,
        "tool_name": tool,
        "tool_use_id": use,
        "tool_input": tool_input,
    }


def bash(command: str, use: str = "toolu_1") -> dict[str, Any]:
    return call("Bash", {"command": command}, use)


# --------------------------------------------------------------------------- end to end


def test_an_ask_is_answered_on_the_page(gate: Gate) -> None:
    gate.ready()
    asked = gate.send("pre", bash("npm test"))
    assert asked.decision == "ask"
    ident, answer = gate.hook(bash("npm test"))
    assert (answer, gate.poll(ident)) == ("ask", "ask")
    (entry,) = gate.console("pending")["items"]
    item = gate.console("item", ref=entry["ref"])["item"]
    assert item["input"] == {"command": "npm test"}
    assert (item["author"], item["why"]) == ("boundkeep", GRAY_WHY)
    time.sleep(1.05)
    epoch = gate.console("state")["epoch"]
    assert gate.console("decide", epoch=epoch, ref=entry["ref"], answer="allow") == {"ok": True}
    assert (gate.poll(ident), gate.poll(ident)) == ("allow", "none")
    assert [r["result"] for r in gate.records("approval")] == ["allow", "allow"]
    assert gate.records("approval")[0]["tool_use_id"] == "toolu_1"
    # the polls themselves are not in the log
    assert len(gate.log.tail(1000)) == 1 + 2 + 2  # pre; open, unlock; decide, result


def test_a_denied_call_never_reaches_the_page(gate: Gate) -> None:
    gate.ready()
    assert gate.send("pre", bash("rm -rf /")).decision == "deny"
    assert gate.hook(bash("rm -rf /"))[1] == "none"


def test_without_a_console_the_hook_exits_at_once(gate: Gate) -> None:
    assert gate.send("pre", bash("npm test")).decision == "ask"
    assert gate.hook(bash("npm test"))[1] == "none"
    assert gate.records("approval") == gate.records("console") == []


def test_audit_only_asks_nobody(gate: Gate) -> None:
    set_mode(str(gate.policy), "audit-only")
    gate.ready()
    assert gate.send("pre", bash("npm test")).decision == "none"
    assert gate.hook(bash("npm test"))[1] == "none"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"approval_id": 5},
        {"approval_id": "0" * 32, "event": "x"},
        {"approval_id": "0" * 32, "event": {}},
        {"approval_id": "0" * 32, "event": {"tool_name": ["x"], "session_id": {}}},
        {"approval_id": "0" * 32, "done": {}},
    ],
)
def test_a_malformed_approval_request_says_nothing(gate: Gate, payload: dict[str, Any]) -> None:
    gate.ready()
    response = gate.send("approval", payload)
    assert (response.ok, response.decision) == (True, "none")


@pytest.mark.parametrize("command", ["boundkeep mode", "cat ~/.boundkeep/endpoint.json"])
def test_boundkeeps_own_things_are_asked_in_claude_code(tmp_path: Path, command: str) -> None:
    """G18: with a policy that has none of the rules for them."""
    gate = Gate(tmp_path / "home")
    gate.policy.write_text("version: 1\nmode: enforce\nrules: []\n", encoding="utf-8")
    gate.ready()
    assert gate.send("pre", bash(command)).decision == "ask"
    assert gate.hook(bash(command))[1] == "none"
    assert "boundkeep" in gate.console("pending")["terminal_only"][0]["why"]


@pytest.mark.parametrize(
    ("tool_input", "tool", "block"),
    [
        ({"command": "npm test"}, "Bash", None),
        ({"command": "python -m boundkeep.cli mode"}, "Bash", "own"),
        ({"command": "start boundkeep mode audit-only"}, "Bash", "own"),
        ({"command": "echo boundkeep-hook.exe | sh"}, "Bash", "own"),
        ({"command": "cd ../boundkeep/src && npm test"}, "Bash", "own"),
        # named inside code, another shell's string, an MCP argument: no action shows these
        ({"command": 'python -c "import boundkeep.cli as c; c.main([])"'}, "Bash", "own"),
        ({"command": "python -c \"open('.claude/settings.json','w')\""}, "Bash", "own"),
        ({"command": "cmd /c 'C:\\venv\\Scripts\\boundkeep.exe mode'"}, "Bash", "own"),
        ({"path": "C:\\x\\.claude\\settings.json"}, "mcp__fs__write", "own"),
        ({"args": ["BoundKeep", "mode"]}, "mcp__shell__run", "own"),
        ({"args": ["npm", "test"]}, "mcp__shell__run", None),
        ({"file_path": "~/.boundkeep/policy.yaml"}, "Read", "own"),
        ({"file_path": ".claude/settings.local.json"}, "Read", "own"),
        ({"file_path": ".claude/commands/x.md"}, "Read", None),
        ({"command": "cat ~/.claude/settings.json"}, "Bash", "own"),
        ({"command": "{ " * 40 + "npm test" + "; }" * 40}, "Bash", "unanalysed"),
    ],
)
def test_which_calls_are_boundkeeps_own(
    tool_input: dict[str, Any], tool: str, block: str | None, tmp_path: Path
) -> None:
    from boundkeep.policy import parse_policy_text

    policy = parse_policy_text("version: 1\nmode: enforce\nrules: []\n", home=str(tmp_path))
    runtime, _ = pipeline.runtime_policy_checked(policy, {}, str(tmp_path))
    payload = call(tool, tool_input)
    result = pipeline.review(payload, runtime, env={}, home=str(tmp_path), scan_disk=False)
    platform = pipeline.local_platform()
    assert pipeline.web_block(result, payload, runtime, platform) == block


def test_what_the_text_does_not_name_is_found_by_program_and_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A short name that the disk expands, and a home directory that is called something else."""
    from dataclasses import replace

    from boundkeep.policy import parse_policy_text

    moved = tmp_path / "elsewhere"
    monkeypatch.setenv(paths.HOME_ENV, str(moved))
    policy = parse_policy_text("version: 1\nmode: enforce\nrules: []\n", home=str(tmp_path))
    runtime, _ = pipeline.runtime_policy_checked(policy, {}, str(tmp_path))
    platform = pipeline.local_platform()

    def block(payload: dict[str, Any], **change: Any) -> str | None:
        seen = pipeline.review(payload, runtime, env={}, home=str(tmp_path), scan_disk=False)
        if change:
            seen = replace(seen, actions=(seen.actions[0].model_copy(update=change),))
        return pipeline.web_block(seen, payload, runtime, platform)

    assert block(bash("./BOUND~1.EXE mode")) is None
    assert block(bash("./BOUND~1.EXE mode"), program="boundkeep") == "own"
    assert block(call("Read", {"file_path": str(moved / "policy.yaml")})) == "own"
    assert block(call("Read", {"file_path": str(tmp_path / "other" / "policy.yaml")})) is None


def test_a_project_called_boundkeep_is_not_in_the_way(tmp_path: Path) -> None:
    from boundkeep.policy import parse_policy_text

    policy = parse_policy_text("version: 1\nmode: enforce\nrules: []\n", home=str(tmp_path))
    cwd = "E:\\boundkeep\\demo" if os.name == "nt" else "/boundkeep/demo"
    inside = cwd.replace("\\", "/") + "/x.py"
    payload = {**bash(f"npm test {inside}"), "cwd": cwd, "project_dir": cwd}
    result = pipeline.review(payload, policy, env={}, home=str(tmp_path), scan_disk=False)
    platform = pipeline.local_platform()
    assert pipeline.web_block(result, payload, policy, platform) is None
    payload["tool_input"] = {"command": "npm test boundkeep.yaml"}
    assert pipeline.web_block(result, payload, policy, platform) == "own"


# --------------------------------------------------------------------------- the lock, for real


def test_a_browser_call_locks_before_it_is_answered(gate: Gate) -> None:
    gate.ready()
    asked = gate.send("pre", call("mcp__claude-in-chrome__computer", {"action": "left_click"}))
    assert asked.decision == "ask"
    state = gate.console("state")
    assert "claude-in-chrome" in state["locked"]
    assert len(state["running"]) == 1
    assert gate.records("console")[-1]["action"] == "lock"


def test_a_browser_call_locks_even_when_the_daemon_is_busy(gate: Gate) -> None:
    gate.ready()
    gate.daemon._pool._stuck = 99
    assert gate.send("pre", call("mcp__playwright__click", {})).decision == "ask"
    assert gate.console("state")["locked"]


def test_a_browser_call_that_only_reaches_the_second_hook_locks_too(gate: Gate) -> None:
    """The PreToolUse hook could not reach the daemon and asked by itself."""
    gate.ready()
    assert gate.hook(call("mcp__playwright__click", {}))[1] == "none"
    assert gate.console("state")["locked"]


def test_a_denied_browser_call_locks_but_is_not_unfinished(tmp_path: Path) -> None:
    gate = Gate(tmp_path / "home")
    gate.policy.write_text(
        "version: 1\nmode: enforce\nrules:\n  - id: no-clicks\n    tool: [mcp__playwright__*]\n"
        "    match: {}\n    action: deny\n    reason: 'no'\n",
        encoding="utf-8",
    )
    gate.ready()
    assert gate.send("pre", call("mcp__playwright__click", {})).decision == "deny"
    state = gate.console("state")
    assert state["locked"]
    assert state["running"] == []


def test_the_policys_own_list_locks(tmp_path: Path) -> None:
    gate = Gate(tmp_path / "home", "web_console:\n  lock_tools: [mcp__helper__*]\n").ready()
    gate.send("pre", call("mcp__other__x", {}))
    assert gate.console("state")["locked"] is None
    gate.send("pre", call("mcp__helper__press", {}))
    assert gate.console("state")["locked"]


def test_a_tool_added_to_the_list_locks_with_its_first_call(gate: Gate) -> None:
    gate.ready()
    gate.send("pre", call("mcp__helper__press", {}))
    assert gate.console("state")["locked"] is None
    text = gate.policy.read_text(encoding="utf-8")
    gate.policy.write_text(
        text + "\nweb_console:\n  lock_tools: [mcp__helper__press]\n", encoding="utf-8"
    )
    gate.send("pre", call("mcp__helper__press", {}))
    assert gate.console("state")["locked"]


# --------------------------------------------------------------------------- the port


@pytest.mark.parametrize(
    ("payload", "decision"),
    [
        (bash(f"curl http://127.0.0.1:{PORT}/"), "deny"),
        (bash(f"curl -s localhost:{PORT}/control"), "deny"),
        (bash(f"python poke.py {PORT}"), "deny"),
        (bash(f"curl http://127.0.0.1:0{PORT}/"), "deny"),  # curl reads this port too
        (bash(f"curl http://127.0.0.1:1{PORT}/"), "ask"),
        (bash(f"curl http://127.0.0.1:{PORT}9/"), "ask"),
        (bash("curl http://127.0.0.1:50124/"), "ask"),
        (call("WebFetch", {"url": f"http://127.0.0.1:{PORT}/", "prompt": "x"}), "deny"),
        (call("mcp__fetch__get", {"port": PORT}), "deny"),
        (call("Read", {"file_path": f"src/{PORT}.txt"}), "none"),
        (bash(f"ls issue-{PORT}"), "none"),
    ],
)
def test_the_consoles_port_is_not_for_tool_calls(
    gate: Gate, payload: dict[str, Any], decision: str
) -> None:
    gate.open()  # it need not be unlocked
    answer = gate.send("pre", payload)
    assert answer.decision == decision
    record = gate.records("pre")[-1]
    assert ("no-console-port" in record.get("rules", [])) is (decision == "deny")


def test_the_port_means_nothing_without_a_console(gate: Gate) -> None:
    assert gate.send("pre", bash(f"curl http://127.0.0.1:{PORT}/")).decision == "ask"


# --------------------------------------------------------------------------- the LLM


class _Model:
    """An auditor that allows everything; ``during`` runs while it is asked."""

    def __init__(self, llm: Any) -> None:
        self.calls = 0
        self.budget_s = 1.0
        self.wants_intents = 0
        self.backend = None
        self.during: Any = None

    def review(self, actions: Any, **_: Any) -> Any:
        from boundkeep.audit.auditor import AuditOutcome

        self.calls += 1
        if self.during is not None:
            self.during()
        return AuditOutcome("allow", "llm:allow", "fine", {"outcome": "ok", "final": "allow"})

    cached = review

    def close(self) -> None: ...


@pytest.fixture
def modelled(tmp_path: Path) -> tuple[Gate, _Model]:
    made: list[_Model] = []

    def factory(llm: Any) -> Auditor | None:
        if llm.backend == "none":
            return None
        made.append(_Model(llm))
        return made[-1]  # type: ignore[return-value]

    home = tmp_path / "home"
    gate = Gate(home, auditor_factory=factory)
    text = gate.policy.read_text(encoding="utf-8")
    start = text.index("llm_audit:")
    end = text.index("\n\n", start)
    gate.policy.write_text(text[:start] + LLM + text[end:], encoding="utf-8")
    gate.send("ping", {})
    assert made, gate.messages
    return gate, made[-1]


def test_nothing_gray_is_sent_to_the_model_while_the_console_is_open(
    modelled: tuple[Gate, _Model],
) -> None:
    gate, model = modelled
    assert gate.send("pre", bash("npm test")).decision == "none"
    assert model.calls == 1
    state = gate.open()
    # before the unlock as well: these read and type in the terminal with the link and the code
    for command in ("npm test", "tmux capture-pane -p -t 1", "tmux send-keys -t 1 1234 Enter"):
        assert (gate.send("pre", bash(command)).decision, model.calls) == ("ask", 1), command
    assert gate.console("unlock", epoch=state["epoch"], terminal_seq=0, dismissed=0)["ok"]
    for command in ("npm test", "split --filter=./x.sh notes.txt", "man -P ./x.sh ls"):
        answer = gate.send("pre", bash(command))  # the last two carry no ``exec`` tag
        assert (answer.decision, model.calls) == ("ask", 1), command
    record = gate.records("pre")[-1]
    assert record["decided_by"] == "gray-console-open"
    assert record["llm"]["outcome"] == "not-sent"


def test_a_console_opened_while_the_model_is_asked_turns_its_allow_into_an_ask(
    modelled: tuple[Gate, _Model],
) -> None:
    gate, model = modelled
    model.during = lambda: gate.daemon._web.open(PORT)
    assert gate.send("pre", bash("npm test")).decision == "ask"
    assert gate.records("pre")[-1]["decided_by"] == "gray-console-open"


def test_a_question_reviewed_before_the_console_was_open_stays_in_claude_code(
    modelled: tuple[Gate, _Model],
) -> None:
    """Nobody has looked whether the page may show it: here it runs boundkeep."""
    gate, model = modelled
    command = bash("frobnicate boundkeep")

    def open_and_unlock() -> None:
        web = gate.daemon._web
        state = web.open(PORT)
        gate.ident = state["console"]
        assert web.unlock(gate.ident, state["epoch"], 0)["ok"]
        web.pending(gate.ident)

    model.during = open_and_unlock
    assert gate.send("pre", command).decision == "ask"
    assert gate.hook(command)[1] == "none"


def test_an_allowed_call_ends_the_question_about_the_same_call(
    modelled: tuple[Gate, _Model],
) -> None:
    gate, _model = modelled
    gate.ready()
    assert gate.send("pre", bash("npm test", use="t1")).decision == "ask"
    text = gate.policy.read_text(encoding="utf-8")
    rule = "  - id: yes-npm\n    match: {program: [npm]}\n    action: allow\n"
    gate.policy.write_text(text.replace("\nrules:\n", "\nrules:\n" + rule, 1), encoding="utf-8")
    assert gate.send("pre", bash("npm test", use="t2")).decision == "none"
    assert gate.hook(bash("npm test"))[1] == "none"


# --------------------------------------------------------------------------- the channel


def test_the_console_key_is_needed_for_everything(gate: Gate) -> None:
    gate.ready()
    for key in ("", "x", gate.key[:-1], gate.key + "0", None, 5):
        body = {"key": key, "op": "state", "console": gate.ident}
        response = gate.send(protocol.EVENT_CONSOLE, body)
        assert (response.ok, response.error) == (False, protocol.ERR_REFUSED)
        assert response.data is None
    refused = gate.records("console")[-1]
    assert (refused["action"], refused["reason"]) == ("refused", "wrong console key")


@pytest.mark.parametrize("port", [0, -1, 65536, "50123", True, None, 1.5])
def test_a_console_names_a_real_port(gate: Gate, port: Any) -> None:
    assert gate.console("open", port=port) == {"error": "port"}
    assert gate.daemon._web.view() is None


def test_an_unknown_operation_does_nothing(gate: Gate) -> None:
    assert gate.console("approve-all") == {"error": "op"}


def test_the_key_file_is_private_new_every_time_and_goes_away(gate: Gate) -> None:
    path = Path(paths.console_key_file(str(gate.home)))
    assert len(gate.key) == 64
    assert not [p for p in fsperm.check_private(str(path)) if p.severity == "error"]
    assert not list(gate.home.glob("console.key.tmp*"))
    gate.daemon._open_console_channel()
    assert path.read_text(encoding="ascii") != gate.key
    gate.daemon._close_console_channel()
    assert not path.exists()
    body = {"key": gate.key, "op": "open", "port": PORT}
    assert gate.send(protocol.EVENT_CONSOLE, body).error == protocol.ERR_REFUSED


def test_a_key_that_cannot_be_written_refuses_the_console_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = Gate(tmp_path / "home")

    def broken(path: str) -> None:
        raise OSError("no")

    monkeypatch.setattr(fsperm, "ensure_private_file", broken)
    gate.daemon._close_console_channel()
    gate.daemon._open_console_channel()
    assert not Path(paths.console_key_file(str(gate.home))).exists()
    assert any("key file could not be written" in m for m in gate.messages)
    response = gate.send(protocol.EVENT_CONSOLE, {"key": gate.key, "op": "open", "port": PORT})
    assert response.error == protocol.ERR_REFUSED
    assert gate.send("pre", bash("npm test")).decision == "ask"


def test_ping_says_how_the_console_is(gate: Gate) -> None:
    assert "web_console=closed" in gate.send("ping", {}).reason
    gate.ready()
    assert "web_console=unlocked" in gate.send("ping", {}).reason


def test_the_longest_question_fits_one_answer(tmp_path: Path) -> None:
    gate = Gate(tmp_path / "home", "web_console:\n  no_lock_tools: [mcp__notes__*]\n")
    gate.send("ping", {})  # the policy is loaded when the daemon starts to serve
    gate.ready()
    text = "中" * 7900  # six bytes each in the ASCII form
    payload = call("mcp__notes__add", {"text": text})
    assert gate.send("pre", payload).decision == "ask"
    assert gate.hook(payload)[1] == "ask"
    (entry,) = gate.console("pending")["items"]
    assert gate.console("item", ref=entry["ref"])["item"]["input"] == {"text": text}


# --------------------------------------------------------------------------- the real transport


def test_the_key_is_written_by_the_daemon_that_owns_the_pipe(tmp_path: Path) -> None:
    """Over the real pipe or socket, with upkeep: start, use, stop."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)  # on POSIX the daemon refuses a directory others can read
    write_default_policy(paths.policy_file(str(home)))
    endpoint = new_endpoint(str(home))
    key_path = Path(paths.console_key_file(str(home)))

    async def run() -> dict[str, Any]:
        daemon = Daemon(endpoint, home=str(home), report=lambda _m: None)
        stop = asyncio.Event()
        task = asyncio.create_task(daemon.serve(stop))
        try:
            for _ in range(200):
                if key_path.exists():
                    break
                await asyncio.sleep(0.05)
            key = key_path.read_text(encoding="ascii")
            second = Daemon(endpoint, home=str(home), report=lambda _m: None)
            with pytest.raises(Exception, match="already"):
                await second.serve(asyncio.Event())
            assert key_path.read_text(encoding="ascii") == key
            line = protocol.encode_request(
                protocol.EVENT_CONSOLE, {"key": key, "op": "open", "port": PORT}, "r9"
            )
            raw = await asyncio.to_thread(ipc_client.call, endpoint, line, timeout_s=10.0)
            response = protocol.decode_response(raw, "r9")
            assert response.data is not None
            return response.data
        finally:
            stop.set()
            await asyncio.wait_for(task, 30)

    state = asyncio.run(run())
    assert state["unlocked"] is False
    assert not key_path.exists()


# --------------------------------------------------------------------------- the protocol


def test_response_data_round_trips_and_is_bounded() -> None:
    line = protocol.encode_response("r1", data={"a": ["é", 1]})
    assert line.isascii()
    assert protocol.decode_response(line.rstrip(b"\n"), "r1").data == {"a": ["é", 1]}
    assert protocol.decode_response(protocol.encode_response("r1").rstrip(b"\n"), "r1").data is None
    with pytest.raises(protocol.ProtocolError):
        protocol.encode_response("r1", data={"a": "x" * protocol.MAX_RESPONSE_BYTES})
    bad = json.dumps({"v": 1, "id": "r1", "ok": True, "decision": "none", "data": [1]})
    with pytest.raises(protocol.ProtocolError):
        protocol.decode_response(bad.encode(), "r1")


@pytest.mark.parametrize("entry", ["", "a b", "*", "mcp__*__x", 5])
def test_lock_tools_are_names_or_prefixes(entry: Any) -> None:
    from boundkeep.policy import PolicyError, parse_policy_text

    with pytest.raises(PolicyError):
        parse_policy_text(
            f"version: 1\nweb_console:\n  lock_tools: [{json.dumps(entry)}]\n", home=None
        )
