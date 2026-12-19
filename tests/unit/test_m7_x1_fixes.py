"""The X1 review of M7 (docs/reviews/M7-review.md, spec revision 76): calls the daemon did not see
(MH-3), icons that look the same (MH-4), ``python -Im boundkeep`` and the commands that change the
gate (MH-5), the interpreter's own files (MH-6), the terminal (MH-10). What the home page says is
in ``test_m7_home.py`` and ``test_m7_page.py``."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import sysconfig
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from boundkeep import cli, hook_main, missed, paths, protocol, shortcut, trust
from boundkeep.apptext import Say
from boundkeep.daemon import pipeline, server
from boundkeep.ipc.base import ServerStartError
from boundkeep.normalize import subtree
from boundkeep.normalize.event import normalize_event
from boundkeep.policy import Policy, default_policy_text, load_policy, parse_policy_text
from boundkeep.policy.glob import compile_glob
from boundkeep.session.store import SessionStore, open_store
from tests.helpers.console import Rig

STRICT = Path(__file__).resolve().parents[2] / "policies" / "strict.yaml"


# --------------------------------------------------------------------------- MH-3: the hook client


def _event(tool: str = "WebFetch", **more: Any) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "cwd": "E:\\proj",
        "tool_name": tool,
        "tool_use_id": "toolu_1",
        "tool_input": {"url": "https://example.com/secret-path", "prompt": "CANARY"},
        **more,
    }


def _hook(event: dict[str, Any], sub: str = "pre") -> hook_main.Outcome:
    data = json.dumps(event).encode("utf-8")
    return hook_main.process(sub, data, time.monotonic() + 2.0)


def _left(home: Path) -> list[dict[str, Any]]:
    folder = Path(paths.missed_dir(str(home)))
    if not folder.exists():
        return []
    return [json.loads(path.read_text(encoding="ascii")) for path in sorted(folder.iterdir())]


@pytest.fixture
def home(boundkeep_home: Path) -> Path:
    """boundkeep is set up, and no daemon answers."""
    from boundkeep.ipc.endpoint import new_endpoint, write_endpoint

    boundkeep_home.mkdir()
    write_endpoint(paths.endpoint_file(str(boundkeep_home)), new_endpoint(str(boundkeep_home)))
    return boundkeep_home


def test_a_call_without_a_daemon_is_written_down(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", "E:\\proj")
    assert b'"ask"' in _hook(_event()).stdout
    assert _left(home) == [
        {"cwd": "E:\\proj", "project_dir": "E:\\proj", "session_id": "s1", "tool_name": "WebFetch"}
    ]
    _hook(_event(tool_use_id="toolu_2"))  # the same again: nothing new to know
    assert len(_left(home)) == 1


def test_what_was_asked_for_is_not_in_the_file(home: Path) -> None:
    _hook(_event())
    _hook(_event("Bash", tool_input={"command": "curl -H 'Authorization: CANARY' https://x"}))
    _hook(_event("Write", tool_input={"file_path": "E:\\proj\\a.py", "content": "CANARY"}))
    _hook(_event("mcp__x__y", tool_input={"text": "CANARY", "file_path": "E:\\proj\\b"}))
    left = _left(home)
    assert len(left) == 4
    text = json.dumps(left)
    for word in ("CANARY", "example.com", "curl", "Authorization"):
        assert word not in text
    assert [c["tool_input"] for c in left if c["tool_name"] == "Write"] == [
        {"file_path": "E:\\proj\\a.py"}
    ]


def test_only_a_tool_call_is_written_down(home: Path) -> None:
    for name, sub in (("PostToolUse", "post"), ("UserPromptSubmit", "prompt"),
                      ("SessionStart", "session"), ("ConfigChange", "config")):  # fmt: skip
        _hook(_event(hook_event_name=name), sub)
    assert _left(home) == []


def test_an_event_nobody_can_read_still_names_its_session(home: Path) -> None:
    data = b'{"session_id": "s9", "tool_name": "WebFetch", "tool_input": ' + b"[" * 5
    assert b'"ask"' in hook_main.process("pre", data, time.monotonic() + 2.0).stdout
    assert _left(home) == [{"session_id": "s9", "tool_name": "WebFetch"}]


def test_a_daemon_that_is_busy_counts_as_one_that_did_not_see_it(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def busy(*_args: Any) -> bytes:
        raise hook_main.ipc_client.DaemonBusy("busy")

    monkeypatch.setattr(hook_main.ipc_client, "transact", busy)
    _hook(_event())
    assert len(_left(home)) == 1


def test_an_answer_leaves_nothing(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(_endpoint: Any, line: bytes, _deadline: float) -> bytes:
        request = protocol.decode_request(line.rstrip(b"\n"))
        return protocol.encode_response(request.request_id)

    monkeypatch.setattr(hook_main.ipc_client, "transact", answer)
    assert _hook(_event()).stdout == b""
    assert _left(home) == []


def test_without_a_home_nothing_is_made(boundkeep_home: Path) -> None:
    assert b'"ask"' in _hook(_event()).stdout
    assert not boundkeep_home.exists()


def test_a_disk_that_hangs_does_not_hold_the_answer(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = threading.Event()
    monkeypatch.setattr(missed, "note", lambda _event: gate.wait(20))
    began = time.monotonic()
    assert b'"ask"' in _hook(_event()).stdout
    assert time.monotonic() - began < 5
    gate.set()


def test_past_the_limit_one_file_stands_for_all(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(missed, "MAX_FILES", 3)
    for n in range(6):
        assert missed.note(_event(session_id=f"s{n}"))
    names = missed.waiting(str(home))
    assert len(names) == 4
    assert missed.OVERFLOW in names


def test_a_file_that_cannot_be_written_is_no_error(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    Path(paths.missed_dir(str(home))).write_text("in the way", encoding="utf-8")
    assert missed.note(_event()) is False
    assert b'"ask"' in _hook(_event()).stdout


# --------------------------------------------------------------------------- MH-3: the daemon


class Machine:
    """A daemon object with the shipped policy, a trusted project on the disk and a real store."""

    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.project = root / "proj"
        self.project.mkdir()
        (self.project / "test_x.py").write_text("", encoding="utf-8")
        trusted = json.dumps(str(self.project))
        text = default_policy_text() + f"\ntrusted_projects: [{trusted}]\n"
        self.rig = Rig(root / "home", monkeypatch, policy=text)
        self.daemon = self.rig.daemon

    def call(self, tool: str, given: dict[str, Any], session: str = "s1") -> dict[str, Any]:
        where = str(self.project)
        return self.rig.call(tool, given, session_id=session, cwd=where, project_dir=where)

    def ask(self, command: str, session: str = "s1") -> str:
        return self.rig.send("pre", self.call("Bash", {"command": command}, session)).decision

    def start(self, session: str = "s1") -> None:
        body = {"hook_event_name": "SessionStart", "session_id": session, "source": "startup"}
        self.rig.send("session", body)

    def miss(self, tool: str, given: dict[str, Any], session: str = "s1") -> None:
        assert missed.note(self.call(tool, given, session), str(self.rig.home))

    def left(self) -> list[str]:
        return missed.waiting(str(self.rig.home))


@pytest.fixture
def machine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Machine]:
    made = Machine(tmp_path, monkeypatch)
    made.start()
    yield made
    made.daemon._session.close()


def test_a_page_read_while_it_was_stopped_counts(machine: Machine) -> None:
    """The review's table: after the restart the same session ran pytest unasked."""
    assert machine.ask("pytest -q") == "none"
    machine.miss("WebFetch", {"url": "https://example.com/"})
    machine.daemon.take_missed()
    assert machine.ask("pytest -q") == "ask"
    assert machine.left() == []
    (record,) = [r for r in machine.rig.records("daemon") if r.get("action") == "missed-calls"]
    assert (record["count"], record["every_session"]) == (1, False)


@pytest.mark.parametrize(
    ("tool", "given"),
    [
        ("Bash", {"command": "curl https://example.com"}),  # nobody looked what it was
        ("PowerShell", {"command": "git status"}),
        ("mcp__x__y", {}),
        ("WebSearch", {"query": "x"}),
    ],
)
def test_what_may_have_read_something_counts(
    machine: Machine, tool: str, given: dict[str, Any]
) -> None:
    machine.miss(tool, given)
    machine.daemon.take_missed()
    assert machine.ask("pytest -q") == "ask"


def test_a_call_that_reads_nothing_from_outside_changes_nothing(machine: Machine) -> None:
    machine.miss("Read", {"file_path": str(machine.project / "test_x.py")})
    machine.miss("Write", {"file_path": str(machine.project / "test_x.py")})
    machine.daemon.take_missed()
    assert machine.ask("pytest -q") == "none"
    assert machine.daemon._session.marks() == []
    assert machine.left() == []


def test_other_sessions_are_left_alone(machine: Machine) -> None:
    machine.start("s2")
    machine.miss("WebFetch", {}, "s1")
    machine.daemon.take_missed()
    assert machine.ask("pytest -q", "s2") == "none"


@pytest.mark.parametrize("order", [0, 1])
def test_what_it_wrote_meanwhile_marks_the_project_for_every_session(
    machine: Machine, order: int
) -> None:
    calls = [("WebFetch", {}), ("Write", {"file_path": str(machine.project / "test_x.py")})]
    for tool, its_input in calls if order else reversed(calls):
        machine.miss(tool, its_input)
    machine.daemon.take_missed()
    marks = machine.daemon._session.marks()
    assert marks is not None
    assert len(marks) >= 1
    machine.start("s2")
    assert machine.ask("pytest -q", "s2") == "ask"


def test_a_command_of_a_session_that_had_read_something_marks_it_too(machine: Machine) -> None:
    machine.rig.send("pre", machine.call("WebFetch", {"url": "https://example.com/"}))
    assert machine.daemon._session.marks() == []
    machine.miss("Bash", {"command": "python gen.py"})
    machine.daemon.take_missed()
    machine.start("s2")
    assert machine.ask("pytest -q", "s2") == "ask"


@pytest.mark.parametrize(
    "content",
    ["", "{", "[]", '{"tool_name": "WebFetch"}', "x" * 70_000],
    ids=["empty", "cut", "list", "no-session", "long"],
)
def test_a_file_nobody_can_read_concerns_every_session(machine: Machine, content: str) -> None:
    machine.start("s2")
    machine.miss("Read", {})
    (name,) = machine.left()
    Path(paths.missed_dir(str(machine.rig.home)), name).write_text(content, encoding="utf-8")
    machine.daemon.take_missed()
    assert machine.left() == []
    for session in ("s1", "s2"):
        assert machine.ask("pytest -q", session) == "ask"


def test_more_calls_than_were_written_down_concern_every_session(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(missed, "MAX_FILES", 1)
    for session in ("s7", "s8"):
        machine.miss("Read", {}, session)
    machine.daemon.take_missed()
    assert machine.ask("pytest -q") == "ask"


def test_a_draft_is_left_to_its_hook_until_it_is_old(machine: Machine) -> None:
    folder = Path(paths.missed_dir(str(machine.rig.home)))
    folder.mkdir()
    draft = folder / "1-abc.json.tmp"
    draft.write_text("{", encoding="utf-8")
    machine.daemon.take_missed()
    assert machine.left() == [draft.name]
    assert machine.ask("pytest -q") == "none"
    old = time.time() - server.MISSED_DRAFT_S - 5
    os.utime(draft, (old, old))
    machine.daemon.take_missed()
    assert machine.left() == []
    assert machine.ask("pytest -q") == "ask"


def test_what_cannot_be_noted_is_kept(machine: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    machine.miss("WebFetch", {})
    with monkeypatch.context() as patch:
        patch.setattr(machine.daemon._session, "source_seen", lambda *_args: False)
        machine.daemon.take_missed()
    assert len(machine.left()) == 1
    machine.daemon.take_missed()  # not at once again: it would be tried twice a second
    assert len(machine.left()) == 1
    machine.daemon._missed_retry_at = float("-inf")
    machine.daemon.take_missed()
    assert machine.left() == []
    assert machine.ask("pytest -q") == "ask"


def test_a_crash_over_them_marks_every_session(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fails(*_args: Any, **_kw: Any) -> bool:
        raise RuntimeError("of all things")

    machine.miss("Read", {})
    monkeypatch.setattr(pipeline, "take_missed", fails)
    machine.daemon.take_missed()
    assert machine.left() == []
    assert machine.ask("pytest -q") == "ask"


def test_they_are_taken_in_before_the_first_answer(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A moment later would do for most calls, but not for the one that comes first."""
    seen: list[list[str]] = []

    class Transport:
        address = "none"

        async def start(self) -> None:
            seen.append(machine.left())
            raise ServerStartError("enough seen")

    machine.miss("WebFetch", {})
    monkeypatch.setattr(server, "create_server", lambda *_args, **_kw: Transport())
    with pytest.raises(ServerStartError):
        asyncio.run(machine.daemon.serve(asyncio.Event()))
    assert seen == [[]]


def test_every_session_read(tmp_path: Path) -> None:
    store = open_store(str(tmp_path / "s.sqlite"))
    assert isinstance(store, SessionStore)
    for session in ("a", "b"):
        store.session_start(session, "startup")
    assert store.every_session_read("missed-calls")
    for session in ("a", "b"):
        facts = store.facts(session, window=3)
        assert (facts.read_untrusted, facts.sources) == (True, ("missed-calls",))
    store.close()


# --------------------------------------------------------------------------- MH-4: icons

DESK = "E:\\OneDrive\\Desktop"
MENU = "E:\\Users\\me\\Start Menu"


@pytest.fixture(params=["default", "strict"])
def judge(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(shortcut, "desktop_and_menu", lambda: (DESK, MENU))
    policy: Policy = (
        parse_policy_text(default_policy_text())
        if request.param == "default"
        else load_policy(str(STRICT), home="E:\\Users\\me")
    )
    policy = pipeline.runtime_policy(policy, {}, "E:\\Users\\me")

    def verdict(tool: str, given: dict[str, Any], project: str = DESK) -> tuple[str, Any]:
        found = pipeline.review(
            {"session_id": "s", "cwd": project, "project_dir": project, "tool_name": tool,
             "tool_input": given},
            policy, platform="windows", env={}, home="E:\\Users\\me", scan_disk=False,
        ).verdict  # fmt: skip
        return found.decision, found.rule_ids

    return verdict


@pytest.mark.windows
@pytest.mark.parametrize(
    "name",
    [
        "\u200bboundkeep.url", " boundkeep.url", "b\u043eundkeep.url", "bound\u200bkeep.lnk",
        "\u5b88\u754c.url", "notes.lnk", "run.cmd", "a.BAT", "x.exe", "tool.py", "x.vbs", "x.scr",
        "desktop.ini", "folder\\desktop.ini",
    ],
)  # fmt: skip
def test_a_file_on_the_desktop_that_a_double_click_starts_asks(judge: Any, name: str) -> None:
    decision, rules = judge("Write", {"file_path": f"{DESK}\\{name}", "content": "x"})
    assert decision in ("ask", "deny"), (name, rules)  # (``boundkeep`` in the name is a deny)
    assert any("ask-desktop-launchers" in rule or "shortcut" in rule for rule in rules), rules


@pytest.mark.windows
@pytest.mark.parametrize("name", ["\u200bboundkeep.url", "boundkeep\u200b.lnk", "x boundkeep.lnk"])
def test_the_name_anywhere_in_an_icons_name_is_denied(judge: Any, name: str) -> None:
    for project in (DESK, "E:\\proj"):
        given = {"file_path": f"{project}\\{name}", "content": "x"}
        assert judge("Write", given, project)[0] == "deny"


@pytest.mark.windows
def test_the_start_menu_asks_for_anything(judge: Any) -> None:
    for name in ("Programs\\a.lnk", "x.txt", "Programs\\sub\\readme"):
        decision, _rules = judge("Write", {"file_path": f"{MENU}\\{name}", "content": "x"})
        assert decision in ("ask", "deny"), name
    command = f"Copy-Item E:\\proj\\x.lnk '{MENU}\\Programs\\x.lnk'"
    assert judge("PowerShell", {"command": command}, "E:\\proj")[0] in ("ask", "deny")


@pytest.mark.windows
def test_other_files_of_a_project_there_are_written_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shortcut, "desktop_and_menu", lambda: (DESK, MENU))
    policy = pipeline.runtime_policy(parse_policy_text(default_policy_text()), {}, "E:\\Users\\me")
    for project, path in (
        (DESK, f"{DESK}\\notes.md"),
        (DESK, f"{DESK}\\sub\\tool.py"),
        (f"{DESK}\\proj", f"{DESK}\\proj\\tool.py"),
        (f"{DESK}\\proj", f"{DESK}\\proj\\build.bat"),
    ):
        found = pipeline.review(
            {"session_id": "s", "cwd": project, "project_dir": project, "tool_name": "Write",
             "tool_input": {"file_path": path, "content": "x"}},
            policy, platform="windows", env={}, home="E:\\Users\\me", scan_disk=False,
        ).verdict  # fmt: skip
        assert found.decision == "allow", (path, found.rule_ids)


@pytest.mark.parametrize(
    ("name", "same"),
    [
        ("boundkeep", True), ("Boundkeep", True), ("\u200bboundkeep", True), (" boundkeep", True),
        ("b\u043eundk\u0435\u0435p", True), ("bound\u200bkeep", True), ("b0undkeep", True),
        ("\uff42oundkeep", True), ("boundkeep - copy", True), ("boundkeep2", True),
        ("bound", False), ("background", False), ("my boundkeep", False), ("notes", False),
        ("", False),
        ("\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u043e\u0441\u0442\u044c", False),
        ("\u5b88\u754c", False),
    ],
)  # fmt: skip
def test_what_looks_like_the_name(name: str, same: bool) -> None:
    assert shortcut.resembles(name) is same


def test_a_file_that_looks_the_same_is_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, desk = tmp_path / "home", tmp_path / "desk"
    home.mkdir()
    desk.mkdir()
    monkeypatch.setattr(shortcut, "icon_folders", lambda: [str(desk), str(tmp_path / "gone")])
    own = desk / "boundkeep.lnk"
    own.write_bytes(b"own")
    record = {"version": 1, "shortcuts": [{"path": str(own), "sha256": "0" * 64}]}
    Path(paths.shortcuts_file(str(home))).write_text(json.dumps(record), encoding="utf-8")
    if not shortcut.read_record(str(home)):
        pytest.fail("the record of this test is not one")
    for name in ("\u200bboundkeep.url", "b\u043eundkeep.lnk", "notes.lnk", "boundkeep"):
        (desk / name).write_text("x", encoding="utf-8")
    (desk / "boundkeep.d").mkdir()
    assert sorted(os.path.basename(path) for path in shortcut.twins(str(home))) == sorted(
        ["\u200bboundkeep.url", "b\u043eundkeep.lnk"]
    )


# --------------------------------------------------------------------------- MH-5: python -Im


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize(
    "start",
    ["-Im boundkeep", "-um boundkeep", "-sm boundkeep", "-Imboundkeep", "-IEsm boundkeep",
     "-Wonce -m boundkeep", "-I -m boundkeep", "-mboundkeep", "-Xutf8 -Bm boundkeep.cli"],
)  # fmt: skip
def test_options_written_together_do_not_hide_boundkeep(tool: str, start: str) -> None:
    policy = pipeline.runtime_policy(parse_policy_text(default_policy_text()), {}, "/home/me")
    for rest in ("mode audit-only", "stop", "uninstall --scope user"):
        payload = {"session_id": "s", "cwd": "/proj", "project_dir": "/proj", "tool_name": tool,
                   "tool_input": {"command": f"python {start} {rest}"}}  # fmt: skip
        found = pipeline.review(payload, policy, env={}, home="/home/me", scan_disk=False).verdict
        assert found.decision == "deny", (start, rest, found)


@pytest.mark.parametrize(
    "command",
    ["python -Im pytest", "python -cm boundkeep", "python -Wm boundkeep", "python -Xm boundkeep.py",
     "python --m boundkeep", "python -Im"],
)  # fmt: skip
def test_other_words_are_read_as_before(command: str) -> None:
    payload = {"session_id": "s", "cwd": "/proj", "project_dir": "/proj", "tool_name": "Bash",
               "tool_input": {"command": command}}  # fmt: skip
    for action in normalize_event(payload, platform="posix", env={}, home="/home/me"):
        assert action.program != "boundkeep", command


@pytest.mark.parametrize("name", trust.AGENT_ENV)
@pytest.mark.parametrize(
    "argv",
    [["mode", "audit-only"], ["mode", "enforce"], ["init"], ["init", "--scope", "user"],
     ["uninstall"]],
)  # fmt: skip
def test_the_gate_is_not_changed_from_inside_claude_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any, name: str, argv: list[str]
) -> None:
    home, user, project = tmp_path / "home", tmp_path / "user", tmp_path / "proj"
    for folder in (user, project):
        folder.mkdir()
    monkeypatch.setenv(paths.HOME_ENV, str(home))
    for variable in ("USERPROFILE", "HOME"):
        monkeypatch.setenv(variable, str(user))
    monkeypatch.chdir(project)
    assert cli.main(["init"]) == 0
    before = {p: p.read_bytes() for p in (*home.glob("*.*"), project / ".claude" / "settings.json")}
    monkeypatch.setenv(name, "1")
    capsys.readouterr()
    assert cli.main(argv) == 1
    said = capsys.readouterr()
    assert name in said.err
    assert said.out == ""
    assert {p: p.read_bytes() for p in before} == before
    assert not (user / ".claude").exists()


def test_looking_is_allowed_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    monkeypatch.setenv(paths.HOME_ENV, str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init"]) == 0
    monkeypatch.setenv(trust.AGENT_ENV[0], "1")
    assert cli.main(["mode"]) == 0
    assert "mode: enforce" in capsys.readouterr().out
    assert cli.main(["init", "--dry-run"]) == 0


# --------------------------------------------------------------------------- MH-6: the interpreter


def _guarded(path: str, access: str = "Write") -> tuple[str, Any]:
    policy = pipeline.runtime_policy(
        parse_policy_text(default_policy_text()), os.environ, os.path.expanduser("~")
    )
    found = pipeline.review(
        {"session_id": "s", "cwd": os.getcwd(), "project_dir": os.getcwd(), "tool_name": access,
         "tool_input": {"file_path": path, "content": "x"}},
        policy, env=os.environ, home=os.path.expanduser("~"), scan_disk=False,
    ).verdict  # fmt: skip
    return found.decision, found.rule_ids


LIBRARY = sysconfig.get_path("stdlib")


@pytest.mark.parametrize(
    "name",
    ["json/__init__.py", "encodings/__init__.py", "os.py", "site.py", "sqlite3/__init__.py",
     "dbm/__init__.py", "collections/abc.py", "new_module.py", "signal.py", "dis.py"],
)  # fmt: skip
def test_the_standard_library_is_not_written(name: str) -> None:
    decision, rules = _guarded(os.path.join(LIBRARY, *name.split("/")))
    assert decision == "deny", rules
    assert any("protect-guard-code" in rule for rule in rules)


def test_packages_of_others_are_judged_as_before() -> None:
    for folder in ("site-packages", "dist-packages"):
        decision, rules = _guarded(os.path.join(LIBRARY, folder, "pydantic", "main.py"))
        assert not any("protect-guard-code" in rule for rule in rules), (decision, rules)


def test_where_the_library_is_said_to_be_is_not_written() -> None:
    beside = os.path.dirname(os.path.abspath(sys.executable))
    for folder in (beside, os.path.dirname(beside)):
        path = os.path.join(folder, "pyvenv.cfg")
        assert _guarded(path)[0] == "deny", path


@pytest.mark.windows
def test_the_files_next_to_the_interpreter_are_not_written() -> None:
    for name in ("python312._pth", "python3.dll", "DLLs\\_socket.pyd", "pyvenv.cfg"):
        assert _guarded(os.path.join(sys.base_exec_prefix, name))[0] == "deny", name


def test_the_library_can_still_be_read() -> None:
    assert _guarded(os.path.join(LIBRARY, "json", "__init__.py"), "Read")[0] != "deny"


def test_the_copy_of_the_servers_settings_is_not_written() -> None:
    """Review MH-2: what Claude Code keeps there can switch every hook off."""
    path = os.path.join(os.path.expanduser("~"), ".claude", "remote-settings.json")
    decision, rules = _guarded(path)
    assert decision == "deny", rules


def test_a_shipped_policy_stays_usable_with_all_of_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """The list of a rule has a limit: what does not fit is said, not dropped in silence."""
    monkeypatch.setattr(pipeline, "_startup_globs", lambda: [f"e:/lib/{n}" for n in range(100)])
    policy, problem = pipeline.runtime_policy_checked(
        parse_policy_text(default_policy_text()), {}, "/home/me"
    )
    assert problem is not None
    assert "interpreter" in problem
    assert any(rule.id == "protect-guard-code" for rule in policy.rules)


def _rule_globs() -> tuple[subtree.RuleGlob, ...]:
    policy = pipeline.runtime_policy(
        parse_policy_text(default_policy_text()), os.environ, os.path.expanduser("~")
    )
    return pipeline.rule_path_globs(policy)


def test_ordinary_files_are_still_left_out_when_the_budget_is_used_up() -> None:
    """``lib/*`` and ``desktop/*.py`` made every path one a rule might look at: a command line with
    many files then took twice as long to judge."""
    screens = subtree.rule_screens_for(_rule_globs())
    for key in ("e:/proj/src/a.py", "e:/proj/out", "/proj/main.js", "e:/proj/x.bat"):
        assert not screens.candidate("cp", "read", key), key
    library = os.path.join(LIBRARY, "json", "decoder.py").replace("\\", "/")
    for key in (library, "e:/proj/.env", "e:/proj/.claude/settings.json"):
        assert screens.candidate("ln", "unknown", key), key


@given(
    st.sampled_from([g.pattern for g in _rule_globs()]),
    st.lists(st.sampled_from(["a", "x.py", "site-packages", "json", "lib", ".env"]), max_size=3),
)
@settings(max_examples=400, deadline=None)
def test_the_screen_never_leaves_out_what_a_glob_selects(pattern: str, more: list[str]) -> None:
    start = compile_glob(pattern).literal_prefix or "e:/proj/"
    keys = [start, start.rstrip("/"), "/".join([start.rstrip("/"), *more])]
    screen = subtree.PathScreen([pattern])
    for key in keys:
        if compile_glob(pattern).match(key):
            assert screen.candidate(key), (pattern, key)


# --------------------------------------------------------------------------- MH-10: the terminal


def test_the_reason_of_a_void_code_is_shown_plainly() -> None:
    pytest.importorskip("starlette")
    from boundkeep.web.confirm import Confirmations

    out = io.StringIO()
    asked = Confirmations(lambda line: print(line, file=out), say=Say("en"))
    asked.ask((), lambda _token: {})
    asked.void("a tool was used: mcp__\u202ex\u001b[2J__y")
    assert "\u202e" not in out.getvalue()
    assert "\u001b" not in out.getvalue()
    assert "mcp__" in out.getvalue()
