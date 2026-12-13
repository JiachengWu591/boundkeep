"""The PermissionRequest hook: the client, what ``init`` installs, the ConfigChange check and
``doctor`` (spec revision 70, section 7). The daemon's side is in ``test_m6_daemon_console.py``."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from boundkeep import claude_settings, doctor, hook_main, install, ownhook, paths, protocol
from boundkeep.daemon import webconsole
from boundkeep.ipc import client as ipc_client
from boundkeep.ipc import endpoint as ipc_endpoint
from boundkeep.ipc.endpoint import TRANSPORT_NAMED_PIPE, Endpoint
from boundkeep.policy.loader import default_policy_text, parse_policy_text, post_matcher_for
from boundkeep.settings_io import SettingsDoc

CMD = install.HookCommand(
    "C:\\py\\python.exe", ("-I", "-S", "C:\\x\\boundkeep\\hook_client.py", "--home", "C:\\h")
)
EVENT = {
    "hook_event_name": "PermissionRequest",
    "session_id": "s1",
    "prompt_id": "p1",
    "cwd": "E:\\proj",
    "tool_name": "Bash",
    "tool_input": {"command": "npm test"},
}


class FakeDaemon:
    """Answers the hook's requests in the order given; keeps what was asked."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.bodies: list[dict[str, Any]] = []

    def __call__(self, endpoint: Endpoint, line: bytes, deadline: float) -> bytes:
        request = protocol.decode_request(line.rstrip(b"\n"))
        assert request.event == "approval"
        self.bodies.append(request.payload)
        answer = self.answers.pop(0) if self.answers else "none"
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, bytes):
            return answer
        return protocol.encode_response(request.request_id, decision=answer).rstrip(b"\n")


@pytest.fixture
def hook(monkeypatch: pytest.MonkeyPatch) -> Callable[..., tuple[hook_main.Outcome, FakeDaemon]]:
    monkeypatch.setattr(hook_main, "APPROVAL_POLL_S", 0.01)
    monkeypatch.setattr(
        ipc_endpoint,
        "read_endpoint",
        lambda _path: Endpoint(TRANSPORT_NAMED_PIPE, "\\\\.\\pipe\\boundkeep-x"),
    )

    def run(
        *answers: Any, event: Any = EVENT, sub: str = "approval", seconds: float = 5.0
    ) -> tuple[hook_main.Outcome, FakeDaemon]:
        daemon = FakeDaemon(*answers)
        monkeypatch.setattr(ipc_client, "transact", daemon)
        data = event if isinstance(event, bytes) else json.dumps(event).encode()
        return hook_main.process(sub, data, time.monotonic() + seconds), daemon

    return run


def silent(outcome: hook_main.Outcome) -> bool:
    return (outcome.stdout, outcome.stderr, outcome.exit_code) == (b"", b"", 0)


# --------------------------------------------------------------------------- the client


def test_it_asks_until_the_user_answers(hook: Any) -> None:
    outcome, daemon = hook("ask", "ask", "ask", "allow")
    assert json.loads(outcome.stdout) == {
        "hookSpecificOutput": {
            "hookEventName": "PermissionRequest",
            "decision": {"behavior": "allow"},
        }
    }
    assert outcome.exit_code == 0
    first, *rest = daemon.bodies
    assert first["event"]["tool_input"] == {"command": "npm test"}
    assert rest == [{"approval_id": first["approval_id"]}] * 3  # short, and always the same id


def test_a_refusal_says_where_it_came_from(hook: Any) -> None:
    outcome, _ = hook("ask", "deny")
    decision = json.loads(outcome.stdout)["hookSpecificOutput"]["decision"]
    assert decision["behavior"] == "deny"
    assert "approval page" in decision["message"]


def test_every_process_has_its_own_id(hook: Any) -> None:
    ids = {hook("none")[1].bodies[0]["approval_id"] for _ in range(5)}
    assert len(ids) == 5
    assert all(webconsole._ID.fullmatch(i) for i in ids)


def test_it_leaves_at_once_when_there_is_nothing_to_wait_for(hook: Any) -> None:
    outcome, daemon = hook("none", "allow")
    assert silent(outcome)
    assert len(daemon.bodies) == 1


@pytest.mark.parametrize(
    "answers",
    [
        (ipc_client.DaemonUnavailable("x"),),
        (ipc_client.DaemonBusy("x"), "allow"),
        (ipc_client.DaemonTimeout("x"),),
        ("ask", ipc_client.DaemonUnavailable("x"), "allow"),
        ("ask", ipc_client.DaemonTimeout("x"), "allow"),
        ("ask", b"not json", "allow"),
        (b'{"v":1,"id":"someone-else","ok":true,"decision":"allow","reason":""}',),
        (b'{"v":1,"id":"x","ok":false,"error":"bad_request","detail":""}',),
        (RuntimeError("secret-content"),),
        (MemoryError(),),
    ],
)
def test_every_failure_is_silent(hook: Any, answers: tuple[Any, ...]) -> None:
    assert silent(hook(*answers)[0])


def test_a_busy_pipe_is_tried_again_for_a_moment(hook: Any, monkeypatch: Any) -> None:
    outcome, _ = hook("ask", ipc_client.DaemonBusy("x"), ipc_client.DaemonBusy("x"), "allow")
    assert b'"allow"' in outcome.stdout
    monkeypatch.setattr(hook_main, "APPROVAL_GIVE_UP_S", -1.0)
    outcome, _ = hook("ask", ipc_client.DaemonBusy("x"), "allow")
    assert silent(outcome)


def test_it_gives_up_before_its_own_time_is_over_and_says_so(hook: Any) -> None:
    outcome, daemon = hook(*["ask"] * 1000, seconds=0.3)
    assert silent(outcome)
    assert daemon.bodies[-1] == {
        "approval_id": daemon.bodies[0]["approval_id"],
        "done": "timeout",
    }


@pytest.mark.parametrize("data", [b"", b"{", b"[]", b"\xff\xfe", b'{"hook_event_name":5}'])
def test_an_unreadable_event_is_silent(hook: Any, data: bytes) -> None:
    outcome, daemon = hook("ask", "allow", event=data)
    assert silent(outcome)
    assert daemon.bodies == []


def test_a_gating_event_sent_to_this_handler_still_asks(hook: Any) -> None:
    """A settings file that registers PreToolUse with ``approval`` must not open the gate."""
    outcome, daemon = hook("allow", event={**EVENT, "hook_event_name": "PreToolUse"})
    assert json.loads(outcome.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert daemon.bodies == []


def test_this_event_under_another_entry_is_not_waved_through(hook: Any) -> None:
    """Silence is right only where Claude Code's dialog is on the screen: under our PreToolUse
    entry it would let the call run (found by test_hook_client.py in the full run)."""
    outcome, daemon = hook("allow", sub="pre")
    assert json.loads(outcome.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert hook("allow", sub="config")[0].exit_code == 2
    assert silent(hook("allow", sub="post")[0])
    assert daemon.bodies == []


def test_only_the_project_directory_of_the_environment_is_sent(
    hook: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", "E:\\proj")
    monkeypatch.setenv("CLAUDE_CODE_MESSAGING_TOKEN", "do-not-send")
    _, daemon = hook("none")
    assert daemon.bodies[0]["event"]["project_dir"] == "E:\\proj"
    assert "do-not-send" not in json.dumps(daemon.bodies)


@pytest.mark.parametrize("fails", ["parse_args", "_budget_for"])
def test_the_last_resort_of_this_event_is_silent(
    fails: str, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    real = hook_main.parse_args

    def broken(args: Any) -> Any:
        raise RuntimeError("x")

    monkeypatch.setattr(hook_main, fails, broken)
    code = hook_main.main(["approval"])
    out = capfd.readouterr().out
    if fails == "_budget_for":  # the sub-command was known
        assert (code, out) == (0, "")
    else:  # it was not: the shape that is safe for the gating events
        assert code == 0
        assert '"ask"' in out
    assert real(["--home", "C:\\h", "approval"]) == ("approval", "C:\\h", False)


def test_the_times_fit_together(monkeypatch: pytest.MonkeyPatch) -> None:
    written = install.HookTimeouts().approval
    assert hook_main.BUDGET_S["approval"] < hook_main.MIN_ENTRY_TIMEOUT_S["approval"] <= written
    assert hook_main.APPROVAL_POLL_S + hook_main.APPROVAL_CALL_S < webconsole.HOOK_SILENT_S
    assert hook_main.APPROVAL_GIVE_UP_S < webconsole.HOOK_SILENT_S
    monkeypatch.setenv("BOUNDKEEP_HOOK_BUDGET_S", "100000")
    assert hook_main._budget_for("approval") == hook_main.BUDGET_S["approval"]


# --------------------------------------------------------------------------- init


def _groups(web: bool) -> dict[str, dict[str, Any]]:
    return install.build_hook_groups(CMD, post_matcher="*", web_approval=web)


def test_the_hook_is_installed_only_when_asked_for() -> None:
    assert "PermissionRequest" not in _groups(False)
    group = _groups(True)["PermissionRequest"]
    assert "matcher" not in group
    (entry,) = group["hooks"]
    assert (entry["args"][-1], entry["timeout"]) == ("approval", 600)


def test_init_without_it_removes_it_and_nothing_else() -> None:
    foreign = {"hooks": [{"type": "command", "command": "mine.exe"}]}
    mine = {"hooks": {"PermissionRequest": [foreign]}, "model": "x"}
    on, report = install.merge_hooks(mine, _groups(True))
    assert len(on["hooks"]["PermissionRequest"]) == 2
    assert "PermissionRequest" in report.added
    off, report = install.merge_hooks(on, _groups(False))
    assert report.removed == ("PermissionRequest",)
    assert not report.unchanged
    assert off["hooks"]["PermissionRequest"] == [foreign]
    again, report = install.merge_hooks(off, _groups(False))
    assert (again, report.unchanged, report.removed) == (off, True, ())


def test_init_without_it_leaves_no_empty_event_behind() -> None:
    on, _ = install.merge_hooks({}, _groups(True))
    off, _ = install.merge_hooks(on, _groups(False))
    assert off == install.merge_hooks({}, _groups(False))[0]


@pytest.mark.parametrize("value", [None, {}, "x", [5], [{"hooks": 5}]])
def test_a_malformed_event_of_someone_else_is_left_alone(value: Any) -> None:
    settings = {"hooks": {"PermissionRequest": value}}
    merged, report = install.merge_hooks(settings, _groups(False))
    assert merged["hooks"]["PermissionRequest"] == value
    assert report.removed == ()


def test_uninstall_removes_it() -> None:
    on, _ = install.merge_hooks({"model": "x"}, _groups(True))
    assert install.remove_hooks(on) == ({"model": "x"}, 6)


def test_web_approval_needs_every_result(tmp_path: Path) -> None:
    policy = parse_policy_text(default_policy_text(), home=str(tmp_path))
    assert post_matcher_for(policy) != "*"
    assert post_matcher_for(policy, web_approval=True) == "*"


# --------------------------------------------------------------------------- whose hook is it


def _record(events: list[str] | None) -> dict[str, Any]:
    return {
        "hook_command": CMD.command,
        "hook_args": list(CMD.base_args),
        "post_matcher": "*",
        "events": events,
    }


def test_the_entry_is_ours_only_where_the_record_says_so() -> None:
    settings, _ = install.merge_hooks({}, _groups(True))
    named, unnamed = list(_groups(True)), list(_groups(False))
    assert hook_main.record_problem(settings, _record(named)) is None
    problem = hook_main.record_problem(settings, _record(unnamed))
    assert problem is not None
    assert "PermissionRequest" in problem
    assert hook_main.record_problem(settings, _record(None)) is not None


def test_removing_the_recorded_entry_is_noticed() -> None:
    settings, _ = install.merge_hooks({}, _groups(False))
    problem = hook_main.record_problem(settings, _record(list(_groups(True))))
    assert problem == "boundkeep's PermissionRequest hook was removed or altered"


@pytest.mark.parametrize(
    "change",
    [{"timeout": 30}, {"if": "x"}, {"args": [*CMD.base_args, "pre"]}, {"command": "C:\\o.exe"}],
)
def test_an_altered_entry_is_noticed(change: dict[str, Any]) -> None:
    settings, _ = install.merge_hooks({}, _groups(True))
    settings["hooks"]["PermissionRequest"][0]["hooks"][0].update(change)
    assert hook_main.record_problem(settings, _record(list(_groups(True)))) is not None


def test_a_hook_nobody_recorded_blocks_the_settings_change() -> None:
    plain, _ = install.merge_hooks({}, _groups(False))
    own_plain = [(CMD.command, list(CMD.base_args), list(_groups(False)))]
    baseline = claude_settings.make_baseline(plain, own_plain)
    with_it, _ = install.merge_hooks({}, _groups(True))
    reasons = claude_settings.blocking_reasons(with_it, baseline, own_plain)
    assert any("PermissionRequest" in reason for reason in reasons)
    own = [(CMD.command, list(CMD.base_args), list(_groups(True)))]
    assert claude_settings.blocking_reasons(with_it, baseline, own) == []


def test_an_old_identity_without_events_never_owns_it() -> None:
    entry = _groups(True)["PermissionRequest"]["hooks"][0]
    pre = _groups(True)["PreToolUse"]["hooks"][0]
    pair = [(CMD.command, CMD.base_args)]
    assert ownhook.is_exact_own("PreToolUse", pre, pair)
    assert not ownhook.is_exact_own("PermissionRequest", entry, pair)
    assert ownhook.is_own_hook(entry)  # uninstall still finds it


# --------------------------------------------------------------------------- doctor


def _layer(settings: dict[str, Any]) -> doctor.Layer:
    doc = SettingsDoc(
        path="x",
        exists=True,
        data=settings,
        raw=b"",
        had_bom=False,
        newline="\n",
        indent=2,
        trailing_newline=True,
    )
    return doctor.Layer("project", "E:\\proj\\.claude\\settings.json", doc, None)


def test_doctor_knows_the_hook_and_what_the_console_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    on, _ = install.merge_hooks({}, _groups(True))
    off, _ = install.merge_hooks({}, _groups(False))
    assert doctor.check_web_approval([_layer(off)], "web_console=closed;") == []
    (check,) = doctor.check_web_approval([_layer(on)], "running (x; web_console=unlocked; y)")
    assert check.status == doctor.INFO
    assert "project settings" in check.detail
    assert "is unlocked" in check.detail
    home = tmp_path / "home"
    home.mkdir()
    Path(paths.policy_file(str(home))).write_text(default_policy_text(), encoding="utf-8")
    assert doctor.check_taint_sources(str(home), [_layer(on)]) == []
    on["hooks"]["PostToolUse"][0]["matcher"] = "WebFetch"
    (wrong,) = doctor.check_taint_sources(str(home), [_layer(on)])
    assert "with web approval it must be '*'" in wrong.detail
