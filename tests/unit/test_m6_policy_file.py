"""One function writes the policy file (spec revision 70, §11; threat model P5, 5.4): under a lock,
only over what the writer read, and for ``policy`` only after the audit log said so."""

from __future__ import annotations

import argparse
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from boundkeep import cli, paths, trust
from boundkeep.compiler import command, writer
from boundkeep.logstore import AuditLog
from boundkeep.policy import PolicyError, load_policy, loader, set_mode, write_default_policy
from boundkeep.policy.loader import policy_lock, raw_policy, replace_policy

SMALL = (
    "version: 1\nmode: enforce\nrules:\n  - id: first\n    match: {program: [x]}\n"
    "    action: ask\n    reason: 'r'\n"
)
PROPOSAL = (
    "proposal: 1\nsummary: s\nimpact: i\nrules:\n  - id: no-curl\n"
    "    match: {program: [curl]}\n    action: deny\n    reason: 'no'\n"
    "tests:\n  - {tool: Bash, input: {command: 'curl https://a.example'}, expect: deny}\n"
)


@pytest.fixture
def policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv(paths.HOME_ENV, str(tmp_path))
    for name in trust.AGENT_ENV:
        monkeypatch.delenv(name, raising=False)
    path = Path(paths.policy_file(str(tmp_path)))
    path.write_bytes(SMALL.encode())
    return path


def test_it_replaces_what_was_read(policy: Path) -> None:
    replace_policy(str(policy), b"new", expected=SMALL.encode())
    assert policy.read_bytes() == b"new"
    assert raw_policy(str(policy)) == b"new"


@pytest.mark.parametrize("expected", [None, b"", SMALL.encode() + b" "])
def test_it_does_not_replace_anything_else(policy: Path, expected: bytes | None) -> None:
    with pytest.raises(PolicyError, match="changed meanwhile"):
        replace_policy(str(policy), b"new", expected=expected)
    assert policy.read_text("utf-8") == SMALL


def test_a_new_file_must_still_be_new(policy: Path) -> None:
    policy.unlink()
    replace_policy(str(policy), b"one", expected=None)
    with pytest.raises(PolicyError):
        replace_policy(str(policy), b"two", expected=None)
    assert policy.read_bytes() == b"one"


def test_the_last_word_comes_right_before_the_write(policy: Path) -> None:
    def no() -> None:
        assert policy.read_text("utf-8") == SMALL
        raise RuntimeError("locked")

    with pytest.raises(RuntimeError):
        replace_policy(str(policy), b"new", expected=SMALL.encode(), before_write=no)
    assert policy.read_text("utf-8") == SMALL
    with policy_lock(str(policy)):  # and the lock was given back
        pass


def test_the_last_word_comes_again_before_another_attempt(
    policy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows: the file is held for a moment, and the console is locked meanwhile."""
    monkeypatch.setattr(loader, "_RETRY_REPLACE", True)
    tries: list[str] = []

    def held(_source: str, _target: str) -> None:
        tries.append("replace")
        raise PermissionError(13, "in use")

    def allowed() -> None:
        tries.append("ask")
        if len(tries) > 4:
            raise RuntimeError("locked")

    monkeypatch.setattr(loader.os, "replace", held)
    with pytest.raises(RuntimeError):
        replace_policy(str(policy), b"new", expected=SMALL.encode(), before_write=allowed)
    assert tries == ["ask", "replace", "ask", "replace", "ask"]
    assert policy.read_text("utf-8") == SMALL
    assert list(policy.parent.glob("*.tmp")) == []


def test_writers_wait_for_each_other(policy: Path) -> None:
    order: list[str] = []

    def other() -> None:
        replace_policy(
            str(policy), b"b", expected=b"a", before_write=lambda: order.append("second")
        )

    with policy_lock(str(policy)):
        thread = threading.Thread(target=other)
        thread.start()
        time.sleep(0.3)
        order.append("first")
        policy.write_bytes(b"a")
    thread.join(10)
    assert order == ["first", "second"]
    assert policy.read_bytes() == b"b"


def test_a_writer_of_another_process_is_waited_for_and_then_given_up(
    policy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code = (
        "import sys, time\nfrom boundkeep.policy.loader import policy_lock\n"
        "with policy_lock(sys.argv[1]):\n    print('held', flush=True)\n    time.sleep(60)\n"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", code, str(policy)], stdout=subprocess.PIPE, text=True
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "held"
        monkeypatch.setattr(loader, "LOCK_WAIT_S", 0.3)
        with pytest.raises(PolicyError, match="another boundkeep command"):
            set_mode(str(policy), "audit-only")
    finally:
        holder.kill()
        holder.wait(10)
    set_mode(str(policy), "audit-only")  # a lock goes with its process
    assert load_policy(str(policy)).mode == "audit-only"


# --------------------------------------------------------------------------- every writer


def _race(monkeypatch: pytest.MonkeyPatch, policy: Path, change: bytes) -> None:
    """Another program writes the file after the command read it and before it writes."""
    real = loader.policy_lock

    def lock(path: str) -> Any:
        policy.write_bytes(change)
        monkeypatch.setattr(loader, "policy_lock", real)
        return real(path)

    monkeypatch.setattr(loader, "policy_lock", lock)


OTHER = SMALL.replace("first", "other").encode()


def test_mode_does_not_drop_a_change(policy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _race(monkeypatch, policy, OTHER)
    with pytest.raises(PolicyError, match="changed meanwhile"):
        set_mode(str(policy), "audit-only")
    assert policy.read_bytes() == OTHER


def test_trust_does_not_drop_a_change(policy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _race(monkeypatch, policy, OTHER)
    text = SMALL + "trusted_projects: []\n"
    with pytest.raises(PolicyError, match="changed meanwhile"):
        trust._commit(str(policy), "", SMALL, text, [])
    assert policy.read_bytes() == OTHER


def test_a_reset_does_not_drop_a_change(
    policy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "backups").mkdir()
    _race(monkeypatch, policy, OTHER)
    with pytest.raises(PolicyError, match="changed meanwhile"):
        cli._reset_policy(str(policy), str(tmp_path))
    assert policy.read_bytes() == OTHER


@pytest.mark.skipif(sys.platform != "win32", reason="the OS layer raises OSError elsewhere")
def test_a_path_that_is_too_long_is_a_policy_error() -> None:
    with pytest.raises(PolicyError, match="invalid policy path"), policy_lock("x" * 100_000):
        pass
    with pytest.raises(PolicyError, match="invalid policy path"):
        raw_policy("a\0b")


def test_a_reset_replaces_only_what_it_kept_a_copy_of(
    policy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "backups").mkdir()
    real = cli.settings_io.backup_file

    def backup(*args: Any) -> Any:
        made = real(*args)
        policy.write_bytes(OTHER)  # written right after the copy was made
        return made

    monkeypatch.setattr(cli.settings_io, "backup_file", backup)
    with pytest.raises(PolicyError, match="changed meanwhile"):
        cli._reset_policy(str(policy), str(tmp_path))
    assert policy.read_bytes() == OTHER


def test_a_reset_works_on_a_file_that_does_not_load(policy: Path, tmp_path: Path) -> None:
    (tmp_path / "backups").mkdir()
    policy.write_bytes(b"\xff\xfe not a policy")
    cli._reset_policy(str(policy), str(tmp_path))
    assert len(load_policy(str(policy)).rules) > 10


def test_the_first_default_policy(policy: Path) -> None:
    policy.unlink()
    assert write_default_policy(str(policy)) is True
    assert write_default_policy(str(policy)) is False


def test_a_proposal_does_not_drop_a_change_and_leaves_no_backup(
    policy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = policy.read_bytes()
    _race(monkeypatch, policy, OTHER)
    with pytest.raises(PolicyError, match="changed meanwhile"):
        writer.apply(
            str(policy),
            expected_before=before,
            new_text=SMALL + "# x\n",
            bom="",
            source="t",
            rule_ids=[],
            tests=0,
        )
    assert policy.read_bytes() == OTHER
    assert list(Path(writer.history_dir()).glob("policy-*.yaml")) == []
    assert writer.read_history() == []


def _check_args(file: Path) -> argparse.Namespace:
    return argparse.Namespace(
        file=str(file), apply=True, policy=None, log_limit=0, dataset="no-such-directory"
    )


def _say_yes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(command, "_console_ok", lambda: True)
    monkeypatch.setattr(command, "_confirm", lambda _q: True)
    monkeypatch.setattr(command, "_ps_ready", lambda: False)


def test_the_log_says_it_before_the_file_changes(
    policy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _say_yes(monkeypatch)
    file = tmp_path / "p.yaml"
    file.write_text(PROPOSAL, encoding="utf-8")
    seen: list[list[Any]] = []
    real = writer.apply

    def apply(*args: Any, **kwargs: Any) -> Any:
        seen.append([r.get("action") for r in AuditLog(paths.audit_log_file()).tail(9)])
        return real(*args, **kwargs)

    monkeypatch.setattr(writer, "apply", apply)
    assert command.cmd_check(_check_args(file)) == 0
    assert seen == [["apply-intent"]]
    records = AuditLog(paths.audit_log_file()).tail(9)
    assert [r["action"] for r in records] == ["apply-intent", "apply"]
    assert records[0]["rules"] == ["no-curl"]
    assert records[0]["before_sha256"] == records[1]["before_sha256"]
    assert command.cmd_undo(argparse.Namespace(policy=None)) == 0
    actions = [r["action"] for r in AuditLog(paths.audit_log_file()).tail(9)]
    assert actions == ["apply-intent", "apply", "undo-intent", "undo"]
    assert policy.read_text("utf-8") == SMALL


def test_what_cannot_be_logged_is_not_written(
    policy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    _say_yes(monkeypatch)
    file = tmp_path / "p.yaml"
    file.write_text(PROPOSAL, encoding="utf-8")
    real = AuditLog.append
    monkeypatch.setattr(AuditLog, "append", lambda *_a: False)
    assert command.cmd_check(_check_args(file)) == 1
    assert "audit log" in capsys.readouterr().err
    assert policy.read_text("utf-8") == SMALL
    monkeypatch.setattr(AuditLog, "append", real)
    assert command.cmd_check(_check_args(file)) == 0
    written = policy.read_bytes()
    monkeypatch.setattr(AuditLog, "append", lambda *_a: False)
    assert command.cmd_undo(argparse.Namespace(policy=None)) == 1
    assert policy.read_bytes() == written
