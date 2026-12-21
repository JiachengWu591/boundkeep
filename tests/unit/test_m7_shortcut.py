"""boundkeep's icon (spec revision 75, §11) and the built-in rule that keeps tool calls away from
it (§7 ``protect-guard-shortcut``). Nothing here touches the real desktop or start menu: every
folder is a throwaway one."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from boundkeep import cli, install, paths, shortcut
from boundkeep.daemon import pipeline
from boundkeep.policy import Policy, default_policy_text, parse_policy_text
from boundkeep.policy.schema import BUILTIN_RULE_IDS

FAKE = b"L\x00\x00\x00 an icon"


@pytest.fixture
def place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, list[str]]:
    """(home, the two folders), with a stand-in for what the shell writes."""
    monkeypatch.setattr(shortcut, "_icon_bytes", lambda _home: FAKE)
    folders = [tmp_path / "OneDrive" / "\u684c\u9762", tmp_path / "menu"]
    for folder in folders:
        folder.mkdir(parents=True)
    home = tmp_path / "home"
    home.mkdir()
    for name in ("USERPROFILE", "HOME"):  # uninstall looks at the user's settings file too
        monkeypatch.setenv(name, str(tmp_path))
    return str(home), [str(folder) for folder in folders]


def icons(place: tuple[str, list[str]]) -> list[Path]:
    return [Path(folder) / "boundkeep.lnk" for folder in place[1]]


# --------------------------------------------------------------------------- making


def test_one_icon_per_folder_and_a_record(place: Any) -> None:
    home, folders = place
    assert shortcut.create(home, folders) == [str(p) for p in icons(place)]
    assert [p.read_bytes() for p in icons(place)] == [FAKE, FAKE]
    record = json.loads(Path(paths.shortcuts_file(home)).read_text(encoding="utf-8"))
    digest = hashlib.sha256(FAKE).hexdigest()
    assert record == {
        "version": 1,
        "shortcuts": [{"path": str(p), "sha256": digest} for p in icons(place)],
    }
    assert shortcut.states(home) == [(str(p), "ok") for p in icons(place)]


def test_making_it_again_renews_it(place: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    home, folders = place
    shortcut.create(home, folders)
    icons(place)[0].unlink()
    monkeypatch.setattr(shortcut, "_icon_bytes", lambda _home: b"new")
    shortcut.create(home, folders)
    assert [p.read_bytes() for p in icons(place)] == [b"new", b"new"]
    assert [state for _path, state in shortcut.states(home)] == ["ok", "ok"]
    assert len(shortcut.read_record(home)) == 2


@pytest.mark.parametrize("second", [0, 1])
def test_a_file_of_somebody_else_is_left_alone(place: Any, second: int) -> None:
    home, folders = place
    foreign = icons(place)[second]
    foreign.write_bytes(b"of somebody else")
    with pytest.raises(shortcut.ShortcutError, match="not made by boundkeep"):
        shortcut.create(home, folders)
    assert foreign.read_bytes() == b"of somebody else"
    assert not icons(place)[1 - second].exists()  # looked at before the first is written
    assert shortcut.read_record(home) == []


def test_a_changed_icon_is_not_overwritten(place: Any) -> None:
    home, folders = place
    shortcut.create(home, folders)
    icons(place)[1].write_bytes(b"leads elsewhere")
    assert [state for _path, state in shortcut.states(home)] == ["ok", "changed"]
    with pytest.raises(shortcut.ShortcutError, match="was changed since"):
        shortcut.create(home, folders)
    assert icons(place)[1].read_bytes() == b"leads elsewhere"


def test_what_is_not_a_small_file_is_changed(place: Any) -> None:
    home, folders = place
    shortcut.create(home, folders)
    first, second = icons(place)
    first.write_bytes(FAKE + b"\0" * shortcut.MAX_BYTES)
    second.unlink()
    second.mkdir()
    assert [state for _path, state in shortcut.states(home)] == ["changed", "changed"]
    assert shortcut.remove(home) == ([], [str(first), str(second)])


def test_a_missing_icon_is_missing(place: Any) -> None:
    home, folders = place
    shortcut.create(home, folders)
    icons(place)[0].unlink()
    assert [state for _path, state in shortcut.states(home)] == ["missing", "ok"]


def test_no_folder_no_icon(place: Any) -> None:
    with pytest.raises(shortcut.ShortcutError, match="did not say where"):
        shortcut.create(place[0], [])


def test_an_icon_that_cannot_be_written_is_an_error(
    place: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(_home: str) -> bytes:
        raise OSError("no")

    monkeypatch.setattr(shortcut, "_icon_bytes", refuse)
    with pytest.raises(shortcut.ShortcutError, match="could not be written"):
        shortcut.create(*place)
    assert [p.exists() for p in icons(place)] == [False, False]


@pytest.mark.parametrize(
    "text",
    [
        "{",
        "[]",
        '{"version": 2, "shortcuts": []}',
        '{"version": 1, "shortcuts": {}}',
        '{"version": 1, "shortcuts": [{"path": 5, "sha256": "x"}]}',
        '{"version": 1, "shortcuts": ["x"]}',
    ],
)
def test_a_record_nobody_can_read_stops_everything(place: Any, text: str) -> None:
    home, folders = place
    Path(paths.shortcuts_file(home)).write_text(text, encoding="utf-8")
    for action in (
        lambda: shortcut.create(home, folders),
        lambda: shortcut.remove(home),
        lambda: shortcut.states(home),
    ):
        with pytest.raises(shortcut.ShortcutError):
            action()
    assert [p.exists() for p in icons(place)] == [False, False]


# --------------------------------------------------------------------------- what is in it


def test_what_the_icon_starts() -> None:
    home = "C:\\Users\\a b\\.boundkeep"
    assert shortcut.arguments(home) == f'-E -P -m boundkeep --home "{home}" app'
    assert os.path.basename(shortcut.interpreter()).lower() != "pythonw.exe"


def test_an_interpreter_without_a_console_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "python.exe").write_bytes(b"")
    monkeypatch.setattr(sys, "executable", str(tmp_path / "pythonw.exe"))
    assert shortcut.interpreter() == str(tmp_path / "python.exe")
    (tmp_path / "python.exe").unlink()
    assert shortcut.interpreter() == str(tmp_path / "pythonw.exe")


@pytest.mark.windows
def test_the_shell_reads_back_what_was_written(tmp_path: Path) -> None:
    """The real ``IShellLink``, with characters the ANSI code page does not have."""
    home = tmp_path / "\u5b88\u754c \u00e9\u0436"
    home.mkdir()
    (made,) = shortcut.create(str(home), [str(tmp_path / "desk")])
    assert list(home.iterdir()) == [Path(paths.shortcuts_file(str(home)))]
    script = (
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8;"
        "$f = (New-Object -ComObject Shell.Application).Namespace($env:BK_FOLDER);"
        "$l = $f.ParseName('boundkeep.lnk').GetLink; $l.Path; $l.Arguments; $l.WorkingDirectory;"
        "$where = ''; [void]$l.GetIconLocation([ref]$where); $where"
    )
    powershell = os.path.join(
        os.environ["SYSTEMROOT"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    done = subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
        env={**os.environ, "BK_FOLDER": os.path.dirname(made)},
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.stdout.decode("utf-8").splitlines() == [
        shortcut.interpreter(),
        shortcut.arguments(str(home)),
        str(home),
        shortcut.PICTURE,
    ], done.stderr.decode("utf-8", "replace")


@pytest.mark.windows
def test_the_system_says_where_the_folders_are() -> None:
    # in a process of its own: the shell remembers the folders of the profile it was first asked
    # for, and other tests put a throwaway profile into the environment (review MH-11)
    code = (
        "import json; from boundkeep import shortcut as s;"
        "print(json.dumps([*s.icon_folders(), *s.guarded_folders()]))"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, check=True)
    found = json.loads(done.stdout)
    assert len(found) == 4
    assert all(os.path.isabs(path) for path in found)
    programs, menu = found[1], found[3]
    assert os.path.normcase(programs).startswith(os.path.normcase(menu) + os.sep)


# --------------------------------------------------------------------------- uninstall


def _installed(home: str, *settings: str) -> None:
    records = [
        install.InstallRecord(
            settings_path=path,
            scope="project",
            created_file=False,
            hook_command="C:\\x\\boundkeep-hook.exe",
            hook_args=(),
            post_matcher="*",
            installed_at="2026-12-18T00:00:00Z",
        )
        for path in settings
    ]
    install.save_manifest(paths.manifest_file(home), records)


def _uninstall(project: Path) -> int:
    args = argparse.Namespace(scope="project", project_dir=str(project))
    return cli.cmd_uninstall(args)


def test_the_icons_go_with_the_last_install(
    place: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    home, folders = place
    monkeypatch.setenv(paths.HOME_ENV, home)
    shortcut.create(home, folders)
    one, two = tmp_path / "one", tmp_path / "two"
    _installed(home, *(str(p / ".claude" / "settings.json") for p in (one, two)))
    assert _uninstall(one) == 0
    assert all(p.exists() for p in icons(place))
    assert "removed the icon" not in capsys.readouterr().out
    icons(place)[1].write_bytes(b"changed")
    assert _uninstall(two) == 0
    said = capsys.readouterr().out
    assert [p.exists() for p in icons(place)] == [False, True]
    assert f"removed the icon {icons(place)[0]}" in said
    assert str(icons(place)[1]) in said
    assert "changed" in said


def test_a_daemon_that_still_runs_is_mentioned(
    place: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    from boundkeep.daemon.lifecycle import SingleInstance

    home, _folders = place
    monkeypatch.setenv(paths.HOME_ENV, home)
    _installed(home, str(tmp_path / ".claude" / "settings.json"))
    with SingleInstance(paths.lock_file(home), paths.pid_file(home)):
        assert _uninstall(tmp_path) == 0
    assert "boundkeep stop" in capsys.readouterr().out
    assert _uninstall(tmp_path) == 0
    assert "boundkeep stop" not in capsys.readouterr().out


def test_a_damaged_manifest_does_not_take_the_icons(
    place: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nobody knows then whether this was the last install."""
    home, folders = place
    monkeypatch.setenv(paths.HOME_ENV, home)
    shortcut.create(home, folders)
    Path(paths.manifest_file(home)).write_text("{", encoding="utf-8")
    _uninstall(tmp_path)
    assert all(p.exists() for p in icons(place))


# --------------------------------------------------------------------------- the built-in rule

RULE = "protect-guard-shortcut"


@pytest.fixture
def judge(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The verdict of the shipped policy with the rules of a running daemon, on a machine whose
    desktop is inside OneDrive."""
    monkeypatch.setattr(
        shortcut,
        "desktop_and_menu",
        lambda: ("E:\\OneDrive\\Desktop", "E:\\Users\\me\\Start Menu"),
    )
    policy = pipeline.runtime_policy(parse_policy_text(default_policy_text()), {}, "E:\\Users\\me")

    def verdict(command: str, tool: str) -> tuple[str, tuple[str, ...]]:
        payload = {
            "hook_event_name": "PreToolUse",
            "session_id": "s",
            "cwd": "E:\\proj",
            "project_dir": "E:\\proj",
            "tool_name": tool,
            "tool_input": {"command": command}
            if tool in ("Bash", "PowerShell")
            else {"file_path": command, "content": "x"},
        }
        found = pipeline.review(
            payload, policy, platform="windows", env={}, home="E:\\Users\\me", scan_disk=False
        ).verdict
        return found.decision, found.rule_ids

    return verdict


@pytest.mark.windows
@pytest.mark.parametrize(
    ("command", "tool"),
    [
        ("cp evil.lnk /e/OneDrive/Desktop/boundkeep.lnk", "Bash"),
        ("cp evil.lnk '/e/Users/me/Start Menu/Programs/boundkeep.lnk'", "Bash"),
        ("mv /e/OneDrive/Desktop/boundkeep.lnk /tmp/x", "Bash"),
        ("rm /e/OneDrive/Desktop/boundkeep.lnk", "Bash"),
        ("cp evil.exe /e/OneDrive/Desktop/boundkeep.exe", "Bash"),
        ("cp evil.bat /e/OneDrive/Desktop/Boundkeep-web.bat", "Bash"),
        ("echo x > /e/OneDrive/Desktop/boundkeep.url", "Bash"),
        ("cp evil.lnk build/boundkeep2.lnk", "Bash"),
        ("cp evil.url '/e/Users/me/other/BOUNDKEEP.URL'", "Bash"),
        ("ln evil.lnk /e/OneDrive/Desktop/boundkeep.lnk", "Bash"),
        ("ln /e/OneDrive/Desktop/boundkeep.lnk notes.txt", "Bash"),
        ("ln -s /e/OneDrive/Desktop/boundkeep.lnk notes.txt", "Bash"),
        ("cp -l /e/OneDrive/Desktop/boundkeep.lnk notes.txt", "Bash"),
        ("Copy-Item evil.lnk E:\\OneDrive\\Desktop\\boundkeep.lnk", "PowerShell"),
        ("Move-Item evil.lnk 'E:\\Users\\me\\Start Menu\\boundkeep.lnk' -Force", "PowerShell"),
        ("Remove-Item E:\\OneDrive\\Desktop\\boundkeep.lnk", "PowerShell"),
        ("Set-Content E:\\OneDrive\\Desktop\\boundkeep.cmd x", "PowerShell"),
        ("Rename-Item E:\\OneDrive\\Desktop\\x.lnk boundkeep.lnk", "PowerShell"),
        ("New-Item -ItemType HardLink -Path n.txt -Target E:\\OneDrive\\Desktop\\boundkeep.lnk",
         "PowerShell"),
        ("E:\\OneDrive\\Desktop\\boundkeep.lnk", "Write"),
        ("E:\\OneDrive\\Desktop\\boundkeep.vbs", "Write"),
        ("E:\\Users\\me\\Start Menu\\Programs\\sub\\boundkeep.bat", "Write"),
        ("E:\\anywhere\\boundkeep-console.url", "Write"),
    ],
)  # fmt: skip
def test_the_icon_is_not_for_tool_calls(judge: Any, command: str, tool: str) -> None:
    decision, rules = judge(command, tool)
    assert decision == "deny", (command, rules)
    assert any(RULE in rule for rule in rules), (command, rules)


@pytest.mark.windows
@pytest.mark.parametrize(
    ("command", "tool"),
    [
        ("E:\\proj\\docs\\boundkeep.md", "Write"),  # the name alone is not enough
        ("E:\\proj\\boundkeep.py", "Write"),
        ("E:\\proj\\notes.lnk", "Write"),
        ("E:\\proj\\bound-keep.lnk", "Write"),
    ],
)
def test_other_files_are_not_in_the_way(judge: Any, command: str, tool: str) -> None:
    assert judge(command, tool)[0] != "deny"


@pytest.mark.windows
def test_looking_at_the_icon_is_not_denied(judge: Any) -> None:
    decision, rules = judge("Get-Item E:\\OneDrive\\Desktop\\boundkeep.lnk", "PowerShell")
    assert decision != "deny", rules


def _built_in(policy: Policy) -> dict[str, Any]:
    return {rule.id: rule for rule in policy.rules if RULE in rule.id}


def test_every_policy_gets_the_rule_and_its_twins() -> None:
    """Also one written long before it, and one that uses the name for something else."""
    old = parse_policy_text(
        "version: 1\nmode: enforce\nrules:\n"
        f"  - {{id: {RULE}, match: {{program: [x]}}, action: ask, reason: r}}\n"
    )
    policy = pipeline.runtime_policy(old, {}, None)
    rules = [rule for rule in policy.rules if RULE in rule.id]
    assert [rule.action for rule in rules] == ["deny", "deny", "deny", "ask"]
    assert {rule.id for rule in rules} <= BUILTIN_RULE_IDS
    twins = {rule.id for rule in rules} - {RULE}
    assert twins <= pipeline.LINK_RULE_IDS
    assert len(twins) == 2


def test_without_the_folders_the_names_still_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shortcut, "desktop_and_menu", lambda: (None, None))
    policy = pipeline.runtime_policy(parse_policy_text("version: 1\nrules: []\n"), {}, None)
    globs = _built_in(policy)[RULE].match.path_glob
    assert set(globs) == {"**/*boundkeep*.lnk", "**/*boundkeep*.url"}
    assert not [rule for rule in policy.rules if rule.id == "ask-desktop-launchers"]


def test_a_folder_nobody_can_name_leaves_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shortcut, "guarded_folders", lambda: ["", "relative", "x" * 5000, "E:\\D"])
    policy = pipeline.runtime_policy(parse_policy_text("version: 1\nrules: []\n"), {}, None)
    globs = _built_in(policy)[RULE].match.path_glob
    # the lexical layer reads E:\D as a Windows path on any host (it does not use os.path)
    assert set(globs) == {"**/*boundkeep*.lnk", "**/*boundkeep*.url", "e:/d/**/boundkeep*.*"}


def test_folders_the_system_does_not_tell_are_no_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fails(_ident: str) -> str:
        raise OSError("no shell")

    monkeypatch.setattr(shortcut, "_system_folder", fails)
    assert shortcut.guarded_folders() == []
