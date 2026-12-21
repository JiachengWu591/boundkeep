"""What the home page says about the protection (spec revision 75, §11 "首页"; threats S6, S10): one
way to break it per row of the spec's table, each made for real in a throwaway profile. Whatever
``boundkeep doctor`` fails, the page must not call "on"."""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")

from starlette.testclient import TestClient

from boundkeep import __version__, cli, doctor, install, ownhook, paths, shortcut
from boundkeep.doctor import FAIL, INFO, OK, WARN, Check
from boundkeep.policy import set_mode
from boundkeep.web import command, home
from boundkeep.web.app import create_app
from boundkeep.web.logindex import LogIndex
from boundkeep.web.security import Gate
from tests.helpers.console import Rig

MARK = "BKCANARY-not-for-the-page"
KINDS = {"endpoint.json", "installs.json", "policy.yaml"}


class Machine:
    """A profile with boundkeep installed by the real ``init``, and the daemon object of a Rig."""

    def __init__(self, root: Path, scope: str, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root, self.user, self.project = root, root / "user", root / "my project"
        for folder in (self.user, self.project, root / "pf"):
            folder.mkdir(parents=True)
        self.home = self.user / ".boundkeep"
        for name in ("USERPROFILE", "HOME"):
            monkeypatch.setenv(name, str(self.user))
        monkeypatch.setenv("PROGRAMFILES", str(root / "pf"))
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        self.rig = Rig(self.home, monkeypatch)
        self.scope = scope
        base = self.user if scope == "user" else self.project
        self.settings = base / ".claude" / "settings.json"
        self.local = self.project / ".claude" / "settings.local.json"
        self.settings.parent.mkdir(parents=True)
        self.settings.write_text(json.dumps({"note": MARK}), encoding="utf-8")
        argv = ["init", "--scope", scope, "--project-dir", str(self.project), "--web-approval"]
        assert cli.main(argv) == 0

    # -- what a test does to it --------------------------------------------------------------

    def edit(self, change: Callable[[dict[str, Any]], None], path: Path | None = None) -> None:
        path = path or self.settings
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        change(data)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    def own(self, data: dict[str, Any], event: str) -> dict[str, Any]:
        group: dict[str, Any] = data["hooks"][event][0]
        return group

    def record(self, change: Callable[[dict[str, Any]], None]) -> None:
        path = Path(paths.manifest_file(str(self.home)))
        data = json.loads(path.read_text(encoding="utf-8"))
        change(data["installs"][0])
        path.write_text(json.dumps(data), encoding="utf-8")

    def look(self) -> dict[str, Any]:
        return home.read_home(str(self.home))

    def doctor_fails(self) -> bool:
        found = doctor.run_checks(str(self.project), str(self.home))
        skip = {"hook-command", "claude-code", "git-bare-repository"}  # they start programs
        return any(check.status == FAIL and check.name not in skip for check in found)


@pytest.fixture(autouse=True)
def _only_this_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pipe, the registry and the programs of the computer the tests run on stay out of it."""
    monkeypatch.setattr(doctor, "_check_pipe_acl", lambda _endpoint: [])
    monkeypatch.setattr(doctor, "_managed_registry_value", lambda hive="HKLM": None)
    monkeypatch.setattr(doctor, "check_hook_command_self_test", lambda _layers: [])
    monkeypatch.setattr(doctor, "check_claude_code", list)
    monkeypatch.setattr(doctor, "check_git_bare_repository", list)
    monkeypatch.setattr(shortcut, "icon_folders", list)


def _restoring(root: Path, scope: str) -> Iterator[Machine]:
    """One real install for many tests: what a test changed is put back after it."""
    with pytest.MonkeyPatch.context() as patch:
        made = Machine(root, scope, patch)
        yield made


@pytest.fixture(scope="module")
def _user(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Machine]:
    yield from _restoring(tmp_path_factory.mktemp("user-level"), "user")


@pytest.fixture(scope="module")
def _project(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Machine]:
    yield from _restoring(tmp_path_factory.mktemp("project-level"), "project")


def _undone(made: Machine, monkeypatch: pytest.MonkeyPatch) -> Iterator[Machine]:
    for name in ("USERPROFILE", "HOME"):
        monkeypatch.setenv(name, str(made.user))
    monkeypatch.setenv("PROGRAMFILES", str(made.root / "pf"))
    monkeypatch.setenv(paths.HOME_ENV, str(made.home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setattr("boundkeep.ipc.client.call", made.rig._call)
    files = [made.settings, *(made.home / name for name in KINDS)]
    kept = {path: path.read_bytes() for path in files}
    made.rig.reachable = True
    yield made
    for path, data in kept.items():
        path.write_bytes(data)
    for path in (made.local, made.user / ".claude" / "settings.json"):
        if path not in kept and path.exists():
            path.unlink()
    made.rig.daemon._policy_key = False


@pytest.fixture
def user(_user: Machine, monkeypatch: pytest.MonkeyPatch) -> Iterator[Machine]:
    yield from _undone(_user, monkeypatch)


@pytest.fixture
def project(_project: Machine, monkeypatch: pytest.MonkeyPatch) -> Iterator[Machine]:
    yield from _undone(_project, monkeypatch)


# --------------------------------------------------------------------------- it works


def test_all_is_well(user: Machine) -> None:
    found = user.look()
    assert (found["state"], found["reasons"], found["mode"]) == ("on", [], "enforce")
    (one,) = found["installs"]
    assert (one["scope"], one["path"], one["folder"]) == ("user", str(user.settings), None)
    assert (found["stale"], found["version"]) == ([], __version__)
    assert not user.doctor_fails()


def test_a_project_level_install_names_its_folder(project: Machine) -> None:
    found = project.look()
    assert found["state"] == "on"
    assert found["installs"][0]["folder"] == str(project.project)
    assert not project.doctor_fails()


def test_only_writing_down(user: Machine) -> None:
    set_mode(paths.policy_file(str(user.home)), "audit-only")
    found = user.look()
    assert (found["state"], found["reasons"], found["mode"]) == ("audit-only", [], "audit-only")
    assert {"code": "enforce", "command": "boundkeep mode enforce"} in found["notes"]


# --------------------------------------------------------------------------- how it breaks


def _no_hooks(m: Machine) -> None:
    m.edit(lambda data: data.pop("hooks"))


def _one_event_less(m: Machine) -> None:
    m.edit(lambda data: data["hooks"].pop("PostToolUse"))


def _narrow(m: Machine) -> None:
    m.edit(lambda data: m.own(data, "PreToolUse").update(matcher="Bash"))


def _short_timeout(m: Machine) -> None:
    m.edit(lambda data: m.own(data, "PreToolUse")["hooks"][0].update(timeout=1))


def _other_handler(m: Machine) -> None:
    def change(data: dict[str, Any]) -> None:
        m.own(data, "PreToolUse")["hooks"][0]["args"][-1] = "post"

    m.edit(change)


def _interpreter_gone(m: Machine) -> None:
    gone = str(m.root / "gone" / "python.exe")

    def change(data: dict[str, Any]) -> None:
        for groups in data["hooks"].values():
            groups[0]["hooks"][0]["command"] = gone

    m.edit(change)
    m.record(lambda record: record.update(hook_command=gone))


def _other_home(m: Machine) -> None:
    other = str(m.root / "other")

    def swap(args: list[str]) -> None:
        args[args.index("--home") + 1] = other

    def change(data: dict[str, Any]) -> None:
        for groups in data["hooks"].values():
            swap(groups[0]["hooks"][0]["args"])

    m.edit(change)
    m.record(lambda record: swap(record["hook_args"]))


def _disabled(m: Machine) -> None:
    m.edit(lambda data: data.update(disableAllHooks=True))


def _disabled_locally(m: Machine) -> None:
    m.edit(lambda data: data.update(disableAllHooks=True), m.local)


def _disabled_for_the_user(m: Machine) -> None:
    m.edit(lambda data: data.update(disableAllHooks=True), m.user / ".claude" / "settings.json")


def _settings_gone(m: Machine) -> None:
    m.settings.unlink()


BROKEN_HOOKS: list[tuple[Callable[[Machine], None], str, str]] = [
    (_no_hooks, "hooks-missing", "both"),
    (_one_event_less, "hook-event-missing", "both"),
    (_narrow, "hook-matcher", "both"),
    (_short_timeout, "hook-altered", "both"),
    (_other_handler, "hook-altered", "both"),
    (_interpreter_gone, "hook-command", "both"),
    (_other_home, "hook-other-home", "both"),
    (_disabled, "hooks-disabled", "both"),
    (_settings_gone, "settings-gone", "both"),
    (_disabled_locally, "hooks-disabled", "project"),
    (_disabled_for_the_user, "hooks-disabled", "project"),
]


@pytest.mark.parametrize(
    ("scope", "breaks", "code"),
    [
        pytest.param(scope, breaks, code, id=f"{scope}-{breaks.__name__[1:]}")
        for breaks, code, where in BROKEN_HOOKS
        for scope in (("user", "project") if where == "both" else (where,))
    ],
)
def test_broken_hooks_are_off(
    request: pytest.FixtureRequest, scope: str, breaks: Callable[[Machine], None], code: str
) -> None:
    machine: Machine = request.getfixturevalue(scope)
    breaks(machine)
    found = machine.look()
    assert found["state"] == "off", found["reasons"]
    assert code in [reason["code"] for reason in found["reasons"]]
    assert machine.doctor_fails()


@pytest.mark.parametrize(
    ("value", "state", "code"),
    [
        ('{"disableAllHooks": true}', "off", "managed-disables"),
        ('{"allowManagedHooksOnly": true}', "off", "managed-only"),
        ("{", "unsure", "managed-unreadable"),
        (5, "unsure", "managed-unreadable"),
        (PermissionError("no"), "unsure", "managed-unreadable"),
        ("[]", "unsure", "managed-unreadable"),
        ("{}", "on", None),
        ('{"model": "x"}', "on", None),
        ('{"strictPluginOnlyCustomization": true}', "off", "managed-only"),
        ('{"strictPluginOnlyCustomization": ["skills", "hooks"]}', "off", "managed-only"),
        ('{"strictPluginOnlyCustomization": ["skills"]}', "on", None),
    ],
)
@pytest.mark.parametrize("place", ["registry", "file"])
@pytest.mark.windows
def test_the_administrators_settings(
    user: Machine,
    monkeypatch: pytest.MonkeyPatch,
    value: Any,
    state: str,
    code: str | None,
    place: str,
) -> None:
    if place == "registry":

        def read(hive: str = "HKLM") -> Any:
            if hive != "HKLM":
                return None
            if isinstance(value, Exception):
                raise value
            return value

        monkeypatch.setattr(doctor, "_managed_registry_value", read)
    else:
        path = user.root / "pf" / "ClaudeCode" / "managed-settings.json"
        path.parent.mkdir(exist_ok=True)
        if isinstance(value, str):
            path.write_text(value, encoding="utf-8")
        elif not path.is_dir():
            path.mkdir()
        request_end = path
    try:
        found = user.look()
        assert found["state"] == state, found["reasons"]
        assert [reason["code"] for reason in found["reasons"]] == ([code] if code else [])
        warned = [c for c in doctor.check_managed_settings() if c.status == WARN]
        assert bool(warned) is (code == "managed-unreadable")  # doctor says it too now
    finally:
        if place == "file":
            (os.rmdir if request_end.is_dir() else os.unlink)(request_end)


class Managed:
    """The places of an administrator's settings on a throwaway machine (review MH-2)."""

    def __init__(self, user: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
        self.registry: dict[str, str] = {}
        monkeypatch.setattr(
            doctor, "_managed_registry_value", lambda hive="HKLM": self.registry.get(hive)
        )
        self.folder = user.root / "pf" / "ClaudeCode"
        self.files = {
            "cache": user.user / ".claude" / "remote-settings.json",
            "file": self.folder / "managed-settings.json",
            "10": self.folder / "managed-settings.d" / "10-a.json",
            "20": self.folder / "managed-settings.d" / "20-b.json",
            "hidden": self.folder / "managed-settings.d" / ".30.json",
            "other": self.folder / "managed-settings.d" / "40.json.bak",
        }

    def put(self, place: str, **settings: Any) -> None:
        text = json.dumps(settings)
        if place in ("HKLM", "HKCU"):
            self.registry[place] = text
            return
        self.files[place].parent.mkdir(parents=True, exist_ok=True)
        self.files[place].write_text(text, encoding="utf-8")


@pytest.fixture
def managed(user: Machine, monkeypatch: pytest.MonkeyPatch) -> Iterator[Managed]:
    made = Managed(user, monkeypatch)
    yield made
    made.files["cache"].unlink(missing_ok=True)
    shutil.rmtree(made.folder, ignore_errors=True)


@pytest.mark.windows
@pytest.mark.parametrize("key", ["disableAllHooks", "allowManagedHooksOnly"])
@pytest.mark.parametrize("place", ["cache", "HKLM", "file", "10", "20", "HKCU"])
def test_every_place_of_the_administrator_is_looked_at(
    user: Machine, managed: Managed, place: str, key: str
) -> None:
    managed.put(place, **{key: True})
    found = user.look()
    code = "managed-disables" if key == "disableAllHooks" else "managed-only"
    assert (found["state"], found["reasons"][0]["code"]) == ("off", code)
    assert user.doctor_fails()


@pytest.mark.windows
def test_what_claude_code_does_not_read_does_not_count(user: Machine, managed: Managed) -> None:
    for place in ("hidden", "other"):
        managed.put(place, disableAllHooks=True)
    assert user.look()["state"] == "on"


@pytest.mark.windows
def test_a_later_file_replaces_what_an_earlier_one_says(user: Machine, managed: Managed) -> None:
    managed.put("file", allowManagedHooksOnly=True)
    managed.put("10", allowManagedHooksOnly=False)
    assert user.look()["state"] == "on"
    managed.put("20", allowManagedHooksOnly=True)
    assert user.look()["state"] == "off"


@pytest.mark.windows
def test_the_names_of_the_files_give_their_order(
    user: Machine, managed: Managed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not the order in which the folder happens to list them."""
    managed.put("10", allowManagedHooksOnly=True)
    managed.put("20", allowManagedHooksOnly=False)
    real = os.listdir
    monkeypatch.setattr(os, "listdir", lambda path=".": sorted(real(path), reverse=True))
    assert user.look()["state"] == "on"


@pytest.mark.windows
def test_lists_of_the_files_are_joined(user: Machine, managed: Managed) -> None:
    managed.put("10", strictPluginOnlyCustomization=["hooks"])
    managed.put("20", strictPluginOnlyCustomization=["skills"])
    assert user.look()["state"] == "off"


@pytest.mark.windows
def test_a_place_that_counts_less_leaves_it_open(user: Machine, managed: Managed) -> None:
    """By default Claude Code takes the first place that says anything, but it can be told to join
    them: neither "works" nor "does not" would be true."""
    managed.put("HKLM", model="x")
    managed.put("10", allowManagedHooksOnly=True)
    found = user.look()
    assert (found["state"], found["reasons"][0]["code"]) == ("unsure", "managed-unclear")
    managed.put("HKLM", allowManagedHooksOnly=True)
    assert user.look()["state"] == "off"
    managed.registry["HKLM"] = "{}"  # says nothing, so the files are the first
    assert user.look()["reasons"][0]["code"] == "managed-only"


@pytest.mark.windows
def test_the_copy_of_the_server_may_hold_them_deeper(user: Machine, managed: Managed) -> None:
    managed.put("cache", settings={"disableAllHooks": True}, uuid="x")
    assert user.look()["state"] == "off"


@pytest.mark.windows
def test_the_copy_next_to_the_configuration_counts_too(
    user: Machine, managed: Managed, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "remote-settings.json").write_text('{"disableAllHooks": true}', encoding="utf-8")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    codes = [check.code for check in doctor.check_managed_settings()]
    assert codes == ["managed-disables"]


# ------------------------------------------------------------- which settings file is the user's


def test_another_configuration_folder_without_hooks_is_off(
    user: Machine, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Review MH-1: the page looked at the file of the install, Claude Code reads the other one."""
    (tmp_path / "settings.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    found = user.look()
    assert found["state"] == "off"
    (reason,) = [r for r in found["reasons"] if r["code"] == "config-dir-unprotected"]
    assert reason["command"] == "boundkeep init --scope user --web-approval"
    assert user.doctor_fails()


def test_with_hooks_in_both_folders_the_one_in_use_speaks(
    user: Machine, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    other = tmp_path / "other"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(other))
    assert cli.main(["init", "--scope", "user", "--web-approval"]) == 0
    found = user.look()
    assert (found["state"], found["installs"][0]["path"]) == ("on", str(other / "settings.json"))
    user.settings.write_text("{}", encoding="utf-8")  # the hooks of the other one are gone
    assert user.look()["state"] == "on"
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    found = user.look()
    assert (found["state"], found["installs"][0]["path"]) == ("off", str(user.settings))


@pytest.mark.parametrize("scope", ["user", "project"])
@pytest.mark.parametrize("variable", [None, "empty", "no-folder", "relative", "switched-off"])
def test_what_doctor_fails_is_never_called_protected(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    scope: str,
    variable: str | None,
) -> None:
    """The promise the review found broken, over the environments the page can be started in."""
    machine: Machine = request.getfixturevalue(scope)
    if variable is not None:
        where = {"relative": "some/where", "no-folder": str(tmp_path / "no")}
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", where.get(variable, str(tmp_path)))
    if variable == "switched-off":
        (tmp_path / "settings.json").write_text('{"disableAllHooks": true}', encoding="utf-8")
    if machine.doctor_fails():
        assert machine.look()["state"] != "on"


def test_an_install_elsewhere_is_unsure_where_the_variable_is_not_set(
    user: Machine, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Only a terminal that sets the variable is protected then; the page cannot see which."""
    other = tmp_path / "other"
    manifest = Path(paths.manifest_file(str(user.home)))
    with monkeypatch.context() as patch:
        patch.setenv("CLAUDE_CONFIG_DIR", str(other))
        assert cli.main(["init", "--scope", "user"]) == 0
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["installs"] = [i for i in data["installs"] if i["settings_path"].startswith(str(other))]
    manifest.write_text(json.dumps(data), encoding="utf-8")
    found = user.look()
    assert (found["state"], found["reasons"][0]["code"]) == ("unsure", "config-dir-elsewhere")


@pytest.mark.windows
def test_a_folder_name_is_one_word_for_powershell() -> None:
    """Review MH-7: a curly quote ended the string, and what came after it was a command."""
    names = [
        "C:\\x\u2019; Write-Output CANARY; \u2019y", "C:\\it's", "C:\\a\u2018b\u201bc", "C:\\a''b",
        "C:\\\u201a\u2019'q", "C:\\a b$(x)`n", "C:\\plain_1.2-x", "C:\\\u201cq\u201d",
    ]  # fmt: skip
    lines = "\n".join(f"Show {install.quoted(name)}" for name in names)
    script = (
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n"
        "function Show { $args.Count; [Convert]::ToBase64String("
        "[Text.Encoding]::UTF8.GetBytes([string]$args[0])) }\n" + lines
    )
    coded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-EncodedCommand", coded], capture_output=True, check=True
    )
    said = done.stdout.decode("ascii").split()
    assert said == [
        part for name in names for part in ("1", base64.b64encode(name.encode()).decode("ascii"))
    ]


def _bad_hash(m: Machine) -> None:
    m.record(lambda record: record["hook_files"][0].update(sha256="0" * 64))


def _unreadable_settings(m: Machine) -> None:
    m.settings.write_text("{", encoding="utf-8")


def _bom(m: Machine) -> None:
    m.settings.write_bytes(b"\xef\xbb\xbf" + m.settings.read_bytes())


def _manifest(m: Machine) -> None:
    Path(paths.manifest_file(str(m.home))).write_text("{", encoding="utf-8")


@pytest.mark.parametrize(
    ("breaks", "code"),
    [
        (_bad_hash, "hook-files-changed"),
        (_unreadable_settings, "settings-unreadable"),
        (_bom, "settings-bom"),
        (_manifest, "manifest-unreadable"),
    ],
)
def test_what_cannot_be_told_is_unsure(
    user: Machine, breaks: Callable[[Machine], None], code: str
) -> None:
    breaks(user)
    found = user.look()
    assert (found["state"], found["reasons"][0]["code"]) == ("unsure", code)
    assert user.doctor_fails()


def test_a_check_that_crashes_is_unsure(user: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    def fails(*_args: Any) -> Any:
        raise RuntimeError("of all things")

    for name in ("check_files", "check_policy", "check_managed_settings", "check_layer"):
        with monkeypatch.context() as patch:
            patch.setattr(doctor, name, fails)
            found = user.look()
        assert (found["state"], found["reasons"][0]["code"]) == ("unsure", "crashed"), name


def test_a_crash_over_another_settings_file_of_the_folder_is_unsure_too(
    project: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """That file could switch the hooks of this one off, and nobody could look."""
    real = doctor.check_layer

    def fails(layer: Any, record: Any) -> Any:
        if layer.path != str(project.settings):
            raise RuntimeError("of all things")
        return real(layer, record)

    monkeypatch.setattr(doctor, "check_layer", fails)
    found = project.look()
    assert (found["state"], found["reasons"][0]["code"]) == ("unsure", "crashed")


def test_without_an_answer_every_call_asks(user: Machine) -> None:
    user.rig.reachable = False
    found = user.look()
    assert (found["state"], found["mode"]) == ("asks", None)
    assert found["reasons"][0]["code"] == "daemon-unreachable"
    assert found["reasons"][0]["command"] in ("boundkeep app", "boundkeep serve")
    assert user.doctor_fails()


def test_a_policy_nobody_can_read(user: Machine) -> None:
    Path(paths.policy_file(str(user.home))).write_text("mode: [", encoding="utf-8")
    found = user.look()
    assert (found["state"], found["reasons"][0]["code"]) == ("asks", "policy-unreadable")
    assert user.doctor_fails()


def test_the_policy_the_daemon_has_counts(user: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    """The file may be fine again while the daemon still has an error, or the other way round."""
    real = user.rig.daemon._status_text
    monkeypatch.setattr(user.rig.daemon, "_status_text", lambda: f"{real()}; policy error: {MARK}")
    found = user.look()
    assert (found["state"], found["reasons"][0]["code"]) == ("asks", "policy-unreadable")
    assert MARK not in json.dumps(found)


# --------------------------------------------------------------------------- the verdict itself

GOOD = [Check(name, OK, "") for name in sorted(home.NEEDED)]


def test_on_is_never_what_is_left_over() -> None:
    assert home.judge(GOOD, "enforce") == ("on", [])
    assert home.judge(GOOD, "audit-only") == ("audit-only", [])
    for missing in range(len(GOOD)):
        rest = GOOD[:missing] + GOOD[missing + 1 :]
        assert home.judge(rest, "enforce") == ("unsure", ["not-checked"]), GOOD[missing]
        assert home.judge(rest, "audit-only")[0] == "unsure"
    assert home.judge([], "enforce")[0] == "unsure"
    for mode in (None, "", "ENFORCE", "learning"):
        assert home.judge(GOOD, mode) == ("unsure", ["mode-unknown"])


@pytest.mark.parametrize("mode", ["enforce", "audit-only", None])
def test_a_failure_nobody_knows_is_unsure(mode: str | None) -> None:
    for code in ("", "something-new"):
        bad = Check("settings:user", FAIL, MARK, code=code)
        state, codes = home.judge([*GOOD, bad], mode)
        assert (state, codes) == ("unsure", [code or "other:settings"])


def test_the_worst_comes_first() -> None:
    def fail(code: str) -> Check:
        return Check("settings:user", FAIL, "", code=code)

    asks, unsure, off = fail("daemon-unreachable"), fail("crashed"), fail("hooks-missing")
    assert home.judge([*GOOD, asks, unsure, off], "enforce") == (
        "off", ["hooks-missing", "crashed", "daemon-unreachable"],
    )  # fmt: skip
    assert home.judge([*GOOD, asks, unsure], "enforce")[0] == "unsure"
    assert home.judge([*GOOD, asks], "audit-only")[0] == "asks"


def test_a_mere_warning_changes_nothing() -> None:
    for status in (WARN, INFO):
        more = Check("settings:user", status, "", code="hook-files-changed")
        assert home.judge([*GOOD, more], "enforce") == ("on", [])


def test_every_code_of_doctor_has_its_words() -> None:
    source = Path(doctor.__file__).read_text(encoding="utf-8")
    texts = json.loads(
        (Path(home.__file__).parent / "static" / "text.json").read_text(encoding="utf-8")
    )["texts"]
    source += Path(home.__file__).read_text(encoding="utf-8").partition("def judge")[2]
    used = {code for code in home.OFF | home.ASKS | home.OPEN_WARNINGS if f'"{code}"' in source}
    assert used == home.OFF | home.ASKS | home.OPEN_WARNINGS  # none is only in the list
    own = {"not-installed", "manifest-unreadable", "not-checked", "mode-unknown", "crashed"}
    own |= {"config-dir-elsewhere"}
    for code in used | own | {"hook-files-changed", "settings-unreadable", "settings-bom"}:
        assert f"r-{code}" in texts, code
    words = Path(home.__file__).read_text(encoding="utf-8")
    for key in texts:
        if key.startswith("n-"):
            assert f'"{key[2:]}"' in words, key


# --------------------------------------------------------------------------- several installs


def test_nothing_installed(boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    boundkeep_home.mkdir()
    found = home.read_home(str(boundkeep_home))
    assert (found["state"], found["installs"]) == ("off", [])
    assert found["reasons"][0]["code"] == "not-installed"


def _second(m: Machine, folder: Path, *, exists: bool) -> None:
    """One more install record, for ``folder``."""
    if exists:
        (folder / ".claude").mkdir(parents=True, exist_ok=True)
    path = paths.manifest_file(str(m.home))
    (first, *_rest) = install.load_manifest(path)
    more = install.InstallRecord(
        settings_path=str(folder / ".claude" / "settings.json"),
        scope="project",
        created_file=True,
        hook_command=first.hook_command,
        hook_args=first.hook_args,
        post_matcher=first.post_matcher,
        installed_at=first.installed_at,
        events=first.events,
    )
    install.save_manifest(path, [more, first])


def test_the_install_for_every_folder_speaks_first(user: Machine, tmp_path: Path) -> None:
    _second(user, tmp_path / "blog", exists=True)  # its hooks are not there
    found = user.look()
    assert found["state"] == "on"
    assert [(i["scope"], i["state"]) for i in found["installs"]] == [
        ("user", "on"), ("project", "off"),
    ]  # fmt: skip


def test_without_one_the_worst_speaks(project: Machine, tmp_path: Path) -> None:
    _second(project, tmp_path / "blog", exists=True)
    found = project.look()
    assert found["state"] == "off"
    assert found["installs"][0]["folder"] == str(tmp_path / "blog")


def test_a_record_of_a_folder_that_is_gone_is_only_old(project: Machine, tmp_path: Path) -> None:
    gone = tmp_path / "it's gone"
    _second(project, gone, exists=False)
    found = project.look()
    assert found["state"] == "on"
    (old,) = found["stale"]
    assert old["folder"] == str(gone)
    assert old["command"].startswith("boundkeep uninstall --project-dir '")
    if os.name == "nt":
        assert "it''s gone" in old["command"]  # as PowerShell writes a quote in a string


def test_anothers_layer_counts_only_for_what_it_can_do(project: Machine) -> None:
    """The user's own settings file has no hooks of ours: that is no fault of this install."""
    project.edit(lambda data: data.update(model="x"), project.user / ".claude" / "settings.json")
    assert project.look()["state"] == "on"


# --------------------------------------------------------------------------- commands and notes


@pytest.mark.parametrize(
    ("scope", "approval", "launcher", "expected"),
    [
        ("user", True, False, "boundkeep init --scope user --web-approval"),
        ("user", False, True, "boundkeep init --scope user --hook-style launcher"),
        ("project", False, False, "boundkeep init --project-dir"),
    ],
)
def test_the_command_to_install_again(
    tmp_path: Path, scope: str, approval: bool, launcher: bool, expected: str
) -> None:
    folder = tmp_path / "a folder"
    record = install.InstallRecord(
        settings_path=str(folder / ".claude" / "settings.json"),
        scope=scope,
        created_file=False,
        # a path of this machine: on Linux os.path does not split a written C:\x\...
        hook_command=str(tmp_path / "x" / ("boundkeep-hook.exe" if launcher else "python.exe")),
        hook_args=(),
        post_matcher="*",
        installed_at="2026-12-18T00:00:00Z",
        events=(*ownhook.BASE_EVENTS, *(("PermissionRequest",) if approval else ())),
    )
    said = home.init_command(record)
    assert said.startswith(expected)
    if scope == "project":
        assert said == f"{expected} '{folder}'"
    # and the command line takes it
    words = [w.strip("'") for w in said.replace(f"'{folder}'", "FOLDER").split()[1:]]
    assert isinstance(cli.build_parser().parse_args(words), argparse.Namespace)


def _codes(found: dict[str, Any]) -> list[str]:
    return [note["code"] for note in found["notes"]]


def _status(m: Machine, monkeypatch: pytest.MonkeyPatch, **more: str) -> None:
    """The daemon says the same as ever, but for ``more``."""
    real = m.rig.daemon._status_text

    def text() -> str:
        said = real()
        for key, value in more.items():
            start = said.index(f"{key}=")
            end = said.find("; ", start)
            said = said[:start] + f"{key}={value}" + (said[end:] if end >= 0 else "")
        return said

    monkeypatch.setattr(m.rig.daemon, "_status_text", text)


def test_nothing_to_note(user: Machine) -> None:
    assert set(_codes(user.look())) <= {"warnings"}


@pytest.mark.parametrize(
    ("said", "code"),
    [
        ({"version": "0.2.9"}, "version"),
        ({"llm": "openai_compatible", "llm_key": "missing"}, "llm-key"),
        ({"llm": "openai_compatible", "web_console": "open"}, "llm-paused"),
        ({"project_marks": "3"}, "marks"),
        ({"config_dir": "D:\\elsewhere"}, "config-dir"),
    ],
)
def test_what_is_good_to_know(
    user: Machine, monkeypatch: pytest.MonkeyPatch, said: dict[str, str], code: str
) -> None:
    _status(user, monkeypatch, **said)
    found = user.look()
    assert code in _codes(found)
    assert found["state"] == "on"  # a note changes no verdict


def test_an_older_daemon_is_noted(user: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    real = user.rig.daemon._status_text
    monkeypatch.setattr(
        user.rig.daemon, "_status_text", lambda: real().replace(f"version={__version__}; ", "")
    )
    (note,) = [n for n in user.look()["notes"] if n["code"].startswith("version")]
    assert note == {
        "code": "version-unknown", "installed": __version__, "command": "boundkeep stop",
    }  # fmt: skip


def test_the_configuration_folder_of_the_install_is_the_right_one(
    user: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``boundkeep app`` gives it to the daemon; it must not be noted as a difference then."""
    _status(user, monkeypatch, config_dir=str(user.user / ".claude"))
    assert "config-dir" not in _codes(user.look())


def test_no_approval_hook_is_noted_while_a_console_is_open(
    user: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    user.record(lambda record: record["events"].remove("PermissionRequest"))
    assert "no-approval-hook" not in _codes(user.look())
    _status(user, monkeypatch, web_console="open")
    (note,) = [n for n in user.look()["notes"] if n["code"] == "no-approval-hook"]
    assert note["command"] == "boundkeep init --scope user --web-approval"


def test_a_changed_icon_is_noted(user: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        shortcut, "states", lambda _home: [("C:\\a.lnk", "ok"), ("C:\\b.lnk", "changed")]
    )
    (note,) = [n for n in user.look()["notes"] if n["code"].startswith("icon")]
    assert (note["code"], note["path"]) == ("icon-changed", "C:\\b.lnk")

    def unreadable(_home: str) -> Any:
        raise shortcut.ShortcutError("no")

    monkeypatch.setattr(shortcut, "states", unreadable)
    assert "icons-unreadable" in _codes(user.look())


# --------------------------------------------------------------------------- over HTTP


def test_one_look_every_two_seconds(tmp_path: Path) -> None:
    looks: list[str] = []
    clock = [100.0]

    def read(where: str) -> dict[str, Any]:
        looks.append(where)
        return {"state": "on", "n": len(looks)}

    reader = home.HomeReader("H", read=read, clock=lambda: clock[0])
    assert [reader()["n"], reader()["n"]] == [1, 1]
    clock[0] += home.CACHE_S
    assert reader()["n"] == 1
    clock[0] += 0.1
    assert reader()["n"] == 2
    assert looks == ["H", "H"]


def test_a_look_that_fails_is_unsure() -> None:
    def fails(_home: str) -> dict[str, Any]:
        raise RuntimeError(MARK)

    found = home.HomeReader("H", read=fails)()
    assert found["state"] == "unsure"
    assert MARK not in json.dumps(found)


def _client(m: Machine, **more: Any) -> TestClient:
    gate = Gate()
    app = create_app(LogIndex(paths.audit_log_file(str(m.home))), port=50123, gate=gate, **more)
    client = TestClient(app, base_url="http://127.0.0.1:50123", follow_redirects=False)
    assert client.get("/api/home").status_code == 401  # before the login
    client.get(f"/login?token={gate.token}")
    return client


def test_the_answer_holds_nothing_of_a_file(user: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOUNDKEEP_LLM_API_KEY", MARK)
    policy = Path(paths.policy_file(str(user.home)))
    policy.write_text(policy.read_text(encoding="utf-8") + f"\n# {MARK}\n", encoding="utf-8")
    client = _client(user, home=home.HomeReader(str(user.home)), lang="zh")
    for breaks in (lambda _m: None, _no_hooks, _bad_hash, _unreadable_settings):
        breaks(user)
        text = json.dumps(home.read_home(str(user.home)))
        assert MARK not in text
    answer = client.get("/api/home")
    assert answer.status_code == 200
    assert MARK not in answer.text
    assert client.get("/api/page").json() == {"home": True, "control": False, "lang": "zh"}
    assert client.post("/api/home").status_code == 405
    foreign = {"origin": "http://127.0.0.1:1"}
    assert client.get("/api/home", headers=foreign).status_code == 403


def test_there_is_no_home_page_without_it(user: Machine) -> None:
    client = _client_without_home(user)
    assert client.get("/api/home").status_code == 404
    assert client.get("/api/page").json()["home"] is False


def _client_without_home(m: Machine) -> TestClient:
    gate = Gate()
    app = create_app(LogIndex(paths.audit_log_file(str(m.home))), port=50123, gate=gate)
    client = TestClient(app, base_url="http://127.0.0.1:50123", follow_redirects=False)
    client.get(f"/login?token={gate.token}")
    return client


def test_not_on_another_address_and_not_for_another_log(boundkeep_home: Path) -> None:
    parse = cli.build_parser().parse_args
    assert command.home_page(parse(["web"])) is not None
    assert command.home_page(parse(["web", "--control"])) is not None
    assert command.home_page(parse(["web", "--unsafe-bind", "0.0.0.0"])) is None  # noqa: S104
    assert command.home_page(parse(["web", "--log", "x.jsonl"])) is None
    with pytest.raises(ValueError, match="only for 127"):
        create_app(LogIndex("x"), port=1, gate=Gate(), extra_host="192.0.2.1", home=lambda: {})


def test_doctor_does_not_print_the_codes(user: Machine, capsys: Any) -> None:
    doctor.run(argparse.Namespace(project_dir=str(user.project), json=True))
    for check in json.loads(capsys.readouterr().out):
        assert set(check) == {"name", "status", "detail", "fix"}
