"""``boundkeep app``: who may start it, the first setup, the window of the page and when it all ends
(spec revision 75). The real thing, with a terminal window and a browser, is
``scripts/smoke_app.py``."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import string
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from boundkeep import app, apptext, background, cli, install, paths, shortcut, trust
from boundkeep.policy import load_policy, write_default_policy
from boundkeep.web import command
from tests.helpers.console import Rig

pytestmark = pytest.mark.windows
SRC = Path(app.__file__).parent
SYSTEM_LANGUAGE = apptext.system_language  # conftest.py replaces it for every test


def _args(*more: str) -> argparse.Namespace:
    return cli.build_parser().parse_args(["app", "--lang", "en", *more])


@pytest.fixture(autouse=True)
def _nothing_real(monkeypatch: pytest.MonkeyPatch) -> None:
    """No icon on the real desktop, no browser and no daemon process, whatever a test forgets."""

    def never(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("a test started something real")

    for name in trust.AGENT_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(shortcut, "icon_folders", never)
    monkeypatch.setattr(app, "open_window", never)
    monkeypatch.setattr(background, "ensure_daemon", never)
    monkeypatch.setattr(app, "window_is_ours", lambda: False)


@pytest.fixture
def person(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(sys, "platform", "win32")


class Typist:
    """Answers the questions of the terminal, in order; what was asked is kept."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, answers: list[str]) -> None:
        self.answers = answers
        self.asked: list[str] = []
        monkeypatch.setattr("builtins.input", self)

    def __call__(self, question: str) -> str:
        self.asked.append(question)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)


# --------------------------------------------------------------------------- who may


def test_not_inside_claude_code(
    person: None, boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    for name in trust.AGENT_ENV:
        monkeypatch.setenv(name, "1")
        for more in ((), ("--shortcut",)):
            assert app.cmd_app(_args(*more)) == app.EXIT_PROBLEM
            assert name in capsys.readouterr().err
        monkeypatch.delenv(name)
    assert not boundkeep_home.exists()


def test_not_without_a_console(
    person: None, boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    monkeypatch.setattr(trust, "_stdin_is_tty", lambda: False)
    assert app.cmd_app(_args()) == app.EXIT_PROBLEM
    assert "interactive terminal" in capsys.readouterr().err
    assert not boundkeep_home.exists()


def test_elsewhere_it_names_the_two_commands(
    person: None, boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert app.cmd_app(_args()) == app.EXIT_PROBLEM
    said = capsys.readouterr().err
    assert "boundkeep serve" in said
    assert "boundkeep web --control" in said
    assert not boundkeep_home.exists()


def test_without_the_web_components(
    person: None, boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    assert app.cmd_app(_args()) == app.EXIT_PROBLEM
    assert "boundkeep[web]" in capsys.readouterr().err
    assert not boundkeep_home.exists()


@pytest.mark.parametrize(("ours", "waits"), [(True, 1), (False, 0)])
def test_a_window_that_would_close_waits_after_a_failure(
    person: None, monkeypatch: pytest.MonkeyPatch, ours: bool, waits: int
) -> None:
    monkeypatch.setattr(app, "window_is_ours", lambda: ours)
    monkeypatch.setattr(app, "_run", lambda *_a: app.EXIT_PROBLEM)
    typist = Typist(monkeypatch, [])
    assert app.cmd_app(_args()) == app.EXIT_PROBLEM
    assert len(typist.asked) == waits
    monkeypatch.setattr(app, "_run", lambda *_a: app.EXIT_OK)
    assert app.cmd_app(_args()) == app.EXIT_OK
    assert len(typist.asked) == waits


def test_whose_window_it_is(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()
    monkeypatch.setattr(sys, "platform", "win32")
    me, parent = os.getpid(), os.getppid()
    attached: set[int] = {me}
    monkeypatch.setattr(app, "_console_processes", lambda: attached)
    monkeypatch.setattr(app, "_program_of", lambda _pid: sys.executable)
    assert app.window_is_ours()
    attached = {me, parent}  # the python.exe of the virtual environment
    assert app.window_is_ours()
    attached = {me, parent, 4}
    assert not app.window_is_ours()
    attached = {me, parent + 1}
    assert not app.window_is_ours()
    attached = {me, parent}
    for other in ("C:\\Windows\\System32\\cmd.exe", None):  # typed into a shell
        monkeypatch.setattr(app, "_program_of", lambda _pid, other=other: other)
        assert not app.window_is_ours()


@pytest.mark.windows
def test_the_programs_of_processes_are_found() -> None:
    found = app._program_of(os.getpid())
    assert found is not None
    assert os.path.isfile(found)
    assert app._program_of(0) is None


# --------------------------------------------------------------------------- the words


def _placeholders(text: str) -> set[str]:
    return {name for _t, name, _s, _c in string.Formatter().parse(text) if name}


def test_every_text_is_there_in_both_languages() -> None:
    for key, texts in apptext.TEXT.items():
        assert set(texts) == set(apptext.LANGS), key
        assert _placeholders(texts["en"]) == _placeholders(texts["zh"]), key
        assert re.search(r"[\u4e00-\u9fff]", texts["zh"]), key
        assert not re.search(r"[\u4e00-\u9fff]", texts["en"]), key
        # a command is the same word for word
        assert set(re.findall(r"'(boundkeep [^']+)'", texts["en"])) == set(
            re.findall(r"'(boundkeep [^']+)'", texts["zh"])
        ), key


def test_every_text_is_used_and_exists() -> None:
    places = ("app.py", "web/command.py", "web/control.py", "web/confirm.py", "web/editor.py")
    source = "".join((SRC / name).read_text(encoding="utf-8") for name in places)
    assert {key for key in apptext.TEXT if f'"{key}"' not in source} == {
        "mode-audit-only", "mode-enforce", "over-replaced", "over-silent",  # put together
    }  # fmt: skip
    for key in re.findall(r'\b(?:say|words|self\._say|self\.say)\(\s*"([^"]+)"', source):
        assert key in apptext.TEXT or " " in key, key  # the editor's _say prints a line


def test_the_language() -> None:
    assert apptext.Say("zh").lang == "zh"
    assert apptext.Say("en").lang == "en"
    assert apptext.Say(None).lang == apptext.system_language()
    assert cli.build_parser().parse_args(["app"]).lang is None


@pytest.mark.windows
@pytest.mark.parametrize(
    ("found", "lang"),
    [(0x0804, "zh"), (0x0404, "zh"), (0x0C04, "zh"), (0x0409, "en"), (0x0411, "en"), (0, "en")],
)
def test_the_display_language_decides(
    monkeypatch: pytest.MonkeyPatch, found: int, lang: str
) -> None:
    class Kernel:
        @staticmethod
        def GetUserDefaultUILanguage() -> int:
            return found

    monkeypatch.setattr(apptext.ctypes, "WinDLL", lambda _name: Kernel)
    assert SYSTEM_LANGUAGE() == lang


# --------------------------------------------------------------------------- the first setup


class Setup:
    """A throwaway profile, and ``cmd_init`` replaced by a look at what is there already."""

    def __init__(self, root: Path, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.home, self.user = home, root / "user"
        self.user.mkdir()
        for name in ("USERPROFILE", "HOME"):
            monkeypatch.setenv(name, str(self.user))
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        self.monkeypatch = monkeypatch
        self.init: list[argparse.Namespace] = []
        self.modes: list[str] = []
        self.result = 0
        monkeypatch.setattr(cli, "cmd_init", self._init)

    def _init(self, args: argparse.Namespace) -> int:
        self.init.append(args)
        self.modes.append(load_policy(paths.policy_file(str(self.home))).mode)
        return self.result

    def run(self, *answers: str) -> tuple[int, Typist]:
        typist = Typist(self.monkeypatch, list(answers))
        return app.first_setup(str(self.home), apptext.Say("en")), typist

    @property
    def untouched(self) -> bool:
        return not self.init and not self.home.exists() and not any(self.user.iterdir())


@pytest.fixture
def setup(tmp_path: Path, boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch) -> Setup:
    return Setup(tmp_path, boundkeep_home, monkeypatch)


def test_the_defaults(setup: Setup, capsys: Any) -> None:
    result, typist = setup.run("", "", "", "yes")
    assert (result, typist.answers) == (app.EXIT_OK, [])
    (args,) = setup.init
    assert (args.scope, args.web_approval, args.next_steps) == ("user", True, False)
    assert not args.reset_policy
    assert setup.modes == ["audit-only"]  # there before the hooks, with its mode
    said = capsys.readouterr().out
    assert str(setup.user / ".claude" / "settings.json") in said
    assert str(setup.home) in said
    assert said.index("This will be written") < said.index("The setup is done")


def test_the_other_answers(setup: Setup, tmp_path: Path) -> None:
    project = tmp_path / "my project"
    project.mkdir()
    result, _typist = setup.run("2", f'"{project}"', "2", "2", "YES")
    assert result == app.EXIT_OK
    (args,) = setup.init
    assert (args.scope, args.project_dir, args.web_approval) == ("project", str(project), False)
    assert setup.modes == ["enforce"]


@pytest.mark.parametrize(
    "answers",
    [
        [],
        ["1"],
        ["1", "1"],
        ["1", "1", "1"],
        ["1", "1", "1", "no"],
        ["1", "1", "1", "y"],
        ["1", "1", "1", ""],
        ["3", "x", "0"],
        ["2"],
        ["2", "", "relative\\path", "C:\\no\\such\\folder"],
    ],
)
def test_without_a_yes_nothing_is_written(setup: Setup, answers: list[str], capsys: Any) -> None:
    result, _typist = setup.run(*answers)
    assert result == app.EXIT_PROBLEM
    assert setup.untouched
    assert "Nothing was changed" in capsys.readouterr().out


def test_a_slip_of_the_finger_is_asked_again(setup: Setup, tmp_path: Path) -> None:
    result, typist = setup.run("7", "2", "nowhere", str(tmp_path), "1", "1", "yes")
    assert (result, typist.answers) == (app.EXIT_OK, [])
    assert setup.init[0].project_dir == str(tmp_path)


def test_the_users_own_folder_is_not_one_project(setup: Setup, capsys: Any) -> None:
    """Its settings file is the one for every folder."""
    result, _typist = setup.run("2", str(setup.user), str(setup.user), str(setup.user))
    assert result == app.EXIT_PROBLEM
    assert "choose 1" in capsys.readouterr().out
    assert setup.untouched


def test_a_policy_that_is_there_keeps_its_mode(setup: Setup, capsys: Any) -> None:
    setup.home.mkdir()
    path = Path(paths.policy_file(str(setup.home)))
    write_default_policy(str(path))
    before = path.read_bytes()
    result, typist = setup.run("1", "1", "yes")  # one question less
    assert (result, typist.answers) == (app.EXIT_OK, [])
    assert setup.modes == ["enforce"]
    assert path.read_bytes() == before
    assert "enforce" in capsys.readouterr().out


def test_a_policy_nobody_can_read_stops_it(setup: Setup, capsys: Any) -> None:
    setup.home.mkdir()
    path = Path(paths.policy_file(str(setup.home)))
    path.write_text("mode: [", encoding="utf-8")
    result, _typist = setup.run("1", "1", "yes", "yes")
    assert result == app.EXIT_PROBLEM
    assert setup.init == []
    assert "--reset-policy" in capsys.readouterr().err
    assert path.read_text(encoding="utf-8") == "mode: ["


def test_settings_nobody_can_read_stop_it_before_anything_is_written(
    setup: Setup, capsys: Any
) -> None:
    settings = setup.user / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text("{", encoding="utf-8")
    result, _typist = setup.run("1", "1", "1", "yes")
    assert result == app.EXIT_PROBLEM
    assert (setup.init, setup.home.exists()) == ([], False)
    assert "Nothing was changed" in capsys.readouterr().out


def test_an_unusable_configuration_directory_stops_it(setup: Setup, capsys: Any) -> None:
    setup.monkeypatch.setenv("CLAUDE_CONFIG_DIR", "relative")
    result, _typist = setup.run("1", "1", "1", "yes")
    assert result == app.EXIT_PROBLEM
    assert setup.untouched
    assert "CLAUDE_CONFIG_DIR" in capsys.readouterr().err


def test_a_folder_can_be_protected_without_a_usable_one(setup: Setup, tmp_path: Path) -> None:
    setup.monkeypatch.setenv("CLAUDE_CONFIG_DIR", "relative")
    assert setup.run("2", str(tmp_path), "1", "1", "yes")[0] == app.EXIT_OK


def test_a_setup_that_fails_says_what_is_there(setup: Setup, capsys: Any) -> None:
    setup.result = 1
    result, _typist = setup.run("1", "1", "1", "yes")
    assert result == app.EXIT_PROBLEM
    assert "the hooks are not" in capsys.readouterr().err


def test_a_damaged_list_of_installs_is_not_a_first_start(
    person: None, setup: Setup, capsys: Any
) -> None:
    setup.home.mkdir()
    Path(paths.manifest_file(str(setup.home))).write_text("{", encoding="utf-8")
    typist = Typist(setup.monkeypatch, ["1", "1", "1", "yes"])
    assert app.cmd_app(_args()) == app.EXIT_PROBLEM
    assert typist.asked == []
    assert setup.init == []
    assert "boundkeep doctor" in capsys.readouterr().err


def test_the_real_setup(
    tmp_path: Path, boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    """With ``init`` itself: its self check starts the hook."""
    user = tmp_path / "user"
    settings = user / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text('{"model": "x"}', encoding="utf-8")
    for name in ("USERPROFILE", "HOME"):
        monkeypatch.setenv(name, str(user))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    Typist(monkeypatch, ["", "", "", "yes"])
    assert app.first_setup(str(boundkeep_home), apptext.Say("en")) == app.EXIT_OK
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert data["model"] == "x"
    assert "PermissionRequest" in data["hooks"]
    assert load_policy(paths.policy_file(str(boundkeep_home))).mode == "audit-only"
    (record,) = install.load_manifest(paths.manifest_file(str(boundkeep_home)))
    assert record.scope == "user"
    assert "Next: start the daemon" not in capsys.readouterr().out


# --------------------------------------------------------------------------- the daemon


def test_what_is_said_about_the_daemon(
    boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    home, say = str(boundkeep_home), apptext.Say("en")
    enforce = {"mode": "enforce"}
    monkeypatch.setattr(
        background, "ensure_daemon", lambda _h: background.Started(enforce, was_running=True)
    )
    assert app._start_daemon(home, say) == enforce
    assert "is running (enforce" in capsys.readouterr().out
    monkeypatch.setattr(
        background, "ensure_daemon", lambda _h: background.Started({"mode": "audit-only"})
    )
    assert app._start_daemon(home, say) is not None
    said = capsys.readouterr().out
    assert "started in the background (audit-only" in said
    assert "boundkeep stop" in said
    monkeypatch.setattr(
        background, "ensure_daemon", lambda _h: background.Started(None, tail=("no pipe",))
    )
    assert app._start_daemon(home, say) is None
    said = capsys.readouterr().err
    assert "  no pipe" in said
    assert "every tool call asks" in said

    def fails(_home: str) -> Any:
        raise OSError("no room")

    monkeypatch.setattr(background, "ensure_daemon", fails)
    assert app._start_daemon(home, say) is None
    assert "no room" in capsys.readouterr().err


# --------------------------------------------------------------------------- the console


def _installed(home: Path) -> None:
    record = install.InstallRecord(
        settings_path=str(home / "user.json"),
        scope="user",
        created_file=False,
        hook_command="C:\\x\\boundkeep-hook.exe",
        hook_args=(),
        post_matcher="*",
        installed_at="2026-12-18T00:00:00Z",
        events=("PreToolUse", "PermissionRequest"),
    )
    install.save_manifest(paths.manifest_file(str(home)), [record])


@pytest.fixture
def rig(person: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    rig = Rig(tmp_path / "home", monkeypatch)
    _installed(rig.home)
    monkeypatch.setattr(
        background,
        "ensure_daemon",
        lambda home: background.Started(background.ping(home), was_running=True),
    )
    monkeypatch.setattr(app, "find_browser", lambda: ("C:\\x\\msedge.exe", "--inprivate"))
    return rig


class Served:
    """``run_server`` that only remembers what it was given."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.given: dict[str, Any] = {}
        monkeypatch.setattr(command, "run_server", self)

    def __call__(self, _app: Any, sock: Any, stop: threading.Event, **more: Any) -> None:
        self.given = more
        stop.set()
        sock.close()


def test_a_start_with_nothing_in_the_way(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    served, typist = Served(monkeypatch), Typist(monkeypatch, [])
    assert app.cmd_app(_args()) == app.EXIT_OK
    assert typist.asked == []
    assert rig.daemon._web.status() == "open"
    assert served.given["control"] is not None
    said = capsys.readouterr().out
    assert "/login?token=" not in said  # the link is for the window alone
    assert "Protection goes on" in said


@pytest.mark.parametrize(("answer", "replaced"), [("yes", True), ("no", False), ("", False)])
def test_a_page_in_use_is_asked_about_first(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any, answer: str, replaced: bool
) -> None:
    rig.start()
    rig.unlock()
    rig.control.snapshot()
    served, typist = Served(monkeypatch), Typist(monkeypatch, [answer])
    assert app.cmd_app(_args()) == app.EXIT_OK
    assert len(typist.asked) == 1
    assert bool(served.given) is replaced
    rig.control.beat()
    assert (rig.control.over == "replaced") is replaced
    if not replaced:
        assert rig.daemon._web.status() == "unlocked"
        assert "stays as it is" in capsys.readouterr().out


def test_a_daemon_that_does_not_say_whether_there_is_a_page_counts_as_one() -> None:
    """0.2.x: rather one question too many than an unlocked page gone."""
    assert app._in_use({"web_console": "unlocked"})
    assert app._in_use({"web_console": "open", "web_page": "yes"})
    assert not app._in_use({"web_console": "open", "web_page": "no"})
    assert not app._in_use({"web_console": "locked", "web_page": "yes"})
    assert not app._in_use({"web_console": "closed", "web_page": "-"})
    assert not app._in_use({})


def test_ctrl_c_is_a_good_end(rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    def interrupted(_app: Any, sock: Any, _stop: Any, **_more: Any) -> None:
        sock.close()
        raise KeyboardInterrupt

    monkeypatch.setattr(command, "run_server", interrupted)
    assert app.cmd_app(_args()) == app.EXIT_OK
    assert "Protection goes on" in capsys.readouterr().out


def test_what_nobody_expected_stays_readable(
    person: None, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    def fails(*_a: Any) -> int:
        raise RuntimeError("of all things")

    monkeypatch.setattr(app, "_run", fails)
    monkeypatch.setattr(app, "window_is_ours", lambda: True)
    typist = Typist(monkeypatch, [""])
    assert app.cmd_app(_args()) == app.EXIT_PROBLEM
    assert "of all things" in capsys.readouterr().err
    assert len(typist.asked) == 1


def test_a_page_nobody_looks_at_is_not_asked_about(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.start()  # open, but its page never reported
    Served(monkeypatch)
    typist = Typist(monkeypatch, [])
    assert app.cmd_app(_args()) == app.EXIT_OK
    assert typist.asked == []


def test_a_locked_page_is_not_asked_about(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.start()
    rig.control.snapshot()
    rig.send("pre", rig.call("mcp__playwright__click", {}))
    Served(monkeypatch)
    typist = Typist(monkeypatch, ["yes", "yes"])  # the click, and that a browser was driven
    assert app.cmd_app(_args()) == app.EXIT_OK
    assert len(typist.asked) == 2


def test_browser_tools_still_need_the_yes(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    """The new window keeps their scripts out, not a program that works the mouse."""
    call = rig.call("mcp__playwright__click", {})
    rig.send("pre", call)
    rig.send("post", call)
    served = Served(monkeypatch)
    for answer, starts in (("", False), ("yes", True)):
        typist = Typist(monkeypatch, [answer])
        assert app.cmd_app(_args()) == (app.EXIT_OK if starts else app.EXIT_PROBLEM)
        (question,) = typist.asked
        assert "still running" in question
        assert "new browser window" in capsys.readouterr().out
        assert bool(served.given) is starts


def test_without_edge_and_chrome_it_is_the_console_of_before(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    monkeypatch.setattr(app, "find_browser", lambda: None)
    given: list[argparse.Namespace] = []

    def web(args: argparse.Namespace) -> int:
        given.append(args)
        return 0

    monkeypatch.setattr(command, "cmd_web", web)
    assert app.cmd_app(_args()) == app.EXIT_OK
    (args,) = given
    assert (args.control, args.open, args.port, args.unsafe_bind) == (True, True, 0, None)
    assert "default browser" in capsys.readouterr().out


# --------------------------------------------------------------------------- the window


def test_only_where_an_administrator_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    roots = {app._PROGRAM_FILES[0]: tmp_path / "pf", app._PROGRAM_FILES[1]: tmp_path / "pf86"}
    monkeypatch.setattr(shortcut, "_system_folder", lambda ident: str(roots[ident]))
    for name in ("PATH", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
        monkeypatch.setenv(name, str(tmp_path / "user"))
    chrome = Path("Google") / "Chrome" / "Application" / "chrome.exe"
    edge = Path("Microsoft") / "Edge" / "Application" / "msedge.exe"

    def put(root: str, program: Path) -> str:
        path = tmp_path / root / program
        path.parent.mkdir(parents=True)
        path.write_bytes(b"")
        return str(path)

    put("user", edge)
    put("user", chrome)
    assert app.find_browser() is None
    assert app.find_browser() != (put("pf", chrome), "--inprivate")
    assert app.find_browser() == (str(tmp_path / "pf" / chrome), "--incognito")
    assert app.find_browser() != (put("pf86", edge), "--incognito")
    assert app.find_browser() == (str(tmp_path / "pf86" / edge), "--inprivate")


def test_a_private_window_of_a_new_profile(
    boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.undo()
    monkeypatch.setenv("BOUNDKEEP_LLM_API_KEY", "not-a-real-key")
    monkeypatch.setenv("PYTHONPATH", "x")
    started: list[dict[str, Any]] = []

    def popen(argv: list[str], **more: Any) -> None:
        started.append({"argv": argv, **more})

    monkeypatch.setattr(app.subprocess, "Popen", popen)
    for _ in range(2):
        app.open_window(str(boundkeep_home), ("C:\\x\\msedge.exe", "--inprivate"), "http://x/?t=1")
    profiles = []
    for one in started:
        argv = one["argv"]
        assert argv[0] == "C:\\x\\msedge.exe"
        assert {"--app=http://x/?t=1", "--inprivate", "--disable-extensions", "--disable-sync"} <= (
            set(argv)
        )
        (profile,) = [a.partition("=")[2] for a in argv if a.startswith("--user-data-dir=")]
        profiles.append(profile)
        assert os.path.dirname(profile) == paths.browser_dir(str(boundkeep_home))
        names = {name.upper() for name in one["env"]}
        assert not [n for n in names if n.startswith(("BOUNDKEEP", "PYTHON"))]
        assert "PATH" in names
    assert profiles[0] != profiles[1]
    assert [os.path.isdir(p) for p in profiles] == [False, True]  # the old one is gone


def test_what_is_cleared_away(boundkeep_home: Path, tmp_path: Path) -> None:
    folder = Path(paths.browser_dir(str(boundkeep_home)))
    folder.mkdir(parents=True)
    old, half, busy = (folder / name for name in ("0" * 16, f"{'1' * 16}.old", "2" * 16))
    for one in (old, half, busy):
        (one / "Default").mkdir(parents=True)
        (one / "Default" / "Cookies").write_bytes(b"x")
    os.chmod(old / "Default" / "Cookies", stat.S_IREAD)
    (busy / "First Run").write_bytes(b"x")
    other, plain = folder / "mine", folder / ("3" * 16)
    other.mkdir()
    plain.write_bytes(b"a file")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"x")
    link = folder / ("4" * 16)
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True
        )
    else:
        link.symlink_to(outside, target_is_directory=True)
    with open(busy / "Default" / "Cookies", "rb"):
        app.clear_profiles(str(boundkeep_home))
        assert (not old.exists(), not half.exists()) == (True, True)
        if os.name == "nt":
            assert (busy / "Default" / "Cookies").exists()  # a browser still has it open
            assert (busy / "First Run").exists()  # and then nothing of it goes
    app.clear_profiles(str(boundkeep_home))
    assert not busy.exists()
    assert other.exists()
    assert (outside / "keep.txt").exists()
    assert os.path.lexists(link)


def test_a_folder_that_is_a_link_is_not_looked_into(boundkeep_home: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    inside = outside / ("0" * 16)
    inside.mkdir(parents=True)
    boundkeep_home.mkdir()
    link = paths.browser_dir(str(boundkeep_home))
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", link, str(outside)], check=True, capture_output=True
        )
    else:
        os.symlink(outside, link)
    app.clear_profiles(str(boundkeep_home))
    assert inside.exists()
    app.clear_profiles(str(tmp_path / "none"))  # nothing there: no error


# --------------------------------------------------------------------------- when it ends


class Page:
    """What ``Watch`` looks at, and a stop event that is a script: one entry per look."""

    def __init__(self, looks: list[dict[str, Any]]) -> None:
        self.looks, self.seen = looks, 0
        self.logged_in = False
        self.pages = 0
        self.over: str | None = None
        self.closing = threading.Event()
        self.should_exit = False

    def wait(self, _seconds: float) -> bool:
        if self.seen >= len(self.looks):
            return True
        for name, value in self.looks[self.seen].items():
            setattr(self, name, value)
        self.seen += 1
        return False

    def run(self, show: Any = lambda: None) -> int:
        watch = app.Watch(apptext.Say("en"), self, self, self, show)  # type: ignore[arg-type]
        watch(self)
        assert self.closing.is_set()
        assert self.should_exit
        return watch.result


HERE, AWAY = {"logged_in": True, "pages": 1}, {"pages": 0}


def test_a_closed_page_ends_it_after_half_a_minute(capsys: Any) -> None:
    assert app.CLOSED_LOOKS * app.LOOK_S == 30
    page = Page([HERE, *[AWAY] * 14, HERE, *[AWAY] * 40])
    assert page.run() == app.EXIT_OK
    assert page.seen == 1 + 14 + 1 + 15
    assert "page was closed" in capsys.readouterr().out


def test_a_page_that_stays_open_stays(capsys: Any) -> None:
    page = Page([HERE] * 500)
    assert page.run() == app.EXIT_OK
    assert page.seen == 500
    assert capsys.readouterr().out == ""


def test_nobody_logs_in_for_a_minute(capsys: Any) -> None:
    assert app.LOGIN_LOOKS * app.LOOK_S == 60
    page = Page([{}] * 100)
    assert page.run() == app.EXIT_PROBLEM
    assert page.seen == app.LOGIN_LOOKS
    said = capsys.readouterr().err
    assert "boundkeep web --control" in said
    assert "token" not in said


@pytest.mark.parametrize(
    ("over", "text"),
    [("replaced", "new boundkeep page"), ("silent", "ten seconds"), ("unknown", "was restarted"),
     ("closed", "was restarted")],
)  # fmt: skip
def test_a_console_that_is_over_ends_it(over: str, text: str, capsys: Any) -> None:
    page = Page([HERE, {"over": over}, {}, {}])
    assert page.run() == app.EXIT_OK
    assert page.seen == 3  # one more wait, for the page to show why
    assert text in capsys.readouterr().out


def test_a_browser_that_does_not_start_ends_it(capsys: Any) -> None:
    def fails() -> None:
        raise OSError("no such file")

    assert Page([HERE] * 5).run(fails) == app.EXIT_PROBLEM
    assert "no such file" in capsys.readouterr().err


def test_a_mistake_of_ours_does_not_leave_a_server_behind(capsys: Any) -> None:
    def fails() -> None:
        raise RuntimeError("a secret")

    assert Page([HERE] * 5).run(fails) == app.EXIT_PROBLEM
    said = capsys.readouterr().err
    assert "RuntimeError" in said
    assert "a secret" not in said


# --------------------------------------------------------------------------- the open requests


def _serve(rig: Rig, watch: Any = None) -> tuple[threading.Thread, int, Any]:
    sock = command._socket("127.0.0.1", 0)
    rig.port = int(sock.getsockname()[1])
    rig.start()
    box: list[Any] = []

    def look(server: Any) -> None:
        box.append(server)
        if watch is not None:
            watch(server)

    thread = threading.Thread(
        target=command.run_server,
        args=(rig.app(), sock, threading.Event()),
        kwargs={"closing": rig.control.closing, "watch": look},
        daemon=True,
    )
    thread.start()
    end = time.monotonic() + 10
    while not (box and box[0].started):
        assert time.monotonic() < end
        time.sleep(0.02)
    return thread, rig.port, box[0]


def _open(rig: Rig, port: int, session: str | None, path: str) -> Any:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        headers={
            "Cookie": f"{rig.gate.cookie}={session}",
            "X-Boundkeep-Page": rig.control.page_token,
        },
    )
    return urllib.request.urlopen(request, timeout=20)  # noqa: S310 - 127.0.0.1


@pytest.mark.parametrize("path", ["/api/control/stream", "/api/stream"])
def test_an_open_page_is_counted_and_does_not_hold_up_the_end(rig: Rig, path: str) -> None:
    """Before revision 75 the server waited for the streams of open pages: one Ctrl+C was not
    enough."""
    thread, port, server = _serve(rig)
    session = rig.gate.login(rig.gate.token)
    assert rig.gate.logged_in
    assert rig.control.pages == 0
    with _open(rig, port, session, path) as first:
        first.readline()
        with _open(rig, port, session, path) as second:
            second.readline()
            assert rig.control.pages == 2
        end = time.monotonic() + 10
        while rig.control.pages != 1:
            assert time.monotonic() < end
            time.sleep(0.05)
        started = time.monotonic()
        rig.control.closing.set()
        server.should_exit = True
        thread.join(10)
        assert not thread.is_alive()
        assert time.monotonic() - started < 5
    assert rig.control.pages == 0


def test_ctrl_c_ends_the_open_requests_too(rig: Rig) -> None:
    thread, port, server = _serve(rig)
    session = rig.gate.login(rig.gate.token)
    with _open(rig, port, session, "/api/control/stream") as page:
        page.readline()
        server.handle_exit(2, None)
        server._captured_signals.clear()  # or it is raised again in this process
        thread.join(10)
        assert not thread.is_alive()


# --------------------------------------------------------------------------- the icon


def test_the_icon_command(
    person: None, boundkeep_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    monkeypatch.setattr(trust, "_stdin_is_tty", lambda: False)  # not needed for this
    monkeypatch.setattr(shortcut, "_icon_bytes", lambda _home: b"icon")
    monkeypatch.setattr(shortcut, "icon_folders", lambda: [str(tmp_path / "desk")])
    assert app.cmd_app(_args("--shortcut")) == app.EXIT_OK
    icon = tmp_path / "desk" / "boundkeep.lnk"
    assert icon.read_bytes() == b"icon"
    assert str(icon) in capsys.readouterr().out
    assert [p.name for p in boundkeep_home.iterdir()] == ["shortcuts.json"]  # and no setup
    icon.write_bytes(b"of somebody else")
    assert app.cmd_app(_args("--shortcut")) == app.EXIT_PROBLEM
    assert "changed" in capsys.readouterr().err
    assert icon.read_bytes() == b"of somebody else"
