"""What ``boundkeep uninstall`` says it did (spec §5.1, revision 77).

Found in the manual acceptance of M7: ``boundkeep app`` installs for every folder, ``uninstall``
looks at the project unless told otherwise. It then said that the file did not exist, and that open
sessions "are no longer protected", while every hook was still in place. Each test runs the real
commands in a throwaway profile; what is printed as a command is run as it stands."""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import Any

import pytest

from boundkeep import cli, install, paths, shortcut

GONE = "no longer protected by boundkeep"
NONE = "No hooks were removed"


class Profile:
    """A user with an empty profile and two projects."""

    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
        self.root, self.patch, self.capsys = root, monkeypatch, capsys
        self.user, self.home = root / "user", root / "user" / ".boundkeep"
        self.one, self.two = root / "one", root / "two"
        for folder in (self.user, self.one, self.two):
            folder.mkdir()
        for name in ("USERPROFILE", "HOME"):
            monkeypatch.setenv(name, str(self.user))
        # --home sets the variable for the process; setting it here puts it back after the test
        monkeypatch.setenv(paths.HOME_ENV, str(self.home))
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        monkeypatch.chdir(self.one)
        self.settings = self.user / ".claude" / "settings.json"

    def run(self, *argv: str) -> str:
        self.capsys.readouterr()
        assert cli.main(list(argv)) == 0
        return str(self.capsys.readouterr().out)

    def install(self, *argv: str) -> None:
        self.run("init", *argv)

    def hooks(self, settings: Path) -> int:
        data = json.loads(settings.read_text(encoding="utf-8")) if settings.exists() else {}
        return install.remove_hooks(data)[1]

    def records(self) -> list[str]:
        return [r.settings_path for r in install.load_manifest(paths.manifest_file(str(self.home)))]


@pytest.fixture
def profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> Profile:
    monkeypatch.setattr(shortcut, "icon_folders", list)
    return Profile(tmp_path, monkeypatch, capsys)


def project_file(folder: Path) -> Path:
    return folder / ".claude" / "settings.json"


def commands(said: str) -> list[list[str]]:
    """The commands shown, each as the words a shell makes of it (the paths here are plain)."""
    lines = [line.strip() for line in said.splitlines()]
    return [
        shlex.split(line.replace("\\", "\\\\"))[1:]
        for line in lines
        if line.startswith("boundkeep ")
    ]


# --------------------------------------------------------------------------- nothing removed


def test_the_wrong_scope_says_so_and_names_the_right_command(profile: Profile) -> None:
    profile.install("--scope", "user")
    before = profile.settings.read_bytes()
    said = profile.run("uninstall")
    assert NONE in said
    assert "still installed elsewhere" in said
    assert GONE not in said
    assert "stop running" not in said
    assert str(profile.settings) in said
    assert profile.settings.read_bytes() == before
    assert len(profile.records()) == 1
    ((*argv,),) = commands(said)
    assert argv == ["uninstall", "--scope", "user"]
    said = profile.run(*argv)
    assert GONE + "." in said
    assert NONE not in said
    assert profile.hooks(profile.settings) == 0
    assert (commands(said), profile.records()) == ([], [])


def test_another_project_is_named_by_its_folder(profile: Profile) -> None:
    profile.install("--project-dir", str(profile.two))
    said = profile.run("uninstall", "--scope", "user")
    assert NONE in said
    assert GONE not in said
    (argv,) = commands(said)
    assert argv == ["uninstall", "--project-dir", str(profile.two)]
    assert GONE + "." in profile.run(*argv)
    assert profile.hooks(project_file(profile.two)) == 0


def test_a_settings_file_without_our_hooks_is_the_same_as_none(profile: Profile) -> None:
    profile.install("--scope", "user")
    mine = project_file(profile.one)
    mine.parent.mkdir()
    foreign = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "beep"}]}]}}
    mine.write_text(json.dumps(foreign), encoding="utf-8")
    said = profile.run("uninstall")
    assert NONE in said
    assert GONE not in said
    assert commands(said) == [["uninstall", "--scope", "user"]]
    assert json.loads(mine.read_text(encoding="utf-8")) == foreign


def test_no_install_at_all(profile: Profile) -> None:
    """Somebody else's hooks are not an install of boundkeep."""
    profile.settings.parent.mkdir()
    foreign = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "beep"}]}]}}
    profile.settings.write_text(json.dumps(foreign), encoding="utf-8")
    said = profile.run("uninstall")
    assert "no other place is known" in said
    assert GONE not in said
    assert str(profile.settings) not in said
    assert "install record" not in said


# --------------------------------------------------------------------------- one of several removed


def test_what_still_covers_the_folder_is_not_called_gone(profile: Profile) -> None:
    profile.install("--scope", "user")
    profile.install()
    profile.install("--project-dir", str(profile.two))
    said = profile.run("uninstall")
    assert profile.hooks(project_file(profile.one)) == 0
    assert "without a restart" in said
    assert f"{GONE}, unless an install listed below covers them too." in said
    assert str(project_file(profile.one)) not in said.partition("Where it is still installed")[2]
    assert commands(said) == [
        ["uninstall", "--scope", "user"],
        ["uninstall", "--project-dir", str(profile.two)],
    ]
    for argv in commands(said):
        said = profile.run(*argv)
    assert GONE + "." in said
    assert profile.records() == []


# --------------------------------------------------------------------------- what is not recorded


def test_hooks_are_found_without_their_record(profile: Profile) -> None:
    """The record was lost: what Claude Code reads here is looked at all the same."""
    profile.install("--scope", "user")
    os.unlink(paths.manifest_file(str(profile.home)))
    assert commands(profile.run("uninstall")) == [["uninstall", "--scope", "user"]]
    profile.install()
    os.unlink(paths.manifest_file(str(profile.home)))
    said = profile.run("uninstall", "--scope", "user")
    assert commands(said) == [["uninstall", "--project-dir", str(profile.one)]]


def test_the_home_given_on_the_command_line_is_in_the_command(profile: Profile) -> None:
    """As in the acceptance: the install belongs to ``--home``, the variable says nothing."""
    lab = str(profile.root / "lab")
    profile.run("--home", lab, "init", "--scope", "user")
    said = profile.run("--home", lab, "uninstall")
    assert commands(said) == [["--home", lab, "uninstall", "--scope", "user"]]
    profile.patch.setenv(paths.HOME_ENV, str(profile.home))  # forgotten the second time
    assert commands(profile.run("uninstall")) == [["uninstall", "--scope", "user"]]
    profile.run("--home", lab, "uninstall", "--scope", "user")
    assert profile.hooks(profile.settings) == 0


def test_another_config_dir_is_named(profile: Profile) -> None:
    other = profile.root / "config"
    profile.patch.setenv("CLAUDE_CONFIG_DIR", str(other))
    profile.install("--scope", "user")
    assert "CLAUDE_CONFIG_DIR" not in profile.run("uninstall")
    profile.patch.delenv("CLAUDE_CONFIG_DIR")
    said = profile.run("uninstall")
    assert f"with CLAUDE_CONFIG_DIR set to {other}:" in said
    (argv,) = commands(said)
    profile.patch.setenv("CLAUDE_CONFIG_DIR", str(other))
    assert GONE + "." in profile.run(*argv)
    assert profile.hooks(other / "settings.json") == 0


# --------------------------------------------------------------------------- a record and no hooks


def test_a_record_without_hooks_is_not_an_install(profile: Profile) -> None:
    profile.install("--project-dir", str(profile.two))
    os.unlink(project_file(profile.two))
    said = profile.run("uninstall")
    assert "no other place is known" in said
    assert "still installed" not in said
    assert "only clears the record" in said
    (argv,) = commands(said)
    said = profile.run(*argv)
    assert NONE in said
    assert "record no longer lists" in said
    assert GONE not in said
    assert profile.records() == []
    assert commands(profile.run("uninstall")) == []


def test_a_record_without_hooks_covers_nobody(profile: Profile) -> None:
    profile.install("--project-dir", str(profile.two))
    os.unlink(project_file(profile.two))
    profile.install()
    said = profile.run("uninstall")
    assert GONE + "." in said
    assert "only clears the record" in said


def test_a_recorded_file_that_cannot_be_read_is_doubtful(profile: Profile) -> None:
    profile.install("--scope", "user")
    profile.settings.write_text("{", encoding="utf-8")
    said = profile.run("uninstall")
    assert "still installed elsewhere" in said
    assert "cannot be read now, so it is not certain" in said
    assert commands(said) == [["uninstall", "--scope", "user"]]
    os.unlink(paths.manifest_file(str(profile.home)))
    assert str(profile.settings) not in profile.run("uninstall")  # nothing says it was ours


def test_a_damaged_record_is_said(profile: Profile) -> None:
    profile.install("--project-dir", str(profile.two))
    profile.install()
    Path(paths.manifest_file(str(profile.home))).write_text("{", encoding="utf-8")
    said = profile.run("uninstall")
    assert profile.hooks(project_file(profile.one)) == 0
    assert "there may be installs not named here" in said
    assert commands(said) == []


# --------------------------------------------------------------------------- the pieces


def test_one_file_under_two_names_is_one_install(tmp_path: Path) -> None:
    path = project_file(tmp_path)
    path.parent.mkdir()
    path.write_text("{", encoding="utf-8")
    record = install.InstallRecord(
        settings_path=str(path),
        scope="user",
        created_file=False,
        hook_command="python",
        hook_args=(),
        post_matcher="*",
        installed_at="2026-12-20T00:00:00Z",
    )
    again = str(path.parent / "." / "settings.json").replace(
        str(path.parent), str(path.parent / ".." / ".claude")
    )
    elsewhere = str(tmp_path / "x.json")
    found = install.other_installs([record], elsewhere, [("project", again), ("user", str(path))])
    assert found == [install.OtherInstall(str(path), "user", "unreadable")]
    assert install.other_installs([record], again) == []


def test_the_command_quotes_what_a_shell_would_split() -> None:
    sep = "\\" if os.name == "nt" else "/"
    base = "C:" if os.name == "nt" else ""
    folder = sep.join((base, "my project"))
    settings = sep.join((folder, ".claude", "settings.json"))
    assert install.uninstall_command("project", settings) == (
        f"boundkeep uninstall --project-dir '{folder}'"
    )
    assert install.uninstall_command("user", settings, folder) == (
        f"boundkeep --home '{folder}' uninstall --scope user"
    )
