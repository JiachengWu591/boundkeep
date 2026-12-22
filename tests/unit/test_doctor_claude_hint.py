"""doctor's warning when ``claude`` on PATH does not run.

Up to 0.3.0 it ended with "boundkeep tested Claude Code 2.1.291 and 2.1.292", the versions of
milestone M0 (October 2026), long after newer ones had been tested. It now says how to see why
``claude`` fails and where the tested versions are listed.
"""

import re
from pathlib import Path

import pytest

from boundkeep import doctor

ROOT = Path(__file__).resolve().parents[2]
_VERSION = re.compile(r"\d+\.\d+\.\d+")


def _broken_claude(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    fake = str(tmp_path / "claude.cmd")
    monkeypatch.setattr(doctor, "_on_path", lambda name: fake)
    monkeypatch.setattr(doctor, "_run_version", lambda executable: None)
    monkeypatch.setattr("boundkeep.doctor.glob.glob", lambda pattern: [])
    return fake


def test_the_warning_carries_no_claude_code_version(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = _broken_claude(monkeypatch, tmp_path)
    [check] = doctor.check_claude_code()
    assert check.status == doctor.WARN
    assert fake in check.detail
    assert "does not run" in check.detail
    said = check.detail.replace(fake, "") + " " + check.fix
    assert _VERSION.search(said) is None, said


def test_the_warning_says_how_to_see_why(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _broken_claude(monkeypatch, tmp_path)
    [check] = doctor.check_claude_code()
    assert "claude --version" in check.fix
    assert "Platforms" in check.fix
    assert "README" in check.fix


def test_the_readme_section_it_points_to_lists_tested_versions() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.count("\n## Platforms\n") == 1
    section = readme.split("\n## Platforms\n", 1)[1].split("\n## ", 1)[0]
    assert _VERSION.search(section), "the Platforms section names no Claude Code version"


def test_a_claude_that_runs_is_reported_with_its_version(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = _broken_claude(monkeypatch, tmp_path)
    monkeypatch.setattr(doctor, "_run_version", lambda executable: "2.1.346 (Claude Code)")
    [check] = doctor.check_claude_code()
    assert (check.status, check.detail, check.fix) == (
        doctor.INFO,
        f"{fake}: 2.1.346 (Claude Code)",
        "",
    )
