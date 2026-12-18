"""Both shipped policies deny the agent ``boundkeep app`` and ``boundkeep stop`` (spec revision
75, threat S1)."""

from __future__ import annotations

import pytest

from tests.unit.test_m5_x1_fixes import _decide


@pytest.mark.parametrize("name", ["default", "strict"])
@pytest.mark.parametrize("word", ["app", "app --shortcut", "app --lang zh", "stop"])
@pytest.mark.parametrize(
    ("platform", "tool", "program"),
    [
        ("posix", "Bash", "boundkeep"),
        ("posix", "Bash", "uv run boundkeep"),
        ("posix", "Bash", "python -m boundkeep"),
        ("posix", "Bash", "python -E -P -m boundkeep"),
        ("windows", "Bash", "boundkeep"),
        ("windows", "Bash", "./.venv/Scripts/boundkeep.exe"),
        ("windows", "PowerShell", "boundkeep.exe"),
        ("windows", "PowerShell", "& .venv\\Scripts\\boundkeep.exe"),
        ("windows", "PowerShell", "python -E -P -m boundkeep"),
        ("windows", "PowerShell", "uv run boundkeep"),
    ],
)
def test_they_are_for_the_user(
    name: str, platform: str, tool: str, program: str, word: str
) -> None:
    decision, rules = _decide(name, platform, tool, f"{program} {word}")
    assert decision == "deny"
    assert "deny-boundkeep-state-commands" in rules


@pytest.mark.parametrize("name", ["default", "strict"])
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_what_the_icon_runs_is_denied_as_a_command_line(name: str, tool: str) -> None:
    line = "python -E -P -m boundkeep --home C:/Users/testuser/.boundkeep app"
    assert _decide(name, "windows", tool, line)[0] == "deny"


@pytest.mark.parametrize("word", ["doctor", "log --tail 5"])
def test_what_only_reads_still_asks(word: str) -> None:
    assert _decide("default", "posix", "Bash", f"boundkeep {word}")[0] == "ask"
