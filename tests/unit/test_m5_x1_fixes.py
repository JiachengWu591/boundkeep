"""The X1 review of M5 (docs/reviews/M5-review.md), spec revision 66.

- MW-1: characters that are invisible or reorder text are spelled out on the page, and text from
  the log is shown in its logical order (a real browser measures where each character lands).
- MW-2: the session cookie's name is random per start; a value planted next to the real one, or
  a second viewer in the same browser, does not lock anyone out.
- MW-3: a ``target`` value is cut to ``TARGET_REDACT_CHARS`` before it is redacted, with the pad
  that keeps a token cut in half recognisable, then cut to ``TARGET_CHARS``.
- MW-4: a record whose list fields are not lists still opens.
- MW-7: the agent's ``boundkeep web`` is denied by both shipped policies.

The browser tests drive the Microsoft Edge installed on the machine, as test_m5_browser does.
"""

from __future__ import annotations

import json
import string
from pathlib import Path

import pytest

from boundkeep import policycli
from boundkeep.daemon import server
from boundkeep.logstore import AuditLog, clip_field, reclip_field
from boundkeep.policy import parse_policy_text
from boundkeep.redact import redact_text

REPO = Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------------------------- MW-3, target

ALNUM = string.ascii_letters + string.digits


def _tokens(count: int) -> str:
    """``count`` distinct ``sk-`` tokens of 247 characters, each followed by a space (248)."""
    return "".join(
        "sk-" + "".join(ALNUM[(i * 7 + j) % 62] for i in range(244)) + " " for j in range(count)
    )


def test_a_huge_target_value_is_redacted_only_up_to_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[int] = []

    def counting(text: str) -> str:
        seen.append(len(text))
        return redact_text(text)

    monkeypatch.setattr(server, "redact_text", counting)
    huge = "a" * 2_000_000
    out = server._target({"tool_name": "Grep", "tool_input": {"pattern": huge, "path": huge}})
    assert out is not None
    assert len(seen) == 2
    # the bound, plus the pad and the trailer clip_field adds
    assert max(seen) <= server.TARGET_REDACT_CHARS + 64
    assert server.TARGET_REDACT_CHARS == 8192
    assert out["pattern"].startswith("a" * server.TARGET_CHARS)


def test_the_record_counts_every_character_cut_off(tmp_path: Path) -> None:
    huge = "a" * 2_000_000
    out = server._target({"tool_name": "Grep", "tool_input": {"pattern": huge}})
    assert out is not None
    path = tmp_path / "audit.jsonl"
    assert AuditLog(str(path)).append({"event": "pre", "target": out})
    written = json.loads(path.read_text(encoding="utf-8"))["target"]["pattern"]
    assert written == "a" * 512 + f"...[truncated {2_000_000 - 512} chars]"


def test_a_short_value_is_redacted_whole_and_kept() -> None:
    url = "https://alice:hunter2hunter2@example.com/x"
    out = server._target({"tool_name": "WebFetch", "tool_input": {"url": url}})
    assert out is not None
    assert "hunter2" not in out["url"]
    assert "alice" not in out["url"] or "[REDACTED]" in out["url"]


def test_credentials_near_the_start_of_a_long_value_are_still_redacted() -> None:
    # ``://user:password@`` must end inside the redacted head: 512 cut first would keep the
    # password and lose the "@" that makes it one (C-9 of the M5 self-review)
    url = "https://alice:" + "p" * 600 + "@example.com/" + "q" * 20_000
    out = server._target({"tool_name": "WebFetch", "tool_input": {"url": url}})
    assert out is not None
    assert "ppppp" not in out["url"]


def test_a_token_cut_by_the_bound_is_still_recognised() -> None:
    # 33 tokens fill 8184 characters, so the bound cuts the 34th 8 characters in. Redacted, the
    # head shrinks to about 370 characters, and the fragment would be inside the 512 kept: the
    # pad after the cut is what makes it a token to the redactor.
    value = _tokens(40)
    fragment = value[8184:8192]
    assert fragment.startswith("sk-")
    assert len(fragment) == 8
    assert fragment in redact_text(value[:8192])  # without the pad it would survive
    out = server._target({"tool_name": "Grep", "tool_input": {"pattern": value}})
    assert out is not None
    assert fragment not in out["pattern"]
    assert fragment[3:] not in out["pattern"]


def test_reclip_field_counts_both_cuts() -> None:
    first = clip_field("b" * 10_000, 8192)
    again = reclip_field(first, 512)
    assert again.startswith("b" * 512)
    assert again.endswith(f"\x00{10_000 - 512}\x00")
    # a body that fits keeps the first trailer as it is
    small = clip_field("[REDACTED] " * 3 + "c" * 9000, 8192)
    shrunk = reclip_field(small.replace("c" * 8159, "", 1), 512)
    assert shrunk.endswith(f"\x00{len('[REDACTED] ' * 3 + 'c' * 9000) - 8192}\x00")
    assert reclip_field("short", 512) == "short"
    assert reclip_field("x" * 600, 512).endswith("\x0088\x00")
    with pytest.raises(ValueError, match="at least 1"):
        reclip_field("x", 0)


# --------------------------------------------------------------------------------- MW-7, policy


def _decide(name: str, platform: str, tool: str, command: str) -> tuple[str, list[str]]:
    text = (REPO / "policies" / f"{name}.yaml").read_text(encoding="utf-8")
    policy = parse_policy_text(text, home=policycli._FAKE[platform]["home"])
    result = policycli._run_one(policy, platform, tool, {"command": command}, None, None)  # type: ignore[arg-type]
    return result.verdict.decision, list(result.verdict.rule_ids)


@pytest.mark.parametrize("name", ["default", "strict"])
@pytest.mark.parametrize(
    ("platform", "tool", "command"),
    [
        ("posix", "Bash", "boundkeep web"),
        ("posix", "Bash", "boundkeep web --log ./audit.jsonl --port 8765"),
        ("posix", "Bash", "uv run boundkeep web --open"),
        ("posix", "Bash", "python -m boundkeep web"),
        ("windows", "Bash", "boundkeep web --unsafe-bind 0.0.0.0"),
        ("windows", "PowerShell", "boundkeep.exe web --open"),
        ("windows", "PowerShell", "& .venv\\Scripts\\boundkeep.exe web"),
    ],
)
def test_the_agent_cannot_start_the_viewer(
    name: str, platform: str, tool: str, command: str
) -> None:
    decision, rules = _decide(name, platform, tool, command)
    assert decision == "deny"
    assert "deny-boundkeep-state-commands" in rules


@pytest.mark.parametrize("name", ["default", "strict"])
def test_reading_the_log_from_the_command_line_is_not_denied(name: str) -> None:
    # only `web` was added: `boundkeep log` still asks (default) as before
    decision, _ = _decide(name, "posix", "Bash", "boundkeep log --tail 5")
    assert decision in ("ask", "deny")
    if name == "default":
        assert decision == "ask"
