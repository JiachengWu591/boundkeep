"""A cut is counted beside the text, not in it (M5's X1 review, MW-5; spec revision 70, §11).

Until then the log told a cut string from a whole one by how it ended: ``NUL digits NUL``, after 40
``X``. A command that ended like that was logged as if something had been cut off."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from boundkeep.daemon import server
from boundkeep.logstore import AuditLog

PAD = "X" * 40


def written(tmp_path: Path, record: dict[str, Any], **kw: Any) -> dict[str, Any]:
    path = tmp_path / "audit.jsonl"
    assert AuditLog(str(path), **kw).append(record)
    out = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
    assert isinstance(out, dict)
    return out


@pytest.mark.parametrize(
    "text",
    [
        "rm -rf ./build\x00987654\x00",
        f"rm -rf ./build{PAD}\x00987654\x00",
        f"rm -rf ./build{PAD}",
        "\x001\x00",
        "a\x00\x00",
    ],
)
def test_text_that_ends_like_the_old_mark_is_kept(tmp_path: Path, text: str) -> None:
    record = {"event": "pre", "command": text, "deep": [{"x": [text]}]}
    out = written(tmp_path, record)
    assert out["command"] == text
    assert out["deep"] == [{"x": [text]}]


@pytest.mark.parametrize("end", ["\x00123456\x00", f"{PAD}\x00123456\x00", PAD])
def test_a_target_that_ends_like_it_is_kept(tmp_path: Path, end: str) -> None:
    payload = {"tool_name": "Read", "tool_input": {"file_path": f"C:/p/notes.md{end}"}}
    out = written(tmp_path, {"event": "pre", "target": server._target(payload)})
    assert out["target"] == {"file_path": f"C:/p/notes.md{end}"}


def test_a_real_cut_says_the_true_number_whatever_the_text_ends_with(tmp_path: Path) -> None:
    long = "a" * 300_000 + "\x009\x00"
    out = written(tmp_path, {"command": long, "list": ["short", long]})
    expected = "a" * 4096 + f"...[truncated {len(long) - 4096} chars]"
    assert out == {"command": expected, "list": ["short", expected]}


def test_every_cut_string_gets_its_own_number(tmp_path: Path) -> None:
    sizes = [262_145, 5000, 262_200, 10]
    out = written(tmp_path, {"all": ["b" * n for n in sizes], "one": "c" * 262_150})
    assert [len(s) for s in out["all"][:1]] == [4096 + len("...[truncated 258049 chars]")]
    assert [s[4096:] for s in out["all"]] == [
        f"...[truncated {n - 4096} chars]" if n > 4096 else "" for n in sizes
    ]
    assert out["one"].endswith(f"[truncated {262_150 - 4096} chars]")


def test_the_pad_never_reaches_the_log(tmp_path: Path) -> None:
    out = written(tmp_path, {"command": "d" * 600_000}, max_string_chars=300_000)
    assert "X" not in out["command"]
    assert out["command"] == "d" * 300_000 + "...[truncated 300000 chars]"


def test_a_key_that_is_renamed_by_the_redactor_keeps_the_place(tmp_path: Path) -> None:
    secret = "sk-proj-" + "a1B2c3D4" * 4
    long = "e" * 300_000
    out = written(tmp_path, {secret: "x", "command": long, f"{secret} ": long})
    assert secret not in json.dumps(out)
    assert out["command"].endswith(f"[truncated {300_000 - 4096} chars]")


def test_a_secret_split_by_the_first_cut_is_still_removed(tmp_path: Path) -> None:
    secret = "sk-proj-" + "a1B2c3D4" * 4
    text = "f" * (256 * 1024 - 12) + " " + secret
    out = written(tmp_path, {"command": text}, max_string_chars=300_000)
    assert "sk-proj" not in out["command"]
