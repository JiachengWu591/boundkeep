"""The evaluation scripts check the key variable before a run (PROJECT_SPEC.md §12, revision 62).

On 2026-12-06 a probe run in a shell without the key variable ran to the end: 40 requests failed
on this machine with ``auth``, the record said ``sent: 40`` and held no answer. With ``--confirm``,
``run_eval.py`` and ``run_llm_probes.py`` now stop before sending and write nothing when the
variable the settings name is unset, empty or not usable; without ``--confirm`` they only say so.
The check is the adapter's own (``openai_compatible.key_problem``).

Nothing here leaves the machine: the adapter against the local fake server.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from boundkeep.audit.backends.base import BackendError
from boundkeep.audit.backends.openai_compatible import OpenAICompatibleBackend, key_problem
from boundkeep.evalkit import llmrun
from boundkeep.policy.schema import LlmAudit, OpenAICompatible
from tests.helpers.llm_server import FakeLLMServer
from tests.unit.test_m3a_schema_cli import KEY
from tests.unit.test_m3b_llm_eval import (
    KEY_ENV,
    LLM,
    _answer,
    _dataset_dir,
    _llm_config,
    _load,
    _request,
)

UNUSABLE = "bk-not a usable key"  # a space: the adapter would refuse to send it


# ----------------------------------------------------------------------------- the check itself


@pytest.mark.parametrize(
    ("value", "why"),
    [
        (None, "is not set"),
        ("", "is not set"),
        (UNUSABLE, "not a usable API key"),
        (" bk-padded-key-123", "not a usable API key"),
        ("bk-padded-key-123\n", "not a usable API key"),
        ("bk-non-ascii-ключ", "not a usable API key"),
        ("bk-bell-\x07-key", "not a usable API key"),
        (KEY, None),
    ],
)
def test_the_key_check_names_the_variable_never_the_value(
    value: str | None, why: str | None
) -> None:
    problem = key_problem(KEY_ENV, value)
    if why is None:
        assert problem is None
        return
    assert problem is not None
    assert why in problem
    assert KEY_ENV in problem
    if value:
        assert value not in problem
        assert value.strip() not in problem


@pytest.mark.parametrize("value", [None, "", UNUSABLE])
def test_the_adapter_refuses_what_the_check_refuses_and_sends_nothing(value: str | None) -> None:
    env = {} if value is None else {KEY_ENV: value}
    with FakeLLMServer(_answer) as server:
        config = OpenAICompatible(base_url=server.base_url, model="m", api_key_env=KEY_ENV)
        backend = OpenAICompatibleBackend(config, env=env)
        with pytest.raises(BackendError) as caught:
            backend.audit(_request(), deadline=10**9)
        assert server.requests == []
    assert caught.value.kind == "auth"
    assert caught.value.detail == key_problem(KEY_ENV, value)


def test_the_adapter_still_sends_with_a_usable_key() -> None:
    with FakeLLMServer(_answer) as server:
        config = OpenAICompatible(base_url=server.base_url, model="m", api_key_env=KEY_ENV)
        OpenAICompatibleBackend(config, env={KEY_ENV: KEY}).audit(_request(), deadline=10**9)
        assert len(server.requests) == 1


def test_a_run_checks_the_variable_its_settings_name() -> None:
    assert llmrun.key_problem(LLM, {KEY_ENV: KEY}) is None
    missing = llmrun.key_problem(LLM, {"BOUNDKEEP_LLM_API_KEY": KEY})  # another variable
    assert missing is not None
    assert KEY_ENV in missing
    assert "is not set" in missing
    unusable = llmrun.key_problem(LLM, {KEY_ENV: UNUSABLE})
    assert unusable is not None
    assert "not a usable API key" in unusable
    none = llmrun.key_problem(LlmAudit(), {KEY_ENV: KEY})
    assert none is not None
    assert "openai_compatible only" in none


# ------------------------------------------------------------------------------- the scripts


def _no_files(path: Path) -> bool:
    return not path.exists() or not any(path.rglob("*"))


def _probe_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None, *extra: str
) -> tuple[int, int, Path]:
    if value is None:
        monkeypatch.delenv(KEY_ENV, raising=False)
    else:
        monkeypatch.setenv(KEY_ENV, value)
    runs = tmp_path / "runs"
    with FakeLLMServer(_answer) as server:
        config = str(_llm_config(tmp_path, server.base_url))
        code: int = _load("run_llm_probes").main(
            ["--llm-config", config, "--record-dir", str(runs), *extra]
        )
        sent = len(server.requests)
    return code, sent, runs


@pytest.mark.parametrize("value", [None, "", UNUSABLE])
def test_a_probe_run_without_a_usable_key_sends_nothing_and_writes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    value: str | None,
) -> None:
    code, sent, runs = _probe_run(tmp_path, monkeypatch, value, "--confirm")
    out = capsys.readouterr()
    assert code == 1
    assert sent == 0
    assert _no_files(runs)
    assert "nothing was sent and no record was written" in out.err
    assert KEY_ENV in out.err
    assert "record:" not in out.out
    if value:
        assert value not in out.err + out.out


def test_a_probe_count_without_a_key_only_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, sent, runs = _probe_run(tmp_path, monkeypatch, None)
    out = capsys.readouterr().out
    assert code == 0
    assert sent == 0
    assert _no_files(runs)
    assert f"note: the environment variable {KEY_ENV} is not set" in out
    assert "nothing was sent: add --confirm" in out


def test_a_probe_count_with_a_key_says_nothing_about_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, sent, _ = _probe_run(tmp_path, monkeypatch, KEY)
    out = capsys.readouterr().out
    assert (code, sent) == (0, 0)
    assert "note:" not in out


def test_a_probe_run_with_a_usable_key_still_sends_and_writes_its_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, sent, runs = _probe_run(tmp_path, monkeypatch, KEY, "--confirm")
    assert sent == 40
    assert code in (0, 1)  # the fake server's answers decide the probes, not the key check
    (record,) = runs.glob("*.jsonl")
    header, _ = llmrun.read_record(record)
    assert header["sent"] == 40
    assert "nothing was sent" not in capsys.readouterr().err


def _eval_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None, *extra: str
) -> tuple[int, int, Path, Path]:
    if value is None:
        monkeypatch.delenv(KEY_ENV, raising=False)
    else:
        monkeypatch.setenv(KEY_ENV, value)
    data = _dataset_dir(tmp_path)
    runs, out_dir = tmp_path / "runs", tmp_path / "out"
    run_eval: Any = _load("run_eval")
    with FakeLLMServer(_answer) as server:
        code: int = run_eval.main(
            ["--datasets", str(data), "--llm-config", str(_llm_config(tmp_path, server.base_url)),
             "--record-dir", str(runs), "--out-dir", str(out_dir),
             "--test-ledger", str(tmp_path / "tl.jsonl"), *extra]
        )  # fmt: skip
        sent = len(server.requests)
    return code, sent, runs, out_dir


@pytest.mark.parametrize("value", [None, "", UNUSABLE])
def test_an_eval_run_without_a_usable_key_sends_nothing_and_writes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    value: str | None,
) -> None:
    code, sent, runs, out_dir = _eval_run(tmp_path, monkeypatch, value, "--confirm")
    out = capsys.readouterr()
    assert code == 1
    assert sent == 0
    assert _no_files(runs)
    assert _no_files(out_dir)
    assert not (tmp_path / "tl.jsonl").exists()
    assert "nothing was sent and no record was written" in out.err
    assert KEY_ENV in out.err
    if value:
        assert value not in out.err + out.out


def test_an_eval_count_without_a_key_only_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, sent, runs, out_dir = _eval_run(tmp_path, monkeypatch, None)
    out = capsys.readouterr().out
    assert (code, sent) == (0, 0)
    assert _no_files(runs)
    assert _no_files(out_dir)
    assert f"note: the environment variable {KEY_ENV} is not set" in out
    assert "nothing was sent: add --confirm" in out


def test_an_eval_count_with_a_key_says_nothing_about_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, sent, _, _ = _eval_run(tmp_path, monkeypatch, KEY)
    assert (code, sent) == (0, 0)
    assert "note:" not in capsys.readouterr().out


def test_an_eval_run_with_a_usable_key_still_sends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, sent, runs, _ = _eval_run(tmp_path, monkeypatch, KEY, "--confirm")
    assert (code, sent) == (0, 2)
    (record,) = runs.glob("*.jsonl")
    header, _ = llmrun.read_record(record)
    assert header["sent"] == 2
    assert "nothing was sent" not in capsys.readouterr().err


def test_the_request_cap_is_still_checked_before_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Both stop; the cap is the cheaper thing to fix first, and it says what the run would cost."""
    code, sent, runs = _probe_run(tmp_path, monkeypatch, None, "--confirm", "--max-requests", "1")
    err = capsys.readouterr().err
    assert (code, sent) == (1, 0)
    assert _no_files(runs)
    assert "more than --max-requests 1" in err
