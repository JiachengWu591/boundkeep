"""``--env-probe-retry``: one more run for a test that failed while the PowerShell helper refused
for a reason of timing (tests/env_probe.py; the full CI matrix of 2026-12-09, run 48362126702).

The probe wraps module functions for the whole process, so it is never built here. A child pytest
runs a small directory of stand-in tests with the real ``EnvProbe``; the helper is a stand-in
that refuses the first N parses of a text with the reasons the text names, and the probe's
``settle_helper`` only writes a line. Each stand-in test writes a line every time its body runs.
"""

from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import REPO_ROOT, scrubbed_env

pytestmark = pytest.mark.e2e

HELPERS = '''
import sys
from collections import Counter
from pathlib import Path

LOG = Path(__file__).with_name("runs.log")
CALLS = Counter()


def record(line):
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(line + "\\n")


def stand_in_parse(text, *, budget_s=0.3):
    """``reason[,reason]:N#label``: refuse the first N parses of this text with these reasons."""
    CALLS[text] += 1
    spec = text.split("#")[0]
    reasons, _, times = spec.partition(":")
    if CALLS[text] <= int(times):
        return None, tuple(reasons.split(","))
    return {"ok": True}, ()
'''

CONFTEST = """
import sys

sys.path.insert(0, {repo!r})

import helpers
from boundkeep.normalize import psparse

psparse.helper_parse = helpers.stand_in_parse  # before the probe wraps it

from tests.env_probe import EnvProbe


class Probe(EnvProbe):
    def settle_helper(self):
        helpers.record("settle")


def pytest_configure(config):
    config.pluginmanager.register(Probe(retry={retry!r}), "boundkeep-env-probe")
"""

CASES = """
import pytest

from boundkeep.normalize import event, psparse
from helpers import record

TIMING = ["ps-helper-timeout", "ps-helper-not-ready", "ps-input-throttled", "ps-helper-busy"]
OTHER = ["ps-helper-crashed", "ps-helper-disabled", "ps-helper-unavailable", "ps-helper-error"]


def parsed(text):
    reply, _gray = psparse.helper_parse(text)
    return reply is not None


@pytest.mark.parametrize("reason", TIMING)
def test_refused_once(reason):
    record(f"refused_once[{reason}]")
    assert parsed(f"{reason}:1#once")


def test_refused_twice():
    record("refused_twice")
    assert parsed("ps-helper-timeout:2#twice")


def test_refused_and_passing():
    record("refused_and_passing")
    parsed("ps-helper-timeout:1#passing")


def test_plain_failure():
    record("plain_failure")
    assert False


@pytest.mark.parametrize("reason", OTHER)
def test_refused_for_another_reason(reason):
    record(f"another_reason[{reason}]")
    assert parsed(f"{reason}:1#other")


def test_time_budget_only():
    record("time_budget_only")
    try:
        raise event._BudgetExceeded("time")
    except event._BudgetExceeded:
        pass
    assert False


@pytest.fixture(scope="module")
def shared():
    record("shared-setup")
    yield "shared"
    record("shared-teardown")


@pytest.fixture
def fresh():
    record("fresh-setup")
    yield []
    record("fresh-teardown")


def test_with_fixtures(shared, fresh, tmp_path):
    record(f"with_fixtures fresh={fresh} tmp_empty={not list(tmp_path.iterdir())}")
    fresh.append("used")
    (tmp_path / "left-behind").write_text("x", encoding="utf-8")
    assert parsed("ps-helper-timeout:1#fixtures")


@pytest.fixture
def refused_in_setup():
    record("refused_in_setup-fixture")
    assert parsed("ps-helper-timeout:1#setup")


def test_failing_in_a_fixture(refused_in_setup):
    record("failing_in_a_fixture-body")


@pytest.mark.skip(reason="never runs")
def test_skipped_after_a_failed_rerun():
    record("skipped")


def test_keeps_the_module_alive(shared):
    record("last")
"""

# test_refused_twice leaves "the call failed, with a timing refusal" behind; the skipped test
# right after it in this file must not inherit that.
ORDERED_CASES = """
from boundkeep.normalize import psparse
from helpers import record
import pytest


def test_refused_twice_first():
    record("ordered_refused_twice")
    reply, _gray = psparse.helper_parse("ps-helper-timeout:2#ordered")
    assert reply is not None


@pytest.mark.skip(reason="never runs")
def test_skipped_right_after():
    record("ordered_skipped")
"""

HELPER_OWN = """
from boundkeep.normalize import psparse
from helpers import record


def test_the_helpers_own_tests_are_left_alone():
    record("helper_own")
    reply, _gray = psparse.helper_parse("ps-helper-timeout:1#own")
    assert reply is not None
"""


@dataclass(frozen=True)
class Run:
    code: int
    out: str
    log: list[str]

    def ran(self, line: str) -> int:
        return sum(1 for entry in self.log if entry == line)

    def outcome(self, name: str) -> str:
        """PASSED / FAILED / ERROR / SKIPPED from the ``-rA`` summary."""
        found = re.findall(
            rf"^(PASSED|FAILED|ERROR|SKIPPED)\b.*\b{re.escape(name)}(?!\w)", self.out, re.M
        )
        assert len(found) == 1, (name, found, self.out)
        return str(found[0])


def _run(directory: Path, *, retry: bool) -> Run:
    directory.mkdir()
    (directory / "helpers.py").write_text(HELPERS, encoding="utf-8")
    (directory / "conftest.py").write_text(
        CONFTEST.format(repo=str(REPO_ROOT), retry=retry), encoding="utf-8"
    )
    (directory / "test_cases.py").write_text(CASES, encoding="utf-8")
    (directory / "test_ordered.py").write_text(ORDERED_CASES, encoding="utf-8")
    (directory / "test_norm_psparse.py").write_text(HELPER_OWN, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rA", "-p", "no:cacheprovider", "--rootdir", "."],
        cwd=directory,
        env=scrubbed_env(),
        capture_output=True,
        timeout=300,
        check=False,
    )
    out = done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")
    log_file = directory / "runs.log"
    log = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
    return Run(done.returncode, out, log)


@pytest.fixture(scope="module")
def retried(tmp_path_factory: pytest.TempPathFactory) -> Run:
    return _run(tmp_path_factory.mktemp("probe") / "retry", retry=True)


@pytest.fixture(scope="module")
def plain(tmp_path_factory: pytest.TempPathFactory) -> Run:
    return _run(tmp_path_factory.mktemp("probe") / "plain", retry=False)


TIMING = ["ps-helper-timeout", "ps-helper-not-ready", "ps-input-throttled", "ps-helper-busy"]
OTHER = ["ps-helper-crashed", "ps-helper-disabled", "ps-helper-unavailable", "ps-helper-error"]


def test_the_stand_in_tests_ran(retried: Run, plain: Run) -> None:
    for run in (retried, plain):
        assert "last" in run.log, run.out
        assert re.search(r"\d+ failed, \d+ passed", run.out), run.out
        assert run.code == 1  # the stand-in tests that must fail did


@pytest.mark.parametrize("reason", TIMING)
def test_a_test_refused_once_for_timing_passes_on_its_second_run(retried: Run, reason: str) -> None:
    assert retried.ran(f"refused_once[{reason}]") == 2
    assert retried.outcome(f"test_refused_once[{reason}]") == "PASSED"
    assert (
        f"env-probe rerun: test_cases.py::test_refused_once[{reason}]: "
        f"first run {{'{reason}': 1}}, then passed"
    ) in retried.out


def test_two_failures_are_a_failure_and_there_is_no_third_run(retried: Run) -> None:
    assert retried.ran("refused_twice") == 2
    assert retried.outcome("test_refused_twice") == "FAILED"
    assert (
        "env-probe rerun: test_cases.py::test_refused_twice: "
        "first run {'ps-helper-timeout': 1}, then failed again"
    ) in retried.out
    assert "this is the second run: the first failed too" in retried.out


def test_a_passing_test_is_not_run_again_whatever_the_helper_did(retried: Run) -> None:
    assert retried.ran("refused_and_passing") == 1
    assert retried.outcome("test_refused_and_passing") == "PASSED"


def test_a_failure_without_a_refusal_is_not_run_again(retried: Run) -> None:
    assert retried.ran("plain_failure") == 1
    assert retried.outcome("test_plain_failure") == "FAILED"


@pytest.mark.parametrize("reason", OTHER)
def test_a_refusal_that_is_not_about_timing_is_not_run_again(retried: Run, reason: str) -> None:
    assert retried.ran(f"another_reason[{reason}]") == 1
    assert retried.outcome(f"test_refused_for_another_reason[{reason}]") == "FAILED"


def test_a_time_budget_overrun_alone_is_not_run_again(retried: Run) -> None:
    assert retried.ran("time_budget_only") == 1
    assert retried.outcome("test_time_budget_only") == "FAILED"


def test_the_second_run_gets_fresh_function_fixtures_and_keeps_the_module_ones(
    retried: Run,
) -> None:
    assert retried.outcome("test_with_fixtures") == "PASSED"
    # Both runs saw an empty list and an empty tmp_path: nothing of the first run is left.
    assert retried.ran("with_fixtures fresh=[] tmp_empty=True") == 2
    assert retried.ran("fresh-setup") == 2
    assert retried.ran("fresh-teardown") == 2
    assert retried.ran("shared-setup") == 1
    assert retried.ran("shared-teardown") == 1
    order = [line for line in retried.log if line.startswith(("fresh-", "with_fixtures"))]
    assert [line.split(" ")[0] for line in order] == [
        "fresh-setup",
        "with_fixtures",
        "fresh-teardown",
        "fresh-setup",
        "with_fixtures",
        "fresh-teardown",
    ]


def test_a_failure_in_a_fixture_is_not_run_again(retried: Run) -> None:
    assert retried.ran("refused_in_setup-fixture") == 1
    assert retried.ran("failing_in_a_fixture-body") == 0
    assert retried.outcome("test_failing_in_a_fixture") == "ERROR"


def test_a_skipped_test_does_not_inherit_the_failure_before_it(retried: Run) -> None:
    assert retried.ran("ordered_refused_twice") == 2
    assert retried.ran("ordered_skipped") == 0
    assert "test_skipped_right_after" not in "".join(
        line for line in retried.out.splitlines() if line.startswith("env-probe rerun:")
    )


def test_the_helpers_own_tests_are_never_run_again(retried: Run) -> None:
    assert retried.ran("helper_own") == 1
    assert retried.outcome("test_the_helpers_own_tests_are_left_alone") == "FAILED"


def test_the_helper_is_settled_once_before_every_second_run(retried: Run) -> None:
    reruns = [line for line in retried.out.splitlines() if line.startswith("env-probe rerun:")]
    # four reasons once, refused_twice, with_fixtures, the ordered one
    assert len(reruns) == 7, reruns
    assert retried.ran("settle") == 7
    assert "env-probe: 7 tests were run a second time" in retried.out
    for index, line in enumerate(retried.log):
        if line == "settle":
            assert index > 0
            assert index + 1 < len(retried.log)
    # settle sits between the two bodies of the same test
    at = retried.log.index("refused_twice")
    assert retried.log[at : at + 3] == ["refused_twice", "settle", "refused_twice"]


def test_without_the_flag_nothing_is_run_again(plain: Run) -> None:
    assert plain.ran("settle") == 0
    for reason in TIMING:
        assert plain.ran(f"refused_once[{reason}]") == 1
        assert plain.outcome(f"test_refused_once[{reason}]") == "FAILED"
    assert plain.ran("refused_twice") == 1
    assert plain.ran("with_fixtures fresh=[] tmp_empty=True") == 1
    assert "were run a second time" not in plain.out
    assert "env-probe rerun" not in plain.out
    # the probe's own report is still there
    assert "boundkeep env-probe" in plain.out
    assert "PowerShell helper refusals: {'ps-helper-timeout': 1}" in plain.out


def test_the_retried_reasons_are_the_four_of_timing() -> None:
    from tests.env_probe import RETRY_REASONS  # importing it builds no probe

    assert set(RETRY_REASONS) == set(TIMING)


class _Config:
    def __init__(self, **options: bool) -> None:
        self.options = options
        self.registered: list[tuple[Any, str]] = []
        self.pluginmanager = self

    def getoption(self, name: str) -> bool:
        return self.options.get(name, False)

    def register(self, plugin: Any, name: str) -> None:
        self.registered.append((plugin, name))


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({}, None),
        ({"--env-probe": True}, False),
        ({"--env-probe-retry": True}, True),
        ({"--env-probe": True, "--env-probe-retry": True}, True),
    ],
)
def test_the_options_register_the_probe(
    monkeypatch: pytest.MonkeyPatch, options: dict[str, bool], expected: bool | None
) -> None:
    import tests.conftest as conftest
    import tests.env_probe as env_probe

    built: list[bool] = []

    class Recorder:
        def __init__(self, *, retry: bool = False) -> None:
            built.append(retry)

    monkeypatch.setattr(env_probe, "EnvProbe", Recorder)
    config = _Config(**options)
    conftest.pytest_configure(config)  # type: ignore[arg-type]
    assert built == ([] if expected is None else [expected])
    assert len(config.registered) == len(built)


def test_ci_passes_the_flag_on_windows_only() -> None:
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    lines = [line.strip() for line in workflow.splitlines() if "uv run pytest" in line]
    windows = [line for line in lines if "@files" in line]
    ubuntu = [line for line in lines if "${files[@]}" in line]
    assert len(windows) == 2, lines
    assert len(ubuntu) == 1, lines
    for line in windows:
        assert "--env-probe --env-probe-retry" in line
    assert "--env-probe-retry" not in ubuntu[0]
    assert "--env-probe" in ubuntu[0]
