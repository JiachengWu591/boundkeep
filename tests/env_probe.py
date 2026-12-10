"""What the machine did to a failing test: ``--env-probe`` (CI passes it; off by default).

boundkeep's verdicts depend on the clock in two places: the normalize budget
(``event.TIME_BUDGET_S``; over it the action is gray ``budget:time``) and the PowerShell parser
helper (``psparse``: a parse over its limit kills and restarts the helper, and every PowerShell
command until it is back is gray ``ps-helper-not-ready``). On a fast machine a test never meets
either; GitHub's runners sometimes do (the second CI run, 2026-12-09: a default policy test got
``gray`` for ``cat .envrc``). With the probe, a failing test's report has a section listing the
budget overruns and helper refusals that happened while it ran, and the helper's restarts, so a
failure from the machine can be told from one from the code. The session summary counts them.

``--env-probe-retry`` (CI's Windows jobs pass it) adds one thing: a test whose body failed while
the helper refused for a reason of timing (``RETRY_REASONS``) is run once more, after the helper
has been reset and is ready again. Two failures are a failure. The first such failure with a
record was the full matrix of 2026-12-09 (run 48362126702): one parse of ``using module ...`` took
more than the helper's limit on a runner, and the test wanted another gray reason than
``ps-helper-timeout``. Nothing else is retried: not a time-budget overrun, not a helper that
crashed or is missing, not a failure in a fixture, not the helper's own tests. Every rerun is
listed in the session summary, passed or not, so a test that needs its second run often shows.
"""

from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Generator
from typing import Any

import pytest

from boundkeep.normalize import event, psparse

_ENV_PREFIXES = ("ps-helper-", "ps-input-throttled")

# The helper said no because of the clock, not because of the input or of itself: the parse ran
# over its limit, the replacement was still starting, big inputs were held back after a timeout,
# another parse held the helper.
RETRY_REASONS = frozenset(
    {
        psparse.REASON_TIMEOUT,
        psparse.REASON_NOT_READY,
        psparse.REASON_THROTTLED,
        psparse.REASON_BUSY,
    }
)

# The helper's own tests swap the shared instance and make it time out on purpose.
_NEVER_RETRIED_MODULES = ("test_norm_psparse",)


class EnvProbe:
    def __init__(self, *, retry: bool = False) -> None:
        self.retry = retry
        self.budget: Counter[str] = Counter()
        self.helper: Counter[str] = Counter()
        self.restarts_before: tuple[int, int] | None = None
        self.tests_with_events = 0
        self.totals: Counter[str] = Counter()
        self.reruns: list[tuple[str, dict[str, int], str]] = []
        self._call_failed = False
        self._call_helper: dict[str, int] = {}
        self._install()

    def _install(self) -> None:
        probe = self
        original_init = event._BudgetExceeded.__init__

        def budget_init(exc: Any, why: str) -> None:
            probe.budget[why] += 1
            original_init(exc, why)

        event._BudgetExceeded.__init__ = budget_init  # type: ignore[method-assign,assignment]

        original_parse = psparse.helper_parse

        def helper_parse(
            text: str, *, budget_s: float = psparse.DEFAULT_BUDGET_S
        ) -> tuple[dict[str, Any] | None, tuple[str, ...]]:
            reply, gray = original_parse(text, budget_s=budget_s)
            for reason in gray:
                if reason.startswith(_ENV_PREFIXES):
                    probe.helper[reason] += 1
            return reply, gray

        psparse.helper_parse = helper_parse

    @staticmethod
    def _restarts() -> tuple[int, int] | None:
        helper = psparse._default  # the shared helper, if any test started it (never start it here)
        if helper is None:
            return None
        restarts = helper.status().get("restarts")
        return (id(helper), restarts) if isinstance(restarts, int) else None

    def pytest_runtest_setup(self, item: pytest.Item) -> None:
        self.budget.clear()
        self.helper.clear()
        self.restarts_before = self._restarts()
        self._call_failed = False
        self._call_helper = {}

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(
        self, item: pytest.Item, call: pytest.CallInfo[None]
    ) -> Generator[None, Any, None]:
        outcome = yield
        report: pytest.TestReport = outcome.get_result()
        if report.when != "call":
            return
        self._call_failed = report.failed
        self._call_helper = dict(self.helper)
        lines = [f"budget overruns: {dict(self.budget)}"] if self.budget else []
        if self.helper:
            lines.append(f"PowerShell helper refusals: {dict(self.helper)}")
        after, before = self._restarts(), self.restarts_before
        if (
            after is not None
            and before is not None
            and after[0] == before[0]
            and after[1] > before[1]
        ):
            lines.append(f"PowerShell helper restarts: {after[1] - before[1]}")
        if lines:
            self.tests_with_events += 1
            self.totals.update(self.budget)
            self.totals.update(self.helper)
        if lines and report.failed:
            report.sections.append(("boundkeep env-probe", "\n".join(lines)))

    # --- the one rerun -------------------------------------------------------------------------

    def _timing_refusals(self, item: pytest.Item) -> dict[str, int]:
        """The helper's refusals of timing under the test body that just failed, or nothing."""
        if not self._call_failed:
            return {}
        module = getattr(item, "module", None)
        if getattr(module, "__name__", "").endswith(_NEVER_RETRIED_MODULES):
            return {}
        return {why: n for why, n in self._call_helper.items() if why in RETRY_REASONS}

    def settle_helper(self) -> None:
        """Forget the timeout (the throttle, the remembered slow input) and wait for the helper."""
        if sys.platform != "win32":
            return
        psparse.reset()
        psparse.warm_up(wait_s=15)

    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_protocol(
        self, item: pytest.Item, nextitem: pytest.Item | None
    ) -> bool | None:
        if not self.retry:
            return None  # pytest's own protocol runs the test
        from _pytest.runner import runtestprotocol

        item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
        # A test that never reaches this plugin's setup hook (skipped, or an earlier hook raised)
        # must not be judged by what the test before it left behind.
        self._call_failed, self._call_helper = False, {}
        reports = runtestprotocol(item, nextitem=nextitem, log=False)
        first = self._timing_refusals(item)
        if first:
            self.settle_helper()
            self._call_failed, self._call_helper = False, {}
            reports = runtestprotocol(item, nextitem=nextitem, log=False)
            failed = any(report.failed for report in reports)
            self.reruns.append((item.nodeid, first, "failed again" if failed else "passed"))
            for report in reports:
                if report.failed:
                    report.sections.append(
                        (
                            "boundkeep env-probe rerun",
                            "this is the second run: the first failed too, "
                            f"with PowerShell helper refusals {first}",
                        )
                    )
        for report in reports:
            item.ihook.pytest_runtest_logreport(report=report)
        item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
        return True

    def pytest_terminal_summary(self, terminalreporter: Any) -> None:
        terminalreporter.write_line(
            f"env-probe: {self.tests_with_events} tests met a budget or a helper refusal; "
            f"totals {dict(self.totals)}"
        )
        if not self.retry:
            return
        terminalreporter.write_line(
            f"env-probe: {len(self.reruns)} tests were run a second time "
            "after a PowerShell helper refusal of timing"
        )
        for nodeid, first, outcome in self.reruns:
            terminalreporter.write_line(
                f"env-probe rerun: {nodeid}: first run {first}, then {outcome}"
            )
