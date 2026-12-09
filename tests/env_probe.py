"""What the machine did to a failing test: ``--env-probe`` (CI passes it; off by default).

boundkeep's verdicts depend on the clock in two places: the normalize budget
(``event.TIME_BUDGET_S``; over it the action is gray ``budget:time``) and the PowerShell parser
helper (``psparse``: a parse over its limit kills and restarts the helper, and every PowerShell
command until it is back is gray ``ps-helper-not-ready``). On a fast machine a test never meets
either; GitHub's runners sometimes do (the second CI run, 2026-12-09: a default policy test got
``gray`` for ``cat .envrc``). With the probe, a failing test's report has a section listing the
budget overruns and helper refusals that happened while it ran, and the helper's restarts, so a
failure from the machine can be told from one from the code. The session summary counts them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Generator
from typing import Any

import pytest

from boundkeep.normalize import event, psparse

_ENV_PREFIXES = ("ps-helper-", "ps-input-throttled")


class EnvProbe:
    def __init__(self) -> None:
        self.budget: Counter[str] = Counter()
        self.helper: Counter[str] = Counter()
        self.restarts_before: tuple[int, int] | None = None
        self.tests_with_events = 0
        self.totals: Counter[str] = Counter()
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

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(
        self, item: pytest.Item, call: pytest.CallInfo[None]
    ) -> Generator[None, Any, None]:
        outcome = yield
        report: pytest.TestReport = outcome.get_result()
        if report.when != "call":
            return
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

    def pytest_terminal_summary(self, terminalreporter: Any) -> None:
        terminalreporter.write_line(
            f"env-probe: {self.tests_with_events} tests met a budget or a helper refusal; "
            f"totals {dict(self.totals)}"
        )
