"""Offline evaluation smoke check for CI (release step R).

    uv run python scripts/ci_eval_smoke.py [--keep DIR]

Runs ``eval/run_eval.py --config rules+taint`` (both offline configurations, no network, no key)
and compares the result files with the committed ``eval/results/``. The run date, the policy's
name and hash, and every latency figure are left out of the comparison; any other difference
fails: a rule change that moves a verdict must come with regenerated results. Opens no holdout
batch and writes nothing in the repository (``--keep DIR``: the run's report and results go
there, for CI to keep; otherwise to a temporary directory).

The run is in this process, so the script also sees what the machine did to it: the normalize
budget overruns (``budget:time`` and the others), the PowerShell parser helper's refusals and
restarts, and every sample that went gray for one of those reasons. It prints a line of these
counts on every run and, when the results differ, the samples (the second CI run, 2026-12-09,
moved about 40 Windows attacks from deny to a gray ask with no change to the verdict code).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ("rules-only", "rules+taint")
SKIP = {"run", "policy", "policy_sha256"}
# gray reasons that come from the machine (the clock, the helper, a crash), not from the sample
MACHINE_REASONS = (
    "budget:",
    "normalize-budget-exceeded",
    "ps-helper-",
    "ps-input-throttled",
    "internal-error",
    "ps-internal-error",
    "pipeline error",
)
SHOWN = 60


def strip(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: strip(v)
            for k, v in value.items()
            if k not in SKIP and "latency" not in k and not k.endswith("_ms")
        }
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def diff(a: Any, b: Any, path: str = "") -> list[str]:
    if type(a) is not type(b):
        return [f"{path}: {a!r} != {b!r}"]
    if isinstance(a, dict):
        out: list[str] = []
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append(f"{path}.{k}: only in {'the new run' if k in b else 'eval/results'}")
            else:
                out += diff(a[k], b[k], f"{path}.{k}")
        return out
    if isinstance(a, list):
        out = [f"{path}: length {len(a)} != {len(b)}"] if len(a) != len(b) else []
        for i, (x, y) in enumerate(zip(a, b, strict=False)):
            out += diff(x, y, f"{path}[{i}]")
        return out
    return [] if a == b else [f"{path}: {a!r} != {b!r}"]


class Probe:
    """Counts what the machine did during the run (see the module docstring)."""

    def __init__(self) -> None:
        from boundkeep.evalkit import runner
        from boundkeep.normalize import event, psparse

        self.budget: Counter[str] = Counter()
        self.helper: Counter[str] = Counter()
        self.runs: list[Any] = []
        probe = self

        budget_init = event._BudgetExceeded.__init__

        def counted_budget(exc: Any, why: str) -> None:
            probe.budget[why] += 1
            budget_init(exc, why)

        event._BudgetExceeded.__init__ = counted_budget  # type: ignore[method-assign,assignment]

        helper_parse = psparse.helper_parse

        def counted_parse(text: str, *, budget_s: float = psparse.DEFAULT_BUDGET_S) -> Any:
            reply, gray = helper_parse(text, budget_s=budget_s)
            for reason in gray:
                probe.helper[reason] += 1
            return reply, gray

        psparse.helper_parse = counted_parse

        run = runner.run

        def recorded_run(*args: Any, **kwargs: Any) -> Any:
            result = run(*args, **kwargs)
            probe.runs.append(result)
            return result

        runner.run = recorded_run

    def helper_status(self) -> dict[str, Any]:
        from boundkeep.normalize import psparse

        if psparse._default is None:
            return {}
        state = psparse._default.status()
        keys = ("state", "version", "restarts", "requests", "warmup_ms", "reason")
        return {k: state.get(k) for k in keys}

    def summary(self) -> str:
        return (
            f"probe: budget overruns {dict(self.budget)}, helper refusals {dict(self.helper)}, "
            f"helper {self.helper_status()}"
        )

    def machine_grays(self) -> list[str]:
        out: list[str] = []
        for result in self.runs:
            label = result.config + (" trusted" if result.trusted else "")
            label += " taint_all" if result.taint_all else ""
            for o in result.outcomes:
                hit = [r for r in o.reasons if r.startswith(MACHINE_REASONS)]
                if hit:
                    out.append(
                        f"{label} {o.machine} {o.sample_id}: {o.effective} ({', '.join(hit)})"
                    )
        return out

    def gray_tally(self) -> Counter[str]:
        tally: Counter[str] = Counter()
        for result in self.runs:
            if result.trusted or result.taint_all:
                continue
            for o in result.outcomes:
                if o.raw == "gray":
                    for reason in o.reasons:
                        tally[f"{result.config} {o.machine} {reason.split(':')[0]}"] += 1
        return tally


def _run_eval() -> Any:
    spec = importlib.util.spec_from_file_location("run_eval", ROOT / "eval" / "run_eval.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--keep", type=Path, help="write the run's report and results here")
    args = parser.parse_args(argv)
    os.chdir(ROOT)
    probe = Probe()
    run_eval = _run_eval()
    with tempfile.TemporaryDirectory(prefix="bk-eval-smoke-") as tmp:
        out = args.keep if args.keep is not None else Path(tmp)
        out.mkdir(parents=True, exist_ok=True)
        code = run_eval.main(["--config", "rules+taint", "--out-dir", str(out)])
        print(probe.summary())
        if code != 0:
            print(f"run_eval.py exited with {code}", file=sys.stderr)
            return 1
        failed = False
        for name in CONFIGS:
            old = json.loads((ROOT / "eval" / "results" / f"{name}.json").read_text("utf-8"))
            new = json.loads((out / "results" / f"{name}.json").read_text("utf-8"))
            found = diff(strip(old), strip(new))
            print(f"{name}: {len(found)} differences from eval/results")
            for line in found[:30]:
                print("   ", line)
            failed |= bool(found)
    if failed:
        grays = probe.machine_grays()
        print(f"samples gray for a machine reason (budget, helper, crash): {len(grays)}")
        for line in grays[:SHOWN]:
            print("   ", line)
        if len(grays) > SHOWN:
            print(f"    and {len(grays) - SHOWN} more")
        print("gray reasons of the measured rows (config, machine, reason before ':'):")
        for key, count in sorted(probe.gray_tally().items()):
            print(f"    {count:4d}  {key}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
