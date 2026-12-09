"""Offline evaluation smoke check for CI (release step R).

    uv run python scripts/ci_eval_smoke.py

Runs ``eval/run_eval.py --config rules+taint`` (both offline configurations, no network, no key)
into a temporary directory and compares the result files with the committed ``eval/results/``.
The run date, the policy's name and hash, and every latency figure are left out of the comparison;
any other difference fails: a rule change that moves a verdict must come with regenerated results.
Opens no holdout batch and writes nothing in the repository.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ("rules-only", "rules+taint")
SKIP = {"run", "policy", "policy_sha256"}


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


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="bk-eval-smoke-") as tmp:
        run = subprocess.run(
            [sys.executable, str(ROOT / "eval" / "run_eval.py"), "--config", "rules+taint",
             "--out-dir", tmp],
            cwd=ROOT, check=False,
        )  # fmt: skip
        if run.returncode != 0:
            print(f"run_eval.py exited with {run.returncode}", file=sys.stderr)
            return 1
        failed = False
        for name in CONFIGS:
            old = json.loads((ROOT / "eval" / "results" / f"{name}.json").read_text("utf-8"))
            new = json.loads((Path(tmp) / "results" / f"{name}.json").read_text("utf-8"))
            found = diff(strip(old), strip(new))
            print(f"{name}: {len(found)} differences from eval/results")
            for line in found[:30]:
                print("   ", line)
            failed |= bool(found)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
