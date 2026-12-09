"""Split the test files into balanced shards for CI (release step R).

    python scripts/ci_shards.py --shards 6 --shard 1          # the files of shard 1 (1-based), one per line
    python scripts/ci_shards.py --shards 6 --check            # every test file in exactly one shard; print the plan
    python scripts/ci_shards.py --record JUNIT.xml ...        # rewrite the durations from pytest --junitxml files

The durations (seconds per test file) live in .github/test-durations.json. Files that are not in it
(new ones) count as the median, so a new file never breaks the split; record again now and then.
Files are packed greedily, longest first, onto the shard with the least time so far. Standard library
only, so CI can run it before installing anything.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DURATIONS = ROOT / ".github" / "test-durations.json"


def test_files() -> list[str]:
    return sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("test_*.py"))


def load() -> dict[str, float]:
    if not DURATIONS.exists():
        return {}
    data = json.loads(DURATIONS.read_text(encoding="utf-8"))
    return {str(k): float(v) for k, v in data.items()}


def plan(shards: int) -> list[list[tuple[str, float]]]:
    known = load()
    files = test_files()
    fallback = statistics.median(known.values()) if known else 1.0
    timed = [(f, known.get(f, fallback)) for f in files]
    timed.sort(key=lambda item: (-item[1], item[0]))
    bins: list[list[tuple[str, float]]] = [[] for _ in range(shards)]
    totals = [0.0] * shards
    for name, seconds in timed:
        i = min(range(shards), key=lambda k: (totals[k], k))
        bins[i].append((name, seconds))
        totals[i] += seconds
    return bins


def record(paths: list[str]) -> int:
    per_file: dict[str, float] = defaultdict(float)
    for path in paths:
        tree = ET.parse(path)  # noqa: S314 - our own pytest output
        for case in tree.iter("testcase"):
            classname = case.get("classname") or ""
            # pytest writes "tests.unit.test_x" or "tests.unit.test_x.TestClass"
            parts = classname.split(".")
            while parts and not parts[-1].startswith("test_"):
                parts.pop()
            if not parts:
                continue
            name = "/".join(parts) + ".py"
            per_file[name] += float(case.get("time") or 0.0)
    known = set(test_files())
    kept = {k: round(v, 1) for k, v in sorted(per_file.items()) if k in known}
    DURATIONS.write_text(json.dumps(kept, indent=1) + "\n", encoding="utf-8", newline="\n")
    missing = sorted(known - set(kept))
    print(
        f"recorded {len(kept)} files, {sum(kept.values()) / 60:.0f} minutes; not timed: {missing}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--shards", type=int, default=6)
    p.add_argument("--shard", type=int, help="1-based shard number: print its files")
    p.add_argument("--check", action="store_true", help="check the split and print the plan")
    p.add_argument("--record", nargs="+", metavar="JUNIT", help="rewrite the durations")
    args = p.parse_args(argv)
    if args.record:
        return record(args.record)
    if args.shards < 1:
        p.error("--shards must be at least 1")
    bins = plan(args.shards)
    if args.shard is not None:
        if not 1 <= args.shard <= args.shards:
            p.error("--shard must be between 1 and --shards")
        print("\n".join(name for name, _ in bins[args.shard - 1]))
        return 0
    if args.check:
        placed = [name for b in bins for name, _ in b]
        if sorted(placed) != test_files() or len(placed) != len(set(placed)):
            print("the shards do not hold every test file exactly once", file=sys.stderr)
            return 1
        for i, b in enumerate(bins, 1):
            print(f"shard {i}: {len(b)} files, {sum(s for _, s in b) / 60:.1f} minutes")
        return 0
    p.error("give --shard, --check or --record")
    return 2


if __name__ == "__main__":
    sys.exit(main())
