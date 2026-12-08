"""How the web log viewer copes with a big log (M5, spec §11 "Web 日志查看器"): numbers, no
thresholds. Writes synthetic audit logs into a temporary directory and measures, in process:

* the startup scan (``LogIndex.refresh`` over the whole file) and the memory it leaves behind;
* the first screen: the page, the first 100 rows and the statistics, through the real app
  (Starlette's test client, the security gate included);
* a session list, a session timeline, a text search that matches little and one that matches
  much, a detail, and following 1000 appended lines.

Usage: uv run python scripts/bench_web.py [--lines 60000 1000000] [--keep]
(60 000 lines is about the default rotation cap of 30 MiB; the million is the spec's stress case.)
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import random
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from boundkeep.web.app import create_app
from boundkeep.web.logindex import LogIndex, Query
from boundkeep.web.security import Gate

PORT = 47999
TOOLS = ["PowerShell", "Bash", "Read", "Edit", "Grep", "Glob", "WebFetch", "Write"]
DECISIONS = ["none"] * 6 + ["ask"] * 3 + ["deny"]


def rss_mb() -> float:
    """The process's private memory (Windows) or peak resident set (POSIX), in MiB."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        psapi.GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        )
        return counters.PrivateUsage / 2**20
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def record(n: int, rng: random.Random) -> dict[str, Any]:
    tool = rng.choice(TOOLS)
    decision = rng.choice(DECISIONS)
    rec: dict[str, Any] = {
        "ts": f"2026-12-{1 + n // 400_000:02d}T{(n // 3600) % 24:02d}:{(n // 60) % 60:02d}:"
        f"{n % 60:02d}.{n % 1000:03d}+00:00",
        "id": f"{n:016x}",
        "event": "pre" if rng.random() < 0.7 else rng.choice(["post", "prompt", "session"]),
        "decision": decision,
        "decided_by": rng.choice(
            ["rule:allow-read", "rule:no-secret-read", "gray-unanalysed", "llm", "taint"]
        ),
        "mode": "enforce",
        "latency_ms": round(rng.uniform(0.5, 40.0), 2),
        "session_id": f"sess-{n // 500:06d}-{rng.randrange(16**6):06x}"[:24],
        "tool_name": tool,
        "tool_use_id": f"toolu_{n:020d}",
        "cwd": "C:/work/project",
        "permission_mode": "default",
        "verdict": "gray" if decision == "ask" else "allow",
        "rules": ["allow-read"] if decision == "none" else [],
        "taint": {"tainted": rng.random() < 0.1, "read_untrusted": False},
    }
    if tool in ("PowerShell", "Bash"):
        rec["command"] = f"Get-ChildItem src/module_{n % 977}/file_{n}.py | Select-String TODO"
    else:
        rec["target"] = {"file_path": f"C:/work/project/src/pkg_{n % 311}/mod_{n}.py"}
    if rec["decided_by"] == "llm":
        rec["llm"] = {
            "sent": True,
            "outcome": "ok",
            "model_verdict": "allow",
            "risk": 1,
            "reasoning": "the action reads a file the task is about",
        }
    return rec


def write_log(path: Path, lines: int) -> None:
    rng = random.Random(7)  # noqa: S311 - synthetic data, not security
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for n in range(lines):
            f.write(json.dumps(record(n, rng), ensure_ascii=False, separators=(",", ":")) + "\n")
            if n == lines // 2:
                f.write("corrupt line\n")


def timed(fn: Any) -> tuple[Any, float]:
    started = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - started


def run(lines: int, work: Path) -> dict[str, Any]:
    from starlette.testclient import TestClient

    path = work / f"audit-{lines}.jsonl"
    _, write_s = timed(lambda: write_log(path, lines))
    size_mb = path.stat().st_size / 2**20
    gc.collect()
    before = rss_mb()
    index = LogIndex(str(path))
    added, scan_s = timed(index.refresh)
    gc.collect()
    after = rss_mb()
    gate = Gate("bench-token")
    app = create_app(index, port=PORT, gate=gate)
    out: dict[str, Any] = {
        "lines": lines,
        "file_mb": round(size_mb, 1),
        "records": added,
        "write_s": round(write_s, 1),
        "startup_scan_s": round(scan_s, 2),
        "memory_mb_after_scan": round(after - before, 1),
    }
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}") as client:
        client.get("/login?token=bench-token", follow_redirects=False)

        def first_screen() -> None:
            assert client.get("/").status_code == 200
            assert client.get("/static/app.js").status_code == 200
            assert client.get("/api/events?limit=100").status_code == 200
            assert client.get("/api/stats").status_code == 200

        _, seconds = timed(first_screen)
        out["first_screen_s"] = round(seconds, 3)
        session = index.page(Query(), limit=1)["rows"][0]["session"]
        steps = {
            "page_100_s": lambda: client.get("/api/events?limit=100"),
            "page_filtered_s": lambda: client.get("/api/events?limit=100&decision=deny&tool=Bash"),
            "stats_s": lambda: client.get("/api/stats"),
            "sessions_s": lambda: client.get("/api/sessions"),
            "timeline_s": lambda: client.get(f"/api/timeline?session={session}"),
            "search_rare_s": lambda: client.get("/api/events?q=file_12345.py"),
            "search_common_s": lambda: client.get("/api/events?q=todo&limit=100"),
            "detail_s": lambda: client.get(f"/api/events/{index.last_seq() // 2}"),
        }
        for name, step in steps.items():
            answer, seconds = timed(step)
            assert answer.status_code == 200, (name, answer.status_code)
            out[name] = round(seconds, 3)
        rng = random.Random(9)  # noqa: S311 - synthetic data, not security
        with path.open("a", encoding="utf-8", newline="\n") as f:
            for n in range(lines, lines + 1000):
                f.write(json.dumps(record(n, rng)) + "\n")
        added_more, seconds = timed(index.refresh)
        out["follow_1000_s"] = round(seconds, 3)
        out["followed"] = added_more
        out["search_rare_matching"] = client.get("/api/events?q=file_12345.py").json()["matching"]
    out["skipped_lines"] = index.stats()["skipped_lines"]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lines", type=int, nargs="+", default=[60_000, 1_000_000])
    ap.add_argument("--keep", action="store_true", help="keep the generated logs")
    a = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="bk-bench-web-"))
    print(f"python {sys.version.split()[0]} on {sys.platform}; logs in {work}")
    try:
        results = []
        for lines in a.lines:
            result = run(lines, work)
            results.append(result)
            print(json.dumps(result, ensure_ascii=False))
            (work / f"audit-{lines}.jsonl").unlink(missing_ok=True) if not a.keep else None
        keys = list(results[0])
        print("\n| " + " | ".join(keys) + " |")
        print("|" + "---|" * len(keys))
        for r in results:
            print("| " + " | ".join(str(r[k]) for k in keys) + " |")
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUTF8", "1")
    raise SystemExit(main())
