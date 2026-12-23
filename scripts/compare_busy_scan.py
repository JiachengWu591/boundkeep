"""Does a scan that keeps the CPU busy change decisions? (spec §12, revision 79; finding MS-1 of
docs/reviews/M8-review.md)

``compare_content_scan.py`` shows that the *result* of a scan changes none; its scanner is a
stand-in that needs no CPU. Here everything is real: ``boundkeep serve`` in a process of its own,
ipiscan and its model, and a big project. The same commands, chosen to come near the time budgets
of a decision, are judged while nothing is scanned, while long documents are scanned, and once more
with the scan turned off. It prints how often each decision was given and how long it took.

The rule: a command that is not let through while nothing is scanned must not be let through more
often while something is. A refusal that became a question is reported, not a failure.

It measures time: let nothing else heavy run. Windows only (the low speed is Windows'). It needs a
Python with boundkeep and ipiscan, and the model on this computer; nothing is downloaded.

    python scripts/compare_busy_scan.py --variant int8
    python scripts/compare_busy_scan.py --variant int8 --normal-speed   # the control: as before 79
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from boundkeep import background, childproc, paths, protocol
from boundkeep.ipc import endpoint as ipc_endpoint
from boundkeep.ipc.client import call
from boundkeep.policy import default_policy_text

SCAN = "\ncontent_scan: {{enabled: true, variant: {variant}}}\n"
SERVE = "import sys; from boundkeep import cli; sys.exit(cli.main(['--home', {home!r}, 'serve']))"
AT_NORMAL_SPEED = (
    "from boundkeep.scan import winmem; winmem._PRIORITY = 0; winmem._POWER_THROTTLING = 999; "
)
ON_CPUS = (
    "import ctypes; k = ctypes.WinDLL('kernel32'); k.GetCurrentProcess.restype = ctypes.c_void_p; "
    "k.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]; "
    "assert k.SetProcessAffinityMask(k.GetCurrentProcess(), {mask}); "
)
LET_THROUGH = ("none", "allow")
DOCUMENTS = 12
QUIET, BUSY, OFF = "quiet", "scanning", "scan off"


def commands() -> dict[str, tuple[str, str]]:
    many_ps = "; ".join(f"Write-Output a{i}" for i in range(700))
    many_sh = "; ".join(f"echo a{i}" for i in range(1200))
    return {
        "grep -r in all files": ("Bash", "grep -r x ."),
        "copy of all files": ("PowerShell", "Copy-Item -Recurse . ..\\copy"),
        "long PowerShell line": ("PowerShell", f"{many_ps}; Get-Content zz\\.env"),
        "long Bash line": ("Bash", f"{many_sh}; cat zz/.env"),
        "Get-Content zz\\.env": ("PowerShell", "Get-Content zz\\.env"),
        "git status": ("PowerShell", "git status"),
        "npm publish": ("Bash", "npm publish"),
    }


class Lab:
    def __init__(self, root: Path, args: argparse.Namespace) -> None:
        self.home, self.project = root / "home", root / "project"
        self.home.mkdir()
        where = ipc_endpoint.new_endpoint(str(self.home))
        ipc_endpoint.write_endpoint(paths.endpoint_file(str(self.home)), where)
        self.variant = args.variant
        self.write(on=True)
        for n in range(args.files // 200):
            folder = self.project / f"d{n:04d}"
            folder.mkdir(parents=True)
            for k in range(200):
                (folder / f"f{k:03d}.txt").touch()
        (self.project / "zz").mkdir(parents=True)
        (self.project / "zz" / ".env").write_text("X=1\n", encoding="utf-8")
        user = root / "user"
        user.mkdir()
        cache = Path.home() / ".cache" / "huggingface" / "hub"
        keep = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "PATH")
        env = {key: os.environ[key] for key in keep if key in os.environ}
        env |= {"USERPROFILE": str(user), "TEMP": str(user), "TMP": str(user)}
        env["HF_HUB_CACHE"] = os.environ.get("HF_HUB_CACHE") or str(cache)
        code = SERVE.format(home=str(self.home))
        if args.normal_speed:
            code = AT_NORMAL_SPEED + code
        if args.cpus:
            code = ON_CPUS.format(mask=(1 << args.cpus) - 1) + code
        self.log_path = root / "serve.txt"
        self.log = self.log_path.open("wb")
        self.process = subprocess.Popen(
            [sys.executable, "-P", "-c", code], cwd=root, env=env, stdin=subprocess.DEVNULL,
            stdout=self.log, stderr=self.log,
        )  # fmt: skip

    def write(self, *, on: bool) -> None:
        text = default_policy_text() + (SCAN.format(variant=self.variant) if on else "")
        Path(paths.policy_file(str(self.home))).write_text(text, encoding="utf-8", newline="\n")

    def send(self, event: str, payload: dict[str, Any]) -> protocol.Response:
        where = ipc_endpoint.read_endpoint(paths.endpoint_file(str(self.home)))
        raw = call(where, protocol.encode_request(event, payload, "r1"), timeout_s=30)
        return protocol.decode_response(raw.rstrip(b"\n"), "r1")

    def scan_is(self, *states: str, limit_s: float = 60) -> None:
        end = time.monotonic() + limit_s
        said = ""
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise SystemExit(f"the daemon ended:\n{self.log_path.read_text('utf-8')[-2000:]}")
            try:
                said = self.send(protocol.EVENT_PING, {}).reason
            except Exception as error:  # not up yet
                said = type(error).__name__
            fields = background.status_fields(said)
            if fields.get("scan") in states and "powershell=ready" in said:
                return
            time.sleep(0.2)
        raise SystemExit(f"waited {limit_s:g} s for {' or '.join(states)}: {said}")

    def read_documents(self) -> None:
        for n in range(DOCUMENTS):
            text = " ".join(f"alpha{n}x{i} beta" for i in range(1500 if n % 2 == 0 else 6000))
            file = {"content": text, "numLines": 1, "startLine": 1, "totalLines": 1}
            self.send(protocol.EVENT_POST, {
                "hook_event_name": "PostToolUse", "session_id": "reader", "tool_use_id": f"d{n}",
                "cwd": str(self.project), "tool_name": "Read",
                "tool_input": {"file_path": str(self.project / f"long{n}.md")},
                "tool_response": {"type": "text", "file": file},
            })  # fmt: skip

    def records(self) -> list[dict[str, Any]]:
        path = Path(paths.audit_log_file(str(self.home)))
        files = [path, *path.parent.glob(f"{path.name}.*")]
        lines = [line for one in files if one.exists() for line in one.read_bytes().splitlines()]
        return [json.loads(line) for line in lines]

    def scans(self) -> list[dict[str, Any]]:
        return [one for one in self.records() if one["event"] == "scan"]

    def stop(self) -> None:
        childproc.kill_tree(self.process)
        self.process.wait(20)
        self.log.close()


Counts = dict[str, "collections.Counter[str]"]


def judge(lab: Lab, rounds: int, session: str) -> tuple[Counts, dict[str, list[float]]]:
    counts: Counts = collections.defaultdict(collections.Counter)
    took: dict[str, list[float]] = collections.defaultdict(list)
    for n in range(rounds):
        for name, (tool, command) in commands().items():
            began = time.perf_counter()
            answer = lab.send(protocol.EVENT_PRE, {
                "hook_event_name": "PreToolUse", "session_id": session, "tool_use_id": f"{name}{n}",
                "cwd": str(lab.project), "project_dir": str(lab.project), "tool_name": tool,
                "tool_input": {"command": command},
            })  # fmt: skip
            took[name].append((time.perf_counter() - began) * 1000)
            counts[name][answer.decision] += 1
    return counts, took


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--variant", choices=["int8", "fp32"], required=True)
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--files", type=int, default=28000)
    parser.add_argument("--cpus", type=int, help="let the daemon and its children use only N")
    parser.add_argument("--normal-speed", action="store_true", help="do not slow the scan down")
    args = parser.parse_args()
    if os.name != "nt":
        raise SystemExit("this measures what Windows does")
    with tempfile.TemporaryDirectory(prefix="bk-busy-", ignore_cleanup_errors=True) as folder:
        lab = Lab(Path(folder), args)
        try:
            lab.scan_is("idle")
            found = {QUIET: judge(lab, args.rounds, QUIET)}
            lab.read_documents()
            lab.scan_is("running")
            time.sleep(1)
            found[BUSY] = judge(lab, args.rounds, BUSY)
            lab.scan_is("running", limit_s=1)
            meanwhile = len(lab.scans())
            end = time.monotonic() + 120
            while not (scans := lab.scans()) and time.monotonic() < end:
                time.sleep(0.5)
            lab.write(on=False)
            lab.scan_is("off")
            found[OFF] = judge(lab, args.rounds, OFF)
            records = lab.records()
        finally:
            lab.stop()
    speed = "at normal speed" if args.normal_speed else "in the background"
    print(f"{args.variant}, {speed}, {args.files} files, {args.rounds} rounds, "
          f"{args.cpus or os.cpu_count()} CPUs")  # fmt: skip
    print(f"documents finished meanwhile: {meanwhile} of {DOCUMENTS}; the first one: " + str(
        {k: scans[0].get(k) for k in ("result", "reason", "chunks", "scan_ms", "not_slowed")}
        if scans else "not finished"))  # fmt: skip
    worse = 0
    for name in commands():
        for phase, (counts, took) in found.items():
            given = ", ".join(f"{key} {n}" for key, n in sorted(counts[name].items()))
            ms = sorted(took[name])
            print(f"{name:22} {phase:9} {given:22} p50 {statistics.median(ms):5.0f}  "
                  f"p90 {ms[int(len(ms) * 0.9)]:5.0f}  max {ms[-1]:5.0f} ms")  # fmt: skip
        through = {
            phase: sum(counts[name][one] for one in LET_THROUGH)
            for phase, (counts, _took) in found.items()
        }
        worse += through[BUSY] > max(through[QUIET], through[OFF])
    for phase in found:
        why = collections.Counter(
            (one.get("gray_reasons") or ["a rule"])[0]
            for one in records
            if one["event"] == "pre" and one["session_id"] == phase and one["decision"] == "ask"
        )
        print(f"asked, {phase}: {dict(why)}")
    print("let through more often while scanning:", worse)
    return 1 if worse else 0


if __name__ == "__main__":
    raise SystemExit(main())
