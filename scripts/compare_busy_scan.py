"""Does a scan that keeps the CPU busy change decisions? (spec §12, revisions 79 and 80; finding MS-1
of docs/reviews/M8-review.md)

``compare_content_scan.py`` shows that the *result* of a scan changes none; its scanner is a
stand-in that needs no CPU. Here everything is real: ``boundkeep serve`` in a process of its own,
ipiscan and its model, and a big project. The same commands, chosen to come near the time budgets
of a decision, are judged

    quiet       before anything is scanned
    held        with a scan that stands still all the time: what "not scanning" costs right then
    scanning    with a scan, as boundkeep does it: it stands still while a command is judged
    no pause    with a scan that never stands still (the counter-control, with ``--no-pause``)
    scan off    with the scan turned off

The three in the middle take turns, a round each, so that they see the same computer: how fast the
folders are walked changes from minute to minute, and from drive to drive (``--where``). It prints
how often each decision was given and how long it took.

The rule: a command that is not let through while nothing is scanned must not be let through more
often while something is. A refusal that became a question is reported, not a failure.

``--streams 6`` measures the other side instead: how fast the scan is while so many streams of
commands never stop coming. With ``--queued 8`` it shows what becomes of eight documents that
wait meanwhile, and after the commands have stopped (revision 81, S-1 of
docs/reviews/M8-review-3.md): none may be lost, and none may be called a failure of the scanner.

It measures time: let nothing else heavy run. Windows only (the calls are Windows'). It needs a
Python with boundkeep and ipiscan, and the model on this computer; nothing is downloaded.

    python scripts/compare_busy_scan.py --variant int8 --no-pause --where E:\\
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import datetime
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

from boundkeep import background, childproc, paths, protocol
from boundkeep.daemon.lifecycle import lock_held
from boundkeep.ipc import endpoint as ipc_endpoint
from boundkeep.ipc.client import call
from boundkeep.policy import default_policy_text

SCAN = "\ncontent_scan: {{enabled: true, variant: {variant}}}\n"
SERVE = "import sys; from boundkeep import cli; sys.exit(cli.main(['--home', {home!r}, 'serve']))"
# In the daemon: the session a command comes from says how the scan is run while it is judged.
WAYS = """
import contextlib
from boundkeep.daemon import pipeline
from boundkeep.scan import pause
decide, judging = pipeline.decide, pause.Pause.judging
way, always = "", None
def decide_(event, payload, *args, **more):
    global way
    if event == "pre":
        way = payload["session_id"]
    return decide(event, payload, *args, **more)
def judging_(self):
    global always
    if way == "held" and always is None:
        always = pause._Turn(float("inf"))
        with self._lock:
            self._turns.add(always)
    elif way != "held" and always is not None:
        always.over, always = True, None
    if way == "no pause":
        with self._lock:
            self._settle()
        return contextlib.nullcontext()
    return judging(self)
pipeline.decide, pause.Pause.judging = decide_, judging_
"""
ON_CPUS = (
    "import ctypes; k = ctypes.WinDLL('kernel32'); k.GetCurrentProcess.restype = ctypes.c_void_p; "
    "k.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]; "
    "assert k.SetProcessAffinityMask(k.GetCurrentProcess(), {mask}); "
)
LET_THROUGH = ("none", "allow")
DOCUMENTS = 12
QUIET, HELD, BUSY, NO_PAUSE, OFF = "quiet", "held", "scanning", "no pause", "scan off"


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
        code = WAYS + SERVE.format(home=str(self.home))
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

    def read_documents(self, sizes: Iterable[int], prefix: str = "") -> None:
        for n, words in enumerate(sizes):
            text = " ".join(f"alpha{prefix}{n}x{i} beta" for i in range(words))
            file = {"content": text, "numLines": 1, "startLine": 1, "totalLines": 1}
            self.send(protocol.EVENT_POST, {
                "hook_event_name": "PostToolUse", "session_id": "reader", "tool_use_id": f"{prefix}{n}",
                "cwd": str(self.project), "tool_name": "Read",
                "tool_input": {"file_path": str(self.project / f"{prefix}long{n}.md")},
                "tool_response": {"type": "text", "file": file},
            })  # fmt: skip

    def records(self) -> list[dict[str, Any]]:
        path = Path(paths.audit_log_file(str(self.home)))
        old = path.parent.glob(f"{path.name}.*")  # .1 is the youngest of them
        files = [*sorted(old, key=lambda one: -int(one.suffix[1:])), path]
        lines = [line for one in files if one.exists() for line in one.read_bytes().splitlines()]
        return [json.loads(line) for line in lines]

    def scans(self) -> list[dict[str, Any]]:
        return [one for one in self.records() if one["event"] == "scan"]

    def wait_for_scans(self, count: int, limit_s: float) -> list[dict[str, Any]]:
        end = time.monotonic() + limit_s
        while len(scans := self.scans()) < count and time.monotonic() < end:
            time.sleep(0.2)
        return scans

    def ask(self, tool: str, command: str, session: str, number: str) -> str:
        return self.send(protocol.EVENT_PRE, {
            "hook_event_name": "PreToolUse", "session_id": session, "tool_use_id": number,
            "cwd": str(self.project), "project_dir": str(self.project), "tool_name": tool,
            "tool_input": {"command": command},
        }).decision  # fmt: skip

    def stop(self) -> None:
        """End the daemon, and come back when it is gone. From a virtual environment the daemon
        is another process than the one started here, the launcher's child, and one that was
        killed may still have its lock and its session store open: the fourth review of M8 saw a
        folder that was removed right then keep ``home`` and four files (T-4)."""
        childproc.kill_tree(self.process)
        self.process.wait(20)
        self.log.close()
        lock, end = paths.lock_file(str(self.home)), time.monotonic() + 20
        while lock_held(lock) and time.monotonic() < end:  # held by the daemon, while it lives
            time.sleep(0.05)


@contextlib.contextmanager
def lab_folder(where: str | None) -> Iterator[str]:
    """A folder for one run. It is removed afterwards, and what cannot be removed is named."""
    folder = tempfile.mkdtemp(prefix="bk-busy-", dir=where)
    try:
        yield folder
    finally:
        end = time.monotonic() + 10
        while True:
            shutil.rmtree(folder, ignore_errors=True)
            if not os.path.exists(folder) or time.monotonic() >= end:
                break
            time.sleep(0.2)
        if os.path.exists(folder):
            print(f"could not remove {folder}", file=sys.stderr)


class Phase:
    """What was decided, and how long it took, per command."""

    def __init__(self) -> None:
        self.counts: dict[str, collections.Counter[str]] = collections.defaultdict(
            collections.Counter
        )
        self.took: dict[str, list[float]] = collections.defaultdict(list)


def judge(lab: Lab, phases: dict[str, Phase], ways: Sequence[str], rounds: int) -> None:
    for n in range(rounds):
        for way in (*ways[n % len(ways) :], *ways[: n % len(ways)]):
            phase = phases.setdefault(way, Phase())
            for name, (tool, command) in commands().items():
                began = time.perf_counter()
                answer = lab.ask(tool, command, way, f"{name}{n}")
                phase.took[name].append((time.perf_counter() - began) * 1000)
                phase.counts[name][answer] += 1


def per_chunk(scans: Iterable[dict[str, Any]]) -> str:
    known = [one["scan_ms"] / one["chunks"] for one in scans if one.get("chunks")]
    return f"{statistics.median(known):.0f} ms per chunk" if known else "nothing was finished"


def go_on(
    lab: Lab, tool: str, command: str, session: str, over: threading.Event, sent: list[int]
) -> None:
    while not over.is_set():
        lab.ask(tool, command, session, str(len(sent)))
        sent.append(1)


def streams(lab: Lab, args: argparse.Namespace) -> None:
    """How fast is the scan while ``args.streams`` threads send one command after the other?"""
    lab.read_documents([30, 1500, 1500, 1500], "alone")
    alone = lab.wait_for_scans(4, 300)
    print(f"alone: {per_chunk(alone[1:])}, {alone[1]['chunks']} chunks each")
    for what, (tool, command) in {
        "git status": ("Bash", "git status"),
        "grep -r in all files": ("Bash", "grep -r x ."),
    }.items():
        over = threading.Event()
        sent: list[int] = []

        threads = [
            threading.Thread(target=go_on, args=(lab, tool, command, f"{BUSY}{n}", over, sent))
            for n in range(args.streams)
        ]
        before = len(lab.scans())
        for one in threads:
            one.start()
        began = time.monotonic()
        try:
            lab.read_documents([1500], what[:4])
            found = lab.wait_for_scans(before + 1, args.patience)[before:]
        finally:
            took = time.monotonic() - began
            over.set()
            for one in threads:
                one.join()
        end = [one.get("reason") or one["result"] for one in found] or ["nothing"]
        print(f"{args.streams} x {what}: {len(sent) / took:.0f} commands a second; the document: "
              f"{end[0]} after {took:.0f} s, {per_chunk(found)}")  # fmt: skip
        if not found:
            lab.wait_for_scans(before + 1, 300)


def queued(lab: Lab, args: argparse.Namespace) -> int:
    """What becomes of ``args.queued`` documents while ``args.streams`` threads send commands
    without a break for ``args.flood`` seconds, and after that."""
    if args.loaded:  # the model is loaded before the commands come
        lab.read_documents([30], "first")
        lab.wait_for_scans(1, 120)
        lab.scan_is("running")
    before = len(lab.scans())
    over = threading.Event()
    sent: list[int] = []
    threads = [
        threading.Thread(target=go_on, args=(lab, "Bash", "grep -r x .", f"{BUSY}{n}", over, sent))
        for n in range(args.streams)
    ]
    for one in threads:
        one.start()
    time.sleep(2)
    began, wall = time.monotonic(), time.time()
    states: collections.Counter[str] = collections.Counter()
    try:
        lab.read_documents([30] * args.queued, "queued")
        while time.monotonic() - began < args.flood:
            states[background.status_fields(lab.send(protocol.EVENT_PING, {}).reason)["scan"]] += 1
            time.sleep(1)
    finally:
        took = time.monotonic() - began
        over.set()
        for one in threads:
            one.join()
    meanwhile = len(lab.scans()) - before
    print(
        f"{args.streams} x grep -r in all files for {took:.0f} s, {len(sent) / took:.0f} commands a "
        f"second; the model was {'loaded' if args.loaded else 'not loaded'} before. The state of "
        f"the scan, asked every second: {dict(states)}. Records by then: {meanwhile}"
    )
    found = lab.wait_for_scans(before + args.queued, args.patience)[before:]
    said = background.status_fields(lab.send(protocol.EVENT_PING, {}).reason)["scan"]
    for one in found:
        when = datetime.datetime.fromisoformat(one["ts"]).timestamp() - wall
        name = Path(one["target"]["file_path"]).name
        what = one["result"] + (f" ({one['reason']})" if one.get("reason") else "")
        more = {k: one[k] for k in ("paused_ms", "scan_ms", "not_paused") if k in one}
        print(f"  {when:6.1f} s  {name:16} {what:24} {more}")
    print(f"{len(found)} of {args.queued} documents have a record; the scan is {said} now")
    reasons = collections.Counter(one.get("reason") or one["result"] for one in found)
    wrong = [key for key in reasons if key not in ("paused", "found", "nothing-found")]
    late = [one for one in found[meanwhile:] if one["result"] == "not-scanned"]
    return int(
        len(found) != args.queued or bool(wrong) or bool(late) or said.startswith("unavailable")
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--variant", choices=["int8", "fp32"], required=True)
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--files", type=int, default=28000)
    parser.add_argument("--cpus", type=int, help="let the daemon and its children use only N")
    parser.add_argument("--no-pause", action="store_true", help="also with a scan that goes on")
    parser.add_argument("--where", help="the folder to make the project in (default: %%TEMP%%)")
    parser.add_argument("--streams", type=int, help="the speed of the scan, with N of them")
    parser.add_argument("--patience", type=float, default=240, help="seconds, for --streams")
    parser.add_argument("--queued", type=int, help="with --streams: N documents wait meanwhile")
    parser.add_argument("--flood", type=float, default=70, help="seconds of commands, for --queued")
    parser.add_argument("--loaded", action="store_true", help="for --queued: load the model first")
    args = parser.parse_args()
    if os.name != "nt":
        raise SystemExit("this measures what Windows does")
    with lab_folder(args.where) as folder:
        lab = Lab(Path(folder), args)
        try:
            lab.scan_is("idle")
            print(f"{args.variant}, {args.files} files in {folder}, "
                  f"{args.cpus or os.cpu_count()} CPUs, {args.rounds} rounds")  # fmt: skip
            if args.streams and args.queued:
                return queued(lab, args)
            if args.streams:
                streams(lab, args)
                return 0
            found: dict[str, Phase] = {}
            judge(lab, found, [QUIET], args.rounds)
            lab.read_documents(1500 if n % 2 == 0 else 6000 for n in range(DOCUMENTS))
            lab.scan_is("running")
            time.sleep(1)
            judge(lab, found, [HELD, BUSY, *([NO_PAUSE] if args.no_pause else [])], args.rounds)
            lab.ask("Bash", "git status", BUSY, "last")  # ``held`` may have come last: let it go
            lab.scan_is("running", limit_s=1)
            meanwhile = len(lab.scans())
            scans = lab.wait_for_scans(1, 240)
            lab.write(on=False)
            lab.scan_is("off")
            judge(lab, found, [OFF], args.rounds)
            records = lab.records()
        finally:
            lab.stop()
    print(f"documents finished meanwhile: {meanwhile} of {DOCUMENTS}; the first one: " + str(
        {k: scans[0].get(k) for k in ("result", "reason", "chunks", "scan_ms", "not_paused")}
        if scans else "not finished"))  # fmt: skip
    worse = 0
    for name in commands():
        for way, phase in found.items():
            given = ", ".join(f"{key} {n}" for key, n in sorted(phase.counts[name].items()))
            ms = sorted(phase.took[name])
            print(f"{name:22} {way:9} {given:22} p50 {statistics.median(ms):5.0f}  "
                  f"p90 {ms[int(len(ms) * 0.9)]:5.0f}  max {ms[-1]:5.0f} ms")  # fmt: skip
        through = {
            way: sum(phase.counts[name][one] for one in LET_THROUGH) for way, phase in found.items()
        }
        worse += any(
            through.get(way, 0) > max(through[QUIET], through[HELD], through[OFF])
            for way in (BUSY, NO_PAUSE)
        )
    for way in found:
        why = collections.Counter(
            (one.get("gray_reasons") or ["a rule"])[0]
            for one in records
            if one["event"] == "pre" and one["session_id"] == way and one["decision"] == "ask"
        )
        print(f"asked, {way}: {dict(why)}")
    print("let through more often while scanning:", worse)
    return 1 if worse else 0


if __name__ == "__main__":
    raise SystemExit(main())
