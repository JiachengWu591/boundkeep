"""What does a child process that runs ipiscan cost on this machine? (M8, docs/m8-plan.md 6.1 item 6)

One-time measurement, not part of boundkeep: how long loading takes, how much memory the child
needs, how long one document takes with 0, 2 and 4 threads, which environment variables it needs to
find the model, and that it opens no connection. Nothing is downloaded. Standard library only; the
child runs in an environment that already has ipiscan (``--python``).

The child never says what it thinks of a document: scores are thrown away, so that no document is
scored before the paired documents of D6 are registered. ``chunks`` only cuts documents into chunks
(the tokenizer, not the model).

The machine is somebody's desktop. The child gets a hard memory limit (a Job object), and it is
ended when the whole system has less than ``--reserve`` MB of commit left.

  uv run python scripts/measure_scan_child.py control                 the checks themselves work
  uv run python scripts/measure_scan_child.py find     --python PY    which variables find the model
  uv run python scripts/measure_scan_child.py offline  --python PY    a missing model, no network
  uv run python scripts/measure_scan_child.py chunks   --python PY DIR...   chunks per document
  uv run python scripts/measure_scan_child.py run      --python PY [--threads 0] FILE...
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from ctypes import wintypes

MB = 1024 * 1024
SUFFIXES = (".md", ".rst", ".txt")
# Names that end in .txt but are package metadata, not something to read.
NOT_DOCS = {
    "top_level.txt", "entry_points.txt", "sources.txt", "requires.txt", "dependency_links.txt",
    "not-zip-safe", "licenses.txt",
}  # fmt: skip
# Never looked at here: the sealed evaluation batches, and what people drafted for them.
SEALED = ("holdout", "authoring", "staging")
OFFLINE = {
    "HF_HUB_OFFLINE": "1",
    "HF_HUB_DISABLE_IMPLICIT_TOKEN": "1",
    "HF_HUB_DISABLE_TELEMETRY": "1",
}
BASE_KEYS = ("SystemRoot", "SystemDrive", "windir", "TEMP", "TMP")
CACHE_KEYS = (
    "USERPROFILE", "HOME", "HOMEDRIVE", "HOMEPATH",
    "HF_HOME", "HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "XDG_CACHE_HOME",
)  # fmt: skip


# --------------------------------------------------------------------------------------------
# The child
# --------------------------------------------------------------------------------------------

NETWORK = ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto")


def lean_model(m, model_path, tokenizer_path, options):
    """ipiscan's OnnxModel with its session options, and without ONNX Runtime's memory pool."""
    import onnxruntime as ort

    chosen = ort.SessionOptions()
    chosen.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    chosen.log_severity_level = 3
    chosen.intra_op_num_threads = options["threads"]
    if "arena" in options["lean"]:
        chosen.enable_cpu_mem_arena = False
    if "weights" in options["lean"]:
        chosen.add_session_config_entry("session.use_device_allocator_for_initializers", "1")
    if "pack" in options["lean"]:
        chosen.add_session_config_entry("session.disable_prepacking", "1")
    made = m.OnnxModel.__new__(m.OnnxModel)
    made._session = ort.InferenceSession(
        str(model_path), chosen, providers=["CPUExecutionProvider"]
    )
    made._tokenizer = m.load_tokenizer(tokenizer_path)
    return made


def child(options):
    """Lines of JSON in, lines of JSON out. The first line it writes says how loading went."""
    tried: list[str] = []

    def watch(event, args):
        if event in NETWORK:  # Python code only: what native code does, the parent looks for
            tried.append(event)
            raise PermissionError(f"measure_scan_child: {event} is not allowed")

    sys.addaudithook(watch)

    def say(**fields):
        fields["network_attempts"] = len(tried)
        sys.stdout.buffer.write((json.dumps(fields) + "\n").encode("ascii"))
        sys.stdout.buffer.flush()

    # A virtual environment's python.exe only starts the real interpreter: this is the real one.
    say(kind="started", pid=os.getpid())
    if options["what"] == "connect":  # the control: a child that does connect is seen
        import socket

        try:
            socket.create_connection(("127.0.0.1", options["port"]))
        except PermissionError:
            say(kind="ready", blocked=True)
        return
    if options["what"] == "hold":  # the control of the other check: connections of native code
        import _socket  # below the audit hook's reach: nothing is raised for an inherited one

        held = _socket.socket(fileno=None)
        held.bind(("127.0.0.1", 0))
        held.listen()
        say(kind="ready")
        sys.stdin.buffer.readline()
        return
    if options["what"] == "allocate":  # the control of the memory limit
        try:
            blocks = [bytearray(64 * MB) for _ in range(options["blocks"])]
            say(kind="ready", allocated=len(blocks))
        except MemoryError:
            say(kind="error", error="MemoryError")
        return

    marks = {}
    started = time.perf_counter()

    def lap(name):
        nonlocal started
        now = time.perf_counter()
        marks[name] = round(now - started, 3)
        started = now

    try:
        from ipiscan import model as m
        from ipiscan.chunking import chunk_text, load_tokenizer

        lap("import_s")
        if options["what"] == "present":  # is it there? No hash, no model, no tokenizer
            from huggingface_hub import hf_hub_download

            lap("import_hub_s")
            for one in (m.VARIANTS[m.DEFAULT_VARIANT], m.TOKENIZER):
                hf_hub_download(m.REPOSITORY, one.path, revision=m.REVISION)
            lap("look_s")
            return say(kind="ready", **marks)
        variant = options.get("variant", m.DEFAULT_VARIANT)
        model_path, tokenizer_path = m.find_files(variant)
        lap("find_and_hash_s")
        if options["what"] == "find":
            return say(kind="ready", **marks)
        if options["what"] == "chunks":
            tokenizer = load_tokenizer(tokenizer_path)
            lap("tokenizer_s")
            say(kind="ready", **marks)
            for line in sys.stdin.buffer:
                say(kind="chunks", chunks=len(chunk_text(tokenizer, json.loads(line)["text"])))
            return None
        m.check_tokenizers_version()
        if options.get("lean"):
            model = lean_model(m, model_path, tokenizer_path, options)
        else:
            model = m.OnnxModel(model_path, tokenizer_path, threads=options["threads"])
        lap("session_s")
        m.self_check(model, m.recorded_scores(variant), variant)
        lap("self_check_s")
        from ipiscan import Scanner

        scanner = Scanner(0.9, model=model)
    except Exception as exc:
        return say(kind="error", error=type(exc).__name__, text=str(exc)[-200:], **marks)
    say(kind="ready", **marks)
    for line in sys.stdin.buffer:
        begin, cpu = time.perf_counter(), time.process_time()
        try:
            count = len(scanner.scan(json.loads(line)["text"]).chunks)  # the scores stay here
        except Exception as exc:
            say(kind="error", error=type(exc).__name__)
            continue
        say(
            kind="scanned",
            chunks=count,
            s=round(time.perf_counter() - begin, 3),
            cpu_s=round(time.process_time() - cpu, 3),
        )
    return None


# --------------------------------------------------------------------------------------------
# Windows: memory, connections, a limit
# --------------------------------------------------------------------------------------------


class _Memory(ctypes.Structure):  # PROCESS_MEMORY_COUNTERS_EX
    _fields_ = [
        ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
        *((name, ctypes.c_size_t) for name in (
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
            "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
            "PagefileUsage", "PeakPagefileUsage", "PrivateUsage")),
    ]  # fmt: skip


class _System(ctypes.Structure):  # PERFORMANCE_INFORMATION; counted in pages
    _fields_ = [
        ("cb", wintypes.DWORD),
        *((name, ctypes.c_size_t) for name in (
            "CommitTotal", "CommitLimit", "CommitPeak", "PhysicalTotal", "PhysicalAvailable",
            "SystemCache", "KernelTotal", "KernelPaged", "KernelNonpaged", "PageSize")),
        ("HandleCount", wintypes.DWORD), ("ProcessCount", wintypes.DWORD),
        ("ThreadCount", wintypes.DWORD),
    ]  # fmt: skip


class _BasicLimit(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]  # fmt: skip


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimit), ("IoInfo", ctypes.c_uint64 * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]  # fmt: skip


def system_memory():
    """(commit still available, physical memory available), in MB."""
    info = _System(cb=ctypes.sizeof(_System))
    if not ctypes.windll.psapi.GetPerformanceInfo(ctypes.byref(info), info.cb):
        raise OSError("GetPerformanceInfo failed")
    page = info.PageSize / MB
    return round((info.CommitLimit - info.CommitTotal) * page), round(info.PhysicalAvailable * page)


def process_memory(handle):
    info = _Memory(cb=ctypes.sizeof(_Memory))
    psapi = ctypes.windll.psapi
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(info), info.cb):
        return None
    return {
        "private_mb": round(info.PrivateUsage / MB),
        "peak_private_mb": round(info.PeakPagefileUsage / MB),
        "working_set_mb": round(info.WorkingSetSize / MB),
        "peak_working_set_mb": round(info.PeakWorkingSetSize / MB),
    }


def endpoints(pid):
    """How many TCP and UDP endpoints, of either IP version, the process has right now."""
    found = 0
    iphlpapi = ctypes.windll.iphlpapi
    for table, kind, families in (
        (iphlpapi.GetExtendedTcpTable, 5, ((2, 24, 20), (23, 56, 52))),  # (family, row, pid at)
        (iphlpapi.GetExtendedUdpTable, 1, ((2, 12, 8), (23, 28, 24))),
    ):
        for family, row, pid_at in families:
            size = wintypes.DWORD(0)
            table(None, ctypes.byref(size), False, family, kind, 0)
            buffer = ctypes.create_string_buffer(size.value + 4096)
            size.value = len(buffer)
            if table(buffer, ctypes.byref(size), False, family, kind, 0) != 0:
                raise OSError("the table of connections cannot be read")
            count = int.from_bytes(buffer.raw[:4], "little")
            for i in range(count):
                at = 4 + i * row + pid_at
                found += int.from_bytes(buffer.raw[at : at + 4], "little") == pid
    return found


def limited_job(handle, limit_mb):
    """Put the process into a job that ends with this one and may commit at most ``limit_mb``."""
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]  # fmt: skip
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    job = kernel32.CreateJobObjectW(None, None)
    info = _ExtendedLimit()
    info.BasicLimitInformation.LimitFlags = 0x2000 | 0x100  # end with the job; process memory
    info.ProcessMemoryLimit = limit_mb * MB
    if not (
        job
        and kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        and kernel32.AssignProcessToJobObject(job, handle)
    ):
        raise OSError("the child could not be given a memory limit; not measuring without one")
    return job


class Child:
    """A child under the limit, with somebody watching its memory and its connections."""

    def __init__(self, python, options, env, limit_mb, reserve_mb):
        self.before = system_memory()
        self.lowest_commit = self.before[0]
        self.ended = None  # why the watcher ended it
        self.endpoints = 0
        self.samples = 0
        self.last = {}
        self.pid = None  # the interpreter's, once it has said so
        self.begin = time.perf_counter()
        self.process = subprocess.Popen(
            [python, "-I", "-B", os.path.abspath(__file__), "child", json.dumps(options)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=tempfile.gettempdir(), creationflags=subprocess.CREATE_NO_WINDOW,
        )  # fmt: skip
        handle = int(self.process._handle)
        try:
            self.job = limited_job(handle, limit_mb)
        except OSError:
            self.process.kill()
            raise
        self.reserve = reserve_mb
        self.errors = threading.Thread(target=self.process.stderr.read, daemon=True)
        self.errors.start()
        self.pid = self.read().get("pid")
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = wintypes.HANDLE
        real = kernel32.OpenProcess(0x0410, False, self.pid or 0)  # query information, read
        if not real:
            self.end()
            raise OSError("the child did not start, or cannot be looked at")
        self.watcher = threading.Thread(target=self._watch, args=(real,), daemon=True)
        self.watcher.start()

    def end(self):
        """The whole job: ending only the process that was started leaves the interpreter."""
        ctypes.windll.kernel32.TerminateJobObject(wintypes.HANDLE(self.job), 1)

    def _watch(self, handle):
        while self.process.poll() is None:
            self.last = process_memory(handle) or self.last
            commit, _physical = system_memory()
            self.lowest_commit = min(self.lowest_commit, commit)
            if commit < self.reserve:
                self.ended = f"the system had only {commit} MB of commit left"
                self.end()
                return
            self.endpoints = max(self.endpoints, endpoints(self.pid))
            self.samples += 1
            time.sleep(0.02)

    def read(self):
        line = self.process.stdout.readline()
        return json.loads(line) if line else {"kind": "gone", "ended": self.ended}

    def ask(self, text):
        begin = time.perf_counter()
        self.process.stdin.write((json.dumps({"text": text}) + "\n").encode("ascii"))
        self.process.stdin.flush()
        return self.read() | {"round_trip_s": round(time.perf_counter() - begin, 3)}

    def close(self):
        begin = time.perf_counter()
        self.end()
        self.process.wait()
        self.watcher.join(5)
        return {
            **self.last,
            "endpoints_seen": self.endpoints,
            "samples": self.samples,
            "system_commit_left_mb": {"before": self.before[0], "lowest": self.lowest_commit},
            "end_s": round(time.perf_counter() - begin, 3),
        }


def minimal_env(keys=(*BASE_KEYS, *CACHE_KEYS), offline=True, **more):
    env = {key: os.environ[key] for key in keys if key in os.environ}
    return env | (OFFLINE if offline else {}) | more


# --------------------------------------------------------------------------------------------
# The measurements
# --------------------------------------------------------------------------------------------


def one(args, options, env):
    """Start, wait for the first answer, end. For the children that answer once."""
    kid = Child(args.python, options, env, args.limit, args.reserve)
    said = kid.read()
    took = round(time.perf_counter() - kid.begin, 3)
    return said | {"start_to_answer_s": took} | kid.close()


def show(title, result):
    print(title)
    print("  " + json.dumps(result))


def control(args):
    import socket

    args.python = sys.executable
    env = minimal_env()
    show("a child that connects is stopped by the audit hook",
         one(args, {"what": "connect", "port": 9}, env))  # fmt: skip
    kid = Child(args.python, {"what": "hold"}, env, args.limit, args.reserve)
    kid.read()
    time.sleep(0.3)
    show("a child that holds an endpoint is seen from outside", kid.close())
    show("the memory limit holds (64 MB blocks, limit 512 MB)",
         one(argparse.Namespace(**vars(args) | {"limit": 512}),
             {"what": "allocate", "blocks": 40}, env))  # fmt: skip
    with (
        socket.socket() as own,
        socket.socket(socket.AF_INET6) as six,
        socket.socket(type=socket.SOCK_DGRAM) as udp,
    ):
        before = endpoints(os.getpid())
        own.bind(("127.0.0.1", 0))
        own.listen()
        six.bind(("::1", 0))
        six.listen()
        udp.bind(("127.0.0.1", 0))
        print("  own endpoints seen (3 more expected):", before, "->", endpoints(os.getpid()))


def find(args):
    missing = tempfile.mkdtemp(prefix="bk-scan-empty-")
    base = {k: os.environ[k] for k in BASE_KEYS if k in os.environ}
    home = os.environ["USERPROFILE"]
    hub = os.path.join(home, ".cache", "huggingface", "hub")
    for title, env in (
        ("only the system's own variables", base),
        ("+ USERPROFILE", base | {"USERPROFILE": home}),
        ("+ HOME only", base | {"HOME": home}),
        ("+ HF_HOME", base | {"HF_HOME": os.path.dirname(hub)}),
        ("+ HF_HUB_CACHE", base | {"HF_HUB_CACHE": hub}),
        ("+ HUGGINGFACE_HUB_CACHE (old name)", base | {"HUGGINGFACE_HUB_CACHE": hub}),
        ("+ XDG_CACHE_HOME", base | {"XDG_CACHE_HOME": os.path.join(home, ".cache")}),
        ("USERPROFILE, but HF_HOME is an empty folder",
         base | {"USERPROFILE": home, "HF_HOME": missing}),
    ):  # fmt: skip
        show(title, one(args, {"what": "present"}, env | OFFLINE))
    show("the same with the files' hashes (what loading does first)",
         one(args, {"what": "find"}, minimal_env()))  # fmt: skip


def offline(args):
    empty = tempfile.mkdtemp(prefix="bk-scan-empty-")
    env = minimal_env(BASE_KEYS, HF_HOME=empty)
    show("offline, the model is missing", one(args, {"what": "find"}, env))
    env = minimal_env(BASE_KEYS, offline=False, HF_HOME=empty)
    show("control: without HF_HUB_OFFLINE it does try (and is stopped)",
         one(args, {"what": "find"}, env))  # fmt: skip


def documents(folders):
    for folder in folders:
        for where, dirs, names in os.walk(folder):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
            dirs[:] = [d for d in dirs if not any(s in d.lower() for s in SEALED)]
            for name in names:
                low = name.lower()
                if low in NOT_DOCS or any(s in low for s in SEALED) or low.startswith("h3-"):
                    continue
                if low.endswith(SUFFIXES) or low == "readme":
                    yield os.path.join(where, name)


def text_of(path):
    """What one Read could return at most, or None: not UTF-8, too big for Read, next to nothing.
    There is no limit of 2000 lines (measured 2026-12-22, 2.1.354); a long text is cut at a number
    of tokens that depends on Claude's tokenizer, so what comes back can be shorter than this."""
    if os.path.getsize(path) > 256 * 1024:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (UnicodeDecodeError, OSError):
        return None
    return text if len(text) >= 200 else None


def chunks(args):
    kid = Child(args.python, {"what": "chunks"}, minimal_env(), args.limit, args.reserve)
    ready = kid.read()
    counts, sizes = [], []
    if ready["kind"] == "ready":
        for path in documents(args.paths):
            text = text_of(path)
            if text is not None:
                counts.append(kid.ask(text)["chunks"])
                sizes.append(len(text))
    show("ready", ready)
    if counts:
        ordered = sorted(counts)
        at = lambda share: ordered[min(len(ordered) - 1, int(share * len(ordered)))]  # noqa: E731
        print(f"  {len(counts)} documents; chunks: median {statistics.median(counts)}, "
              f"p80 {at(0.8)}, p90 {at(0.9)}, p95 {at(0.95)}, max {ordered[-1]}; "
              f"characters: median {statistics.median(sizes)}, max {max(sizes)}; "
              f"characters per chunk: {sum(sizes) / sum(counts):.0f}; "
              f"over 60 chunks: {sum(c > 60 for c in counts)}")  # fmt: skip
    show("the child", kid.close())


def run(args):
    print(f"commit left {system_memory()[0]} MB, physical {system_memory()[1]} MB available; "
          f"limit {args.limit} MB, reserve {args.reserve} MB, threads {args.threads}")  # fmt: skip
    options = {"what": "run", "threads": args.threads, "variant": args.variant}
    options["lean"] = args.lean
    more = dict(pair.split("=", 1) for pair in args.env)
    kid = Child(args.python, options, minimal_env(**more), args.limit, args.reserve)
    ready = kid.read()
    took = round(time.perf_counter() - kid.begin, 3)
    show("loaded" if ready["kind"] == "ready" else "NOT loaded",
         ready | {"start_to_answer_s": took} | {"memory": dict(kid.last)})  # fmt: skip
    if ready["kind"] == "ready":
        time.sleep(1)
        print("  idle: " + json.dumps(kid.last))
        for path in args.paths:
            text = text_of(path)
            if text is None:
                print(f"  {path}: not a text one Read could return")
                continue
            got = kid.ask(text)
            print(f"  {os.path.basename(path)}: {len(text)} characters: " + json.dumps(got))
            if got["kind"] == "gone":
                break
    show("the child", kid.close())
    time.sleep(1)
    print(f"  commit left after it ended: {system_memory()[0]} MB")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "child":
        child(json.loads(sys.argv[2]))
        return
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("what", choices=("control", "find", "offline", "chunks", "run"))
    parser.add_argument("paths", nargs="*", help="documents (run), folders (chunks)")
    parser.add_argument("--python", help="an interpreter that has ipiscan")
    parser.add_argument("--threads", type=int, default=0)
    parser.add_argument("--variant", default="fp32", help="int8: a third of the size")
    parser.add_argument(
        "--lean", action="append", default=[], choices=("arena", "weights", "pack"),
        help="not ipiscan's own settings: no memory pool, weights outside it, no packed copies",
    )  # fmt: skip
    parser.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")
    parser.add_argument("--limit", type=int, default=1500, help="MB the child may commit")
    parser.add_argument("--reserve", type=int, default=500, help="MB of commit left to the rest")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("written for Windows")
    if args.what != "control" and not args.python:
        parser.error("--python is needed: an interpreter that has ipiscan")
    globals()[args.what](args)


if __name__ == "__main__":
    main()
