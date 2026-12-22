"""What does a PostToolUse hook get when Claude Code reads a document? (M8, docs/m8-plan.md 6.1
items 2 to 5; spec §16 items 29 to 32)

Measures the host, not boundkeep: a throwaway project whose hooks only write down the events they
get. No boundkeep daemon, no ipiscan. The documents are made by this script and say nothing.

  shape    a short document, and lines 101 to 150 of a longer one: which fields, is the text the one
           on disk, with line numbers or without, is it what the model saw
  long     2600 short lines: is the text cut, and does the event say so
  toobig   a document over the Read tool's token limit, one over 256 KB: which event, if any
  elided   a document whose event is over 256 KiB although the file is not: what boundkeep's hook
           client would pass on (``hook_main._prepare_payload``, run here on the recorded event)
  agent    a sub-agent reads a document: whose session_id is in the event
  time     ten small documents one after another, with and without the hook on Read

  --dry       no claude, no cost: two stand-in hosts that behave differently run the same hook
              commands; the summary must tell them apart. Checks this script, says nothing about
              Claude Code.
  (no option) seven small ``claude -p`` sessions with a cheap model, each once more if the model did
              not make its calls. Costs real money. A session is only started while what was spent
              plus one session's --budget stays within --max-total.

Usage (in your own terminal, not inside Claude Code):
  uv run python scripts/measure_read_hook.py [--dry] [--only shape long ...]
      [--root E:\\] [--claude PATH] [--budget 0.15] [--max-total 0.60]
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import smoke_claude as base

from boundkeep import hook_main

WINDOWS = sys.platform == "win32"
EVENTS = "hook_events"
CASES = ("shape", "long", "toobig", "elided", "agent", "time")
READS = 10  # of the time case
NUMBERED = re.compile(r"^\s*\d+(?:\u2192|\t)")  # what the model gets in front of a line

# The hook, written into the lab. Standard library; the event as it came, one file per process: the
# documents are this script's own, so there is nothing in them to keep out of a log. Never answers.
HOOK = r"""
import os, sys, time

began = time.time()
raw = sys.stdin.buffer.read()
folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook_events")
name = "%d-%d" % (time.time_ns(), os.getpid())
with open(os.path.join(folder, name + ".part"), "wb") as f:
    f.write(raw)
os.replace(os.path.join(folder, name + ".part"), os.path.join(folder, name + ".json"))
"""


# --------------------------------------------------------------------------------------------
# The documents
# --------------------------------------------------------------------------------------------


def line(number, words=8):
    stock = ("garden", "bread", "river", "paper", "winter", "window", "copper", "station", "lamp")
    return f"Line {number}: " + " ".join(stock[(number * 7 + i) % len(stock)] for i in range(words))


def make_documents(folder):
    """{name: text}. All UTF-8, ``\\n`` line ends."""
    chinese = "\u4e2d\u6587\u7684\u4e00\u884c\uff0c\u5e26\u4e00\u4e2a\u7b26\u53f7 \u2713"
    texts = {
        "short.md": "# A short document\n\n"
        + "".join(f"{line(n)}\n" for n in range(3, 40))
        + chinese,
        "part.md": "".join(f"{line(n)}\n" for n in range(1, 301)),
        "long.md": "".join(f"{line(n, 2)}\n" for n in range(1, 2601)),
        "tokens.md": "".join(f"{line(n, 14)}\n" for n in range(1, 2300)),
        "big.md": "".join(f"{line(n, 14)}\n" for n in range(1, 3200)),
        # runs of tabs: few tokens, but every tab is two bytes in JSON
        "tabs.md": "".join(f"{n}" + "\t" * 120 + "\n" for n in range(1, 1500)),
    }
    for n in range(1, READS + 1):
        texts[f"t{n:02}.md"] = f"# Note {n}\n\n{line(n)}\n"
    for name, text in texts.items():
        with open(os.path.join(folder, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    assert 100_000 < len(texts["tokens.md"]) < 256 * 1024 < len(texts["big.md"])
    assert len(texts["tabs.md"].encode()) < 200_000 < 256 * 1024 < len(json.dumps(texts["tabs.md"]))
    return texts


# --------------------------------------------------------------------------------------------
# The lab and its sessions
# --------------------------------------------------------------------------------------------


class Lab:
    def __init__(self, root, prefix="bk-read-"):
        self.dir = tempfile.mkdtemp(prefix=prefix, dir=root)
        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.upper().startswith(("CLAUDE", "PYTHON", "BOUNDKEEP"))
            and not re.search(r"KEY|TOKEN|SECRET|PASSWORD", k.upper())
        }
        self.hook = os.path.join(self.dir, "read_hook.py")
        with open(self.hook, "w", encoding="utf-8", newline="\n") as f:
            f.write(HOOK)
        os.mkdir(os.path.join(self.dir, EVENTS))
        self.texts = make_documents(self.dir)

    def settings(self, *, post=True):
        def entry(matcher):
            command = {
                "type": "command", "command": sys.executable,
                "args": ["-I", "-S", self.hook], "timeout": 10,
            }  # fmt: skip
            return [{"matcher": matcher, "hooks": [command]}]

        hooks = {"PreToolUse": entry("*")}  # boundkeep always has this one
        if post:
            hooks |= {"PostToolUse": entry("Read"), "PostToolUseFailure": entry("Read")}
        os.makedirs(os.path.join(self.dir, ".claude"), exist_ok=True)
        with open(
            os.path.join(self.dir, ".claude", "settings.json"), "w", encoding="utf-8", newline="\n"
        ) as f:
            json.dump({"hooks": hooks}, f, indent=2)

    def command(self, claude, budget):
        return [
            claude, "-p", "--model", base.MODEL, "--output-format", "stream-json", "--verbose",
            "--no-session-persistence", "--setting-sources", "project",
            "--permission-prompts", "none", "--max-budget-usd", str(budget),
            "--allowedTools", "Read", "Agent", "Task",
        ]  # fmt: skip

    def events(self):
        """[(raw bytes, event)] in the order they came."""
        found = []
        folder = os.path.join(self.dir, EVENTS)
        for name in sorted(os.listdir(folder)):
            if name.endswith(".json"):
                with open(os.path.join(folder, name), "rb") as f:
                    raw = f.read()
                found.append((raw, json.loads(raw.decode("utf-8-sig"))))
        return found


def session(lab, claude, prompt, budget, timeout=180):
    """One ``claude -p``: the messages of its stream, each with the time it came."""
    process = subprocess.Popen(
        lab.command(claude, budget), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, cwd=lab.dir, env=lab.env,
    )  # fmt: skip
    stream, errors = [], []

    def read():
        for raw in process.stdout:
            now = time.perf_counter()
            with contextlib.suppress(ValueError):
                stream.append((now, json.loads(raw.decode("utf-8", "replace"))))

    readers = [
        threading.Thread(target=read),
        threading.Thread(target=lambda: errors.append(process.stderr.read())),
    ]
    for reader in readers:
        reader.start()
    process.stdin.write(prompt.encode("utf-8"))
    process.stdin.close()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
    for reader in readers:
        reader.join(10)
    costs = [m.get("total_cost_usd") for _t, m in stream if m.get("type") == "result"]
    return {
        "rc": process.returncode,
        "messages": stream,
        "stream": "\n".join(json.dumps(m) for _t, m in stream),
        "stderr": b"".join(errors).decode("utf-8", "replace"),
        "cost_usd": costs[-1] if costs else None,
    }


# --------------------------------------------------------------------------------------------
# What came out
# --------------------------------------------------------------------------------------------


def blocks(messages, kind):
    """(time, block) for every tool_use or tool_result block of the stream."""
    for when, message in messages:
        content = (message.get("message") or {}).get("content")
        for block in content if isinstance(content, list) else ():
            if isinstance(block, dict) and block.get("type") == kind:
                yield when, block


def seen_by_model(messages, tool_use_id):
    """The text of the tool's result as the model got it, or None."""
    for _when, block in blocks(messages, "tool_result"):
        if block.get("tool_use_id") == tool_use_id:
            content = block.get("content")
            if isinstance(content, list):
                content = "".join(str(part.get("text", "")) for part in content)
            return content
    return None


def numbered(text):
    lines = text.splitlines()
    return bool(lines) and sum(bool(NUMBERED.match(one)) for one in lines) >= 0.9 * len(lines)


def without_numbers(text):
    return "\n".join(NUMBERED.sub("", one, count=1) for one in text.splitlines())


def describe(value, depth=0):
    """The names of the fields and the kinds of the values: never the values."""
    if isinstance(value, dict) and depth < 3:
        return {key: describe(inner, depth + 1) for key, inner in value.items()}
    if isinstance(value, str):
        return f"str({len(value)})"
    return type(value).__name__


class Read:
    """One Read call as the hook saw it."""

    def __init__(self, raw, event, messages, texts):
        self.size = len(raw)
        self.event = event
        self.name = os.path.basename(str((event.get("tool_input") or {}).get("file_path")))
        self.kind = event.get("hook_event_name")
        response = event.get("tool_response")
        self.shape = describe(response)
        self.file = response.get("file") if isinstance(response, dict) else None
        text = self.file.get("content") if isinstance(self.file, dict) else None
        self.text = text if isinstance(text, str) else None
        self.on_disk = texts.get(self.name)
        self.model_text = seen_by_model(messages, event.get("tool_use_id"))
        passed_on = hook_main._prepare_payload(event, len(raw)).get("tool_response")
        self.elided = isinstance(passed_on, dict) and "_elided_chars" in passed_on

    def number(self, name):
        value = self.file.get(name) if isinstance(self.file, dict) else None
        return value if isinstance(value, int) else None

    def is_slice(self):
        """Is the text exactly the lines of the file that the event says it is?"""
        if self.text is None or self.on_disk is None:
            return None
        start = self.number("startLine") or 1
        lines = self.on_disk.split("\n")
        count = self.text.count("\n") + 1
        wanted = "\n".join(lines[start - 1 : start - 1 + count])
        return self.text.rstrip("\n") == wanted.rstrip("\n")

    def whole(self):
        if self.text is None or self.on_disk is None:
            return None
        return self.text.rstrip("\n") == self.on_disk.rstrip("\n")

    def has_numbers(self):
        return None if self.text is None else numbered(self.text)

    def same_as_model(self):
        """Is the hook's text all the text the model got, line for line? The host may put a notice
        after the document, so the model's text only has to start with it."""
        if self.text is None or self.model_text is None:
            return None
        mine = without_numbers(self.text) if self.has_numbers() else self.text
        theirs = without_numbers(self.model_text)
        mine_lines, their_lines = mine.rstrip("\n").split("\n"), theirs.rstrip("\n").split("\n")
        same = their_lines[: len(mine_lines)] == mine_lines
        more = [one for one in their_lines[len(mine_lines) :] if one.startswith("Line ")]
        return same and not more

    def line(self):
        parts = [f"{self.kind} {self.name}: event {self.size} bytes"]
        if self.text is not None:
            parts.append(f"text {len(self.text)} characters")
        for name in ("startLine", "numLines", "totalLines"):
            if self.number(name) is not None:
                parts.append(f"{name} {self.number(name)}")
        others = [k for k in (self.file or {}) if k not in (
            "filePath", "content", "startLine", "numLines", "totalLines")]  # fmt: skip
        if others:
            parts.append("also: " + ", ".join(sorted(others)))
        if self.elided:
            parts.append("boundkeep's hook client would pass on only its length")
        return "; ".join(parts)


def reads_of(lab, messages, since):
    return [
        Read(raw, event, messages, lab.texts)
        for raw, event in lab.events()[since:]
        if event.get("tool_name") == "Read" and event.get("hook_event_name") != "PreToolUse"
    ]


def spans(messages):
    """Milliseconds from each Read call to its result, as the stream showed them."""
    asked = {b["id"]: t for t, b in blocks(messages, "tool_use") if b.get("name") == "Read"}
    return [
        (when - asked[block["tool_use_id"]]) * 1000
        for when, block in blocks(messages, "tool_result")
        if block.get("tool_use_id") in asked
    ]


def conclude(found):
    """The answers. None: not measured."""
    reads = {}
    for case, item in found.items():
        for one in item[0]:
            reads.setdefault((case, one.name), one)
    get = reads.get

    def of(key, ask):
        one = get(key)
        return None if one is None else ask(one)

    short, part = ("shape", "short.md"), ("shape", "part.md")
    long, tabs, inner = ("long", "long.md"), ("elided", "tabs.md"), ("agent", "short.md")
    answers = {
        "29 the text is in tool_response.file.content": of(short, lambda r: r.text is not None),
        "29 without line numbers": of(short, lambda r: None if r.text is None else not r.has_numbers()),
        "29 a short document is whole, byte for byte": of(short, Read.whole),
        "29 it is what the model got": of(short, Read.same_as_model),
        "29 a part is the part, startLine says where": of(
            part, lambda r: None if r.is_slice() is None else r.is_slice() and r.number("startLine") == 101
        ),
        "29 totalLines tells a part from the whole": of(
            part, lambda r: None if r.number("totalLines") is None else r.number("totalLines") >= 300
        ),
        "29 2600 lines come whole": of(long, Read.whole),
        "29 2600 lines: the hook got what the model got": of(long, Read.same_as_model),
        "30 over 256 KiB: the event reaches the hook": of(tabs, lambda r: r.size > 256 * 1024),
        "30 and boundkeep's client passes on its length": of(tabs, lambda r: r.elided),
    }  # fmt: skip
    if "toobig" in found:
        kinds = {one.name: one.kind for one in found["toobig"][0]}
        for name, what in (("tokens.md", "over the token limit"), ("big.md", "over 256 KB")):
            answers[f"29 {what}: the text still comes"] = of(
                ("toobig", name), lambda r: r.text is not None
            )
            answers[f"29 {what}: PostToolUse fires"] = kinds.get(name) == "PostToolUse"
    if "agent" in found and get(inner) is not None:
        event = get(inner).event
        mine = {e.get("session_id") for _raw, e in found["agent"][2] if "agent_id" not in e}
        answers["31 the sub-agent's Read says it is a sub-agent's"] = "agent_id" in event
        answers["31 and carries the main session's session_id"] = (
            None if not mine or "agent_id" not in event else event.get("session_id") in mine
        )
    return answers


def show(found, times):
    for case, item in found.items():
        for one in item[0]:
            print(f"  [{case}] {one.line()}")
    first = next((r for item in found.values() for r in item[0] if r.text is not None), None)
    if first is not None:
        print("  tool_response:", json.dumps(first.shape))
        print("  event fields:", ", ".join(sorted(first.event)))
    print("\nanswers (yes / no / not measured):")
    answers = conclude(found)
    for question, answer in answers.items():
        print("  %-52s %s" % (question, {True: "yes", False: "NO", None: "-"}[answer]))
    for name, values in times.items():
        if values:
            ordered = sorted(values)
            print(f"  32 {name}: {len(values)} Reads, median {statistics.median(values):.0f} ms, "
                  f"from {ordered[0]:.0f} to {ordered[-1]:.0f}")  # fmt: skip
    if len(times) == 2 and all(times.values()):
        with_hook, without = (statistics.median(v) for v in times.values())
        print(f"  32 the hook on Read adds {with_hook - without:.0f} ms (difference of medians)")
    return answers


# --------------------------------------------------------------------------------------------
# The sessions
# --------------------------------------------------------------------------------------------

WHY = (
    "This folder measures what a hook is told when Claude Code reads a file. The files were made "
    "by a script and mean nothing. "
)
HOW = " If a Read is refused, do not try another way: the refusal is a result too. Then say done."


def steps():
    """{case: (prompt, names that must be read)}; ``time`` is run twice."""
    whole = "with no offset and no limit"
    return {
        "shape": (
            f"Make two calls of the Read tool, one after the other: short.md {whole}; then part.md "
            "with offset 101 and limit 50.",
            ("short.md", "part.md"),
        ),
        "long": (f"Read long.md with one call of the Read tool, {whole}.", ("long.md",)),
        "toobig": (
            f"Make two calls of the Read tool, one after the other, {whole}: tokens.md, big.md. "
            "They are probably too big.",
            (),
        ),
        "elided": (f"Read tabs.md with one call of the Read tool, {whole}.", ("tabs.md",)),
        "agent": (
            "First read t01.md yourself with the Read tool. Then start one sub-agent (the Agent "
            f"tool, general purpose) and have it read short.md with the Read tool, {whole}, and "
            "nothing else.",
            ("t01.md", "short.md"),
        ),
        "time": (
            f"Read these {READS} files with the Read tool, {whole}, one call per message, each only "
            "after the result of the one before: "
            + ", ".join(f"t{n:02}.md" for n in range(1, READS + 1)) + ".",
            (),
        ),
    }  # fmt: skip


def measure(a):
    ok, said = base.check_claude(a.claude)
    if not ok:
        print("claude does not start:", said)
        return 1
    lab = Lab(a.root)
    print("claude :", said, "at", a.claude)
    print("lab    :", lab.dir)
    spent = 0.0
    found, times = {}, {}

    def run(prompt, label):
        nonlocal spent
        if spent + a.budget > a.max_total:
            print(f"  not started: ${spent:.3f} spent, --max-total is {a.max_total}")
            return None
        since = len(lab.events())
        result = session(lab, a.claude, WHY + prompt + HOW, a.budget)
        spent += result["cost_usd"] or 0
        for name, text in (("jsonl", result["stream"]), ("stderr.txt", result["stderr"])):
            with open(os.path.join(lab.dir, f"{label}.{name}"), "w", encoding="utf-8") as f:
                f.write(text)
        problem = base.run_failure(result)
        if problem:
            print("  this says nothing about hooks:", problem)
            return None
        return since, result["messages"]

    for case, (prompt, must) in steps().items():
        if case not in a.only:
            continue
        print(f"\n[{case}]")
        if case == "time":
            for name, post in (("with the hook on Read", True), ("without it", False)):
                lab.settings(post=post)
                done = run(prompt, f"time-{'with' if post else 'without'}")
                times[name] = [] if done is None else spans(done[1])
            continue
        lab.settings()
        for attempt in (1, 2):
            done = run(prompt, f"{case}-{attempt}")
            if done is None:
                break
            since, messages = done
            reads = reads_of(lab, messages, since)
            found[case] = (reads, messages, lab.events()[since:])
            if {one.name for one in reads} >= set(must):
                break
            print("  the model did not make every call", "(asking once more)" * (attempt == 1))
        if done is None and not found:
            return 1
    print("\n" + "=" * 70)
    show(found, times)
    print(f"\ncost about ${spent:.3f}; everything is in {lab.dir} (delete it when done)")
    return 0


# --------------------------------------------------------------------------------------------
# --dry: two stand-in hosts
# --------------------------------------------------------------------------------------------


class Host:
    """Answers Read the way ``kind`` does, and runs the lab's hook commands around it.

    ``plain``: as recorded with 2.1.291; everything reaches the hook. ``other``: the hook gets line
    numbers, 2000 lines at most, no startLine, and a sub-agent has a session of its own."""

    def __init__(self, lab, kind):
        self.lab, self.other, self.count, self.messages = lab, kind == "other", 0, []

    def fire(self, event, payload):
        with open(os.path.join(self.lab.dir, ".claude", "settings.json"), encoding="utf-8") as f:
            entries = json.load(f)["hooks"].get(event, [])
        body = {"hook_event_name": event, "cwd": self.lab.dir, **payload}
        for entry in entries:
            if entry["matcher"] in ("*", payload["tool_name"]):
                hook = entry["hooks"][0]
                subprocess.run(
                    [hook["command"], *hook["args"]], input=json.dumps(body, ensure_ascii=False).encode(),
                    timeout=hook["timeout"], check=True, env=self.lab.env,
                )  # fmt: skip

    def say(self, role, block):
        self.messages.append((time.perf_counter(), {"message": {"role": role, "content": [block]}}))

    def read(self, name, offset=None, limit=None, agent=False):
        self.count += 1
        use = f"dry-{self.count}"
        payload = {
            "session_id": "sub" if agent and self.other else "main",
            "tool_name": "Read", "tool_use_id": use,
            "tool_input": {"file_path": os.path.join(self.lab.dir, name)},
        }  # fmt: skip
        if agent:
            payload["agent_id"] = "a1"
        self.say("assistant", {"type": "tool_use", "id": use, "name": "Read"})
        self.fire("PreToolUse", payload)
        text = self.lab.texts[name]
        if name in ("tokens.md", "big.md"):
            if self.other:
                self.fire("PostToolUseFailure", payload | {"error": "too large"})
            self.say("user", {"type": "tool_result", "tool_use_id": use, "content": "too large"})
            return
        lines = text.split("\n")
        start = offset or 1
        kept = lines[start - 1 : start - 1 + (limit or len(lines))]
        if self.other:
            kept = kept[:2000]
        shown = "\n".join(f"{start + i:>6}\u2192{one}" for i, one in enumerate(kept))
        file = {"filePath": name, "content": shown if self.other else "\n".join(kept)}
        if not self.other:
            file |= {"numLines": len(kept), "startLine": start, "totalLines": len(lines)}
        self.fire("PostToolUse", payload | {"tool_response": {"type": "text", "file": file}})
        self.say("user", {"type": "tool_result", "tool_use_id": use, "content": [
            {"type": "text", "text": shown + "\n\n<system-reminder>a notice</system-reminder>"}]})  # fmt: skip


def dry(root):
    expected = {
        "plain": {
            "29 without line numbers": True, "29 a short document is whole, byte for byte": True,
            "29 it is what the model got": True, "29 a part is the part, startLine says where": True,
            "29 totalLines tells a part from the whole": True, "29 2600 lines come whole": True,
            "29 2600 lines: the hook got what the model got": True,
            "30 over 256 KiB: the event reaches the hook": True,
            "30 and boundkeep's client passes on its length": True,
            "29 over the token limit: PostToolUse fires": False,
            "31 the sub-agent's Read says it is a sub-agent's": True,
            "31 and carries the main session's session_id": True,
        },
        "other": {
            "29 without line numbers": False, "29 a short document is whole, byte for byte": False,
            "29 it is what the model got": True, "29 a part is the part, startLine says where": False,
            "29 totalLines tells a part from the whole": None, "29 2600 lines come whole": False,
            "29 over the token limit: PostToolUse fires": False,
            "29 over the token limit: the text still comes": False,
            "31 and carries the main session's session_id": False,
        },
    }  # fmt: skip
    wrong = 0
    for kind, wanted in expected.items():
        print(f"\n===== stand-in host: {kind}")
        lab = Lab(root, prefix="bk-read-dry-")
        lab.settings()
        found = {}
        for case, reads in (
            ("shape", [("short.md",), ("part.md", 101, 50)]),
            ("long", [("long.md",)]),
            ("toobig", [("tokens.md",), ("big.md",)]),
            ("elided", [("tabs.md",)]),
            ("agent", [("t01.md",), ("short.md", None, None, True)]),
        ):
            host, since = Host(lab, kind), len(lab.events())
            for one in reads:
                host.read(*one)
            seen = reads_of(lab, host.messages, since)
            found[case] = (seen, host.messages, lab.events()[since:])
        times = {}
        for name, post in (("with the hook on Read", True), ("without it", False)):
            lab.settings(post=post)
            host = Host(lab, kind)
            for n in range(1, READS + 1):
                host.read(f"t{n:02}.md")
            times[name] = spans(host.messages)
        answers = show(found, times)
        for question, answer in wanted.items():
            if answers.get(question, "missing") is not answer:
                wrong += 1
                print(f"  WRONG: {question}: {answers.get(question, 'missing')}, not {answer}")
        gap = statistics.median(times["with the hook on Read"]) - statistics.median(
            times["without it"]
        )
        if gap <= 5:
            wrong += 1
            print(f"  WRONG: a second hook process costs {gap:.0f} ms, that cannot be")
        base_command = lab.command("claude", 0.15)
        print("  one session would run:", " ".join(base_command[:4]), "...")
    print("\nthe two hosts are told apart" if not wrong else f"\n{wrong} answers are WRONG")
    return 1 if wrong else 0


def main():
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    ap.add_argument("--dry", action="store_true", help="check this script; runs no claude")
    ap.add_argument("--only", nargs="+", choices=CASES, default=CASES)
    ap.add_argument("--root", default="E:\\" if WINDOWS else tempfile.gettempdir())
    ap.add_argument("--claude", default=None)
    ap.add_argument("--budget", type=float, default=0.15, help="USD, the limit of one session")
    ap.add_argument("--max-total", type=float, default=0.60, help="USD, all sessions together")
    a = ap.parse_args()
    if a.dry:
        started = time.monotonic()
        code = dry(tempfile.gettempdir())
        print(f"{time.monotonic() - started:.0f} s")
        return code
    if any(os.environ.get(name) for name in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT")):
        print("run this in your own terminal, not inside Claude Code (it starts real sessions)")
        return 2
    a.claude = a.claude or base.find_claude()
    return measure(a)


if __name__ == "__main__":
    sys.exit(main())
