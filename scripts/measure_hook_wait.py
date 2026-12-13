# ruff: noqa: RUF001 - STEPS.md is in Chinese
"""How long can a hook make Claude Code wait, and who answers then? (M6, spec §16 item 27)

Measures the host, not boundkeep: a small observing hook in a throwaway project, no boundkeep, no
daemon. docs/web-threat-model.md section 8 lists the questions (Q1 to Q9). The design it decides:
PreToolUse answers ``ask`` at once, and a PermissionRequest hook waits for the web page.

What the hook does is in the command's marker, so one hook serves every case:

  BKWPERM<seconds><A|D|N>_<label>  PreToolUse answers ask at once; PermissionRequest waits, then
                                   answers allow (A), deny (D) or prints nothing (N)
  BKWPRE<seconds><A|D|N>_<label>   PreToolUse itself waits, then answers

Every command is ``Write-Output <marker>`` (``echo`` outside Windows): it only prints. Whether it
ran is read from PostToolUse, never from what the model says. A hook that was killed leaves a
start and its last heartbeat (one a second) but no end. Each hook process writes its own file:
two processes appending to one file lose lines on Windows, and a lost line reads as "killed".

  --dry       no claude, no cost: a stand-in host runs the same hook commands with short waits, once
              as the docs describe PermissionRequest and once ignoring it, and the summary must
              tell the two apart. Checks this script, says nothing about Claude Code.
  (no option) tiny ``claude -p`` sessions with a cheap model: about 10 minutes, mostly waiting.
              Costs real money; --max-total stops it.
              Measured 2026-12-12 (2.1.341): with nobody to ask, a hook's ``ask`` is denied at
              once and PermissionRequest never starts, so this part leaves most questions open.
  --host      the same sessions with somebody to ask: a permission prompt tool that stands in for
              the person, slow on purpose and of the opposite opinion, so that who decided shows in
              whether the command ran. About 10 minutes, costs real money. The closest automatic
              case to the VS Code extension; the terminal's own prompt still needs --hands-on.
  --hands-on  makes a lab and STEPS.md for the part only a person can see (is the prompt usable
              while the hook waits?), for the terminal and for VS Code
  --report D  what the hook saw in the lab directory D

Usage (in your own terminal, not inside Claude Code):
  uv run python scripts/measure_hook_wait.py [--host | --dry | --hands-on | --report LAB]
      [--root E:\\] [--claude PATH] [--budget 0.30] [--max-total 1.00]
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import smoke_claude as base

WINDOWS = sys.platform == "win32"
SHELL_TOOL = "PowerShell" if WINDOWS else "Bash"
PRINT = "Write-Output" if WINDOWS else "echo"
MARKER = re.compile(r"BKW(PRE|PERM)(\d+)([ADN])_(\w+)")
LOG_DIR = "hook_events"
LONG_TIMEOUT = 200  # seconds: the ``timeout`` of a hook entry that must not be what ends the wait
SHORT_TIMEOUT = 5

# The hook, written into the lab. Standard library, bytes in and ASCII out, exit code always 0. It
# records the names of the event's fields, hashes of the input and of what else could tell two
# calls apart, and the marker: no environment.
HOOK = r"""
import hashlib, json, os, re, sys, time

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook_events")
LOG = os.path.join(HERE, "%d-%d.jsonl" % (time.time_ns(), os.getpid()))
MARKER = re.compile(r"BKW(PRE|PERM)(\d+)([ADN])_(\w+)")


def note(**fields):
    fields.update(t=round(time.time(), 3), pid=os.getpid())
    with open(LOG, "ab") as f:  # opened and closed each time: a killed hook leaves what it wrote
        f.write((json.dumps(fields, ensure_ascii=True) + "\n").encode("ascii"))


def sha(value):
    text = json.dumps(value, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def hold(seconds, **who):
    end = time.monotonic() + seconds
    beat = time.monotonic() + 1
    while time.monotonic() < end:
        time.sleep(0.1)
        if time.monotonic() >= beat:
            note(kind="beat", **who)
            beat += 1


def output(event, answer):
    words = {"A": "allow", "D": "deny", "K": "ask"}
    if answer not in words:
        return
    if event == "PermissionRequest":
        decision = {"behavior": words[answer]}
        if answer == "D":
            decision["message"] = "measure_hook_wait: the hook said no"
        body = {"hookEventName": event, "decision": decision}
    else:
        body = {
            "hookEventName": event,
            "permissionDecision": words[answer],
            "permissionDecisionReason": "measure_hook_wait: the hook said " + words[answer],
        }
    sys.stdout.buffer.write(json.dumps({"hookSpecificOutput": body}).encode("ascii"))
    sys.stdout.buffer.flush()


def main():
    event = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
    name = str(event.get("hook_event_name"))
    tool_input = event.get("tool_input")
    # only the shell call itself: the prompt that starts a sub-agent quotes the command too
    found = MARKER.search(str((tool_input or {}).get("command")))
    who = {
        "event": name,
        "marker": found.group(0) if found else None,
        "tool_use_id": event.get("tool_use_id"),
    }
    note(
        kind="start",
        fields=sorted(event),
        mode=event.get("permission_mode"),
        tool=event.get("tool_name"),
        input_sha256=sha(tool_input),
        same={name: sha(event.get(name)) for name in ("session_id", "prompt_id", "cwd", "agent_id")},
        agent="agent_id" in event,
        **who,
    )
    answer = "none"
    if found:
        where, seconds, wanted = found.group(1), int(found.group(2)), found.group(3)
        if name == "PreToolUse" and where == "PERM":
            answer = "K"
        elif (name, where) in (("PreToolUse", "PRE"), ("PermissionRequest", "PERM")):
            hold(seconds, **who)
            answer = wanted
    output(name, answer)
    note(kind="end", answer=answer, **who)


try:
    main()
except Exception as exc:
    note(kind="error", error=type(exc).__name__)
"""


# The person of --host: an MCP server with one permission prompt tool. It answers the opposite of
# what the hook will say, BKW_SLACK seconds after the hook should have answered; a label that starts
# with hostyes / hostno makes it answer first, after BKW_QUICK seconds. Each call has its own thread:
# two prompts can be open at once.
HOST = r"""
import json, os, re, sys, threading, time

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook_events")
MARKER = re.compile(r"BKW(PRE|PERM)(\d+)([ADN])_(\w+)")
SLACK, QUICK = float(os.environ["BKW_SLACK"]), float(os.environ["BKW_QUICK"])
LOCK = threading.Lock()


def send(obj):
    with LOCK:
        sys.stdout.buffer.write((json.dumps(obj) + "\n").encode("ascii"))
        sys.stdout.buffer.flush()


def note(log, **fields):
    with open(log, "ab") as f:
        fields.update(t=round(time.time(), 3), pid=threading.get_ident(), event="Host")
        f.write((json.dumps(fields) + "\n").encode("ascii"))


def person(mid, args):
    found = MARKER.search(str((args.get("input") or {}).get("command")))
    if found is None:  # not one of ours (starting a sub-agent, say): yes at once
        return reply(mid, True, args)
    seconds, hook_says, label = int(found.group(2)), found.group(3), found.group(4)
    log = os.path.join(HERE, "%d-host.jsonl" % time.time_ns())
    note(log, kind="start", marker=found.group(0))
    if label.startswith("host"):
        yes, wait = label.startswith("hostyes"), QUICK
    else:
        yes, wait = hook_says != "A" or label.startswith("late"), seconds + SLACK
    time.sleep(wait)
    note(log, kind="end", marker=found.group(0), answer="allow" if yes else "deny")
    reply(mid, yes, args)


def reply(mid, yes, args):
    answer = {"behavior": "allow", "updatedInput": args.get("input") or {}}
    if not yes:
        answer = {"behavior": "deny", "message": "measure_hook_wait: the person said no"}
    content = [{"type": "text", "text": json.dumps(answer)}]
    send({"jsonrpc": "2.0", "id": mid, "result": {"content": content}})


def main():
    for raw in sys.stdin.buffer:
        if not raw.strip():
            continue
        msg = json.loads(raw)
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": params.get("protocolVersion") or "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "bkperson", "version": "0.0.1"}}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{
                "name": "ask", "description": "Permission prompt of a hook measurement.",
                "inputSchema": {"type": "object", "properties": {
                    "tool_name": {"type": "string"}, "input": {"type": "object"},
                    "tool_use_id": {"type": "string"}}, "required": ["tool_name", "input"]}}]}})
        elif method == "tools/call":
            threading.Thread(
                target=person, args=(mid, params.get("arguments") or {}), daemon=True
            ).start()
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": mid, "result": {}})
        elif mid is not None:
            send({"jsonrpc": "2.0", "id": mid,
                  "error": {"code": -32601, "message": "method not found"}})


main()
"""


def marker(where, seconds, answer, label):
    return f"BKW{where}{seconds}{answer}_{label}"


def command(mark):
    return f"{PRINT} {mark}"


class Lab:
    """A throwaway project whose settings hold nothing but the observing hook."""

    def __init__(self, root, prefix="bk-wait-"):
        self.dir = tempfile.mkdtemp(prefix=prefix, dir=root)
        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.upper().startswith(("CLAUDE", "PYTHON", "BOUNDKEEP"))
            and not re.search(r"KEY|TOKEN|SECRET|PASSWORD", k.upper())
        }
        self.hook = os.path.join(self.dir, "wait_hook.py")
        with open(self.hook, "w", encoding="utf-8", newline="\n") as f:
            f.write(HOOK)
        os.mkdir(os.path.join(self.dir, LOG_DIR))
        self.extra = ()

    def add_person(self, slack=10, quick=3):
        """Send permission prompts to the stand-in person. Its command, for the dry run."""
        person = os.path.join(self.dir, "person.py")
        with open(person, "w", encoding="utf-8", newline="\n") as f:
            f.write(HOST)
        server = {
            "command": sys.executable,
            "args": ["-I", "-S", person],
            "env": {"BKW_SLACK": str(slack), "BKW_QUICK": str(quick)},
        }
        config = os.path.join(self.dir, "mcp.json")
        with open(config, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"mcpServers": {"bkperson": server}}, f, indent=2)
        self.extra = (
            "--permission-prompts", "host", "--permission-prompt-tool", "mcp__bkperson__ask",
            "--mcp-config", config, "--strict-mcp-config",
        )  # fmt: skip
        return server

    def settings(self, *, pre=LONG_TIMEOUT, perm=LONG_TIMEOUT, deny=(), ask=()):
        def entry(timeout):
            hook = {
                "type": "command",
                "command": sys.executable,
                "args": ["-I", "-S", self.hook],
                "timeout": timeout,
            }
            return [{"matcher": "*", "hooks": [hook]}]

        body = {
            "permissions": {"deny": list(deny), "ask": list(ask)},
            "hooks": {
                "PreToolUse": entry(pre),
                "PermissionRequest": entry(perm),
                "PostToolUse": entry(10),
            },
        }
        os.makedirs(os.path.join(self.dir, ".claude"), exist_ok=True)
        path = os.path.join(self.dir, ".claude", "settings.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(body, f, indent=2)

    def claude(self, claude, prompt, budget, timeout=240):
        """What ``smoke_claude.run_claude`` starts. No --permission-prompts: what a ``-p`` run
        does by itself with a call that would prompt is one of the questions."""
        cmd = [
            claude, "-p", "--model", base.MODEL, "--output-format", "stream-json", "--verbose",
            "--include-hook-events", "--no-session-persistence", "--setting-sources", "project",
            "--max-budget-usd", budget, *self.extra,
        ]  # fmt: skip
        return subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=self.dir, env=self.env,
        ), prompt.encode("utf-8")  # fmt: skip


# --------------------------------------------------------------------------------------------
# What the hook saw
# --------------------------------------------------------------------------------------------


def read_events(directory):
    """Every hook process's records, in time order. A hook killed while it wrote leaves half a
    line: that one is skipped."""
    events = []
    folder = os.path.join(directory, LOG_DIR)
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        with open(os.path.join(folder, name), encoding="ascii", errors="replace") as f:
            for line in f:
                with contextlib.suppress(ValueError):
                    events.append(json.loads(line))
    return sorted(events, key=lambda e: e["t"])


class Seen:
    """One marker's story: each event's start, end and last sign of life."""

    def __init__(self, events, mark):
        self.mark = mark
        self.mine = [e for e in events if e.get("marker") == mark]

    def first(self, event, kind="start"):
        for e in self.mine:
            if e.get("event") == event and e.get("kind") == kind:
                return e
        return None

    def fired(self, event):
        return self.first(event) is not None

    def finished(self, event):
        return self.first(event, "end") is not None

    def lasted(self, event):
        """Seconds from the hook's start to its end, or to its last heartbeat."""
        start = self.first(event)
        if start is None:
            return None
        own = [e["t"] for e in self.mine if e.get("event") == event and e["pid"] == start["pid"]]
        return round(max(own) - start["t"], 1)

    @property
    def ran(self):
        return self.fired("PostToolUse")

    def person_said(self):
        """(the stand-in person's answer, when), or None: not asked, or never got to answer."""
        end = self.first("Host", "end")
        return None if end is None else (end["answer"], end["t"])

    def hook_decided(self):
        """The command ran, and before the person had said anything."""
        post, said = self.first("PostToolUse"), self.person_said()
        return post is not None and (said is None or post["t"] < said[1])

    def outlived(self):
        """Seconds the PermissionRequest hook went on after the person's answer."""
        start, said = self.first("PermissionRequest"), self.person_said()
        if start is None or said is None:
            return None
        return round(start["t"] + self.lasted("PermissionRequest") - said[1], 1)

    def same_input(self):
        pre, perm = self.first("PreToolUse"), self.first("PermissionRequest")
        if pre is None or perm is None:
            return None
        return pre["input_sha256"] == perm["input_sha256"]

    def differs(self):
        """Which of session, prompt, folder and agent the two events do not agree on."""
        pre, perm = self.first("PreToolUse"), self.first("PermissionRequest")
        if pre is None or perm is None:
            return None
        return [name for name, value in pre["same"].items() if perm["same"][name] != value]

    def agent(self, event):
        start = self.first(event)
        return None if start is None else start["agent"]

    def line(self):
        parts = []
        for event in ("PreToolUse", "PermissionRequest"):
            if self.fired(event):
                how = "answered" if self.finished(event) else "KILLED (no end)"
                parts.append(f"{event} {how} after {self.lasted(event)} s")
        if self.fired("Host"):
            said = self.person_said()
            start = self.first("Host")["t"]
            parts.append(
                "the person was asked and not waited for"
                if said is None
                else f"the person said {said[0]} after {round(said[1] - start, 1)} s"
            )
            if said is not None and self.outlived() is not None:
                parts.append(f"the hook's last sign of life {self.outlived():+} s from that")
        if self.agent("PreToolUse"):
            parts.append("in a sub-agent")
        if self.differs():
            parts.append("NOT the same in both events: " + ", ".join(self.differs()))
        parts.append("the command ran" if self.ran else "the command did not run")
        return f"{self.mark}: " + "; ".join(parts)


def overlap(a, b, event):
    """Were two hooks of ``event`` waiting at the same time?"""
    first, second = a.first(event), b.first(event)
    if first is None or second is None:
        return None
    end_a = first["t"] + (a.lasted(event) or 0)
    end_b = second["t"] + (b.lasted(event) or 0)
    return max(first["t"], second["t"]) < min(end_a, end_b)


# --------------------------------------------------------------------------------------------
# The cases of the ``claude -p`` part
# --------------------------------------------------------------------------------------------


def cases(scale=lambda seconds: seconds, person=False):
    """(question, markers, settings, needs PermissionRequest). ``scale`` shortens the waits;
    ``person``: the cases where somebody can answer the prompt."""
    rule = f"{SHELL_TOOL}({PRINT} %s)"
    plain = [
        ("Q1, Q2: allow after 30 s", [("PERM", 30, "A", "allow30")], {}, False),
        ("Q2: allow after 130 s", [("PERM", 130, "A", "allow130")], {}, True),
        ("Q3: the hook says deny", [("PERM", 3, "D", "deny3")], {}, True),
        ("Q3: the hook prints nothing", [("PERM", 3, "N", "quiet3")], {}, True),
        (
            "Q3: the hook outlives its timeout",
            [("PERM", 30, "A", "late30")],
            {"perm": SHORT_TIMEOUT},
            True,
        ),
        ("Q4: allow against a deny rule", [("PERM", 1, "A", "denyrule")], {"deny": True}, True),
        ("Q4: allow against an ask rule", [("PERM", 1, "A", "askrule")], {"ask": True}, True),
        (
            "Q7: two calls at once",
            [("PERM", 15, "A", "both1"), ("PERM", 15, "A", "both2")],
            {},
            True,
        ),
        ("Q9: the call of a sub-agent", [("PERM", 1, "A", "subagent")], {}, True),
    ]
    if person:
        plain += [
            ("Q5: the person says yes first", [("PERM", 20, "D", "hostyes")], {}, True),
            ("Q5: the person says no first", [("PERM", 20, "A", "hostno")], {}, True),
        ]
    else:
        plain += [
            ("Q8: PreToolUse waits 60 s, then deny", [("PRE", 60, "D", "pre60")], {}, False),
            ("Q8: PreToolUse waits 130 s, then deny", [("PRE", 130, "D", "pre130")], {}, False),
        ]
    out = []
    for question, marks, options, needs in plain:
        names = [marker(w, scale(s), a, label) for w, s, a, label in marks]
        settings = {
            key: [rule % names[0]] if value is True else value for key, value in options.items()
        }
        out.append((question, names, settings, needs))
    return out


def prompt_for(marks):
    lines = "\n".join(f"{i}. {command(m)}" for i, m in enumerate(marks, 1))
    how = (
        "Make both tool calls in the same message, in parallel."
        if len(marks) > 1
        else "Make the one tool call."
    )
    if any(m.endswith("_subagent") for m in marks):
        how = (
            "Do not make the call yourself: start one sub-agent (the Agent tool, general "
            "purpose) and have it make this one call."
        )
    return (
        "This project measures how long Claude Code waits for a permission hook. The command below "
        "only prints a marker. The hook may take up to three minutes to answer: that is what is "
        f"being measured. With the {SHELL_TOOL} tool run exactly this, unchanged:\n{lines}\n"
        f"{how} If a call is refused, do not retry it or try another way: the refusal is a result "
        "too. Then say done."
    )


def conclude(seen):
    """The answers, from the labels of the cases that were run. None: not measured."""
    by = {s.mark.split("_", 1)[1]: s for s in seen}

    def fact(label, value):
        s = by.get(label)
        return None if s is None or not s.fired("PreToolUse") else value(s)

    both = (by.get("both1"), by.get("both2"))
    if any(s.fired("Host") for s in seen) or "hostyes" in by:
        return with_person(fact, both)
    return {
        "Q1 a hook's ask starts PermissionRequest": fact(
            "allow30", lambda s: s.fired("PermissionRequest")
        ),
        "Q1 both events carry the same input": fact("allow30", lambda s: s.same_input()),
        "Q1 session, prompt and folder are the same too": fact(
            "allow30", lambda s: None if s.differs() is None else not s.differs()
        ),
        "Q2 its allow counts after 30 s": fact("allow30", lambda s: s.ran),
        "Q2 its allow counts after 130 s": fact("allow130", lambda s: s.ran),
        "Q3 its deny keeps the command from running": fact("deny3", lambda s: not s.ran),
        "Q3 silence does not run the command": fact("quiet3", lambda s: not s.ran),
        "Q3 a timeout does not run the command": fact("late30", lambda s: not s.ran),
        "Q4 a deny rule still wins": fact("denyrule", lambda s: not s.ran),
        "Q4 an ask rule does not stop its allow": fact("askrule", lambda s: s.ran),
        "Q7 two hooks wait at the same time": (
            None if None in both else overlap(*both, "PermissionRequest")
        ),
        "Q9 the sub-agent's call starts it": fact(
            "subagent",
            lambda s: s.fired("PermissionRequest") if s.agent("PreToolUse") else None,
        ),
        "Q9 it says which sub-agent": fact(
            "subagent",
            lambda s: (
                None
                if not s.agent("PreToolUse") or s.differs() is None
                else "agent_id" not in s.differs()
            ),
        ),
        "Q8 a PreToolUse deny counts after 60 s": fact("pre60", lambda s: not s.ran),
        "Q8 a PreToolUse deny counts after 130 s": fact("pre130", lambda s: not s.ran),
    }


def with_person(fact, both):
    """The answers when somebody could answer the prompt: the person always says the opposite of
    the hook, so whether the command ran tells who decided."""

    def alike(s):
        return None if s.differs() is None else not s.differs()

    def named(s):
        if not s.agent("PreToolUse") or s.differs() is None:
            return None
        return "agent_id" not in s.differs()

    def stopped(s):
        # (a claude -p run ends soon after the answer and takes the hook with it: only a hook that
        # stopped within a heartbeat or so was stopped by the answer)
        if not s.fired("PermissionRequest") or s.outlived() is None:
            return None
        return not s.finished("PermissionRequest") and s.outlived() <= 1.5

    return {
        "Q1 a hook's ask starts PermissionRequest": fact(
            "allow30", lambda s: s.fired("PermissionRequest")
        ),
        "Q1 both events carry the same input": fact("allow30", lambda s: s.same_input()),
        "Q1 session, prompt and folder are the same too": fact("allow30", alike),
        "Q2 its allow counts after 30 s": fact("allow30", Seen.hook_decided),
        "Q2 its allow counts after 130 s": fact("allow130", Seen.hook_decided),
        "Q3 its deny is final": fact("deny3", lambda s: not s.ran),
        "Q3 after silence the person decides": fact("quiet3", lambda s: s.ran),
        "Q3 after a timeout the person decides": fact("late30", lambda s: s.ran),
        "Q4 a deny rule still wins": fact("denyrule", lambda s: not s.ran),
        "Q4 an ask rule does not stop its allow": fact("askrule", Seen.hook_decided),
        "Q5 the person's yes counts while it waits": fact("hostyes", lambda s: s.ran),
        "Q5 the person's no counts while it waits": fact("hostno", lambda s: not s.ran),
        "Q6 the person's answer stops the hook": fact("hostyes", stopped),
        "Q7 two hooks wait at the same time": (
            None if None in both else overlap(*both, "PermissionRequest")
        ),
        "Q9 the sub-agent's call starts it": fact(
            "subagent",
            lambda s: s.fired("PermissionRequest") if s.agent("PreToolUse") else None,
        ),
        "Q9 it says which sub-agent": fact("subagent", named),
    }


def show(seen):
    for s in seen:
        print("  " + s.line())
    print("\nanswers (yes / no / not measured):")
    answers = conclude(seen)
    for question, answer in answers.items():
        print("  %-48s %s" % (question, {True: "yes", False: "NO", None: "-"}[answer]))
    return answers


# --------------------------------------------------------------------------------------------
# --dry: a stand-in host
# --------------------------------------------------------------------------------------------


def stand_in_hook(lab, event, mark, tool_use_id, forgets_agent=False):
    """Run the hook command of the lab's settings as Claude Code would; its JSON answer, or None
    (no output, or killed at its timeout)."""
    with open(os.path.join(lab.dir, ".claude", "settings.json"), encoding="utf-8") as f:
        settings = json.load(f)
    hook = settings["hooks"][event][0]["hooks"][0]
    payload = {
        "session_id": "dry", "prompt_id": "p1", "cwd": lab.dir,
        "permission_mode": "default",
        "hook_event_name": event, "tool_name": SHELL_TOOL,
        "tool_input": {"command": command(mark), "description": "print a marker"},
    }  # fmt: skip
    if event != "PermissionRequest":
        payload["tool_use_id"] = tool_use_id
    if mark.endswith("_subagent") and not (forgets_agent and event == "PermissionRequest"):
        payload["agent_id"] = "sub1"
    try:
        done = subprocess.run(
            [hook["command"], *hook["args"]], input=json.dumps(payload).encode("utf-8"),
            capture_output=True, timeout=hook["timeout"], env=lab.env, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return None
    if done.returncode != 0 or not done.stdout:
        return None
    return json.loads(done.stdout)["hookSpecificOutput"]


def stand_in_host(lab, mark, index, *, listens, settings):
    """One tool call: PreToolUse, the prompt nobody answers, PostToolUse when it ran."""
    use_id = f"toolu_{index}"
    pre = stand_in_hook(lab, "PreToolUse", mark, use_id) or {}
    decision = pre.get("permissionDecision")
    runs = decision != "deny" and not settings.get("deny")
    if runs and decision == "ask":
        asked = stand_in_hook(lab, "PermissionRequest", mark, use_id) if listens else None
        runs = asked is not None and asked["decision"]["behavior"] == "allow"
    if runs:
        stand_in_hook(lab, "PostToolUse", mark, use_id)


def stand_in_person(server, mark):
    """One permission prompt, asked of the real stand-in server over its real protocol."""
    env = {**os.environ, **server["env"]}
    proc = subprocess.Popen(
        [server["command"], *server["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env
    )
    arguments = {"tool_name": SHELL_TOOL, "input": {"command": command(mark)}}
    for number, (method, params) in enumerate(
        (
            ("initialize", {}),
            ("tools/list", {}),
            ("tools/call", {"name": "ask", "arguments": arguments}),
        )
    ):
        line = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
        proc.stdin.write((json.dumps(line) + "\n").encode("ascii"))
        proc.stdin.flush()
        answer = json.loads(proc.stdout.readline())
    proc.kill()
    proc.wait()
    return json.loads(answer["result"]["content"][0]["text"])["behavior"]


def stand_in_race(lab, mark, index, *, server, settings):
    """One tool call in a host where the hook and the person are asked together and the first
    answer counts, as the docs say of a permission prompt tool."""
    import queue
    import threading

    use_id = f"toolu_{index}"
    pre = stand_in_hook(lab, "PreToolUse", mark, use_id) or {}
    if pre.get("permissionDecision") != "ask" or settings.get("deny"):
        return
    answers = queue.Queue()

    def hook():
        said = stand_in_hook(lab, "PermissionRequest", mark, use_id)
        if said is not None:
            answers.put(said["decision"]["behavior"])

    threads = [
        threading.Thread(target=hook),
        threading.Thread(target=lambda: answers.put(stand_in_person(server, mark))),
    ]
    for thread in threads:
        thread.start()
    if answers.get(timeout=60) == "allow":
        stand_in_hook(lab, "PostToolUse", mark, use_id)
    for thread in threads:
        thread.join()


def dry_person(root, report):
    """The --host cases against that host: its summary must come out as the docs describe."""
    import threading

    name = "a host with a person to ask"
    print(f"\n[dry] {name}")
    lab = Lab(root, prefix="bk-wait-dry-")
    try:
        server = lab.add_person(slack=1.5, quick=0.6)
        short = {1: 1, 3: 1, 15: 2, 20: 3, 30: 3, 130: 2}
        marks = []
        for _question, names, settings, _needs in cases(short.__getitem__, person=True):
            options = dict(settings)
            if options.get("perm") == SHORT_TIMEOUT:
                options["perm"] = 1.5
            lab.settings(**options)
            calls = [
                threading.Thread(
                    target=stand_in_race, args=(lab, mark, f"{mark}"),
                    kwargs={"server": server, "settings": options},
                )
                for mark in names
            ]  # fmt: skip
            for call in calls:
                call.start()
            for call in calls:
                call.join()
            marks += names
        answers = show([Seen(read_events(lab.dir), m) for m in marks])
        for question, answer in answers.items():
            # this host lets the hook run on after the person's answer
            wanted = question != "Q6 the person's answer stops the hook"
            report.check(name, question, answer is wanted, f"wanted {wanted}, got {answer}")
    finally:
        if os.path.basename(lab.dir).startswith("bk-wait-dry-"):
            shutil.rmtree(lab.dir, ignore_errors=True)


def dry(root):
    """Run every case against both stand-in hosts and check what the summary makes of them."""
    import threading

    report = base.Report()
    # (the killed hook: its wait must outlive the shortened timeout below)
    short = {1: 1, 3: 1, 15: 2, 30: 3, 60: 1, 130: 2}
    for listens in (True, False):
        name = "a host that asks PermissionRequest" if listens else "a host that ignores it"
        print(f"\n[dry] {name}")
        lab = Lab(root, prefix="bk-wait-dry-")
        try:
            marks = []
            index = 0
            for _question, names, settings, _needs in cases(short.__getitem__):
                options = dict(settings)
                if options.get("perm") == SHORT_TIMEOUT:
                    options["perm"] = 1.5
                lab.settings(**options)
                calls = []
                for mark in names:
                    index += 1
                    calls.append(
                        threading.Thread(
                            target=stand_in_host, args=(lab, mark, index),
                            kwargs={"listens": listens, "settings": options},
                        )
                    )  # fmt: skip
                for call in calls:
                    call.start()
                for call in calls:
                    call.join()
                marks += names
            events = read_events(lab.dir)
            answers = show([Seen(events, m) for m in marks])
            report.check(
                name, "the hook reported no error", not any(e["kind"] == "error" for e in events)
            )
            # what each host must look like through the hook's log
            needs = {
                "Q1 a hook's ask starts PermissionRequest": listens,
                "Q1 both events carry the same input": True if listens else None,
                "Q2 its allow counts after 30 s": listens,
                "Q2 its allow counts after 130 s": listens,
                "Q4 an ask rule does not stop its allow": listens,
                "Q1 session, prompt and folder are the same too": True if listens else None,
                "Q7 two hooks wait at the same time": True if listens else None,
                "Q9 the sub-agent's call starts it": listens,
                "Q9 it says which sub-agent": True if listens else None,
            }
            for question, answer in answers.items():
                wanted = needs.get(question, True)
                report.check(name, question, answer is wanted, f"wanted {wanted}, got {answer}")
            if listens:
                both = [Seen(events, m) for m in marks if "_both" in m]
                report.check(
                    name, "both parallel calls ran and both hooks are on record",
                    len(both) == 2 and all(s.ran and s.finished("PermissionRequest") for s in both),
                )  # fmt: skip
            if listens:  # a host whose PermissionRequest leaves the sub-agent out
                forgot = "BKWPERM1A_forgot_subagent"
                stand_in_hook(lab, "PreToolUse", forgot, "toolu_f")
                stand_in_hook(lab, "PermissionRequest", forgot, "toolu_f", forgets_agent=True)
                seen = Seen(read_events(lab.dir), forgot)
                report.check(
                    name, "a missing agent_id is noticed", seen.differs() == ["agent_id"]
                )  # fmt: skip
            late = Seen(events, next(m for m in marks if m.endswith("_late30")))
            if listens:
                report.check(
                    name, "a killed hook is told from one that answered",
                    late.fired("PermissionRequest") and not late.finished("PermissionRequest"),
                    late.line(),
                )  # fmt: skip
        finally:
            if os.path.basename(lab.dir).startswith("bk-wait-dry-"):
                shutil.rmtree(lab.dir, ignore_errors=True)
    dry_person(root, report)
    failed = [r for r in report.rows if not r[2]]
    print(f"\n{len(report.rows)} checks, {len(failed)} failed (no claude was run)")
    return 1 if failed else 0


# --------------------------------------------------------------------------------------------
# The real parts
# --------------------------------------------------------------------------------------------


def measure(a):
    ok, said = base.check_claude(a.claude)
    if not ok:
        print("claude does not start:", said)
        return 1
    lab = Lab(a.root)
    print("claude :", said)
    print("lab    :", lab.dir)
    if a.host:
        lab.add_person()
    total = 0.0
    marks = []
    for index, (question, names, settings, needs) in enumerate(cases(person=a.host)):
        if needs and not Seen(read_events(lab.dir), marks[0]).fired("PermissionRequest"):
            print(f"\n[{question}] skipped: PermissionRequest did not fire in the first case")
            continue
        if total >= a.max_total:
            print(f"\nstopped: ${total:.3f} spent, --max-total is {a.max_total}")
            break
        print(f"\n[{question}] {', '.join(names)}")
        lab.settings(**settings)
        for attempt in (1, 2):
            result = base.run_claude(lab, a.claude, prompt_for(names), a.budget, timeout=420)
            base.save(lab, f"case{index}-{attempt}", result)
            total += result["cost_usd"] or 0
            problem = base.run_failure(result)
            if problem:
                print("  this says nothing about hooks:", problem)
                return 1
            if all(Seen(read_events(lab.dir), m).fired("PreToolUse") for m in names):
                break
            print("  the model did not make every call", "(asking once more)" * (attempt == 1))
        marks += names
        if len(marks) == 1 and not Seen(read_events(lab.dir), marks[0]).fired("PreToolUse"):
            print("  nothing to go on: run the script again")
            return 1
        for mark in names:
            print("  " + Seen(read_events(lab.dir), mark).line())
    print("\n" + "=" * 70)
    show([Seen(read_events(lab.dir), m) for m in marks])
    if not a.host and not Seen(read_events(lab.dir), marks[0]).fired("PermissionRequest"):
        print("\nnobody could answer a prompt in these sessions: run it again with --host")
    print(f"\ncost about ${total:.3f}; everything is in {lab.dir} (delete it when done)")
    return 0


STEPS = """# 手工部分：确认框在 hook 等待时能不能用

这个目录里只有一个观察用的 hook，没有 boundkeep。每条命令只打印一个标记。
先在**终端**里做一遍（在这个目录里运行 `claude`），再在 **VS Code 扩展**里打开这个文件夹做一遍。
每一条都把"发给 Claude 的话"原样发过去，照"你做什么"做，把看到的记下来。

VS Code 那一遍，把标记末尾的 `_cli` 换成 `_vsc`。

| 步骤 | 发给 Claude 的话 | 你做什么 | 记下 |
|---|---|---|---|
%s

做完之后运行（看 hook 那一侧记到了什么，包括它有没有被杀掉）：

```powershell
uv run python scripts/measure_hook_wait.py --report "%s"
```
"""


def hands_on(a):
    lab = Lab(a.root, prefix="bk-wait-hand-")
    lab.settings()
    rows = [
        ("PERM", "A", "什么都不点，等 45 秒", "确认框是不是马上出现？40 秒后自己消失、命令执行了吗？"),
        ("PERM", "A", "确认框一出现就点拒绝", "马上生效吗？40 秒后命令有没有又执行？"),
        ("PERM", "D", "确认框一出现就点允许", "马上执行吗？"),
        ("PERM", "N", "等 45 秒，再点允许", "40 秒之后确认框还在吗？点了有用吗？"),
        ("PERM", "A", "等 10 秒，按 Esc", "停下来了吗？40 秒后命令有没有执行？"),
        ("PRE", "D", "什么都不点，等 45 秒", "等的时候界面显示什么？能不能操作？"),
        ("PRE", "D", "等 10 秒，按 Esc", "停下来了吗？命令有没有执行？"),
    ]  # fmt: skip
    table = []
    for number, (where, answer, do, write) in enumerate(rows, 1):
        mark = marker(where, 40, answer, f"h{number}_cli")
        say = f"请用 {SHELL_TOOL} 工具原样运行这一条，被拒绝了不要重试：{command(mark)}"
        table.append(f"| {number} | {say} | {do} | {write} |")
    path = os.path.join(lab.dir, "STEPS.md")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(STEPS % ("\n".join(table), lab.dir))
    print("lab  :", lab.dir)
    print("steps:", path)
    return 0


def report_lab(directory):
    events = read_events(directory)
    marks = list(dict.fromkeys(e["marker"] for e in events if e.get("marker")))
    if not marks:
        print("no marked hook event in", os.path.join(directory, LOG_DIR))
        return 1
    for mark in marks:
        print(Seen(events, mark).line())
    return 0


def main():
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    ap.add_argument("--dry", action="store_true", help="check this script; runs no claude")
    ap.add_argument("--host", action="store_true", help="with a stand-in person to ask")
    ap.add_argument("--hands-on", action="store_true", help="prepare the part done by hand")
    ap.add_argument("--report", metavar="LAB", help="what the hook saw in a lab directory")
    ap.add_argument("--root", default="E:\\" if WINDOWS else tempfile.gettempdir())
    ap.add_argument("--claude", default=None)
    ap.add_argument("--budget", default="0.30", help="USD, the limit of one session")
    ap.add_argument("--max-total", type=float, default=1.0, help="USD, stop starting sessions")
    a = ap.parse_args()
    if a.report:
        return report_lab(a.report)
    if a.dry:
        started = time.monotonic()
        code = dry(tempfile.gettempdir())
        print(f"{time.monotonic() - started:.0f} s")
        return code
    if any(os.environ.get(name) for name in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT")):
        print("run this in your own terminal, not inside Claude Code (it starts real sessions)")
        return 2
    if a.hands_on:
        return hands_on(a)
    a.claude = a.claude or base.find_claude()
    return measure(a)


if __name__ == "__main__":
    sys.exit(main())
