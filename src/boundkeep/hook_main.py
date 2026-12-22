"""The logic of boundkeep-hook, the Claude Code hook client.

The file Claude Code launches is ``hook_client.py``, a few lines that only put the package on
``sys.path`` and call ``entry`` here: a main script is compiled from source on every start while
an imported module comes from cached bytecode, so the logic lives in this module.

Claude Code starts this process for every hook event, writes the event JSON to stdin and reads
the decision from stdout and the exit code. It forwards the event to the daemon over local IPC
and turns the answer into a Claude Code hook output.

Every rule below exists because breaking it is a SILENT failure: Claude Code treats a crash, a
timeout, a non-0/non-2 exit code, invalid JSON, a missing command... all as "no decision" and the
tool call simply runs (measured in M0a, docs/hook-behavior.md E6/E18/E22):

* Byte I/O only. stdin is read as bytes and decoded as UTF-8 explicitly; stdout is written as
  bytes and is either empty or one ``json.dumps(..., ensure_ascii=True)`` document. Text-mode
  stdin decodes with the ANSI code page (gbk on zh-CN Windows) and does NOT fail: it silently
  misreads the text (Chinese becomes mojibake, a check mark becomes a lone surrogate that crashes
  later), so rules stop matching paths and commands that contain such text
  (experiments/probe_stdin_encoding.py). Nothing here depends on PYTHONIOENCODING, PYTHONUTF8 or
  the code page.
* Exit code 0 (with a valid decision or nothing) or 2 (block, with a reason on stderr). Never 1,
  never an unhandled exception: everything is caught, down to BaseException.
* Own deadline. The whole run (reading stdin and the IPC round trip) is bounded from process
  start by a worker thread plus ``join`` and ends with ``os._exit``; the budget is smaller than
  the ``timeout`` that ``boundkeep init`` writes into settings.json, so the client answers before
  Claude Code kills it.
* Uncertain means ask. Any failure for a PreToolUse event (daemon down, pipe busy past the
  budget, bad response, oversize or unparsable event, internal error) produces ``ask`` with the
  reason. For events that carry no decision (PostToolUse, UserPromptSubmit) the degraded result is
  a no-op. For ConfigChange it is a block (exit 2).
* A tool call the daemon never hears of cannot lock boundkeep's web console, and may be the click
  that answers a question there. So when a PreToolUse or PermissionRequest event cannot be read
  (JSON nested too deeply, not JSON) or handed over (too large, the daemon busy, silent or gone
  in the middle), a few words about it are sent instead, best effort (revision 71); if that fails
  too, the reason of the ``ask`` says so. Not for Claude Code's own tools, which cannot click.
* For PermissionRequest (``approval``, revision 70) it is the other way round: Claude Code's own
  dialog is on the screen and stays there whatever this process does, so every failure prints
  nothing and exits 0. It prints ``allow`` or ``deny`` only when the daemon hands it the user's
  answer for the id this very process drew when it started.
* The client never speaks for the user on its own: a daemon ``allow`` is printed as an explicit
  PreToolUse allow ONLY when the hook command carries ``--emit-allow`` (``init`` writes it when
  the policy sets ``defaults.emit_allow``). Without the pin it is "no decision". The daemon is
  not trusted blindly: any same-user process can answer on the pipe (review H-2), and ``ask`` or
  ``deny`` from an impostor can only tighten, while ``allow`` would loosen.
* The event type comes from ``hook_event_name`` in the event, the command-line argument is only a
  cross-check; a missing or different argument degrades (older Claude Code versions are reported
  to drop ``args``).

Import-light on purpose (``python -I -S``, no site, nothing but the standard library): every
import is paid on every tool call, so no dataclasses / typing / socket here.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time

from boundkeep import __version__, ownhook, paths, protocol
from boundkeep.ipc import client as ipc_client
from boundkeep.ipc import endpoint as ipc_endpoint

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

# Per-event total budget in seconds, counted from process start. Must stay below the ``timeout``
# values boundkeep init writes (install.HookTimeouts: pre 15, prompt 10, post 10, config 10).
BUDGET_S = {
    "pre": 10.0,
    "prompt": 5.0,
    "post": 5.0,
    "config": 5.0,
    "session": 5.0,
    # Not a wait anyone stands in: Claude Code shows its own dialog at the same time and stops this
    # hook when the user answers there (measured, docs/hook-behavior.md 2026-12-12)
    "approval": 590.0,
}
DEFAULT_BUDGET_S = 10.0
EXIT_RESERVE_S = 0.3  # kept free for rendering and exiting after the IPC deadline
# ``timeout`` of our own settings entries must leave room for the budget above (config check).
MIN_ENTRY_TIMEOUT_S = {
    "pre": 12.0,  # the budget, and ``UNREAD_BUDGET_S`` after it when that is used up
    "prompt": 6.0,
    "post": 6.0,
    "config": 6.0,
    "session": 6.0,
    "approval": 595.0,
}

APPROVAL_POLL_S = 0.5
# The daemon forgets a hook that has not asked for 3 s (daemon.webconsole.HOOK_SILENT_S).
APPROVAL_CALL_S = 2.0
APPROVAL_GIVE_UP_S = 2.5

MAX_STDIN_BYTES = 64 * 1024 * 1024
SMALL_EVENT_BYTES = 256 * 1024  # below this nothing is elided and no size is computed
ELIDE_ABOVE_CHARS = 64 * 1024
ELIDE_KEYS = ("content", "new_string", "old_string", "new_source")
MAX_ENTRY_TIMEOUT_S = 3600.0
MAX_SETTINGS_BYTES = 4 * 1024 * 1024
CONFIG_NOTIFY_BUDGET_S = 1.0
UNREAD_BUDGET_S = 0.5  # on top of the budget when that is used up; see MIN_ENTRY_TIMEOUT_S
MISSED_BUDGET_S = 0.4  # for the small file about a call the daemon did not see
# Where the host puts the session and the tool: before the input, which is the agent's.
_HEAD_BYTES = 64 * 1024
_SAID = re.compile(rb'"(session_id|tool_name)"\s*:\s*"([^"\\]{1,200})"')
NOT_TOLD = (
    ". If boundkeep's web console is open, it may not have been locked: lock it yourself before "
    "you approve a tool that can use your browser or desktop"
)
MAX_PROJECT_DIR_CHARS = 4096

# The event this process is working on, for ``main`` when the worker does not come back.
_parsed: list[dict[str, Any]] = []

_FALLBACK_ASK = (
    b'{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask",'
    b'"permissionDecisionReason":"boundkeep: internal error in the hook client"}}\n'
)


class Outcome:
    """What to write to stdout and stderr and which exit code to return."""

    __slots__ = ("exit_code", "stderr", "stdout")

    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", exit_code: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code


class _BadInput(Exception):
    """The event (or a file that must be evaluated) is unusable; the message is safe to print."""


class _NotSent(Exception):
    """The event did not get to the daemon as far as this process knows: it cannot be put into a
    request (too large, nested too deeply), or the exchange failed."""


# --------------------------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------------------------


def render_pre_decision(decision: str, reason: str) -> bytes:
    """The PreToolUse hook output for ask, deny or allow: ASCII-only ``json.dumps`` output."""
    body = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason[: protocol.MAX_REASON_CHARS],
        }
    }
    return json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"


def render_permission(decision: str) -> bytes:
    """The PermissionRequest hook output for the user's answer on the web page."""
    body: dict[str, object] = {"behavior": decision}
    if decision == "deny":
        body["message"] = "the user refused this on boundkeep's approval page"
    out = {"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": body}}
    return json.dumps(out, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"


def _ascii_line(text: str) -> bytes:
    return text[: protocol.MAX_REASON_CHARS].encode("ascii", "backslashreplace") + b"\n"


def degraded(kind: str | None, reason: str) -> Outcome:
    """The safe result when the event cannot be decided; see the module docstring."""
    if kind is None or kind == protocol.EVENT_PRE:
        # Unknown event type: the PreToolUse shape is the one that fails safe.
        return Outcome(stdout=render_pre_decision("ask", reason))
    if kind == protocol.EVENT_CONFIG:
        return Outcome(
            stderr=_ascii_line("boundkeep: settings change blocked: " + reason), exit_code=2
        )
    return Outcome()


def _said(data: bytes, event: dict[str, Any] | None) -> dict[str, str]:
    """The session and the tool of an event, as far as they can be found: for showing only."""
    out: dict[str, str] = {}
    if event is not None:
        for name in ("session_id", "tool_name", "tool_use_id", "cwd"):
            value = event.get(name)
            if isinstance(value, str):
                out[name] = value[:200]
        return out
    for found in _SAID.finditer(data[:_HEAD_BYTES]):
        out.setdefault(found[1].decode("ascii"), found[2].decode("utf-8", "replace"))
    return out


def _tool_of(event: dict[str, Any] | None) -> str:
    """The tool of an event that was read; "" when that is not known."""
    tool = event.get("tool_name") if event is not None else None
    return tool if isinstance(tool, str) else ""


def _note_missed(kind: str | None, event: dict[str, Any] | None, data: bytes = b"") -> None:
    """Leave word of a tool call the daemon does not see: it marks the session when it is back
    (spec §7, revision 76). In a thread, because a disk that hangs must not hold the answer."""
    if kind not in (None, protocol.EVENT_PRE):
        return

    def write() -> None:
        try:
            from boundkeep import missed

            missed.note(_with_project_dir(event) if event is not None else _said(data, None))
        except Exception:  # noqa: BLE001, S110 - the decision does not depend on it
            pass

    worker = threading.Thread(target=write, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        write()
    else:
        worker.join(MISSED_BUDGET_S)


def _tell_unread(kind: str | None, said: dict[str, Any], deadline: float) -> bool:
    """Tell the daemon that a tool call went by which it will not see, so that it locks the web
    console. False: it may not have heard (True as well when no daemon runs: then there is no
    console). Never raises, and never takes longer than a moment."""
    box: list[bool] = []
    worker = threading.Thread(
        target=_tell_unread_now, args=(kind, said, deadline, box), daemon=True
    )
    try:
        worker.start()
    except RuntimeError:
        return False
    worker.join(max(0.0, deadline - time.monotonic()) + 0.1)
    return bool(box) and box[0]


def _tell_unread_now(
    kind: str | None, said: dict[str, Any], deadline: float, box: list[bool]
) -> None:
    try:
        endpoint = ipc_endpoint.read_endpoint(paths.endpoint_file())
        request_id = protocol.new_request_id()
        body = {"hook": kind or protocol.EVENT_PRE, **said}
        line = protocol.encode_request(protocol.EVENT_UNREAD, body, request_id)
        raw = ipc_client.transact(endpoint, line, deadline)
        box.append(protocol.decode_response(raw, request_id).ok)
    except ipc_client.ExchangeBroken:
        box.append(False)
    except (ipc_endpoint.EndpointError, ipc_client.DaemonUnavailable):
        box.append(True)
    except Exception:  # noqa: BLE001 - the decision does not depend on it
        box.append(False)


def _unread(
    kind: str | None,
    reason: str,
    deadline: float,
    data: bytes = b"",
    event: dict[str, Any] | None = None,
) -> Outcome:
    """``degraded`` for an event the daemon may not see (spec §11 "锁", revision 71)."""
    _note_missed(kind, event, data)
    tool = _tool_of(event)
    own = bool(tool) and not tool.startswith("mcp__")  # no tool of Claude Code itself clicks
    if own or kind not in (None, protocol.EVENT_PRE, protocol.EVENT_APPROVAL):
        return degraded(kind, reason)
    end = min(deadline, time.monotonic() + CONFIG_NOTIFY_BUDGET_S)
    end = max(end, time.monotonic() + UNREAD_BUDGET_S)
    said: dict[str, Any] = {**_said(data, event), **({"known": True} if tool else {})}
    told = _tell_unread(kind, said, end)
    return degraded(kind, reason if told else reason + NOT_TOLD)


# --------------------------------------------------------------------------------------------
# Reading and shaping the event
# --------------------------------------------------------------------------------------------


def _read_stdin() -> bytes:
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = os.read(0, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_STDIN_BYTES:
                raise _BadInput("event is larger than 64 MiB")
            chunks.append(chunk)
    except OSError as exc:
        raise _BadInput("event could not be read from stdin") from exc
    return b"".join(chunks)


def _parse_event(data: bytes) -> dict[str, Any]:
    if not data:
        raise _BadInput("empty event on stdin")
    try:
        # utf-8-sig: tolerate a BOM; invalid UTF-8 raises UnicodeDecodeError (a ValueError).
        obj = json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError, MemoryError) as exc:
        raise _BadInput("event is not valid UTF-8 JSON") from exc
    if not isinstance(obj, dict):
        raise _BadInput("event is not a JSON object")
    return obj


def _prepare_payload(event: dict[str, Any], raw_size: int) -> dict[str, Any]:
    """Shrink very large events before forwarding; ``command`` and ``prompt`` are never touched.

    File contents and tool output are never needed for a decision (and are never sent to an LLM),
    but they can be many megabytes. Only their length is forwarded. A giant ``command`` is NOT
    elided: truncating it would let padding hide the part that matters.
    """
    if raw_size <= SMALL_EVENT_BYTES:
        return event
    out = dict(event)
    tool_input = out.get("tool_input")
    if isinstance(tool_input, dict):
        shrunk = dict(tool_input)
        for key in ELIDE_KEYS:
            value = shrunk.get(key)
            if isinstance(value, str) and len(value) > ELIDE_ABOVE_CHARS:
                shrunk[key] = f"<elided {len(value)} chars>"
        out["tool_input"] = shrunk
    response = out.get("tool_response")
    if response is not None:
        try:
            size = len(json.dumps(response, ensure_ascii=False))
        except (TypeError, ValueError, RecursionError):
            size = raw_size
        if size > ELIDE_ABOVE_CHARS:
            out["tool_response"] = {"_elided_chars": size}
    return out


def _without_other_files(event: dict[str, Any]) -> dict[str, Any]:
    """The answer of a ``Read`` stays here unless the content scan may want it (spec §7,
    revision 78): with the scan on, this hook runs after every file the agent reads, and only the
    names of documents are looked at. The daemon asks the same question again.

    Done here and not in the daemon because it is cheaper as well: the module is a few lines, and
    the text of a source file is then neither encoded nor sent."""
    if event.get("tool_name") != "Read" or "tool_response" not in event:
        return event
    from boundkeep.docnames import is_document

    given = event.get("tool_input")
    if is_document(given.get("file_path") if isinstance(given, dict) else None):
        return event
    return {key: value for key, value in event.items() if key != "tool_response"}


def _with_project_dir(payload: dict[str, Any]) -> dict[str, Any]:
    """Add ``project_dir`` (from CLAUDE_PROJECT_DIR) to the forwarded payload.

    The daemon needs the project root to decide "inside the project", and the event only carries
    ``cwd``. This is the ONLY environment variable ever forwarded: the hook environment also holds
    tokens (CLAUDE_CODE_MESSAGING_TOKEN), so nothing else may leave this process. The value is
    ours to set: a ``project_dir`` key inside the event is overwritten (or dropped).
    """
    value = os.environ.get("CLAUDE_PROJECT_DIR")
    out = dict(payload)
    if value and len(value) <= MAX_PROJECT_DIR_CHARS:
        out["project_dir"] = value
    else:
        out.pop("project_dir", None)
    return out


def _encode(
    kind: str, event: dict[str, Any], raw_size: int, request_id: str, approval_id: str | None = None
) -> bytes:
    """The request that hands the event over. Raises ``_NotSent``."""
    try:
        if kind == protocol.EVENT_POST:
            event = _without_other_files(event)
        payload = _with_project_dir(_prepare_payload(event, raw_size))
        if approval_id is not None:
            payload = {"approval_id": approval_id, "event": payload}
        return protocol.encode_request(kind, payload, request_id)
    except Exception as exc:  # noqa: BLE001 - whatever it was, nothing was sent
        raise _NotSent(str(exc)[:200] or type(exc).__name__) from None


# --------------------------------------------------------------------------------------------
# ConfigChange: refuse settings changes that switch the gate off
# --------------------------------------------------------------------------------------------


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _load_json_file(path: str, what: str) -> Any | None:
    """Parsed JSON of ``path``, None when the file does not exist; ``_BadInput`` otherwise."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_SETTINGS_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _BadInput(f"{what} could not be read") from exc
    if len(data) > MAX_SETTINGS_BYTES:
        raise _BadInput(f"{what} is larger than 4 MiB")
    try:
        # JavaScript's JSON.parse (Claude Code) refuses NaN and Infinity; so must we, or a file it
        # rejects (and drops our hooks with) would look fine here.
        return json.loads(data.decode("utf-8-sig"), parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise _BadInput(f"{what} is not valid JSON") from exc


def _manifest_records_for(file_path: str) -> list[dict[str, Any]]:
    """Install records (from ``boundkeep init``) that describe ``file_path``; [] if none."""
    manifest = _load_json_file(paths.manifest_file(), "boundkeep install manifest")
    if manifest is None:
        return []
    installs = manifest.get("installs") if isinstance(manifest, dict) else None
    if not isinstance(installs, list):
        raise _BadInput("boundkeep install manifest is malformed (run 'boundkeep doctor')")
    return [
        item
        for item in installs
        if isinstance(item, dict)
        and isinstance(item.get("settings_path"), str)
        and paths.same_file(item["settings_path"], file_path)
    ]


def entry_intact(hook: dict[str, Any], sub: str) -> bool:
    """Our hook entry has no extra fields (such as ``if``) and a timeout that makes sense.

    Too short and Claude Code kills the hook before it answers (which lets the call run); absurdly
    long (above an hour) risks overflowing a timer on the other side and cancelling the hook.
    """
    if not set(hook) <= {"type", "command", "args", "timeout"}:
        return False
    if "timeout" in hook:
        timeout = hook["timeout"]
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            return False
        if not MIN_ENTRY_TIMEOUT_S[sub] <= timeout <= MAX_ENTRY_TIMEOUT_S:
            return False
    return True


def matcher_acceptable(event: str, matcher: str | None, post_matcher: object) -> bool:
    """Our entry's group still applies to everything it must see.

    Only PostToolUse carries a matcher of its own (the one ``init`` recorded); every other entry
    must match everything: a narrowed PreToolUse matcher lets other tools skip the gate, and a
    ConfigChange matcher (it matches the ``source``) could make settings edits never reach us.
    """
    if event == "PostToolUse":
        return matcher == post_matcher
    return matcher in (None, "", "*")


def record_events(record: dict[str, Any]) -> list[str]:
    """The events an install record names ([] for an old or malformed one)."""
    events = record.get("events")
    return [e for e in events if isinstance(e, str)] if isinstance(events, (list, tuple)) else []


def record_problem(settings: Any, record: dict[str, Any]) -> str | None:
    """Why ``settings`` no longer carries the entries that ``record`` says init installed."""
    command = record.get("hook_command")
    base_args = record.get("hook_args")
    if not isinstance(command, str) or not isinstance(base_args, list):
        return "boundkeep install manifest is malformed (run 'boundkeep doctor')"
    present = list(ownhook.own_hooks_in(settings))
    for event in ownhook.required_events(record.get("events")):
        sub = ownhook.ALL_SUBCOMMANDS[event]
        wanted_args = [*base_args, sub]
        for found_event, matcher, hook in present:
            if found_event != event or hook.get("command") != command:
                continue
            if hook.get("args") != wanted_args or not entry_intact(hook, sub):
                continue
            if not matcher_acceptable(event, matcher, record.get("post_matcher")):
                continue
            break
        else:
            return f"boundkeep's {event} hook was removed or altered"
    # Only entries exactly equal to the recorded ones are ours. One that merely has our shape
    # (same launcher name, a hook_client.py in some 'boundkeep' folder, another --home) is an
    # imitation or a stale copy: it runs something else next to the real hook (review round 3, C-1).
    recorded = record_events(record)
    extra = ownhook.lookalike_hooks(settings, [(command, base_args, recorded)])
    if extra:
        found_event, _matcher, hook = extra[0]
        shown = str(hook.get("command"))[:60]
        return (
            f"an extra hook that looks like boundkeep's was found ({found_event}, command "
            f"{shown!r}) but it is not the entry 'boundkeep init' installed"
        )
    return None


# Environment variables that, set through the settings ``env`` block, would point the hook client
# at another boundkeep home (a fake daemon that answers "none"), name another project root, or make
# Claude Code skip hooks. Names with no demonstrated effect (PATH, PATHEXT, COMSPEC, NODE_OPTIONS,
# PYTHON*, ...) are deliberately not here (review round 3, C-3). Kept equal to
# ``claude_settings.BLOCKING_ENV``; a unit test compares them (this module stays import-light).
_RISKY_ENV_NAMES = frozenset(
    {
        "USERPROFILE",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "CLAUDE_CONFIG_DIR",
        "CLAUDE_CODE_SIMPLE",
        "CLAUDE_CODE_SAFE_MODE",
        "CLAUDE_PROJECT_DIR",
    }
)


def env_violation(settings: dict[str, Any]) -> str | None:
    """A settings ``env`` block that could redirect or bypass the hook client, else None."""
    env = settings.get("env")
    if env is None:
        return None
    if not isinstance(env, dict):
        return "the settings 'env' entry is not an object"
    for name in env:
        upper = str(name).upper()
        if upper.startswith("BOUNDKEEP_") or upper in _RISKY_ENV_NAMES:
            return f"the settings 'env' block sets {name}, which could redirect or bypass boundkeep"
    return None


def config_violation(file_path: str) -> str | None:
    """Why the settings file at ``file_path`` must not be accepted, or None when it is fine.

    Blocks: a settings document that cannot be evaluated (fail closed), ``disableAllHooks`` set,
    a settings file recorded by ``init`` that was deleted, or one in which boundkeep's entries
    were removed, pointed elsewhere, narrowed or given a timeout too short to answer.
    """
    records = _manifest_records_for(file_path)
    settings = _load_json_file(file_path, "settings file")
    if settings is None:
        return "a settings file that carries boundkeep's hooks was removed" if records else None
    if not isinstance(settings, dict):
        raise _BadInput("settings file is not a JSON object")
    if ownhook.disables_hooks(settings):
        return "the change sets disableAllHooks, which would switch every hook off"
    env_problem = env_violation(settings)
    if env_problem:
        return env_problem
    # Imported lazily: only the ConfigChange path needs the settings assessment.
    from boundkeep import claude_settings

    baseline: dict[str, str] | None = None
    own: list[tuple[str, list[str], list[str]]] = []
    for record in records:
        watched = record.get("watched")
        if isinstance(watched, dict) and all(
            isinstance(k, str) and isinstance(v, str) for k, v in watched.items()
        ):
            baseline = watched
        command = record.get("hook_command")
        base_args = record.get("hook_args")
        if isinstance(command, str) and isinstance(base_args, list):
            own.append((command, base_args, record_events(record)))
    # With a record only entries exactly equal to what init wrote are ours; look-alikes are foreign.
    reasons = claude_settings.blocking_reasons(settings, baseline, own or None)
    if reasons:
        return reasons[0]
    for record in records:
        problem = record_problem(settings, record)
        if problem:
            return problem
    return None


def _handle_config(event: dict[str, Any], deadline: float) -> Outcome:
    source = event.get("source")
    if source == "policy_settings":
        return Outcome()  # managed policy: Claude Code does not let hooks block it
    if source == "skills":
        return Outcome()  # a skill file, not a settings document
    file_path = event.get("file_path")
    if not isinstance(file_path, str) or not file_path:
        problem: str | None = "the settings change cannot be evaluated (no file_path in the event)"
    else:
        try:
            problem = config_violation(file_path)
        except _BadInput as exc:
            problem = f"the settings change cannot be evaluated ({exc})"
    _notify_config(event, problem, deadline)
    if problem is None:
        return Outcome()
    return degraded(protocol.EVENT_CONFIG, problem)


def _notify_config(event: dict[str, Any], problem: str | None, deadline: float) -> None:
    """Best effort: tell the daemon so the attempt lands in the audit log. Never raises.

    Runs in a helper thread that is given at most ``CONFIG_NOTIFY_BUDGET_S``: a daemon that
    accepts the connection but never answers must not hold up (and so fail) a harmless change.
    """
    worker = threading.Thread(
        target=_notify_config_now, args=(event, problem, deadline), daemon=True
    )
    worker.start()
    worker.join(CONFIG_NOTIFY_BUDGET_S + 0.2)


def _notify_config_now(event: dict[str, Any], problem: str | None, deadline: float) -> None:
    try:
        endpoint = ipc_endpoint.read_endpoint(paths.endpoint_file())
        payload = dict(event)
        payload["local_decision"] = "deny" if problem else "none"
        payload["local_reason"] = problem or ""
        request_id = protocol.new_request_id()
        line = protocol.encode_request(protocol.EVENT_CONFIG, payload, request_id)
        ipc_client.transact(
            endpoint, line, min(deadline, time.monotonic() + CONFIG_NOTIFY_BUDGET_S)
        )
    except Exception:  # noqa: BLE001, S110 - a down daemon must not change the decision
        pass


# --------------------------------------------------------------------------------------------
# PermissionRequest: wait for the user's answer on the web page
# --------------------------------------------------------------------------------------------


def _wait_for_answer(event: dict[str, Any], raw_size: int, deadline: float) -> Outcome:
    """Ask the daemon until the user answers on the web page, or there is no point in waiting.

    The daemon answers the first request with ``ask`` ("keep asking") only while the console is
    unlocked, its page is open and this is a question of boundkeep's own; everything else, every
    error included, ends with no output. ``deadline`` is when to give up.
    """
    endpoint = ipc_endpoint.read_endpoint(paths.endpoint_file())
    ident = os.urandom(16).hex()
    request_id = protocol.new_request_id()
    line = _encode(protocol.EVENT_APPROVAL, event, raw_size, request_id, ident)
    first = True
    answered = time.monotonic()
    while True:
        call_end = min(deadline, time.monotonic() + APPROVAL_CALL_S)
        try:
            raw = ipc_client.transact(endpoint, line, call_end)
        except (ipc_client.ExchangeBroken, ipc_client.DaemonTimeout) as exc:
            if first:
                raise _NotSent(str(exc)) from None
            raise
        except ipc_client.DaemonBusy as exc:
            if first:
                raise _NotSent(str(exc)) from None
            if time.monotonic() - answered > APPROVAL_GIVE_UP_S:
                return Outcome()
        else:
            answered = time.monotonic()
            response = protocol.decode_response(raw, request_id)
            if response.decision in (protocol.DECISION_ALLOW, protocol.DECISION_DENY):
                return Outcome(stdout=render_permission(response.decision) if response.ok else b"")
            if not response.ok or response.decision != protocol.DECISION_ASK:
                return Outcome()
        if time.monotonic() + APPROVAL_POLL_S >= deadline:
            body = {"approval_id": ident, "done": "timeout"}
            line = protocol.encode_request(protocol.EVENT_APPROVAL, body, request_id)
            ipc_client.transact(endpoint, line, deadline)
            return Outcome()
        time.sleep(APPROVAL_POLL_S)
        first = False
        request_id = protocol.new_request_id()
        line = protocol.encode_request(protocol.EVENT_APPROVAL, {"approval_id": ident}, request_id)


# --------------------------------------------------------------------------------------------
# One hook invocation
# --------------------------------------------------------------------------------------------


def process(sub: str | None, data: bytes, deadline: float, emit_allow: bool = False) -> Outcome:
    """Decide one event. ``sub`` is the command-line argument, ``data`` the raw stdin bytes.

    ``emit_allow`` is True only when the hook command carries ``--emit-allow`` (written by
    ``init`` when the policy's ``defaults.emit_allow`` is on): only then is a daemon ``allow``
    rendered as an explicit PreToolUse allow.
    """
    arg_kind = sub if sub in protocol.HOOK_EVENTS else None
    _parsed.clear()
    try:
        event = _parse_event(data)
    except _BadInput as exc:
        return _unread(arg_kind, f"boundkeep: {exc}", deadline, data)
    _parsed.append(event)
    name = event.get("hook_event_name")
    if not isinstance(name, str):
        why = "boundkeep: the event has no hook_event_name"
        return _unread(arg_kind, why, deadline, event=event)
    kind = ownhook.ALL_SUBCOMMANDS.get(name)
    if kind is None:
        if arg_kind is None:
            return Outcome()  # an event we are not registered for: nothing to decide
        # We were registered for this event but it arrives under a name we do not know (renamed,
        # misspelled, padded): do not silently allow.
        why = f"boundkeep: unexpected event name {name[:40]!r} for this hook"
        return _unread(arg_kind, why, deadline, event=event)
    if arg_kind != kind:
        # By the event's own kind, except that PermissionRequest's kind is silence: under any
        # other entry of ours it is a name we were not registered for, as above.
        worst = arg_kind if kind == protocol.EVENT_APPROVAL and arg_kind else kind
        why = f"boundkeep: hook registration mismatch (argument {sub!r}, event {name})"
        return _unread(worst, why, deadline, event=event)
    if kind == protocol.EVENT_CONFIG:
        return _handle_config(event, deadline)
    if kind == protocol.EVENT_APPROVAL:
        try:
            return _wait_for_answer(event, len(data), deadline)
        except _NotSent:
            return _unread(kind, "", deadline, event=event)
        except Exception:  # noqa: BLE001 - the dialog in Claude Code is still there
            return Outcome()
    try:
        endpoint = ipc_endpoint.read_endpoint(paths.endpoint_file())
        request_id = protocol.new_request_id()
        line = _encode(kind, event, len(data), request_id)
        response = protocol.decode_response(
            ipc_client.transact(endpoint, line, deadline), request_id
        )
    except ipc_endpoint.EndpointError as exc:
        _note_missed(kind, event)
        return degraded(kind, f"boundkeep is not set up ({exc}); run 'boundkeep init'")
    except ipc_client.ExchangeBroken:
        why = "boundkeep daemon closed the connection before it answered"
        return _unread(kind, why, deadline, event=event)
    except ipc_client.DaemonUnavailable:
        _note_missed(kind, event)
        return degraded(kind, "boundkeep daemon is not running; start it with 'boundkeep serve'")
    except ipc_client.DaemonBusy:
        why = "boundkeep daemon is busy and did not accept the request in time"
        return _unread(kind, why, deadline, event=event)
    except ipc_client.DaemonTimeout:
        return _unread(kind, "boundkeep daemon did not answer in time", deadline, event=event)
    except (_NotSent, protocol.ProtocolError) as exc:
        why = f"boundkeep: invalid exchange with the daemon ({exc})"
        return _unread(kind, why, deadline, event=event)
    except Exception as exc:  # noqa: BLE001 - every failure must degrade, never escape
        why = f"boundkeep: internal error ({type(exc).__name__})"
        return _unread(kind, why, deadline, event=event)
    if not response.ok:
        why = f"boundkeep daemon refused the request ({response.error})"
        return _unread(kind, why, deadline, event=event)
    if kind != protocol.EVENT_PRE or response.decision == protocol.DECISION_NONE:
        return Outcome()
    if response.decision == protocol.DECISION_ALLOW and not emit_allow:
        # We do not speak for the user (an explicit allow overrides Claude Code's own permission
        # prompt) unless the hook command was installed with --emit-allow. A real daemon sends
        # "allow" only when the policy sets defaults.emit_allow, so an "allow" without the pin is
        # either a stale install or an impostor on the pipe (review H-2): same as "no decision".
        # ask and deny are always honoured: a fake daemon can only tighten with them.
        return Outcome()
    return Outcome(stdout=render_pre_decision(response.decision, response.reason))


def run_hook(sub: str | None, deadline: float, emit_allow: bool = False) -> Outcome:
    """Read stdin and decide. Runs in the worker thread."""
    try:
        data = _read_stdin()
    except _BadInput as exc:
        return _unread(sub if sub in protocol.HOOK_EVENTS else None, f"boundkeep: {exc}", deadline)
    return process(sub, data, deadline, emit_allow)


def _fallback_outcome(sub: str | None) -> Outcome:
    """Used when even ``process`` blew up: no exception detail, nothing that can fail."""
    if sub is None or sub == protocol.EVENT_PRE or sub not in protocol.HOOK_EVENTS:
        return Outcome(stdout=_FALLBACK_ASK)
    if sub == protocol.EVENT_CONFIG:
        return Outcome(stderr=b"boundkeep: settings change blocked: internal error\n", exit_code=2)
    return Outcome()


# --------------------------------------------------------------------------------------------
# Process entry
# --------------------------------------------------------------------------------------------


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _deliver(outcome: Outcome) -> int:
    """Write the outcome with raw fd writes; returns the exit code (0 or 2, never 1)."""
    stdout = outcome.stdout
    if stdout and not stdout.isascii():  # invariant guard: stdout is ASCII or nothing
        stdout = _FALLBACK_ASK
    try:
        if stdout:
            _write_all(1, stdout)
    except OSError:
        # The decision could not be delivered (stdout closed): blocking is the only safe answer.
        try:  # noqa: SIM105 - contextlib would be one more import on every tool call
            _write_all(2, b"boundkeep: could not deliver the hook decision\n")
        except OSError:
            pass
        return 2
    if outcome.stderr:
        try:  # noqa: SIM105
            _write_all(2, outcome.stderr)
        except OSError:
            pass  # exit code 2 still blocks without the text
    return 2 if outcome.exit_code == 2 else 0


def _budget_for(sub: str | None) -> float:
    """The total budget in seconds. ``BOUNDKEEP_HOOK_BUDGET_S`` can only SHORTEN it (tests use
    this): a longer budget could outlive Claude Code's own hook timeout, which is a silent allow."""
    budget = BUDGET_S.get(sub or "", DEFAULT_BUDGET_S)
    override = os.environ.get("BOUNDKEEP_HOOK_BUDGET_S")
    if override:
        try:  # noqa: SIM105
            budget = min(budget, max(0.2, float(override)))
        except ValueError:
            pass
    return budget


def parse_args(args: list[str]) -> tuple[str | None, str | None, bool]:
    """``(sub-command, pinned home, emit_allow)`` from the hook command's arguments.

    Accepted: ``--home <path>`` and ``--emit-allow`` in any order, then the sub-command (the
    arguments ``init`` writes are ``[flags..., sub]``). Anything else fails closed: an unknown
    ``--flag``, a ``--home`` without value or a second positional argument gives sub-command
    ``None`` (every event type then degrades by its own rule: ask, block or quiet) and never
    ``emit_allow``. The home is still returned when it parsed, so a pin is never lost to a typo.
    """
    sub: str | None = None
    home: str | None = None
    emit_allow = False
    bad = False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--home":
            if index + 1 < len(args):
                home = args[index + 1]
            else:
                bad = True
            index += 2
        elif arg == "--emit-allow":
            emit_allow = True
            index += 1
        elif arg.startswith("--"):
            bad = True
            index += 1
        elif sub is None:
            sub = arg
            index += 1
        else:
            bad = True
            index += 1
    if bad:
        return None, home, False
    return sub, home, emit_allow


def main(argv: list[str] | None = None, *, t0: float | None = None) -> int:
    """Run one hook invocation and return the exit code; the caller exits the process."""
    started = time.monotonic() if t0 is None else t0
    sub: str | None = None
    _parsed.clear()
    try:
        args = list(sys.argv[1:] if argv is None else argv)
        if args == ["--version"]:
            _write_all(1, f"boundkeep-hook {__version__}\n".encode("ascii", "replace"))
            return 0
        sub, home, emit_allow = parse_args(args)
        if home is not None and os.path.isabs(home):
            # init pins the home it used into the hook command: the environment cannot redirect us.
            paths.pin_home(home)
        budget = _budget_for(sub)
        hard_end = started + budget
        deadline = hard_end - EXIT_RESERVE_S
        if sub not in protocol.HOOK_EVENTS or sub == protocol.EVENT_PRE:
            # time to say that the daemon did not answer (not from a budget a test made short)
            deadline -= min(UNREAD_BUDGET_S + 0.1, budget * 0.06)
        box: list[Outcome] = []

        def work() -> None:
            try:
                box.append(run_hook(sub, deadline, emit_allow))
            except BaseException:  # noqa: BLE001 - the worker must always leave an answer
                box.append(_fallback_outcome(sub))

        worker = threading.Thread(target=work, name="boundkeep-hook", daemon=True)
        try:
            worker.start()
        except RuntimeError:
            work()  # cannot start a thread: run inline, the IPC deadline still applies
        else:
            worker.join(max(0.0, hard_end - time.monotonic()))
        if box:
            outcome = box[0]
        else:  # (an approval hook that is stuck has waited ten minutes: no call is new)
            kind = sub if sub in protocol.HOOK_EVENTS else None
            why = "boundkeep hook client timed out"
            late = kind == protocol.EVENT_APPROVAL
            event = _parsed[0] if _parsed else None
            outcome = degraded(kind, why) if late else _unread(kind, why, hard_end, event=event)
        return _deliver(outcome)
    except BaseException:  # noqa: BLE001 - last resort: never let anything escape as exit code 1
        return _deliver(_fallback_outcome(sub))


def entry(t0: float | None = None) -> None:
    """Exit immediately with the hook's exit code, skipping interpreter teardown.

    ``os._exit`` skips shutdown (faster, and cannot hang on a stuck worker thread). Everything has
    been written with raw fd writes, so nothing is left in a buffer. ``t0`` is the process start
    time taken by the entry script (``hook_client.py``).
    """
    os._exit(main(t0=t0))
