"""``boundkeep doctor``: is the gate installed, and can it be silently off?

Every way the gate can fail without a sound is a check here: a hook command that cannot start,
``disableAllHooks`` in any settings layer, hook entries edited or removed, a narrowed matcher, a
daemon nobody started, managed settings that drop user and project hooks, a private directory that
is not private. Claude Code itself says nothing about any of them (M0a E6, E12, E22), so this is
the only place a user can find out. A check that crashes is reported as a failure, never skipped.
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from typing import Any

from boundkeep import (
    childproc,
    claude_settings,
    console,
    fsperm,
    hook_main,
    hookcmd,
    install,
    ownhook,
    paths,
    protocol,
    settings_io,
    trust,
)
from boundkeep.ipc import client as ipc_client
from boundkeep.ipc.endpoint import TRANSPORT_NAMED_PIPE, Endpoint, EndpointError, read_endpoint
from boundkeep.logstore import AuditLog
from boundkeep.policy import PolicyError, load_policy
from boundkeep.policy.loader import post_matcher_for
from boundkeep.policy.schema import (
    BUILTIN_RULE_IDS,
    DEFAULT_TAINT_SOURCES,
    DEFAULT_TAINT_WINDOW,
    ContentScan,
)
from boundkeep.scan import stats as scan_stats
from boundkeep.scan.document import PAUSED as SCAN_PAUSED
from boundkeep.session.marks import ALL_LOCATIONS
from boundkeep.session.store import SessionStore, SessionStoreError

OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"
_PING_TIMEOUT_S = 3.0
_PROGRAM_TIMEOUT_S = 20.0  # for ``claude --version`` and each question to git
_MAX_CLAUDE_JSON_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""
    # What did not pass, in one word, for the home page of the web viewer (``web.home``, spec §11,
    # revision 75). Not printed. A failure without one counts as "not sure" there.
    code: str = ""


@dataclass(frozen=True)
class Layer:
    name: str
    path: str
    doc: settings_io.SettingsDoc | None
    error: str | None


# --------------------------------------------------------------------------------------------
# Individual checks
# --------------------------------------------------------------------------------------------


def check_python() -> list[Check]:
    version = ".".join(str(part) for part in sys.version_info[:3])
    if sys.version_info[:2] < hookcmd.MIN_PYTHON:
        return [Check("python", FAIL, f"Python {version}; 3.11 or newer is required")]
    return [Check("python", OK, f"Python {version}")]


def _problems_to_checks(name: str, what: str, problems: list[fsperm.PermProblem]) -> list[Check]:
    if not problems:
        return [Check(name, OK, f"{what} is private to this user")]
    checks: list[Check] = []
    for problem in problems:
        status = FAIL if problem.severity == "error" else WARN
        checks.append(Check(name, status, f"{what}: {problem.message}", code="not-private"))
    return checks


def check_files(home: str) -> list[Check]:
    if not os.path.isdir(home):
        return [Check("home", FAIL, f"{home} does not exist", "run 'boundkeep init'")]
    checks = _problems_to_checks("home", f"the home directory {home}", fsperm.check_private(home))
    for label, path in (
        ("endpoint file", paths.endpoint_file(home)),
        ("policy file", paths.policy_file(home)),
        ("install manifest", paths.manifest_file(home)),
        ("log directory", paths.log_dir(home)),
        ("audit log", paths.audit_log_file(home)),
    ):
        if os.path.exists(path):
            checks += _problems_to_checks("home", f"the {label}", fsperm.check_private(path))
    return checks


def check_endpoint(home: str) -> tuple[list[Check], Endpoint | None]:
    try:
        endpoint = read_endpoint(paths.endpoint_file(home))
    except EndpointError as exc:
        return [Check("endpoint", FAIL, str(exc), "run 'boundkeep init'", "endpoint")], None
    return [Check("endpoint", OK, f"{endpoint.transport} {endpoint.address}")], endpoint


def check_policy(home: str) -> list[Check]:
    path = paths.policy_file(home)
    try:
        policy = load_policy(path, home=os.path.expanduser("~"))
    except PolicyError as exc:
        return [
            Check(
                "policy",
                FAIL,
                str(exc),
                f"fix {path} or delete it and run 'boundkeep init'",
                "policy-unreadable",
            )
        ]
    detail = f"{path} (mode: {policy.mode}, {len(policy.rules)} rules)"
    checks: list[Check] = []
    if not policy.rules:
        checks.append(
            Check(
                "policy",
                WARN,
                f"{detail}: the policy has no rules (an M0 policy file), so every shell command "
                "asks for confirmation",
                "run 'boundkeep init --reset-policy' (keeps a backup and your mode)",
            )
        )
    elif policy.mode != "enforce":
        checks.append(Check("policy", WARN, detail, "run 'boundkeep mode enforce' to block again"))
    if policy.defaults.emit_allow:
        checks.append(
            Check(
                "policy",
                WARN,
                "defaults.emit_allow is on: boundkeep tells Claude Code to run what the rules "
                "allow without asking, which can be looser than your own permission settings",
                "set emit_allow: false unless you want that",
            )
        )
    taken = sorted({rule.id for rule in policy.rules} & BUILTIN_RULE_IDS)
    if taken:
        checks.append(
            Check(
                "policy",
                WARN,
                f"rule id(s) {', '.join(taken)} are the names of boundkeep's built-in rules; both "
                "apply, but the audit log cannot tell them apart",
                "give your rules other names in the policy file",
            )
        )
    return checks or [Check("policy", OK, detail)]


def check_daemon(endpoint: Endpoint | None) -> list[Check]:
    return ask_daemon(endpoint)[0]


def ask_daemon(endpoint: Endpoint | None) -> tuple[list[Check], str]:
    """The checks, and what the daemon says of itself ("" when it does not answer)."""
    if endpoint is None:
        return [Check("daemon", FAIL, "no endpoint to connect to", code="endpoint")], ""
    started = time.monotonic()
    try:
        request_id = protocol.new_request_id()
        line = protocol.encode_request(protocol.EVENT_PING, {}, request_id)
        answer = ipc_client.call(endpoint, line, timeout_s=_PING_TIMEOUT_S)
        response = protocol.decode_response(answer, request_id)
    except ipc_client.DaemonUnavailable as exc:
        return [
            Check(
                "daemon",
                FAIL,
                f"not reachable ({exc}); every tool call asks for confirmation meanwhile",
                "run 'boundkeep serve' in a terminal",
                "daemon-unreachable",
            )
        ], ""
    except (ipc_client.IpcError, protocol.ProtocolError) as exc:
        why = f"unhealthy ({type(exc).__name__}: {exc})"
        return [Check("daemon", FAIL, why, code="daemon-unhealthy")], ""
    elapsed_ms = (time.monotonic() - started) * 1000
    status = WARN if "policy error" in response.reason else OK
    checks = [Check("daemon", status, f"running ({response.reason}); ping {elapsed_ms:.1f} ms")]
    checks += check_config_dir(response.reason)
    checks += check_powershell_parser(response.reason)
    checks += check_session_state(response.reason)
    if endpoint.transport == TRANSPORT_NAMED_PIPE and sys.platform == "win32":
        checks += _check_pipe_acl(endpoint)
    return checks, response.reason


_STATUS_SESSION = re.compile(r"(?:^|; )session=(\w+)")
_STATUS_LLM = re.compile(r"(?:^|; )llm=([\w-]+)")


def check_session_state(daemon_status: str) -> list[Check]:
    """M3a: the daemon keeps taint marks (and, with an LLM backend, task intents) in
    ``session.sqlite``. One that cannot open it judges every call as if the session had read
    untrusted content (fail closed): visible here, since the daemon only says so on its console."""
    checks: list[Check] = []
    found = _STATUS_SESSION.search(daemon_status)
    if found is not None:
        if found.group(1) == "ok":
            checks.append(Check("session-state", OK, "the session state database is in use"))
        else:
            checks.append(
                Check(
                    "session-state",
                    WARN,
                    "the session state database could not be opened: every tool call is judged "
                    "as if the session had read untrusted content (dev tools ask, an LLM allow of "
                    "a sensitive action becomes an ask)",
                    "stop the daemon, move session.sqlite* out of the boundkeep home and start "
                    "'boundkeep serve' again (its console said why the database failed)",
                )
            )
    llm = _STATUS_LLM.search(daemon_status)
    if llm is not None and llm.group(1) not in ("none", "-"):
        checks.append(
            Check(
                "llm-audit",
                INFO,
                f"an LLM audit is configured ({llm.group(1)}): gray actions are sent to it "
                "(docs/privacy.md says what is sent)",
                "'boundkeep llm check' sends one harmless request and checks the answer",
            )
        )
    return checks


_STATUS_POWERSHELL = re.compile(r"(?:^|; )powershell=(\w+)")
_STATUS_PS_RETRY = re.compile(r"(?:^|; )powershell_retry_s=(\d+)")
_STATUS_PS_JOB = re.compile(r"(?:^|; )powershell_job=no(?:;|$)")


def check_powershell_parser(daemon_status: str) -> list[Check]:
    """PowerShell commands are judged through a helper process that parses (never runs) them; when
    it is not usable every PowerShell command is gray, i.e. asks for confirmation."""
    found = _STATUS_POWERSHELL.search(daemon_status)
    if found is None:
        return []  # an older daemon that does not report it
    state = found.group(1)
    checks: list[Check] = []
    if state == "ready":
        checks.append(Check("powershell-parser", OK, "the PowerShell parser helper is ready"))
    elif state == "warming":
        # Starting takes about 2 s; a helper that died is restarted by the daemon on its own.
        checks.append(
            Check(
                "powershell-parser",
                INFO,
                "the PowerShell parser helper is starting (takes about 2 s) or restarting; "
                "until then every PowerShell command asks for confirmation",
            )
        )
    else:
        retry = _STATUS_PS_RETRY.search(daemon_status)
        if state == "disabled":
            when = f"; one probe start is allowed in {retry.group(1)} s" if retry else ""
            what = f"switched off by the circuit breaker after repeated failures{when}"
        elif state == "unavailable":
            when = f"; checked again in {retry.group(1)} s" if retry else ""
            what = f"unavailable (no usable PowerShell, or ConstrainedLanguage mode){when}"
        else:
            what = state
        checks.append(
            Check(
                "powershell-parser",
                WARN,
                f"the PowerShell parser helper is {what}: every PowerShell command asks for "
                "confirmation (no rule can judge it)",
                "check that powershell.exe or pwsh.exe exists and runs in FullLanguage mode (not "
                "ConstrainedLanguage); the daemon retries on its own, or restart 'boundkeep serve'",
            )
        )
    if _STATUS_PS_JOB.search(daemon_status):
        checks.append(
            Check(
                "powershell-job",
                WARN,
                "the PowerShell helper could not be put into a kill-on-close Job Object: it is "
                "still used, but may outlive a daemon that is killed hard",
                "stop stray powershell.exe processes after killing the daemon",
            )
        )
    return checks


_STATUS_CONFIG_DIR = re.compile(r"(?:^|; )config_dir=(.*?)(?:; policy error:|$)", re.DOTALL)


def _daemon_config_dir(status: str) -> tuple[bool, str | None]:
    """``(known, value)`` of CLAUDE_CONFIG_DIR in a daemon's ping text (old daemons: unknown)."""
    found = _STATUS_CONFIG_DIR.search(status)
    if found is None:
        return False, None
    value = found.group(1)
    return True, None if value == "-" else value


def check_config_dir(daemon_status: str) -> list[Check]:
    """CLAUDE_CONFIG_DIR moves the Claude Code settings the daemon has to protect; it reads it from
    its OWN environment, which may differ from the one Claude Code runs in (the hook client only
    forwards CLAUDE_PROJECT_DIR)."""
    mine = os.environ.get("CLAUDE_CONFIG_DIR") or None
    known, theirs = _daemon_config_dir(daemon_status)
    checks: list[Check] = []
    if mine is not None:
        checks.append(
            Check(
                "config-dir",
                INFO,
                f"CLAUDE_CONFIG_DIR is set in this environment ({mine}): start 'boundkeep serve' "
                "with the same value, so that the settings files there are protected too",
            )
        )
    if known and not _same_optional(mine, theirs):
        checks.append(
            Check(
                "config-dir",
                WARN,
                f"the daemon sees CLAUDE_CONFIG_DIR={theirs or '(not set)'} but this environment "
                f"has {mine or '(not set)'}: the settings files of the directory Claude Code "
                "really uses may not be protected",
                "stop the daemon and start it again from an environment with the same "
                "CLAUDE_CONFIG_DIR as Claude Code's",
            )
        )
    return checks


def _same_optional(a: str | None, b: str | None) -> bool:
    if a is None or b is None:
        return a is None and b is None
    return paths_same(a, b)


def _check_pipe_acl(endpoint: Endpoint) -> list[Check]:
    from boundkeep.ipc import winsec

    try:
        acl = winsec.read_acl_of_pipe(endpoint.address)
        me = winsec.current_user_sid()
    except OSError as exc:
        return [Check("pipe-acl", WARN, f"could not read the pipe's ACL ({exc})")]
    return _judge_pipe_acl(acl, me)


# OWNER RIGHTS (S-1-3-4) with exactly READ_CONTROL is the second entry of our own pipe DACL: it
# stops the owner from implicitly holding WRITE_DAC (review round 2, DACL). Any other mask would
# grant more than that and is reported like a foreign principal.
_READ_CONTROL_ONLY = 0x00020000


def _judge_pipe_acl(acl: Any, me: str) -> list[Check]:
    from boundkeep.ipc import winsec

    if not acl.dacl_present:
        why = "the pipe has no DACL: every user can connect"
        return [Check("pipe-acl", FAIL, why, code="not-private")]
    others = sorted(
        {
            a.sid
            for a in acl.aces
            if a.allowed
            and a.sid != me
            and not (a.sid == winsec.OWNER_RIGHTS_SID and a.mask == _READ_CONTROL_ONLY)
        }
    )
    if others:
        return [
            Check(
                "pipe-acl",
                FAIL,
                f"the pipe grants access to other principals: {', '.join(others)}",
                "stop the daemon and start it again with this version of boundkeep",
                "not-private",
            )
        ]
    return [Check("pipe-acl", OK, "only the current user can connect to the pipe")]


def load_layers(project_dir: str) -> list[Layer]:
    project = install.resolve_settings_path("project", cwd=project_dir, env=os.environ)
    layers = [
        ("user", install.resolve_settings_path("user", cwd=project_dir, env=os.environ)),
        ("project", project),
        ("local", os.path.join(os.path.dirname(project), "settings.local.json")),
    ]
    return [load_layer(name, path) for name, path in layers]


def load_layer(name: str, path: str) -> Layer:
    try:
        return Layer(name, path, settings_io.load_settings(path), None)
    except settings_io.SettingsError as exc:
        return Layer(name, path, None, str(exc))


_LEVEL_STATUS = {"block": FAIL, "warn": WARN, "info": INFO}


def _concern_fix(concern: claude_settings.Concern) -> str:
    if concern.key == "disableAllHooks":
        return "remove the disableAllHooks entry"
    if concern.key == "env":
        return "remove that env entry"
    if concern.kind == "watched":
        if concern.level == "block":
            return (
                "if you made this change, run 'boundkeep init' to accept the new command-running "
                "entries as the new baseline (until then the ConfigChange hook blocks every "
                "settings change to this file); otherwise remove it"
            )
        return (
            "review it; 'boundkeep init' records the file as it is now, after which a later "
            "change to it is blocked"
        )
    if concern.key.startswith("hooks."):
        return "fix the event name (Claude Code event names are case-sensitive)"
    return "review the setting; remove it unless you meant it"


def _concern_checks(
    name: str,
    layer: Layer,
    data: dict[str, Any],
    record: install.InstallRecord | None,
    *,
    has_own: bool,
) -> list[Check]:
    """Everything in this layer that may weaken the gate: every layer, not only ours (M-6)."""
    baseline = dict(record.watched) if record is not None and record.watched is not None else None
    own = [install.own_identity(record)] if record is not None else None
    checks: list[Check] = []
    for concern in claude_settings.assess_settings(data, baseline=baseline, own=own):
        level = concern.level
        if concern.layer_only and not has_own and level == "block":
            level = "warn"  # a file without our hooks: its key typos cannot break our entries
        status = _LEVEL_STATUS[level]
        fix = _concern_fix(concern) if status in (FAIL, WARN) else ""
        code = "hooks-disabled" if concern.key == "disableAllHooks" else "settings-concern"
        checks.append(Check(name, status, f"{layer.path}: {concern.message}", fix, code))
    if (
        record is not None
        and record.watched is None
        and claude_settings.watched_fingerprints(data, own)
    ):
        checks.append(
            Check(
                name,
                WARN,
                f"{layer.path}: the install record has no baseline of command-running keys and "
                "other hooks (made by an older boundkeep), so a later change to them cannot "
                "be told from what was there",
                "run 'boundkeep init' again",
            )
        )
    return checks


def check_record_integrity(name: str, path: str, record: install.InstallRecord) -> list[Check]:
    """The hook scripts and the interpreter still hash to what ``init`` recorded (M-4)."""
    if not record.hook_files:
        return [
            Check(
                name,
                WARN,
                f"{path}: the install record has no file hashes (made by an older boundkeep), so "
                "the hook scripts and the interpreter cannot be verified",
                "run 'boundkeep init' again",
            )
        ]
    problems = install.hook_file_problems(record.hook_files)
    if problems:
        return [
            Check(name, FAIL, f"{path}: {problem}", install.INTEGRITY_FIX, "hook-files-changed")
            for problem in problems
        ]
    uncovered = install.unrecorded_runtime_files(record)
    if uncovered:

        def short(p: str) -> str:
            base = os.path.basename(p)
            return (
                f"{os.path.basename(os.path.dirname(p))}/{base}" if base == "__init__.py" else base
            )

        shown = ", ".join(short(p) for p in uncovered[:10])
        more = f" and {len(uncovered) - 10} more" if len(uncovered) > 10 else ""
        return [
            Check(
                name,
                WARN,
                f"{path}: the record hashes only {len(record.hook_files)} files (made by an "
                f"older boundkeep); {len(uncovered)} other modules the hook client loads are not "
                f"verified ({shown}{more})",
                "run 'boundkeep init' again",
            )
        ]
    return [
        Check(
            name,
            OK,
            f"{path}: the hook scripts and interpreter match the hashes recorded by init "
            f"({len(record.hook_files)} files)",
        )
    ]


def check_layer(layer: Layer, record: install.InstallRecord | None) -> list[Check]:
    name = f"settings:{layer.name}"
    if layer.error is not None or layer.doc is None:
        return [
            Check(
                name,
                FAIL,
                f"{layer.error}",
                "a settings file Claude Code cannot read may switch every hook off; fix it",
                "settings-unreadable",
            )
        ]
    if not layer.doc.exists:
        if record is not None:
            why = f"{layer.path} is gone but init installed hooks there"
            return [Check(name, FAIL, why, code="settings-gone")]
        return [Check(name, INFO, f"{layer.path} does not exist")]
    checks: list[Check] = []
    data = layer.doc.data
    own = list(ownhook.own_hooks_in(data))
    if layer.doc.had_bom:
        # Fail closed (spec section 10): the CLI tolerates a BOM, the Desktop app is reported to
        # ignore such a file (#81355), and a hook configuration that is ignored is a silent gate.
        checks.append(
            Check(
                name,
                FAIL if own else WARN,
                f"{layer.path} starts with a UTF-8 BOM (some readers ignore such files, and then "
                "the hooks in it do not load)",
                "re-save it without BOM, or run 'boundkeep init' which rewrites it without one",
                "settings-bom",
            )
        )
    checks += _concern_checks(name, layer, data, record, has_own=bool(own))
    if not own:
        if record is not None:
            checks.append(
                Check(
                    name,
                    FAIL,
                    f"{layer.path} no longer contains boundkeep's hooks",
                    "run 'boundkeep init' again",
                    "hooks-missing",
                )
            )
        else:
            checks.append(Check(name, INFO, f"no boundkeep hooks in {layer.path}"))
        return checks
    checks += _check_own_hooks(name, layer.path, own, record, data)
    if record is not None:
        checks += check_record_integrity(name, layer.path, record)
    return checks


def _check_own_hooks(
    name: str,
    path: str,
    own: list[tuple[str, str | None, dict[str, Any]]],
    record: install.InstallRecord | None,
    data: dict[str, Any],
) -> list[Check]:
    checks: list[Check] = []
    present = {event for event, _matcher, _hook in own}
    missing = sorted(set(ownhook.BASE_EVENTS) - present)
    if missing:
        checks.append(
            Check(
                name,
                FAIL,
                f"{path}: no boundkeep hook for {', '.join(missing)}",
                "run 'boundkeep init' again",
                "hook-event-missing",
            )
        )
    if "SessionStart" not in present:
        # an install from before revision 8: the gate works, but a fork or a resume that the
        # session store does not know starts as a clean session (P-R9)
        checks.append(
            Check(
                name,
                WARN,
                f"{path}: no boundkeep hook for SessionStart: a forked or resumed session that "
                "the session store does not know starts as clean, in every install while one "
                "lacks the hook",
                "run 'boundkeep init' again",
            )
        )
    # The same rules the ConfigChange hook enforces (hook_main), so that doctor cannot call an
    # entry fine that the product itself would call altered.
    for event, matcher, hook in own:
        sub = ownhook.ALL_SUBCOMMANDS.get(event)
        args = hook.get("args")
        last = args[-1] if isinstance(args, list) and args else None
        if sub is None or last != sub:
            checks.append(
                Check(
                    name,
                    FAIL,
                    f"{path}: the {event} entry runs the {last!r} handler, so the event is not "
                    "handled as it should be",
                    "run 'boundkeep init' again",
                    "hook-altered",
                )
            )
            continue
        if not hook_main.entry_intact(hook, sub):
            checks.append(
                Check(
                    name,
                    FAIL,
                    f"{path}: the {event} entry has extra fields or a timeout outside "
                    f"{hook_main.MIN_ENTRY_TIMEOUT_S[sub]:g}-{hook_main.MAX_ENTRY_TIMEOUT_S:g} s "
                    f"(found {hook.get('timeout')!r}); Claude Code could skip or cut off the hook",
                    "run 'boundkeep init' again",
                    "hook-altered",
                )
            )
        if event != "PostToolUse" and not hook_main.matcher_acceptable(event, matcher, None):
            checks.append(
                Check(
                    name,
                    FAIL,
                    f"{path}: the {event} matcher is {matcher!r}, so some events skip the hook",
                    "run 'boundkeep init' again",
                    "hook-matcher",
                )
            )
    if record is not None:
        problem = hook_main.record_problem(
            data,
            {
                "hook_command": record.hook_command,
                "hook_args": list(record.hook_args),
                "post_matcher": record.post_matcher,
                "events": list(record.events) if record.events is not None else None,
            },
        )
        if problem:
            checks.append(
                Check(
                    name,
                    FAIL,
                    f"{path}: {problem}",
                    "run 'boundkeep init' again, or investigate who changed it",
                    "hook-altered",
                )
            )

    commands = {(h.get("command"), tuple(h.get("args", [])[:-1])) for _e, _m, h in own}
    for command, base_args in sorted(commands, key=repr):
        if not isinstance(command, str):
            continue
        problems = hookcmd.command_problems(command, [*base_args, "pre"])
        for problem in problems:
            checks.append(
                Check(
                    name,
                    FAIL,
                    f"{path}: hook command {command}: {problem}",
                    "run 'boundkeep init'",
                    "hook-command",
                )
            )
    checks += _check_pinned_home(name, path, own)
    if not any(c.status in (FAIL, WARN) for c in checks):
        checks.append(Check(name, OK, f"{path}: all {len(present)} boundkeep hooks are in place"))
    return checks


def _check_pinned_home(
    name: str, path: str, own: list[tuple[str, str | None, dict[str, Any]]]
) -> list[Check]:
    """The hook must talk to the same home that ``boundkeep serve`` and this command use."""
    current = paths.home_dir()
    checks: list[Check] = []
    unpinned = 0
    for _event, _matcher, hook in own:
        args = hook.get("args")
        pinned = hookcmd.pinned_home(args) if isinstance(args, list) else None
        if pinned is None:
            unpinned += 1
        elif not paths_same(pinned, current):
            checks.append(
                Check(
                    name,
                    FAIL,
                    f"{path}: the hook is pinned to {pinned} but boundkeep uses {current}: the "
                    "hook would talk to a daemon (or none) that is not the one you run",
                    "run 'boundkeep init' again with the home you want",
                    "hook-other-home",
                )
            )
            break
    if unpinned:
        checks.append(
            Check(
                name,
                WARN,
                f"{path}: {unpinned} hook entries do not pin the boundkeep home (installed by "
                "M0): a changed BOUNDKEEP_HOME or USERPROFILE could redirect them",
                "run 'boundkeep init' again",
            )
        )
    return checks


def paths_same(a: str, b: str) -> bool:
    return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


def check_emit_allow(home: str, layers: list[Layer]) -> list[Check]:
    """The ``--emit-allow`` pin in the hook commands matches the policy's ``defaults.emit_allow``.

    The hook client only passes an ``allow`` on to Claude Code when it carries the flag, so a
    policy that says one thing and a hook command that says the other would do the opposite of
    what the policy says (an allow nobody asked for, or none where one was asked for).
    """
    try:
        policy = load_policy(paths.policy_file(home), home=os.path.expanduser("~"))
    except PolicyError:
        return []  # check_policy reports an unusable policy
    wanted = bool(policy.defaults.emit_allow)
    wrong: list[str] = []
    for layer in layers:
        if layer.doc is None:
            continue
        for _event, _matcher, hook in ownhook.own_hooks_in(layer.doc.data):
            args = hook.get("args")
            pinned = isinstance(args, list) and install.has_emit_allow(args)
            if pinned != wanted:
                wrong.append(layer.name)
                break
    if not wrong:
        return []
    where = ", ".join(wrong)
    detail = (
        f"the policy has defaults.emit_allow on but the hook command in the {where} settings does "
        "not carry --emit-allow: allow verdicts are not passed on to Claude Code (its own "
        "permission rules decide those calls)"
        if wanted
        else f"the hook command in the {where} settings carries --emit-allow but the policy has "
        "defaults.emit_allow off: allow verdicts may be passed on to Claude Code against the policy"
    )
    return [Check("emit-allow", WARN, detail, "run 'boundkeep init' again")]


def check_taint_sources(home: str, layers: list[Layer]) -> list[Check]:
    """The policy's ``taint.sources`` hold the default sources, and the PostToolUse matcher in the
    settings follows them (X1 re-review of the M3a fixes, R-10).

    A policy written by an older ``init`` keeps its old sources: revision 7 added the MCP resource
    tools, which such a policy does not watch. And ``init`` writes the PostToolUse matcher from
    the policy at install time (``post_matcher_for``: the sources, or ``*`` with an LLM backend,
    revision 8), so a later edit of the sources or of ``llm_audit.backend`` needs ``init`` again.
    """
    try:
        policy = load_policy(paths.policy_file(home), home=os.path.expanduser("~"))
    except PolicyError:
        return []  # check_policy reports an unusable policy
    sources = policy.taint.sources
    checks: list[Check] = []
    missing = [s for s in DEFAULT_TAINT_SOURCES if s not in sources]
    if missing:
        window = policy.taint.window
        old_window = (
            f"; taint.window is {window} (now counted in asks, not calls; the default is "
            f"{DEFAULT_TAINT_WINDOW})"
            if window != DEFAULT_TAINT_WINDOW
            else ""
        )
        checks.append(
            Check(
                "taint-sources",
                WARN,
                f"taint.sources lacks {', '.join(missing)} (default sources since PROJECT_SPEC "
                f"revision 7): content they bring in does not mark the session{old_window}",
                f"add them to taint.sources in {paths.policy_file(home)} (or run 'boundkeep init "
                "--reset-policy', which keeps a backup), then run 'boundkeep init' again",
            )
        )
    wrong: list[str] = []
    web = False
    reads: set[bool] = set()  # does a wrong matcher name ``Read``, which the content scan needs
    for layer in layers:
        if layer.doc is None:
            continue
        entries = list(ownhook.own_hooks_in(layer.doc.data))
        approval = any(event in ownhook.OPTIONAL_SUBCOMMANDS for event, _m, _h in entries)
        try:
            wanted = post_matcher_for(policy, web_approval=approval)
        except ValueError:
            return checks
        for event, matcher, _hook in entries:
            if event == "PostToolUse" and matcher != wanted:
                wrong.append(layer.name)
                web = web or approval
                reads.add(runs_after_read(matcher))
                break
    if wrong:
        why = (
            "with web approval it must be '*': the daemon cannot tell which questions were "
            "answered in Claude Code and which browser calls have finished"
            if web
            else "with an LLM backend it must be '*': an approved ask of another tool does not "
            "use up the taint window, so the session stays tainted (asks more)"
            if policy.llm_audit.backend != "none"
            else "content_scan is on and it does not contain Read: no document is scanned"
            if policy.content_scan.enabled and reads == {False}
            else "it still contains Read although content_scan is off: one more hook process for "
            "every file that is read"
            if not policy.content_scan.enabled and reads == {True}
            else "it is not the one taint.sources gives: a source call it leaves out does not "
            "mark the session after it ran"
        )
        if policy.content_scan.enabled and False in reads and "no document" not in why:
            why += "; and it does not contain Read: no document is scanned"
        checks.append(
            Check(
                "taint-sources",
                WARN,
                f"the PostToolUse matcher in the {', '.join(wrong)} settings: {why}",
                "run 'boundkeep init' again",
            )
        )
    return checks


def runs_after_read(matcher: str | None) -> bool:
    """Does a hook with this matcher run after a ``Read``? The content scan needs it."""
    return matcher in (None, "", "*") or "Read" in re.split(r"[^A-Za-z0-9_]+", str(matcher))


def reads_reach_us(layer: Layer) -> bool | None:
    """Does our PostToolUse hook in this settings file run after a ``Read``? None: there is none."""
    matchers = [
        matcher
        for event, matcher, _hook in ownhook.own_hooks_in(layer.doc.data if layer.doc else None)
        if event == "PostToolUse"
    ]
    return any(map(runs_after_read, matchers)) if matchers else None


def check_web_approval(layers: list[Layer], daemon_status: str) -> list[Check]:
    """Where ``init --web-approval`` installed its hook, and what the console does now
    (revision 70). Nothing to say when it is nowhere: it is off by default."""
    installed = [
        layer.name
        for layer in layers
        if layer.doc is not None
        and any(
            event in ownhook.OPTIONAL_SUBCOMMANDS
            for event, _matcher, _hook in ownhook.own_hooks_in(layer.doc.data)
        )
    ]
    if not installed:
        return []
    found = re.search(r"web_console=([a-z-]+)", daemon_status)
    state = found.group(1) if found is not None else "unknown"
    return [
        Check(
            "web-approval",
            INFO,
            f"on in the {', '.join(installed)} settings; the web console is {state}. A browser or "
            "desktop tool locks the console only in sessions that have boundkeep's hooks: while it "
            "is open, do not let an agent drive your browser from a folder without them",
        )
    ]


_STATUS_SCAN = re.compile(r"(?:^|; )scan=([a-z-]+)(?::([a-z-]+))?")
_DAEMON_AGAIN = "then 'boundkeep stop' and start the daemon again"
# A program in the current folder can take the place of the real one (review MS-5 of M8).
_ELSEWHERE = "from a folder that is no project"


_SCAN_WORDS = {
    "not-installed": "ipiscan is not installed",
    "wrong-version": "the installed ipiscan or its tokenizers library does not fit",
    "model-missing": "the model files are not on this computer",
    "model-error": "ipiscan refuses the model file on this machine",
    "memory-limit": "the scanner ran into boundkeep's own memory limit",
}


def scan_words(code: str) -> str:
    """What is wrong, in a sentence, for ``unavailable:<code>`` (also on the home page)."""
    return _SCAN_WORDS.get(code, "the scanner failed again and again")


def ipiscan_line(variant: str) -> str:
    """The command that lets ipiscan itself say what is wrong, in its own words, which the daemon
    never passes on. The first time it fetches the model (the user's own command; boundkeep never
    downloads one)."""
    name = "ipiscan.exe" if os.name == "nt" else "ipiscan"
    program = os.path.join(sysconfig.get_path("scripts"), name)
    if os.path.isfile(program):
        return install.run_line(program, f"scan --variant {variant} -", before="echo hello | ")
    start = f'-P -c "import ipiscan.cli; ipiscan.cli.main()" scan --variant {variant} -'
    return install.run_line(sys.executable, start, before="echo hello | ")


def _scan_help(code: str, scan: ContentScan) -> str:
    """What the user can do about ``unavailable:<code>``."""
    try_it = ipiscan_line(scan.variant)
    size = "366 MB" if scan.variant == "int8" else "1230 MB"
    if code in ("not-installed", "wrong-version"):
        # -P: no ``pip.py`` of the current folder
        how = "-P -m pip install --upgrade" if code == "wrong-version" else "-P -m pip install"
        line = install.run_line(sys.executable, f'{how} "boundkeep[scan]"')
        return f"run this {_ELSEWHERE}, {_DAEMON_AGAIN}: {line}"
    if code == "model-missing":
        if scan.model_dir:
            return "put them into content_scan.model_dir, or remove model_dir from the policy"
        return (
            "boundkeep never downloads them, and with IPISCAN_MODEL_DIR set only that folder "
            f"counts. This, run by you {_ELSEWHERE}, fetches the {scan.variant} model ({size}) "
            f"once: {try_it}"
        )
    if code == "model-error":
        other = "set content_scan.variant: fp32; " if scan.variant == "int8" else ""
        return f"{other}this, run {_ELSEWHERE}, prints why: {try_it}"
    if code == "memory-limit":
        return "please report it, with the versions of ipiscan and onnxruntime"
    return (
        "the daemon tries again by itself, at most once a minute, when a document is read; this, "
        f"run {_ELSEWHERE}, shows whether ipiscan works here: {try_it}"
    )


def _paused_help(counts: scan_stats.Counts) -> str:
    """What 'paused' means, for whoever reads that word among the reasons. It belongs to the
    line itself and not to its ``fix``, which is printed only under a warning: a few documents
    that were held up are no warning (review 4 of M8, T-5). And it does not say that the scanner
    is all right (T-1): one that hangs is recorded like this too, for as long as calls are
    judged for half of the time or more."""
    if SCAN_PAUSED not in counts.not_scanned:
        return ""
    return (
        f". '{SCAN_PAUSED}' most often means that tool calls were judged one after the other "
        "without a break: the scan stands still while a call is judged, and goes on when the "
        "calls stop coming. It does not show by itself whether the scanner works: if documents "
        "are still not scanned once the calls have stopped, run 'boundkeep doctor' again and "
        "see what it says about the scanner"
    )


def check_content_scan(home: str, daemon_status: str) -> list[Check]:
    """The content scan (revision 78): is it usable, would anybody see its hints, and how many
    documents were really scanned lately. Nothing to say while it is off, the default."""
    name = "content-scan"
    try:
        policy = load_policy(paths.policy_file(home), home=os.path.expanduser("~"))
    except PolicyError:
        return []  # check_policy reports an unusable policy
    scan = policy.content_scan
    if not scan.enabled:
        return []
    checks: list[Check] = []
    found = _STATUS_SCAN.search(daemon_status)
    if "requests=" in daemon_status and (found is None or found.group(1) == "off"):
        why = "on in the policy, but the running daemon does not know it (an older one?)"
        checks.append(Check(name, WARN, why, "run 'boundkeep stop' and start it again"))
    elif found is not None and found.group(1) == "unavailable":
        code = found.group(2) or "?"
        why = f"on, but documents are not scanned: {scan_words(code)} ({scan.variant}; {code})"
        checks.append(Check(name, WARN, why, _scan_help(code, scan)))
    elif found is not None:
        if scan.model_dir:
            where = "content_scan.model_dir"
        elif os.environ.get("IPISCAN_MODEL_DIR"):
            where = "IPISCAN_MODEL_DIR (as set here; the daemon has its own environment)"
        else:
            where = "the cache of Hugging Face"
        state = {
            "checking": "the daemon is looking for ipiscan and the model",
            "idle": "ipiscan and the model files are there; the model is loaded, and only then "
            "tried, when the agent reads a document",
            "loading": "the model is being loaded",
            "running": "the model is loaded",
        }.get(found.group(1), found.group(1))
        detail = f"on ({scan.variant} from {where}, threshold {scan.threshold:g}): {state}"
        checks.append(Check(name, INFO, detail))
    if policy.mode == "audit-only":
        checks.append(
            Check(
                name,
                INFO,
                "in audit-only mode you see no hint: what was found is only in the audit log "
                "('boundkeep mode enforce' shows it with the next question)",
            )
        )
    counts = scan_stats.count(home)
    due = counts.scanned + counts.missed
    if due:
        reasons = ", ".join(f"{reason} {n}" for reason, n in counts.not_scanned.items())
        checks.append(
            Check(
                name,
                WARN if counts.mostly_missed else INFO,
                f"in the last {scan_stats.DAYS} days (as far as the audit log goes back) "
                f"{counts.scanned} of {due} documents were scanned"
                + (f"; not scanned: {reasons}" if reasons else "")
                + _paused_help(counts),
                "most were not scanned, so no hint says nothing about them"
                if counts.mostly_missed
                else "",
            )
        )
    if counts.not_paused:
        checks.append(
            Check(
                name,
                WARN,
                f"for {counts.not_paused} of these the scan could not be stopped, or not started "
                "again, while a tool call was judged",
                "nothing is wrong with the scores. While a long document is scanned, a command "
                "that would be denied in a very large project can then become a question; the "
                "'scan' records of the audit log say what went wrong (not_paused)",
            )
        )
    return checks


def _redirects(entry: str) -> str | None:
    """Where an existing trusted directory really is, when that is not where its entry says
    (a symlink or junction, in the leaf or in a parent); None when it is where it says."""
    expanded = trust.expand_entry(entry)
    if not os.path.isdir(expanded):
        return None
    real = trust.canonical_dir(expanded)
    isjunction = getattr(os.path, "isjunction", None)  # Python 3.12+
    leaf_link = os.path.islink(expanded) or bool(isjunction and isjunction(expanded))
    if leaf_link or trust.path_key(real) != trust.path_key(expanded):
        return real
    return None


def check_project_marks(home: str) -> list[Check]:
    """The project marks (PROJECT_SPEC.md §7, revision 7, P-F1): places written by sessions that
    had read untrusted content; the dev tools ask in projects that hold one. Read-only: the
    database is not created when it does not exist."""
    name = "project-marks"
    path = paths.session_db_file(home)
    if not os.path.exists(path):
        return [Check(name, INFO, "no project marks")]
    try:
        store = SessionStore(path)
    except SessionStoreError as exc:
        return [Check(name, WARN, f"the project marks cannot be read ({exc})")]
    try:
        marks = store.marks()
    finally:
        store.close()
    if marks is None:
        return [Check(name, WARN, f"the project marks cannot be read ({store.last_error})")]
    if not marks:
        return [Check(name, INFO, "no project marks")]
    shown = ", ".join(
        "every project" if m.location == ALL_LOCATIONS else trust.printable_entry(m.location, 120)
        for m in marks[:5]
    )
    more = f" and {len(marks) - 5} more" if len(marks) > 5 else ""
    return [
        Check(
            name,
            INFO,
            f"{len(marks)} place(s) written by sessions that had read untrusted content, so the "
            f"dev tools ask in projects that hold one: {shown}{more}",
            "after checking what was written, run 'boundkeep taint clear --project-dir <dir>' "
            "in a terminal ('boundkeep taint list' shows them all)",
        )
    ]


def check_trusted_projects(home: str) -> list[Check]:
    """The ``trusted_projects`` list: what it holds, stale or redirected entries, redundant ones.

    Each trusted directory lets dev tools run that project's own code unreviewed, so a non-empty
    list always gets a loud INFO line, and an entry that no longer means what it did is a WARN.
    """
    name = "trusted-projects"
    try:
        entries = trust.read_entries(paths.policy_file(home))
    except (PolicyError, trust.TrustEditError):
        return []  # check_policy reports an unusable policy
    if not entries:
        return [Check(name, INFO, "no trusted projects (boundkeep trust add DIR to add one)")]
    shown = ", ".join(trust.printable_entry(e) for e in entries[:10])
    more = f" and {len(entries) - 10} more" if len(entries) > 10 else ""
    checks = [
        Check(name, INFO, f"{len(entries)} trusted project(s): {shown}{more}"),
        Check(name, INFO, f"RISK: {trust.DOCTOR_RISK}"),
    ]
    expanded = [trust.expand_entry(e) for e in entries]
    for index, entry in enumerate(entries):
        text = trust.printable_entry(entry)
        fix = "run 'boundkeep trust remove --project-dir <dir>' (or edit trusted_projects)"
        if not os.path.isdir(expanded[index]):
            checks.append(Check(name, WARN, f"{text} no longer exists", fix))
            continue
        guard = trust.guard_tree_reason(expanded[index])
        if guard is not None:
            checks.append(Check(name, WARN, f"{text} should not be trusted: {guard}", fix))
        real = _redirects(entry)
        if real is not None:
            checks.append(
                Check(
                    name,
                    WARN,
                    f"{text} is a symlink or junction (or sits behind one) that leads to "
                    f"{trust.printable_entry(real)}: trust follows the real location",
                    "list the real directory instead",
                )
            )
        for other, other_path in enumerate(expanded):
            if other == index:
                continue
            same = trust.path_key(other_path) == trust.path_key(expanded[index])
            if trust.is_inside(expanded[index], other_path) and not (same and other > index):
                checks.append(
                    Check(
                        name,
                        WARN,
                        f"{text} is already covered by the trusted entry "
                        f"{trust.printable_entry(entries[other])} (redundant)",
                        fix,
                    )
                )
                break
    return checks


def check_hook_command_self_test(layers: list[Layer]) -> list[Check]:
    seen: dict[tuple[str, tuple[str, ...]], str] = {}
    approval = False
    for layer in layers:
        if layer.doc is None:
            continue
        for event, _matcher, hook in ownhook.own_hooks_in(layer.doc.data):
            approval = approval or event in ownhook.OPTIONAL_SUBCOMMANDS
            command = hook.get("command")
            args = hook.get("args")
            if isinstance(command, str) and isinstance(args, list):
                seen.setdefault((command, tuple(str(a) for a in args[:-1])), layer.name)
    if not seen:
        return []
    checks: list[Check] = []
    for (command, base_args), layer_name in seen.items():
        if hookcmd.command_problems(command, [*base_args, "pre"]):
            continue  # reported above; do not try to launch what cannot start
        with tempfile.TemporaryDirectory(prefix="boundkeep-doctor-") as scratch:
            results = install.run_self_check(
                install.HookCommand(command, hookcmd.with_home(base_args, scratch)),
                env={**os.environ, paths.HOME_ENV: scratch},
                web_approval=approval,
            )
        bad = [r for r in results if not r.ok]
        if bad:
            for r in bad:
                checks.append(
                    Check(
                        "hook-command",
                        FAIL,
                        f"({layer_name}) {r.subcommand} [{r.env_variant}]: {r.detail}",
                        "the gate would be silently open; run 'boundkeep init'",
                    )
                )
        else:
            slowest = max(r.elapsed_s for r in results) * 1000
            checks.append(
                Check(
                    "hook-command",
                    OK,
                    f"({layer_name}) launches correctly with and without PYTHON* variables "
                    f"({len(results)} runs, slowest {slowest:.0f} ms)",
                )
            )
    return checks


_MANAGED_KEY = r"SOFTWARE\Policies\ClaudeCode"
_MANAGED_MAX_BYTES = 1024 * 1024
_MANAGED_MAX_FILES = 200


def _managed_registry_value(hive: str = "HKLM") -> Any:
    """The managed settings in the registry as they are stored; None when there are none."""
    if sys.platform != "win32":
        return None
    import winreg

    root = winreg.HKEY_LOCAL_MACHINE if hive == "HKLM" else winreg.HKEY_CURRENT_USER
    try:
        with winreg.OpenKey(root, _MANAGED_KEY) as key:
            return winreg.QueryValueEx(key, "Settings")[0]
    except FileNotFoundError:
        return None


def _managed_file(path: str) -> dict[str, Any] | None:
    """One file of managed settings; None when it is not there. Raises ``OSError``/``ValueError``
    for one that cannot be read: what it says is then not known."""
    try:
        with open(path, "rb") as f:
            raw = f.read(_MANAGED_MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    if len(raw) > _MANAGED_MAX_BYTES:
        raise ValueError("it is too large")
    parsed = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(parsed, dict):
        raise ValueError("it is not a JSON object")
    return parsed


def _managed_files(folder: str) -> dict[str, Any] | None:
    """``managed-settings.json`` and the files of ``managed-settings.d`` as Claude Code puts them
    together: by name, a later one replaces what an earlier one says (lists are joined)."""
    merged: dict[str, Any] = {}
    here = False
    paths_ = [os.path.join(folder, "managed-settings.json")]
    drop_in = os.path.join(folder, "managed-settings.d")
    with contextlib.suppress(FileNotFoundError, NotADirectoryError):
        names = sorted(
            n for n in os.listdir(drop_in) if n.endswith(".json") and not n.startswith(".")
        )
        if len(names) > _MANAGED_MAX_FILES:
            raise ValueError(f"{drop_in} holds more than {_MANAGED_MAX_FILES} files")
        paths_ += [os.path.join(drop_in, name) for name in names]
    for path in paths_:
        found = _managed_file(path)
        if found is None:
            continue
        here = True
        for key, value in found.items():
            old = merged.get(key)
            joined = isinstance(old, list) and isinstance(value, list)
            merged[key] = [*old, *value] if joined and old is not None else value
    return merged if here else None


def _managed_registry(hive: str) -> dict[str, Any] | None:
    value = _managed_registry_value(hive)
    if value is None:
        return None
    parsed = json.loads(value)
    if not isinstance(parsed, dict):
        raise ValueError("it is not a JSON object")
    return parsed


def _drops_hooks(settings: Mapping[str, Any], depth: int = 0) -> tuple[str, str] | None:
    """``(key, code)`` of what in ``settings`` keeps boundkeep's hooks from running, or None.

    Looks into nested objects too: how the copy of the server-managed settings is laid out is not
    documented. Fail closed on odd values, as ``ownhook.disables_hooks``."""
    if ownhook.disables_hooks(settings):
        return "disableAllHooks", "managed-disables"
    if settings.get("allowManagedHooksOnly"):
        return "allowManagedHooksOnly", "managed-only"
    only = settings.get("strictPluginOnlyCustomization")
    if only and not (isinstance(only, list) and "hooks" not in only):
        return "strictPluginOnlyCustomization", "managed-only"
    if depth < 2:
        for value in settings.values():
            found = _drops_hooks(value, depth + 1) if isinstance(value, dict) else None
            if found is not None:
                return found
    return None


def _managed_sources() -> list[tuple[str, Callable[[], dict[str, Any] | None]]]:
    """Where Claude Code reads managed settings from on Windows, the one that counts first
    (code.claude.com/docs, managed-settings and server-managed-settings, read 2026-12-19)."""
    folder = os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"), "ClaudeCode")
    caches = [os.path.join(os.path.expanduser("~"), ".claude")]
    moved = os.environ.get("CLAUDE_CONFIG_DIR", "")  # not documented whether the copy moves along
    if os.path.isabs(moved) and not paths.same_file(moved, caches[0]):
        caches.append(moved)
    copies = [os.path.join(cache, "remote-settings.json") for cache in caches]
    return [
        *((path, functools.partial(_managed_file, path)) for path in copies),
        (f"HKLM\\{_MANAGED_KEY}", functools.partial(_managed_registry, "HKLM")),
        (
            f"{os.path.join(folder, 'managed-settings.json')} (with managed-settings.d)",
            functools.partial(_managed_files, folder),
        ),
        (f"HKCU\\{_MANAGED_KEY}", functools.partial(_managed_registry, "HKCU")),
    ]


def check_managed_settings() -> list[Check]:
    if sys.platform != "win32":
        return [
            Check(
                "managed-settings",
                INFO,
                "not checked here: where managed settings live is unverified on this platform",
            )
        ]
    checks: list[Check] = []
    above: str | None = None  # the first source that says anything: by default only it counts
    for where, read in _managed_sources():
        try:
            settings = read()
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            # revision 75: it used to count as "no managed settings", and those can drop every hook
            why = f"{where} could not be read ({type(exc).__name__}); it can drop hooks"
            checks.append(Check("managed-settings", WARN, why, code="managed-unreadable"))
            continue
        if not settings:
            continue
        found = _drops_hooks(settings)
        if found is None:
            checks.append(
                Check("managed-settings", INFO, f"{where} exists; it does not drop hooks")
            )
        elif above is not None:
            key = found[0]
            why = (
                f"{where} sets {key}; by default Claude Code uses only {above}, but a setting can "
                "join the two, and then every hook of boundkeep is off"
            )
            checks.append(Check("managed-settings", WARN, why, code="managed-unclear"))
        else:
            key, code = found
            effect = (
                "every hook is off"
                if code == "managed-disables"
                else "user and project hooks are dropped"
            )
            fix = "ask whoever manages this machine to allow boundkeep's hooks"
            text = f"{where} sets {key}: {effect}"
            checks.append(Check("managed-settings", FAIL, text, fix, code))
        above = above or where
    return checks or [Check("managed-settings", OK, "no managed settings found")]


def claude_json_path() -> str:
    """Where Claude Code keeps its global state (``.claude.json``, with the trust decisions).

    With ``CLAUDE_CONFIG_DIR`` set it is ``<that directory>/.claude.json`` (the same directory
    ``resolve_settings_path`` uses for the user settings; this location is from memory of Claude
    Code's behavior and has not been verified here), otherwise ``~/.claude.json``.
    """
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    if config_dir:
        return os.path.join(config_dir, ".claude.json")
    return os.path.join(os.path.expanduser("~"), ".claude.json")


def check_workspace_trust(project_dir: str) -> list[Check]:
    path = claude_json_path()
    try:
        with open(path, "rb") as f:
            data = f.read(_MAX_CLAUDE_JSON_BYTES + 1)
        if len(data) > _MAX_CLAUDE_JSON_BYTES:
            return [Check("workspace-trust", INFO, f"{path} is too large to inspect")]
        parsed = json.loads(data.decode("utf-8-sig"))
    except FileNotFoundError:
        return [Check("workspace-trust", INFO, f"{path} not found; trust state unknown")]
    except (OSError, ValueError):
        return [Check("workspace-trust", INFO, f"{path} could not be parsed")]
    projects = parsed.get("projects") if isinstance(parsed, dict) else None
    wanted = project_dir.replace("\\", "/").rstrip("/").casefold()
    if isinstance(projects, dict):
        for key, entry in projects.items():
            if isinstance(key, str) and key.replace("\\", "/").rstrip("/").casefold() == wanted:
                trusted = isinstance(entry, dict) and entry.get("hasTrustDialogAccepted") is True
                if trusted:
                    return [Check("workspace-trust", OK, f"{project_dir} is trusted")]
                break
    return [
        Check(
            "workspace-trust",
            WARN,
            f"{project_dir} is not marked trusted in {path}: Claude Code is documented to "
            "skip hooks in untrusted folders (the VS Code extension still ran them in M0a; "
            "unverified)",
            "open the folder in Claude Code once and accept the trust dialog",
        )
    ]


_BATCH_EXE_ENV = "BOUNDKEEP_DOCTOR_EXE"
# the fixed arguments doctor passes: nothing cmd would read as its own syntax
_PLAIN_ARGUMENT = re.compile(r"[A-Za-z0-9._-]+")


def _command_line(executable: str, args: list[str], env: dict[str, str]) -> list[str] | str:
    """What to hand ``childproc.run_limited`` so that ``executable`` itself runs.

    A ``.cmd`` or ``.bat`` on Windows is run by cmd, which reads the command line as its own
    syntax. Python quotes a path only when it has a space, so cmd split
    ``…\\tools;bin\\claude.cmd`` at the ``;`` (also at ``,`` ``=`` ``(`` ``&``) and ran
    ``…\\tools.cmd`` beside it, whose version doctor then reported (revision 53, review R52-11 of
    revision 52; measured). Quotes are not enough: cmd expands ``%NAME%`` inside them, and ran
    the program of the directory the path expanded to (measured). So doctor starts cmd itself
    and passes the path in a variable of the child's environment (``env`` is changed), which cmd
    expands once: ``cmd /d /v:off /s /c ""%VAR%" args"`` ran the file that was found for each of
    17 kinds of directory names (measured). ``/d``: no AutoRun command from the registry."""
    if sys.platform != "win32" or not executable.lower().endswith((".cmd", ".bat")):
        return [executable, *args]
    if not all(_PLAIN_ARGUMENT.fullmatch(arg) for arg in args):
        raise OSError("an argument cmd would not read as written")
    env[_BATCH_EXE_ENV] = executable
    system_root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
    cmd = os.path.join(system_root, "System32", "cmd.exe")
    return f'"{cmd}" /d /v:off /s /c ""%{_BATCH_EXE_ENV}%" {" ".join(args)}"'


def _run_version(executable: str) -> str | None:
    try:
        # a child the program leaves running (its working directory is this one) keeps the
        # directory from being removed: that is no failure to run (revision 52, review R51-12 of
        # revision 51: doctor reported "does not run" and left the directory anyway)
        with tempfile.TemporaryDirectory(prefix="bk-doctor-", ignore_cleanup_errors=True) as empty:
            # not the current directory, not even for what the program starts: an npm
            # ``claude.cmd`` runs ``node``, and cmd looks in the current directory first (revision
            # 51, review R50-5 of revision 50: a planted node.cmd ran, measured)
            env = _child_env()
            code, out = childproc.run_limited(
                _command_line(executable, ["--version"], env),
                timeout_s=_PROGRAM_TIMEOUT_S,
                cwd=empty,
                env=env,
            )
    except (OSError, subprocess.SubprocessError):
        return None
    text = out.decode("utf-8", "replace").strip()
    return text.splitlines()[0] if code == 0 and text else None


def check_claude_code() -> list[Check]:
    checks: list[Check] = []
    on_path = _on_path("claude")  # not the current directory (revision 50, R49-10)
    if on_path:
        version = _run_version(on_path)
        if version:
            checks.append(Check("claude-code", INFO, f"{on_path}: {version}"))
        else:
            # no version numbers here: they were those of milestone M0 (2.1.291, 2.1.292) and went
            # on being printed long after; the tested versions are kept in the README
            checks.append(
                Check(
                    "claude-code",
                    WARN,
                    f"'claude' on PATH ({on_path}) does not run (a broken shim?)",
                    fix=(
                        "run 'claude --version' in a terminal to see why; the Claude Code "
                        "versions boundkeep was tested with are listed under Platforms in "
                        "the README"
                    ),
                )
            )
    pattern = os.path.join(
        os.path.expanduser("~"), ".vscode", "extensions", "anthropic.claude-code-*", "resources",
        "native-binary", "claude.exe" if sys.platform == "win32" else "claude",
    )  # fmt: skip
    for candidate in sorted(glob.glob(pattern))[-1:]:
        version = _run_version(candidate)
        checks.append(
            Check("claude-code", INFO, f"VS Code extension: {version or 'version unknown'}")
        )
    if not checks:
        checks.append(Check("claude-code", INFO, "no claude executable found to ask for a version"))
    return checks


_GIT_VERSION = re.compile(r"git version (\d+)\.(\d+)")
_SAFE_BARE_SINCE = (2, 38)
_SAFE_BARE_FIX = (
    "git config --global safe.bareRepository explicit  (git then refuses such a directory unless "
    "it is named with --git-dir; in a bare repository of your own, pass --git-dir=.)"
)
# git honours the setting from these scopes only (a repository's own configuration is ignored);
# ``command`` is the one the environment gives (GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT), which
# revision 49 left out (revision 50, review R49-9 of revision 49)
_PROTECTED_SCOPES = frozenset({"system", "global", "command"})
_SAFE_BARE_ASK = ["config", "--show-scope", "--get-all", "-z", "safe.bareRepository"]
_NO_CWD_SEARCH = "NoDefaultCurrentDirectoryInExePath"

GitAsker = Callable[[list[str]], "tuple[int, str] | None"]
# what would make git read another repository or configuration than the user's own (revision 51,
# review R50-6: with GIT_CONFIG set, ``git config`` reports that file as the ``command`` scope,
# which git ignores when it decides about a repository; doctor said ok, measured)
_GIT_CONTEXT_ENV = ("GIT_CONFIG", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")


def _child_env() -> dict[str, str]:
    """The environment for a program doctor runs: no current-directory search on Windows, and a
    PATH of absolute entries only (revision 52, review R51-12 of revision 51: an npm
    ``claude.cmd`` looks ``node`` up on PATH, and a ``..`` entry pointed into doctor's temporary
    directory's parent, where a planted node.cmd ran)."""
    env = dict(os.environ)
    env[_NO_CWD_SEARCH] = "1"
    if "PATH" in env or "Path" in env:
        key = "PATH" if "PATH" in env else "Path"
        env[key] = os.pathsep.join(
            f'"{p}"' if os.pathsep in p else p for p in _path_entries(env[key])
        )
    return env


def _path_entries(value: str) -> list[str]:
    """The absolute, drive-rooted entries of a PATH value, split the way cmd splits it: a ``;``
    inside double quotes is part of the entry (revision 52, review R51-12: revision 51 split first
    and kept ``…\\tools`` of ``"…\\tools;extra"``, a directory no PATH reader searches)."""
    parts: list[str] = []
    current: list[str] = []
    quoted = False
    for ch in value:
        if ch == '"':
            quoted = not quoted
        elif ch == os.pathsep and not quoted:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip() and _rooted_with_drive(p.strip())]


def _on_path(name: str) -> str | None:
    """Where ``name`` is found on PATH, never in the current directory.

    On Windows doctor searches itself (revision 52, review R51-8 of revision 51): Python 3.11's
    ``shutil.which`` searches the current directory first whatever
    NoDefaultCurrentDirectoryInExePath says (3.12 reads it), and the review measured
    ``.\\git.EXE`` from 3.11.13; pyproject declares 3.11. An empty or relative PATH entry is the
    current directory as well (the development machine's PATH ends in ";"); ``\\Windows\\System32``
    is on the current drive (revision 51)."""
    entries = _path_entries(os.environ.get("PATH", ""))
    if sys.platform != "win32":
        return shutil.which(name, path=os.pathsep.join(entries))
    exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e]
    has_ext = any(name.lower().endswith(e.lower()) for e in exts)
    for directory in entries:
        for candidate in [name] if has_ext else [name + e for e in exts]:
            full = os.path.join(directory, candidate)
            if os.path.isfile(full):
                return full
    return None


def _rooted_with_drive(entry: str) -> bool:
    """An absolute PATH entry that names its drive (or a UNC share) on Windows."""
    if not os.path.isabs(entry):
        return False
    return sys.platform != "win32" or bool(os.path.splitdrive(entry)[0])


def _ask_git(args: list[str]) -> tuple[int, str] | None:
    """(exit code, stdout) of ``git ARGS`` in a new empty directory where git finds no
    repository (GIT_CEILING_DIRECTORIES stops the search at its parent); None when git is missing
    or does not answer.

    Revision 51 (review R50-7 of revision 50): only there. git reads safe.bareRepository from its
    protected configuration, which takes no ``gitdir:`` or ``onbranch:`` conditional include, so
    revision 50's second question in the home directory only added false warnings (measured)."""
    git = _on_path("git")
    if git is None:
        return None
    env = _child_env()
    for name in _GIT_CONTEXT_ENV:
        env.pop(name, None)
    try:
        with tempfile.TemporaryDirectory(prefix="bk-doctor-", ignore_cleanup_errors=True) as empty:
            ceiling = os.path.dirname(os.path.abspath(empty))
            if os.pathsep in ceiling:
                # git splits GIT_CEILING_DIRECTORIES at the path separator, and the search would
                # go on up (revision 52, review R51-12 of revision 51: it found the repository
                # around a ``<repo>\t;x`` temporary directory, measured): ask nothing
                return None
            env["GIT_CEILING_DIRECTORIES"] = ceiling
            return _run_git(git, args, empty, env)
    except (OSError, subprocess.SubprocessError):
        return None


def _run_git(git: str, args: list[str], cwd: str, env: dict[str, str]) -> tuple[int, str]:
    env = dict(env)
    code, out = childproc.run_limited(
        _command_line(git, args, env), timeout_s=_PROGRAM_TIMEOUT_S, cwd=cwd, env=env
    )
    return code, out.decode("utf-8", "replace")


def _safe_bare_value(answer: tuple[int, str]) -> str | None:
    """The value git uses, from ``git config --show-scope --get-all -z`` (NUL-separated scope and
    value: a value may hold a line break; revision 50, review R49-9): the last one of a protected
    scope, None when there is none."""
    parts = answer[1].split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    value: str | None = None
    for scope, text in zip(parts[0::2], parts[1::2], strict=False):
        if scope in _PROTECTED_SCOPES:
            value = text
    return value


def check_git_bare_repository(ask: GitAsker = _ask_git) -> list[Check]:
    """Is git told to refuse repositories that are not a ``.git`` directory (spec revisions 49-51)?

    git takes any directory that holds ``HEAD``, ``config``, ``objects/`` and ``refs/`` for a
    repository, and ``git status`` or ``git show`` run there start the programs its ``config``
    names (``core.fsmonitor``, a diff driver's text conversion). The default policy allows those
    git commands, a ``cd`` inside the project and the writes that create such a directory, so after
    untrusted content this chain runs a script without a question; a cloned repository can also
    contain such a directory (review O-6 of revision 48, measured with git 2.48.1).
    ``safe.bareRepository=explicit`` makes git refuse both (measured). git reads it from the system
    and user configuration and from the environment only, and compares it as written. It is asked
    outside any repository, with the variables that point git elsewhere removed. boundkeep does
    not change git's configuration; it says so here."""
    name = "git-bare-repository"
    version = ask(["--version"])
    if version is None:
        return [Check(name, INFO, "git was not found or did not answer: nothing to check")]
    found = _GIT_VERSION.search(version[1])
    if version[0] != 0 or found is None:
        return [Check(name, INFO, f"git's version is not readable ({version[1].strip()[:60]!r})")]
    number = (int(found.group(1)), int(found.group(2)))
    if number < _SAFE_BARE_SINCE:
        return [
            Check(
                name,
                INFO,
                f"git {number[0]}.{number[1]} has no safe.bareRepository setting (git 2.38 and "
                "later do): a directory that looks like a repository (HEAD, config, objects/, "
                "refs/) can make the git commands the default policy allows run programs its "
                "config names",
            )
        ]
    asked = ask(list(_SAFE_BARE_ASK))
    if asked is None or asked[0] not in (0, 1):
        return [Check(name, INFO, "git did not say what safe.bareRepository is set to")]
    value = _safe_bare_value(asked)
    if value == "explicit":
        return [
            Check(
                name,
                OK,
                "safe.bareRepository=explicit: git refuses a repository directory that is not "
                "named .git",
            )
        ]

    said = f"git's safe.bareRepository is {repr(value) if value is not None else 'not set'}"
    if value is not None and value.strip().lower() == "explicit":
        said += " (git compares the value as written: this spelling makes git stop with an error)"
    return [
        Check(
            name,
            WARN,
            f"{said}: in any directory that holds HEAD, config, objects/ and refs/, the git "
            "commands the default policy allows (git status, git show ...) run the programs that "
            "config names; such a directory can be created inside the project with steps the "
            "default policy allows, and a cloned repository can contain one",
            _SAFE_BARE_FIX,
        )
    ]


def check_environment() -> list[Check]:
    checks: list[Check] = []
    if "ANTHROPIC_API_KEY" in os.environ:  # presence only: the value is never read or shown
        checks.append(
            Check(
                "environment",
                WARN,
                "ANTHROPIC_API_KEY is set in this environment: Claude Code then bills the API "
                "instead of your subscription",
                "unset it unless you want that",
            )
        )
    if sys.platform == "win32":
        git_bash = os.environ.get("CLAUDE_CODE_GIT_BASH_PATH")
        tools = "PowerShell" + (f" and Git Bash ({git_bash})" if git_bash else "")
        checks.append(
            Check(
                "environment",
                INFO,
                f"shell tools Claude Code can use here: {tools}; the PreToolUse matcher '*' covers "
                "both",
            )
        )
    return checks


def _inside(path: str, directory: str) -> bool:
    """``path`` is ``directory`` or below it (lexical, case-insensitive on Windows)."""
    folded = os.path.normcase(os.path.normpath(path))
    base = os.path.normcase(os.path.normpath(directory))
    return folded == base or folded.startswith(base.rstrip("\\/") + os.sep)


def check_activity(home: str, project_dir: str | None = None) -> list[Check]:
    """Is the gate being used at all, and (with ``project_dir``) in this project?

    Always INFO, never a warning: a session opened in the wrong folder runs NO hook, so it leaves
    nothing in the audit log, and events from other folders prove nothing about this one (other
    projects or a user-level install log theirs). Only the absence of anything is worth saying.
    """
    log = AuditLog(paths.audit_log_file(home))
    records = [r for r in log.tail(50) if r.get("event") != "daemon"]
    if not records:
        return [
            Check(
                "activity",
                INFO,
                "no hook events logged yet: use Claude Code once, then run doctor again "
                "(boundkeep cannot tell by itself whether a host fires hooks)",
            )
        ]
    last = records[-1]
    detail = f"last event: {last.get('ts')} {last.get('event')}"
    if project_dir is not None:
        cwds = [c for r in records if isinstance(c := r.get("cwd"), str)]
        if cwds and not any(_inside(cwd, project_dir) for cwd in cwds):
            detail += (
                f"; none of the last {len(cwds)} logged events was in {project_dir}, so this "
                "project may not have been used with the hooks (events from other folders say "
                "nothing about it)"
            )
    return [Check("activity", INFO, detail)]


def check_scope(project_dir: str, dir_given: bool, layers: list[Layer]) -> list[Check]:
    """Which folder was checked, and that a project-level install covers only that one (H-3)."""

    def holds_hooks(layer: Layer) -> bool:
        return layer.doc is not None and any(True for _ in ownhook.own_hooks_in(layer.doc.data))

    user_level = any(holds_hooks(layer) for layer in layers if layer.name == "user")
    project_level = any(holds_hooks(layer) for layer in layers if layer.name != "user")
    only_here = (
        f"protection applies only to Claude Code sessions opened in {project_dir}: a session "
        "opened in its parent folder or any other folder has no boundkeep hooks, and Claude Code "
        "does not warn about it"
    )
    fix = "for every folder run 'boundkeep init --scope user'"
    if not dir_given:
        head = (
            f"checking {project_dir} (the current directory; pass --project-dir to check another)"
        )
        if project_level and not user_level:
            return [Check("scope", WARN, f"{head}; {only_here}", fix)]
        return [Check("scope", INFO, head)]
    if project_level and not user_level:
        return [Check("scope", INFO, f"project-level install: {only_here}")]
    return []


# --------------------------------------------------------------------------------------------
# Running everything
# --------------------------------------------------------------------------------------------


def _guard(name: str, fn: Callable[[], list[Check]]) -> list[Check]:
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - a crashing check must show up as a failure
        why = f"the check itself crashed ({type(exc).__name__}: {exc})"
        return [Check(name, FAIL, why, code="crashed")]


def run_checks(project_dir: str, home: str | None = None, *, dir_given: bool = True) -> list[Check]:
    home = home if home is not None else paths.home_dir()
    checks: list[Check] = []
    checks += _guard("python", check_python)
    checks += _guard("home", lambda: check_files(home))
    endpoint_checks, endpoint = _guard_endpoint(home)
    checks += endpoint_checks
    checks += _guard("policy", lambda: check_policy(home))
    daemon_checks = _guard("daemon", lambda: check_daemon(endpoint))
    daemon_text = " ".join(check.detail for check in daemon_checks)
    checks += daemon_checks

    try:
        layers = load_layers(project_dir)
    except (settings_io.SettingsError, ValueError) as exc:
        checks.append(Check("settings", FAIL, str(exc)))
        layers = []
    try:
        records = install.load_manifest(paths.manifest_file(home))
    except settings_io.SettingsError as exc:
        checks.append(
            Check(
                "manifest",
                FAIL,
                str(exc),
                "move installs.json away, then run 'boundkeep init' (it refuses to touch "
                "anything while the manifest is damaged)",
            )
        )
        records = []
    for layer in layers:
        record = install.find_record(records, layer.path)
        checks += _guard(f"settings:{layer.name}", functools.partial(check_layer, layer, record))
    installed = any(
        layer.doc is not None and any(True for _ in ownhook.own_hooks_in(layer.doc.data))
        for layer in layers
    )
    if not installed:
        checks.append(
            Check(
                "install",
                FAIL,
                "boundkeep's hooks are not in any settings file Claude Code reads for the project "
                f"{project_dir} (a project-level install covers only the folder it was made in)",
                "run 'boundkeep init' (project scope) or 'boundkeep init --scope user'",
            )
        )
    checks += _guard("scope", lambda: check_scope(project_dir, dir_given, layers))
    checks += _guard("emit-allow", lambda: check_emit_allow(home, layers))
    checks += _guard("taint-sources", lambda: check_taint_sources(home, layers))
    checks += _guard("web-approval", lambda: check_web_approval(layers, daemon_text))
    checks += _guard("content-scan", lambda: check_content_scan(home, daemon_text))
    checks += _guard("trusted-projects", lambda: check_trusted_projects(home))
    checks += _guard("project-marks", lambda: check_project_marks(home))
    checks += _guard("hook-command", lambda: check_hook_command_self_test(layers))
    checks += _guard("managed-settings", check_managed_settings)
    checks += _guard("workspace-trust", lambda: check_workspace_trust(project_dir))
    checks += _guard("claude-code", check_claude_code)
    checks += _guard("environment", check_environment)
    checks += _guard("git-bare-repository", check_git_bare_repository)
    checks += _guard("activity", lambda: check_activity(home, project_dir))
    return checks


def _guard_endpoint(home: str) -> tuple[list[Check], Endpoint | None]:
    try:
        return check_endpoint(home)
    except Exception as exc:  # noqa: BLE001
        why = f"the check itself crashed ({type(exc).__name__})"
        return [Check("endpoint", FAIL, why, code="crashed")], None


_TAGS = {OK: "[ OK ]", WARN: "[WARN]", FAIL: "[FAIL]", INFO: "[info]"}


def run(args: argparse.Namespace) -> int:
    project_dir = os.path.abspath(args.project_dir or os.getcwd())
    checks = run_checks(project_dir, dir_given=bool(args.project_dir))
    if args.json:
        shown = [{k: v for k, v in asdict(c).items() if k != "code"} for c in checks]
        console.out(json.dumps(shown, ensure_ascii=False, indent=2))
    else:
        for check in checks:
            console.out(f"{_TAGS[check.status]} {check.name}: {check.detail}")
            if check.fix and check.status in (FAIL, WARN):
                console.out(f"       fix: {check.fix}")
        failures = sum(1 for c in checks if c.status == FAIL)
        warnings = sum(1 for c in checks if c.status == WARN)
        console.out("")
        console.out(
            f"{failures} problem(s), {warnings} warning(s)."
            if failures or warnings
            else "All checks passed."
        )
    return 1 if any(c.status == FAIL for c in checks) else 0
