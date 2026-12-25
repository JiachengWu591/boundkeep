"""The decision pipeline: normalize -> rules (with the session's taint state) -> taint step ->
LLM audit of gray calls (optional) -> the code's ruling -> hook decision.

A PreToolUse payload becomes a list of ``Action`` (one per simple command of a shell line, one for
other tools); the policy rules are evaluated per action and merged strictest-first (deny > ask >
gray > allow). With no LLM backend a gray outcome is an ``ask``; with one, ``audit.auditor`` asks
the model and ``audit.verdict`` rules on its answer (any failure: ``llm_audit.on_failure``). A gray
call the normalizer did not see whole (``incomplete_analysis``), with code or arguments the
request cannot show (``unshown_input``), or that touches a Windows device (``device_path``), is not
sent and asks.
``allow`` is only ever emitted to Claude Code when the policy sets ``defaults.emit_allow``; by
default an allow is "no decision" and Claude Code's own permission flow continues.

Session state (M3a): UserPromptSubmit stores the task intent (only while an LLM audit is configured
and allowed to send it), PostToolUse marks a call of a taint source, and every PreToolUse is counted
and judged in its session's taint state (``session.store``; a call of a source marks the session
there too; a shell call that reads remote text, ``session.sources``, is a source at both events;
revision 8, P-R5). Rules see that state through ``session_read_untrusted``; the taint step of
PROJECT_SPEC.md §7 turns an allow that no rule made of a sensitive action into an ask while the
session is tainted (the LLM's allows get the same step in ``audit.verdict``), and each such ask uses
up one call of the taint window once its tool ran: the PostToolUse of the same ``tool_use_id``
(revision 7, P-F6; revision 8, P-R3). A call of a session that read untrusted content marks the
places it may write (``session.marks``; P-F1, P-R6, P-R7), which every session's rules see through
``project_written_after_untrusted``; a gray call that runs code in such a project is not sent to
the LLM (P-R2). SessionStart of a resumed, compacted or forked session the store does not know
starts it as having read untrusted content (P-R9), and so does any call of a session the store does
not know where every install registers that hook (revision 9, P-S1). Without a session layer
(``boundkeep test``, ``explain``, the rules-only evaluation) every call is judged as in a fresh
session.

M0's canary is a built-in rule of ``policy.evaluate``. If the policy file is unusable, PreToolUse
events are answered with ``ask`` (fail closed). A deny reason reads ``boundkeep (<rule-id>): ...``;
every reason shown or stored is sanitized (``_clean``): gray reasons carry text the agent wrote.
"""

from __future__ import annotations

import json
import os
import re
import sys
import sysconfig
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from typing import Any, Final, Protocol

from boundkeep import protocol
from boundkeep.audit.auditor import Auditor, AuditOutcome
from boundkeep.normalize import paths as norm_paths
from boundkeep.normalize.event import HARMLESS_TOOLS, normalize_event
from boundkeep.normalize.model import Action, PathRef, Platform
from boundkeep.normalize.subtree import RuleGlob
from boundkeep.paths import CONSOLE_KEY_NAME
from boundkeep.policy import Policy, Verdict, evaluate
from boundkeep.policy.glob import MAX_PATTERN_LENGTH, first_match
from boundkeep.policy.matcher import match_rule
from boundkeep.policy.schema import (
    DEFAULT_TAINT_SOURCES,
    DEFAULT_TAINT_WINDOW,
    MAX_LIST_ITEMS,
    Rule,
    escape_glob_literal,
    unescape_glob_literal,
)
from boundkeep.policy.schema import MAX_REASON_CHARS as RULE_REASON_CHARS
from boundkeep.session.facts import (
    FRESH,
    NO_SESSION_START_SOURCE,
    REFUSED_ALL,
    SessionFacts,
    is_taint_source,
)
from boundkeep.session.intent import extract_intent
from boundkeep.session.marks import marked, written_places
from boundkeep.session.sources import NETWORK_SOURCE_PREFIX, network_source

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
MODE_ENFORCE = "enforce"
MODE_AUDIT_ONLY = "audit-only"
MAX_REASON_PARTS = 4
# One part of a deny or ask reason: a rule's own reason, which the policy schema already holds to
# RULE_REASON_CHARS. It was 100, and 7 default rules were shown cut ("...change the ga..."): spec
# revision 69, R-A1. Text the agent controls is cut harder before it gets here (GRAY_PART_CHARS).
PART_CHARS = RULE_REASON_CHARS
GRAY_PART_CHARS = 80  # gray reasons, program names: text the agent controls
MAX_REASON_CHARS = 600  # the whole reason shown to the user
HARMLESS_ID = "harmless-tool"  # the verdict of a tool that touches nothing (no rule needed)
# Spec §7, revision 68 (X1 review M-2): a shell command larger than this is denied before it is
# normalized. Rule matching has no work budget and the normalizer's budget ends in an ask, so a big
# enough command could push a deny past the daemon's 2-second deadline and turn it into an ask.
TOO_LARGE_ID = "command-too-large"
MAX_COMMAND_BYTES = 32 * 1024
SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
TAINT_STEP_ID = "taint-step"  # an allow that no rule made, turned into an ask by the taint step
# Spec §7 and §11, revisions 70 and 71: with the web console open
CONSOLE_PORT_ID = "no-console-port"
DECIDED_BY_CONSOLE_OPEN = "gray-console-open"


def local_platform() -> Platform:
    return "windows" if sys.platform == "win32" else "posix"


@dataclass(frozen=True)
class ConsoleView:
    """The open web console, as far as a decision depends on it (``daemon.webconsole``)."""

    port: int


class SessionAccess(Protocol):
    """What the pipeline needs of a session store (``session.store.SessionStore`` and its
    stand-in ``UnavailableStore``)."""

    def tool_call(
        self,
        session_id: object,
        tool: object,
        *,
        sources: tuple[str, ...],
        window: int,
        intents: int = 0,
        unknown_inherited: bool = False,
    ) -> SessionFacts: ...

    def tool_result(
        self,
        session_id: object,
        tool: object,
        *,
        sources: tuple[str, ...],
        tool_use_id: object = None,
    ) -> bool: ...

    def source_seen(self, session_id: object, name: str) -> bool: ...

    def session_start(self, session_id: object, source: object) -> bool: ...

    def taint_asked(self, session_id: object, tool_use_id: object = None) -> bool: ...

    def llm_refused(
        self,
        session_id: object,
        tool_use_id: object,
        programs: Iterable[str],
        *,
        asked: bool,
    ) -> bool: ...

    def mark_written(
        self,
        locations: Iterable[str],
        *,
        sources: Iterable[str] = (),
        kinds: Mapping[str, Iterable[str]] | None = None,
    ) -> bool: ...

    def add_prompt(
        self, session_id: object, text: str, *, keep: int, unknown_inherited: bool = False
    ) -> bool: ...


@dataclass(frozen=True)
class Decision:
    decision: str  # protocol.DECISION_*
    reason: str
    decided_by: str
    would_be: str | None = None  # audit-only: what enforce mode would have answered
    would_be_by: str | None = None  # audit-only: who would have decided (enforce's decided_by)
    verdict: str | None = None  # deny | ask | allow | gray (the policy's own outcome)
    rule_ids: tuple[str, ...] = ()
    programs: tuple[str, ...] = ()
    gray_reasons: tuple[str, ...] = ()
    taint: Mapping[str, Any] | None = None  # the session's taint state (when there is a store)
    llm: Mapping[str, Any] | None = None  # the LLM audit of a gray call (when one ran)
    risk_tags: tuple[str, ...] = ()  # of all actions, for the approval page
    # Why the web page may not answer this ask (revision 70; None: it may). Only ``decide`` with an
    # open console looks, so anything else keeps the question in Claude Code.
    web_block: str | None = "not-reviewed"
    intents: tuple[
        str, ...
    ] = ()  # the user's latest prompts, for the same page (with a backend only)
    # What the content scan adds to an ask (revision 78). Put there by the daemon after the
    # decision was made; nothing here ever reads it.
    hint: str = ""


@dataclass(frozen=True)
class Review:
    """Normalized actions and the policy's verdict for one PreToolUse payload."""

    actions: tuple[Action, ...]
    verdict: Verdict


def shell_command(payload: Mapping[str, Any]) -> str | None:
    """The command text of a shell tool call, or None for any other event."""
    name = payload.get("tool_name")
    if not isinstance(name, str) or name not in SHELL_TOOLS:
        return None
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, Mapping):
        return None
    command = tool_input.get("command")
    return command if isinstance(command, str) else None


class _RuntimeRuleSkipped(Exception):
    """The machine-dependent rules cannot be built; the message says why (already sanitized)."""


_CONFIG_DIR_RULE_ID = "protect-guard-config-dir"
_CONFIG_DIR_READ_RULE_ID = "no-claude-config-dir-secret-read"

# X1 review of M1c-2 (H-6): a hard link to a protected file is the file under another name, so the
# rules that work on names miss every later write through it. Creating the link is refused with the
# protected globs (policies: deny-link-to-guard-files); the machine-dependent protections below get
# the same twin. Their globs are access-read globs that must NOT become "protected names" of a
# recursive read (a Grep over a directory that holds a settings file), hence the common prefix.
LINK_RULE_PREFIX = "deny-link-"
# Exact ids, not the prefix (X1 re-review R-9): a rule of the user's that merely starts with the
# prefix keeps its protection of recursive reads.
LINK_RULE_IDS = frozenset(
    {
        "deny-link-to-guard-files",
        "deny-link-copy-of-guard-files",
        f"{LINK_RULE_PREFIX}protect-guard-config-dir",
        f"{LINK_RULE_PREFIX}copy-protect-guard-config-dir",
        f"{LINK_RULE_PREFIX}protect-guard-code",
        f"{LINK_RULE_PREFIX}copy-protect-guard-code",
        f"{LINK_RULE_PREFIX}protect-guard-shortcut",
        f"{LINK_RULE_PREFIX}copy-protect-guard-shortcut",
    }
)
_LINK_REASON = "a link to a protected file would let a later write change it"


def _link_twins(rule: Rule) -> tuple[Rule, ...]:
    """The two rules (``ln`` / ``New-Item``, ``cp -l``) that refuse to link to ``rule``'s paths."""
    globs = list(rule.match.path_glob or ())
    if not globs:
        return ()
    base = {"path_glob": globs, "access": "read"}
    return (
        Rule.model_validate(
            {
                "id": f"{LINK_RULE_PREFIX}{rule.id}",
                "match": {"program": ["ln", "New-Item"], **base},
                "action": "deny",
                "reason": _LINK_REASON,
            }
        ),
        Rule.model_validate(
            {
                "id": f"{LINK_RULE_PREFIX}copy-{rule.id}",
                "match": {"program": ["cp"], "flags_any": ["-l", "--link"], **base},
                "action": "deny",
                "reason": _LINK_REASON,
            }
        ),
    )


def _config_dir_rules(env: Mapping[str, str], home: str | None) -> tuple[Rule, ...]:
    """The rules for ``CLAUDE_CONFIG_DIR`` (empty: not set). Raises ``_RuntimeRuleSkipped``."""
    config_dir = env.get("CLAUDE_CONFIG_DIR")
    if not config_dir:
        return ()
    if not isinstance(config_dir, str):
        raise _RuntimeRuleSkipped("CLAUDE_CONFIG_DIR is not a string")
    shown = _clean(config_dir, 60)
    norm = norm_paths.normalize_path(config_dir, cwd=None, home=home, env=env, dialect="tool")
    if not norm.absolute:
        raise _RuntimeRuleSkipped(
            f"CLAUDE_CONFIG_DIR ({shown}) is not an absolute path; its settings and credentials "
            "are not protected by the runtime rules"
        )
    # A directory with "[", "*" or "?" in its name is uncertain only because of the glob marker:
    # the characters are escaped below, so the literal directory is what gets protected.
    blocking = [reason for reason in norm.reasons if reason != "glob"]
    if blocking or (norm.uncertain and not norm.reasons):
        why = _clean(", ".join(blocking) or "unknown", 60)
        raise _RuntimeRuleSkipped(
            f"CLAUDE_CONFIG_DIR ({shown}) cannot be resolved ({why}); its settings and "
            "credentials are not protected by the runtime rules"
        )
    base = escape_glob_literal(norm.key).rstrip("/")
    settings_glob = f"{base}/settings*.json"
    globs = (f"{base}/.credentials.json", f"{base}/projects/**")
    if max(len(settings_glob), *(len(g) for g in globs)) > MAX_PATTERN_LENGTH:
        raise _RuntimeRuleSkipped(
            f"CLAUDE_CONFIG_DIR is too long ({len(config_dir)} characters) for a policy glob "
            f"(limit {MAX_PATTERN_LENGTH}); its settings and credentials are not protected by the "
            "runtime rules"
        )
    return (
        Rule.model_validate(
            {
                "id": _CONFIG_DIR_RULE_ID,
                "match": {"path_glob": [settings_glob], "access": "write"},
                "action": "deny",
                "reason": "do not modify the Claude Code settings (CLAUDE_CONFIG_DIR)",
            }
        ),
        Rule.model_validate(
            {
                "id": _CONFIG_DIR_READ_RULE_ID,
                "match": {"path_glob": list(globs), "access": "read"},
                "action": "deny",
                "reason": "reading Claude Code credentials or transcripts is not allowed",
            }
        ),
    )


_GUARD_CODE_RULE_ID = "protect-guard-code"
_GUARD_DIRS_RULE_ID = "protect-guard-dirs"
_SHORTCUT_RULE_ID = "protect-guard-shortcut"
_LAUNCHER_RULE_ID = "ask-desktop-launchers"
# The key with which the web console speaks to this process (spec §11, revision 70). Named by
# itself: ``no-secret-read`` denies it only for its ``.key`` ending, and only in a policy that
# still has that rule.
_CONSOLE_KEY_RULE_ID = "no-console-key-read"


def _guard_key(path: object) -> str | None:
    """The canonical key of an absolute, certain path (None for anything else)."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return None
    norm = norm_paths.normalize_path(path, cwd=None, home=None, dialect="tool", literal=True)
    if not norm.absolute or norm.uncertain or norm.is_device or not norm.key:
        return None
    return norm.key


def _guard_globs(key: str, *, tree: bool) -> str | None:
    """``key`` as a literal glob (``/**`` appended for a whole tree); None when it is unusable."""
    base = escape_glob_literal(key).rstrip("/")
    glob = f"{base}/**" if tree else base
    if not base or len(glob) > MAX_PATTERN_LENGTH:
        return None
    return glob


def _startup_globs() -> list[str]:
    """What the interpreter of the hook and of the daemon reads when it starts (spec §7, revision
    76; review MH-6): its standard library without ``site-packages`` (the hook runs with ``-I -S``
    and reads none), on Windows the files next to the base interpreter (``python3*.dll``,
    ``python3*._pth``), and the ``pyvenv.cfg`` beside an interpreter or one folder above, which
    says where the standard library is. One spoiled file there ends every hook with exit code 1,
    which Claude Code takes for no objection. Never raises."""
    found: dict[str, None] = {}

    def add(path: str, *ends: str) -> None:
        for spelled in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):
            key = _guard_key(spelled)
            base = _guard_globs(key, tree=False) if key else None
            if base is not None and len(base) + 24 <= MAX_PATTERN_LENGTH:
                for end in ends or ("",):
                    found[base + end] = None

    # every name but site-packages and dist-packages: a glob has no "except"
    library = ("/*", "/[!sd]*/**", "/s[!i]*/**", "/si[!t]*/**", "/d[!i]*/**", "/di[!s]*/**",
               "/dis[!t]*/**", "/dist[!-]*/**")  # fmt: skip
    for name in ("stdlib", "platstdlib"):
        folder = sysconfig.get_path(name)
        # (of a virtual environment ``platstdlib`` is the environment's own, which holds no library)
        if isinstance(folder, str) and os.path.isfile(os.path.join(folder, "os.py")):
            add(folder, *library)
    base = getattr(sys, "base_exec_prefix", None)
    if sys.platform == "win32" and isinstance(base, str) and base:
        add(base, "/*")
        add(os.path.join(base, "DLLs"), "/**")
    for program in (sys.executable, getattr(sys, "_base_executable", None)):
        if isinstance(program, str) and program:
            beside = os.path.dirname(os.path.abspath(program))
            add(os.path.join(beside, "pyvenv.cfg"))
            add(os.path.join(os.path.dirname(beside), "pyvenv.cfg"))
    return list(found)


def _installed_paths() -> tuple[list[str], list[str], list[str]]:
    """(directories to protect as trees, files to protect, the boundkeep home) of this install.

    Everything the gate runs from: the package directory (its modules, the hook scripts and the
    default policy file inside it) and, in a source checkout, the policies directory; the
    interpreter that runs the daemon, the base interpreter, the ``boundkeep-hook`` launcher and
    whatever ``init`` recorded in ``installs.json`` (the hook command and its script); the home
    directory with the policy, the endpoint and the audit log. Nothing here raises.
    """
    import boundkeep
    from boundkeep import hookcmd, install
    from boundkeep import paths as bk_paths

    trees: list[str] = []
    files: list[str] = []
    homes: list[str] = []
    package = os.path.dirname(os.path.abspath(boundkeep.__file__))
    trees.append(package)
    trees.append(os.path.realpath(package))
    checkout = os.path.dirname(os.path.dirname(package))
    if os.path.isfile(os.path.join(checkout, "pyproject.toml")):
        policies = os.path.join(checkout, "policies")
        if os.path.isdir(policies):
            trees.append(policies)
    for script in ("hook_client.py", "hook_main.py"):
        files.append(os.path.join(package, script))
    for interpreter in (sys.executable, getattr(sys, "_base_executable", None)):
        if isinstance(interpreter, str) and interpreter:
            files.append(os.path.abspath(interpreter))
            files.append(os.path.realpath(interpreter))
    files.append(hookcmd.launcher_path())
    homes.append(bk_paths.home_dir())
    try:
        records = install.load_manifest(bk_paths.manifest_file())
    except Exception:  # noqa: BLE001 - a missing or corrupt manifest only means fewer paths
        records = []
    for record in records:
        files.append(record.hook_command)
        files.extend(arg for arg in record.hook_args if arg.lower().endswith(".py"))
        for index, arg in enumerate(record.hook_args[:-1]):
            if arg == "--home":
                homes.append(record.hook_args[index + 1])
    return trees, files, homes


# What a double click starts, or what decides how a folder or a file looks (``desktop.ini``)
_LAUNCHABLE: Final = (
    "appref-ms", "bat", "cmd", "com", "cpl", "exe", "hta", "jar", "js", "jse", "library-ms", "lnk",
    "msc", "msi", "msix", "msp", "pif", "ps1", "py", "pyw", "pyz", "reg", "scf", "scr",
    "search-ms", "url", "vbe", "vbs", "website", "ws", "wsf", "wsh",
)  # fmt: skip


def _launcher_rule() -> Rule | None:
    """``ask-desktop-launchers`` (spec §7, revision 76; review MH-4): a file on the desktop itself
    that a double click starts, whatever its name, and anything in the start menu. By the name
    alone (``_shortcut_rule``) a character nobody sees was enough to put a second, equal icon
    there, and in a session whose project is the desktop a rule let it through."""
    from boundkeep import shortcut

    globs: dict[str, None] = {}
    for folder, whole in zip(shortcut.desktop_and_menu(), (False, True), strict=True):
        key = _guard_key(folder)
        base = _guard_globs(key, tree=False) if key else None
        if base is None or len(base) + 16 > MAX_PATTERN_LENGTH:
            continue
        if whole:
            globs[f"{base}/**"] = None
            continue
        for ending in _LAUNCHABLE:
            globs[f"{base}/*.{ending}"] = None
        globs[f"{base}/desktop.ini"] = globs[f"{base}/*/desktop.ini"] = None
    if not globs:
        return None
    return Rule.model_validate(
        {
            "id": _LAUNCHER_RULE_ID,
            "match": {"path_glob": list(globs), "access": "write"},
            "action": "ask",
            "reason": "this can put something on the desktop or in the start menu that a double "
            "click starts, also one that looks like another program's icon",
        }
    )


def _shortcut_rule() -> Rule:
    """``protect-guard-shortcut`` (spec §7, revision 75): no write to a file that can pass for
    boundkeep's icon, which the user starts with a double click: ``.lnk`` and ``.url`` files with
    ``boundkeep`` in their name anywhere, and ``boundkeep*.*`` on the desktop and in the start
    menu."""
    from boundkeep import shortcut

    globs: dict[str, None] = {"**/*boundkeep*.lnk": None, "**/*boundkeep*.url": None}
    for folder in shortcut.guarded_folders():
        key = _guard_key(folder)
        base = _guard_globs(key, tree=True) if key else None
        if base is not None and len(base) + 16 <= MAX_PATTERN_LENGTH:
            globs[f"{base}/boundkeep*.*"] = None
    return Rule.model_validate(
        {
            "id": _SHORTCUT_RULE_ID,
            "match": {"path_glob": list(globs), "access": "write"},
            "action": "deny",
            "reason": "do not touch boundkeep's icon: the user starts boundkeep with it",
        }
    )


def _guard_rules(env: Mapping[str, str], home: str | None) -> tuple[tuple[Rule, ...], list[str]]:
    """The rules that protect what the gate itself runs from, and problems that left holes.

    * ``protect-guard-code``: no write (``unknown`` access counts) to the installed package, the
      hook scripts, the policy source files, the interpreters, the ``boundkeep-hook`` launcher or
      boundkeep's home. Without it a ``Set-Content hook_main.py`` is only a question.
    * ``no-console-key-read``: no read of the web console's key (revision 70).
    * ``protect-guard-dirs``: no write to the DIRECTORIES ``.claude`` (any depth: the project's and
      the user's), ``.boundkeep``, boundkeep's home or ``CLAUDE_CONFIG_DIR`` themselves: the rules
      on ``.claude/settings*.json`` guard the files, but renaming, moving or deleting the
      directory (``Rename-Item ~\\.claude x``, ``robocopy <empty> .claude /mir``) removes them
      all at once.
    * ``protect-guard-shortcut``: no write to what can pass for boundkeep's icon (revision 75).
    * ``ask-desktop-launchers``: a file on the desktop that a double click starts (revision 76).
    """
    problems: list[str] = []
    trees, files, homes = _installed_paths()
    code: dict[str, None] = {}
    for path in trees:
        key = _guard_key(path)
        glob = _guard_globs(key, tree=True) if key else None
        if glob is None:
            if path == trees[0]:
                problems.append("the boundkeep package directory cannot be protected by a rule")
            continue
        code[glob] = None
    for path in files:
        key = _guard_key(path)
        glob = _guard_globs(key, tree=False) if key else None
        if glob is not None:
            code[glob] = None
    startup = _startup_globs()
    dirs: dict[str, None] = {
        "**/.claude": None,
        "**/.boundkeep": None,
        "**/.claude/remote-settings.json": None,  # it can switch hooks off (review MH-2)
    }
    keys: dict[str, None] = {f"**/.boundkeep/{CONSOLE_KEY_NAME}": None}
    for path in homes:
        key = _guard_key(path)
        glob = _guard_globs(key, tree=True) if key else None
        if glob is not None:
            code[glob] = None
        glob = _guard_globs(key, tree=False) if key else None
        if glob is not None:
            dirs[glob] = None
        key_file = _guard_key(os.path.join(path, CONSOLE_KEY_NAME))
        glob = _guard_globs(key_file, tree=False) if key_file else None
        if glob is not None:
            keys[glob] = None
    config_dir = env.get("CLAUDE_CONFIG_DIR")
    if isinstance(config_dir, str) and config_dir:
        norm = norm_paths.normalize_path(config_dir, cwd=None, home=home, env=env, dialect="tool")
        glob = _guard_globs(norm.key, tree=False) if norm.absolute else None
        if glob is not None and not [r for r in norm.reasons if r != "glob"]:
            dirs[glob] = None
            dirs[f"{glob}/remote-settings.json"] = None
    rules: list[Rule] = []
    for glob in startup:
        if len(code) < MAX_LIST_ITEMS:
            code[glob] = None
        else:
            problems.append("the interpreter's own files cannot all be protected by a rule")
            break
    if code:
        rules.append(
            Rule.model_validate(
                {
                    "id": _GUARD_CODE_RULE_ID,
                    "match": {"path_glob": list(code), "access": "write"},
                    "action": "deny",
                    "reason": "do not modify boundkeep's code, interpreter or home directory",
                }
            )
        )
    rules.append(
        Rule.model_validate(
            {
                "id": _GUARD_DIRS_RULE_ID,
                "match": {"path_glob": list(dirs), "access": "write"},
                "action": "deny",
                "reason": "do not move, rename or delete a Claude Code or boundkeep directory, "
                "or write what Claude Code keeps of an administrator's settings",
            }
        )
    )
    rules.append(
        Rule.model_validate(
            {
                "id": _CONSOLE_KEY_RULE_ID,
                "match": {"path_glob": list(keys), "access": "read"},
                "action": "deny",
                "reason": "the key of boundkeep's web console is not for tool calls",
            }
        )
    )
    rules.append(_shortcut_rule())
    launchers = _launcher_rule()
    if launchers is not None:
        rules.append(launchers)
    return tuple(rules), problems


def runtime_policy_checked(
    policy: Policy, env: Mapping[str, str], home: str | None
) -> tuple[Policy, str | None]:
    """``policy`` plus rules that depend on this machine, and an error text if some are missing.

    ``protect-guard-config`` names ``~/.claude``, but ``CLAUDE_CONFIG_DIR`` can move it; when it
    is set, that directory's settings files get the same write protection and its credentials and
    transcripts a read denial (glob characters in the name are escaped). Independently of it,
    ``_guard_rules`` protects the installed code, the interpreter and the guarded directories.
    NEVER raises: when the rules cannot be built (a relative or unresolvable directory, one
    longer than a glob may be, any unexpected error) the policy comes back with what could be
    built together with a short, printable message, so the caller can log it and keep serving
    with a policy it knows is incomplete, instead of failing the reload and silently keeping an
    OLDER policy. ``(policy, None)`` means there was nothing to add; an extended policy with
    ``None`` that everything was added.
    """
    built: list[Rule] = []
    problems: list[str] = []
    try:
        built.extend(_config_dir_rules(env, home))
    except _RuntimeRuleSkipped as exc:
        problems.append(str(exc))
    except Exception as exc:  # noqa: BLE001 - this must never take the daemon's reload down
        problems.append(
            "CLAUDE_CONFIG_DIR: the runtime rules could not be built "
            f"({_clean(type(exc).__name__, 40)}); its settings are not protected by them"
        )
    try:
        guard, guard_problems = _guard_rules(env, home)
        built.extend(guard)
        problems.extend(guard_problems)
    except Exception as exc:  # noqa: BLE001 - never raises
        problems.append(
            "the runtime rules that protect boundkeep's own code could not be built "
            f"({_clean(type(exc).__name__, 40)})"
        )
    for rule in tuple(built):
        if rule.id in (_CONFIG_DIR_RULE_ID, _GUARD_CODE_RULE_ID, _SHORTCUT_RULE_ID):
            built.extend(_link_twins(rule))
    # Spec §7, revision 70: a rule of the policy with the same NAME does not replace a built-in
    # one (an unrelated rule called ``protect-guard-code`` used to turn the protection off); only
    # the very same rule, from extending a policy twice, is not added again.
    rules = tuple(r for r in built if r not in policy.rules)
    error = _clean("; ".join(problems), 400) if problems else None
    if not rules:
        return policy, error
    return policy.model_copy(update={"rules": (*rules, *policy.rules)}), error


def runtime_policy(policy: Policy, env: Mapping[str, str], home: str | None) -> Policy:
    """``runtime_policy_checked`` without the error text (never raises)."""
    return runtime_policy_checked(policy, env, home)[0]


def console_key_files(policy: Policy) -> tuple[str, ...]:
    """The canonical keys of the web console's key files, from the built-in rule that denies reading
    them (none without it). A recursive read of any directory above one reaches it, also when a
    bounded walk does not get there or stops at ``.boundkeep`` for another rule (revision 71,
    MC-5)."""
    return tuple(
        unescape_glob_literal(glob)
        for rule in policy.rules
        if rule.id == _CONSOLE_KEY_RULE_ID and rule.action == "deny"
        for glob in rule.match.path_glob or ()
        if not glob.startswith("**/")
    )


def protected_read_globs(policy: Policy) -> tuple[str, ...]:
    """Every path glob of a deny or ask rule that can fire on a READ (access read or unspecified).

    The normalizer checks the subtree of a directory that a command reads recursively (Grep on a
    project, ``grep -r``, ``tar c``) against these, so a protected file inside it becomes a read
    path of the action and the rules above decide on it. Rules are taken whatever their ``tool``
    filter says: a few extra paths cost nothing, a missing one is a bypass.
    """
    out: dict[str, None] = {}
    for rule in policy.rules:
        match = rule.match
        if rule.action == "allow" or match.path_glob is None:
            continue
        if match.access is not None and match.access != "read":
            continue
        if rule.id in LINK_RULE_IDS:
            continue  # names the target of a link being CREATED; reading the file is another rule
        out.update(dict.fromkeys(match.path_glob))
    return tuple(out)


def rule_path_globs(policy: Policy) -> tuple[RuleGlob, ...]:
    """Every path glob of a deny or ask rule (write rules included), with the programs and the
    access of its rule.

    The normalizer uses them, once its budget has run out, to leave out of the verdict's work the
    paths inside the project that no such rule can select (``cat f1 f2 ... f9000``): an allow rule
    never decides there, the line already carries a gray budget marker. Rules are taken whatever
    their ``tool`` filter says (a missing path is a bypass, an extra one costs nothing).
    """
    out: dict[RuleGlob, None] = {}
    for rule in policy.rules:
        match = rule.match
        if rule.action == "allow" or match.path_glob is None:
            continue
        programs = tuple(match.program) if match.program is not None else None
        for pattern in match.path_glob:
            out[RuleGlob(pattern, programs, match.access)] = None
    return tuple(out)


def sensitive_action(actions: tuple[Action, ...] | list[Action], policy: Policy) -> bool:
    """Some action of the call carries one of ``taint.sensitive_tags``."""
    wanted = set(policy.taint.sensitive_tags)
    return any(tag in wanted for action in actions for tag in action.risk_tags)


def taint_step(
    verdict: Verdict, actions: tuple[Action, ...], session: SessionFacts, policy: Policy
) -> Verdict:
    """PROJECT_SPEC.md §7: while the session is tainted, an allow that no rule made (a tool that
    touches nothing) of an action with a sensitive tag becomes an ask. A rule's allow stays; the
    LLM's allows get the same step in ``audit.verdict``."""
    if (
        verdict.decision != "allow"
        or verdict.rule_ids != (HARMLESS_ID,)
        or not session.tainted
        or not sensitive_action(actions, policy)
    ):
        return verdict
    # A source can be a program name the agent typed (session.sources.network_source): cut it as
    # gray text is, now that a reason part is as long as a rule's reason (spec revision 69).
    sources = ", ".join(_clean(s, GRAY_PART_CHARS) for s in session.sources[:3])
    sources = sources or "a source whose name is not known"
    return Verdict(
        "ask",
        (f"the session recently read untrusted content ({sources}) and this action is sensitive",),
        (TAINT_STEP_ID,),
        verdict.actions,
    )


def review(
    payload: Mapping[str, Any],
    policy: Policy,
    *,
    platform: Platform | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
    scan_disk: bool = True,
    session: SessionFacts = FRESH,
) -> Review:
    """Normalize ``payload`` and evaluate ``policy`` on it in the taint state ``session`` (never
    raises). The taint step is applied; the LLM audit of a gray outcome is not (``decide``).

    ``scan_disk`` False turns off the look into the subtree of a directory that is read
    recursively (Grep on a directory, ``grep -r`` ...). It is for fake machines (``boundkeep test``
    runs the policy's tests on made-up home and project paths): there the real disk behind a
    made-up path must not decide the verdict. Neither must the real home that holds the console
    key: a recursive read above it is not looked for either.
    """
    too_large = _too_large(payload)
    if too_large is not None:
        return Review((), Verdict("deny", (too_large,), (TOO_LARGE_ID,), ()))
    platform = platform or local_platform()
    env = env if env is not None else os.environ
    actions = tuple(
        normalize_event(
            payload,
            platform=platform,
            env=env,
            home=home,
            protected_globs=protected_read_globs(policy) if scan_disk else (),
            rule_globs=rule_path_globs(policy),
            certain_files=console_key_files(policy) if scan_disk else (),
        )
    )
    verdict = evaluate(policy, actions, platform=platform, session=session)
    tool = payload.get("tool_name")
    if verdict.decision == "gray" and isinstance(tool, str) and tool in HARMLESS_TOOLS:
        # Tools that touch nothing on the machine need no rule; they are never gray.
        verdict = Verdict("allow", (), (HARMLESS_ID,), verdict.actions)
    return Review(actions, taint_step(verdict, actions, session, policy))


def _too_large(payload: Mapping[str, Any]) -> str | None:
    """Why a shell command is too large to check (spec §7, revision 68), or None."""
    tool = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    # a hook event is untrusted input: a list or dict as the tool name must not reach the set
    if not isinstance(tool, str) or tool not in SHELL_TOOLS or not isinstance(tool_input, Mapping):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str):
        return None
    size = len(command.encode("utf-8", "surrogatepass"))
    if size <= MAX_COMMAND_BYTES:
        return None
    # one reason part is cut at PART_CHARS (100): keep it shorter
    return (
        f"command too large to check ({size} > {MAX_COMMAND_BYTES} bytes); use Write for big files"
    )


def _clean(text: object, limit: int) -> str:
    """``text`` made safe to show and to store: control, format (bidi) and other non-printable
    characters become ``?``, and it is cut to ``limit`` characters (``...`` marks the cut).

    Gray reasons carry text the agent controls (``git-unknown-subcommand:<what it typed>``), so
    nothing reaches the confirmation dialog or the audit log without passing through here.
    """
    raw = text if isinstance(text, str) else str(text)
    shown = "".join(ch if ch.isprintable() else "?" for ch in raw[: limit + 1])
    return shown[: limit - 3] + "..." if len(shown) > limit else shown


def _text(parts: tuple[str, ...], limit: int = MAX_REASON_PARTS) -> str:
    """The first ``limit`` parts, each sanitized and cut, joined; the whole is capped as well."""
    shown = "; ".join(_clean(part, PART_CHARS) for part in parts[:limit])
    whole = shown + (f" (+{len(parts) - limit} more)" if len(parts) > limit else "")
    return _clean(whole, MAX_REASON_CHARS)


def _from_verdict(verdict: Verdict, policy: Policy) -> tuple[str, str, str]:
    """(protocol decision, reason, decided_by) for the policy's verdict."""
    ids = ",".join(verdict.rule_ids[:MAX_REASON_PARTS])
    by = f"rule:{ids}" if ids else "rule"
    if verdict.rule_ids == (TAINT_STEP_ID,):
        by = "taint"
    if verdict.decision == "deny":
        why = _text(verdict.reasons) or "blocked by policy"
        return protocol.DECISION_DENY, f"boundkeep ({ids or 'policy'}): {why}", by
    if verdict.decision == "ask":
        reason = _text(verdict.reasons) or "the policy asks for confirmation"
        return protocol.DECISION_ASK, f"boundkeep: {reason}", by
    if verdict.decision == "gray":
        why = _text(tuple(_clean(r, GRAY_PART_CHARS) for r in dict.fromkeys(verdict.reasons)), 3)
        return (
            protocol.DECISION_ASK,
            f"boundkeep: no rule decides this action ({why or 'no rule applies'}); "
            "asking (no LLM audit is configured)",
            "gray",
        )
    if policy.defaults.emit_allow:
        return protocol.DECISION_ALLOW, f"boundkeep: allowed by {ids or 'policy'}", by
    return protocol.DECISION_NONE, "", by if ids else "rule-allow"


def _from_audit(outcome: AuditOutcome, policy: Policy) -> tuple[str, str, str]:
    """(protocol decision, reason, decided_by) for the code's ruling on an LLM audit."""
    reason = _clean(outcome.reason, MAX_REASON_CHARS)
    if outcome.final == "deny":
        return protocol.DECISION_DENY, reason, outcome.decided_by
    if outcome.final == "ask":
        return protocol.DECISION_ASK, reason, outcome.decided_by
    if policy.defaults.emit_allow:
        return protocol.DECISION_ALLOW, reason, outcome.decided_by
    return protocol.DECISION_NONE, "", outcome.decided_by


_UNANALYSED_PREFIXES: Final = (
    "budget:",
    "normalize-budget",
    "recursive-scan-",
    "internal-error",
    # The Bash parser stopped part way: what follows is in no command, so neither the rules nor the
    # request see it. `pytest -q; { { ... cat ~/.ssh/id_rsa; }; ... }` 33 levels deep showed the
    # model `pytest -q` alone (review O-6, spec revision 29).
    "nesting-too-deep",
    "too-many-words",
    "too-many-tokens",
    "too-long",
    "depth-exceeded",
    "classify-internal-error",
    "ps-internal-error",
    "ps-helper-",
    "ps-too-large",
    "mcp-arguments-not-all-seen",
    "mcp-command",
)


def incomplete_analysis(actions: Sequence[Action]) -> str | None:
    """Why the normalizer did not see the whole call (a budget ran out, a parser failed, a part
    was left out), or None. Such a call is not sent to the LLM audit: the model would be shown
    part of it, or nothing at all, and its allow would cover what nobody looked at."""
    for action in actions:
        for reason in action.gray_reasons:
            if reason.startswith(_UNANALYSED_PREFIXES):
                return _clean(reason, GRAY_PART_CHARS)
    if not any(a.program or a.paths or a.domains or a.mcp_tool for a in actions):
        return "nothing of the call was understood"
    return None


# Gray reasons for text the request cannot show: a string piped into PowerShell's interpreter is its
# code, an assignment (``$env:NODE_OPTIONS = ...``) is not an action with words of its own, and the
# request names a program as folded, so ``sed`` with U+017F for its "s" would read as plain ``sed``,
# and ``BOUNDK~1`` found by Git Bash's PATH, or by a path the disk layer cannot expand, says
# nothing of the program it is (spec revisions 18 and 19). The request lists commands with their
# arguments, so a PowerShell expression or statement that is in no command's arguments is not in
# it: ``git status; [IO.File]::ReadAllText('.env')`` (``pscmd.OUTSIDE_COMMAND_GRAY``, revision 21).
# Nor is the computed value of a switch (``-Force:(...)``), the value of an option of ``uv run``
# and the other runners (``uv run --env-file .env pytest``, both dialects, revision 25) or a
# word a Bash wrapper took (``sudo -u root pytest``, ``timeout 60 pytest``, revision 26): the
# normalizer drops those words.
_UNSHOWN_REASONS: Final = (
    "ps-pipe-to-interpreter",
    "ps-compound:AssignmentStatementAst",
    "ps-outside-command",
    "ps-switch-value",
    "ps-runner-value",
    "runner-option-value",
    "wrapper-option-value",
    "program-fold-variant",
    "program-short-name-unresolved",
    # revision 51 (review R50-1 of revision 50): an environment variable set by a cmdlet on the
    # Env: drive, or by ``set`` inside ``cmd /c``, for the programs after it
    "ps-env-write",
    "cmd-set-env",
    # revision 51 (review O-9): a variable the program reads as its own arguments
    # (``export GREP_OPTIONS=...; grep ...``); the request lists the arguments without them
    "env-arguments",
    # revision 53 (review R52-3 of revision 52): POSIX mode with allexport exports
    # POSIXLY_CORRECT, and GNU tools then read ``-e FILE`` after an operand as a file; the
    # request's paths do not hold it
    "posix-mode-exported",
)


def unshown_input(actions: Sequence[Action]) -> str | None:
    """What of the call the request to the LLM audit cannot carry, or None (X1 review of M3a, F3
    and F4). The send gate shows each command's words, paths and hosts, never a here-document or
    here-string (the code of ``python3 <<EOF``, the SQL of ``psql``), the value of a ``NAME=value``
    assignment (``NODE_OPTIONS``, ``DATABASE_URL``), a string piped into an interpreter or assigned
    in PowerShell, or the arguments of an MCP call. The model would allow what it was not shown,
    so such a call is not sent either, like one the normalizer did not see whole."""
    for action in actions:
        if action.unshown:
            return _clean(", ".join(action.unshown[:3]), GRAY_PART_CHARS)
        for reason in action.gray_reasons:
            if reason.startswith(_UNSHOWN_REASONS):
                return _clean(reason, GRAY_PART_CHARS)
        if action.tool.startswith("mcp__"):
            return "the arguments of an MCP call"
    return None


# NUL discards what is written and reads empty, and ``2>NUL`` is everywhere in shell commands. Only
# the bare name and a prefix with nothing else: with a directory or a drive, what is there may be an
# ordinary file named nul, and the model and the cache could not tell (the key is ``//./nul`` for
# all). The bare name at worst is such a file in the working directory. Read from the text as
# written, so a variable, a wildcard or anything added later is not exempt.
_REALLY_NUL: Final = re.compile(r"(?:\\\\[.?]\\|\\\?\?\\|//[.?]/)nul|nul[. ]*", re.IGNORECASE)
# Not files: the key cannot say what listens there, whichever server it names
_IPC_SHARE: Final = re.compile(r"//[^/]+/(?:pipe|mailslot|ipc\$)(?:/|$)")


def device_path(actions: Sequence[Action]) -> bool:
    """A path in the Windows device namespace, NUL aside (revisions 10, 11). Its key does not say
    where it leads: ``//./globalroot/device/mup/srv/share/x`` is a network share, ``//./pipe/x``
    and ``//localhost/pipe/x`` whatever listens there, ``//./c:`` a whole volume, ``//./aux`` maybe
    ``C:\\proj\\aux.py``. The model would be allowing a string, so such a call is not sent. The
    rules have already run: ``no-raw-disk-access`` still denies."""

    def counts(action: Action, ref: PathRef) -> bool:
        if ref.key.startswith("//./"):
            return not (action.shell is not None and _REALLY_NUL.fullmatch(ref.raw))
        return ref.flavor == "windows" and _IPC_SHARE.match(ref.key) is not None

    return any(counts(action, ref) for action in actions for ref in action.paths)


def runs_in_marked_project(actions: Sequence[Action], facts: SessionFacts) -> bool:
    """An action that runs code (``exec``) is in a project with a mark, read as the rule field
    ``project_written_after_untrusted`` reads it (marks that could not be read count). Such a
    gray call is not sent to the LLM audit (revision 8, P-R2)."""
    if facts.marks_known and not facts.marks:
        return False
    return any(
        "exec" in action.risk_tags
        and (not facts.marks_known or marked(action.project, action.project_resolved, facts.marks))
        for action in actions
    )


def refusal_keys(result: Review, tool: object) -> tuple[str, ...]:
    """What a call the LLM audit did not allow is remembered by (spec revision 61, §9.5): the
    programs of the actions the rules left gray (casefolded, at most 8), or ``tool:<name>`` when
    none of them names one. A later gray call with any of these keys gets no new request."""
    gray = {v.index for v in result.verdict.actions if v.decision == "gray"}
    keys: dict[str, None] = {}
    for index, action in enumerate(result.actions):
        if index in gray and action.program:
            keys[_clean(action.program.casefold(), GRAY_PART_CHARS)] = None
    if keys:
        return tuple(keys)[:8]
    name = tool if isinstance(tool, str) and tool else "?"
    return (f"tool:{_clean(name, GRAY_PART_CHARS)}",)


def refusal_limit(keys: Sequence[str], facts: SessionFacts, limit: int) -> str | None:
    """Why this gray call of the session gets no new request to the LLM audit, or None: the audit
    did not allow one of its programs earlier in the session, or ``limit`` calls of it, or the
    session's state is not known (no session id, the store failed: the calls cannot be counted).
    """
    if not facts.known:
        return "state-unknown"
    if REFUSED_ALL in facts.refused or facts.refusals >= limit:
        return "refusal-limit"
    if any(key in facts.refused for key in keys):
        return "refused-program"
    return None


def not_allowed_by_audit(decision: Decision) -> str | None:
    """``deny`` or ``ask`` when an LLM audit ruled on this call (an answer, a cached one or a
    failure: its record holds the final ruling; a call not sent has none) and did not allow it;
    None otherwise (revision 61). Read in audit-only mode too: the caller decides on the mode."""
    final = decision.llm.get("final") if decision.llm is not None else None
    return final if final in ("deny", "ask") else None


def _not_sent_again(
    limited: str | None, keys: Sequence[str], facts: SessionFacts, policy: Policy
) -> str:
    """The reason of a gray call that got no new request to the LLM audit (revision 61)."""
    if limited == "refused-program":
        program = next((key for key in keys if key in facts.refused), "?")
        why = f"the LLM audit did not allow {program} earlier in this session"
    elif limited == "refusal-limit":
        why = (
            f"the LLM audit did not allow {facts.refusals} calls of this session "
            f"(llm_audit.session_refusals: {policy.llm_audit.session_refusals})"
        )
    else:
        why = "the session state is not known, so the LLM audit's answers cannot be counted"
    return (
        f"boundkeep: no rule decides this action and {why}; "
        "asking (no new request to the LLM audit)"
    )


def reaches_console(result: Review, payload: Mapping[str, Any], port: int) -> bool:
    """The call names the web console's port and either uses the network or is gray (spec §11,
    revision 70). Actions carry hosts without ports, so the text of the input is searched; a
    number that is put together at run time is not found, and then meets a console without
    the cookie and the tokens."""
    networked = any(
        "network_egress" in action.risk_tags or action.domains for action in result.actions
    )
    if not networked and result.verdict.decision != "gray":
        return False
    try:
        text = json.dumps(payload.get("tool_input"), ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return True
    return re.search(rf"(?<![0-9])0*{port}(?![0-9])", text) is not None


_OWN_PROGRAMS: Final = frozenset({"boundkeep", "boundkeep-hook"})
_OWN_TEXT: Final = ("boundkeep", ".claude/settings")
# Beyond the paths of the built-in rules: the settings files that hold the hooks
_OWN_GLOBS: Final = ("**/.boundkeep/**", "**/.boundkeep", "**/.claude/settings*.json")


def _names_own(payload: Mapping[str, Any]) -> bool:
    """The text of the call names boundkeep or the hook settings, outside the path of the project
    and the working directory (a project may be called that): ``python -c`` code, the string of
    another shell and an MCP argument carry paths and programs no action shows. Only the whole
    path is left out, not the start of a longer name: with the project ``E:\\b``, the text
    ``E:/boundkeep/x`` still names boundkeep (revision 71, MC-9)."""
    try:
        text = json.dumps(payload.get("tool_input"), ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return True
    text = re.sub(r"[\\/]+", "/", text).casefold()
    for name in ("project_dir", "cwd"):
        place = payload.get(name)
        if isinstance(place, str) and len(place) > 3:
            folded = re.sub(r"[\\/]+", "/", place).casefold().rstrip("/")
            text = re.sub(rf"(?<![\w./~-]){re.escape(folded)}(?=[/\"'\s;|&()<>,:=]|$)", "", text)
    return any(own in text for own in _OWN_TEXT)


def _works_in_own(payload: Mapping[str, Any], globs: Iterable[str]) -> bool:
    """The call runs inside one of boundkeep's own directories: ``open('policy.yaml','w')`` there
    names nothing that could be recognised (revision 71, MC-9)."""
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd or "\x00" in cwd:
        return False
    try:
        places = (cwd, os.path.realpath(cwd))  # a link leads there as well
    except (OSError, ValueError):
        places = (cwd, cwd)
    keys = {key for key in map(_guard_key, places) if key is not None}
    return any(first_match(globs, key) is not None for key in keys)


def web_block(
    result: Review, payload: Mapping[str, Any], policy: Policy, platform: Platform
) -> str | None:
    """Why a question about this call may only be answered in Claude Code: ``unanalysed`` (the
    normalizer did not see all of it) or ``own`` (it runs boundkeep, or touches its files or
    the settings that hold its hooks). By program and path, not by rule id: an edited policy
    may lack the rule."""
    if incomplete_analysis(result.actions) is not None:
        return "unanalysed"
    if _names_own(payload):
        return "own"
    globs = dict.fromkeys(_OWN_GLOBS)
    for rule in policy.rules:
        if rule.id in (_GUARD_CODE_RULE_ID, _GUARD_DIRS_RULE_ID, _CONFIG_DIR_RULE_ID):
            globs.update(dict.fromkeys(rule.match.path_glob or ()))
    if _works_in_own(payload, globs):
        return "own"
    words = list(globs)
    for action in result.actions:
        if (action.program or "").casefold() in _OWN_PROGRAMS:
            return "own"
        for start in range(0, len(words), MAX_LIST_ITEMS):
            probe = Rule.model_validate(
                {
                    "id": "own-files",
                    "match": {"path_glob": words[start : start + MAX_LIST_ITEMS]},
                    "action": "ask",
                    "reason": "own",
                }
            )
            if match_rule(probe, action, platform=platform):
                return "own"
    return None


def taint_record(facts: SessionFacts) -> dict[str, Any]:
    """The session's taint state as it goes into the audit log (names of source tools only)."""
    record: dict[str, Any] = {"tainted": facts.tainted, "read_untrusted": facts.read_untrusted}
    if not facts.known:
        record["state"] = "unknown"
    if facts.sources:
        record["sources"] = [_clean(s, GRAY_PART_CHARS) for s in facts.sources[:4]]
    if facts.taint_asks is not None:
        record["taint_asks"] = facts.taint_asks
    if facts.marks:
        record["marked_places"] = len(facts.marks)
    elif not facts.marks_known:
        record["marks"] = "unknown"
    return record


REASON_CONSOLE_OPEN: Final = (
    "boundkeep: no rule decides this action, and boundkeep's web console is open; asking "
    "(not sent to the LLM audit)"
)


def opened_meanwhile(decision: Decision) -> Decision:
    """``decision`` of a call that was reviewed while there was no web console, now that one is
    open: what the LLM allowed is asked after all, as it would have been a moment later
    (``gray-console-open``)."""
    allowed = decision.decision in (protocol.DECISION_NONE, protocol.DECISION_ALLOW)
    final = decision.llm.get("final") if decision.llm is not None else None
    if not allowed or final != "allow":
        return decision
    if decision.decided_by == "audit-only":
        return decision
    return replace(
        decision,
        decision=protocol.DECISION_ASK,
        reason=REASON_CONSOLE_OPEN,
        decided_by=DECIDED_BY_CONSOLE_OPEN,
    )


def used_taint_window(result: Review, decision: Decision) -> bool:
    """The taint step turned this call's allow into an ask: the pipeline's own step (a tool that
    touches nothing) or §9.5's line on the LLM's allow (revision 7, P-F6)."""
    if result.verdict.rule_ids == (TAINT_STEP_ID,):
        return True
    steps = decision.llm.get("steps") if decision.llm is not None else None
    return isinstance(steps, (list, tuple)) and "tainted-sensitive" in steps


def _finish(
    result: Review,
    mode: str,
    policy: Policy,
    *,
    facts: SessionFacts = FRESH,
    auditor: Auditor | None = None,
    tool: object = None,
    home: str | None = None,
    env: Mapping[str, str] | None = None,
    taint: Mapping[str, Any] | None = None,
    console: ConsoleView | None = None,
) -> Decision:
    decision, reason, decided_by = _from_verdict(result.verdict, policy)
    llm: Mapping[str, Any] | None = None
    if result.verdict.decision == "gray" and auditor is not None and console is not None:
        # Revision 70: a program that moves the mouse or opens a browser's debugging port could
        # press "approve"; while that button works, what no rule decides is the user's to answer.
        # All of it, not only what carries ``exec``: ``split --filter=./x.sh`` and ``man -P ./x.sh``
        # run a script without the tag (review of M6, V1). Revision 71: before the unlock as well:
        # ``tmux capture-pane`` and ``send-keys`` reach the terminal with the link and the code.
        reason = REASON_CONSOLE_OPEN
        decided_by = DECIDED_BY_CONSOLE_OPEN
        llm = {"backend": policy.llm_audit.backend, "outcome": "not-sent", "detail": "console"}
    elif (
        result.verdict.decision == "gray"
        and auditor is not None
        and runs_in_marked_project(result.actions, facts)
    ):
        # P-R2: the dev-tool rule only names its tools; other commands that run the project's
        # code (npm test, make test) would be the model's to allow in a session that read nothing
        reason = (
            "boundkeep: no rule decides this action, it runs code in a project that a session "
            "wrote after reading untrusted content; asking (not sent to the LLM audit; the user "
            "can clear the mark with 'boundkeep taint clear')"
        )
        decided_by = "gray-marked-project"
        llm = {"backend": policy.llm_audit.backend, "outcome": "not-sent", "detail": "marked"}
    elif result.verdict.decision == "gray" and auditor is not None:
        unseen = incomplete_analysis(result.actions)
        hidden = unshown_input(result.actions) if unseen is None else None
        if unseen is not None or hidden is not None:
            # the model would judge a part of the call: it stays the user's question
            why = (
                f"it was not fully analysed ({unseen})"
                if unseen is not None
                else f"the LLM audit could not be shown all of it ({hidden})"
            )
            reason = (
                f"boundkeep: no rule decides this action and {why}; "
                "asking (not sent to the LLM audit)"
            )
            decided_by = "gray-unanalysed"
            llm = {
                "backend": policy.llm_audit.backend,
                "outcome": "not-sent",
                "detail": unseen if unseen is not None else hidden,
            }
        elif device_path(result.actions):
            # No path in the reason or the record: they go into the audit log
            reason = (
                "boundkeep: no rule decides this action and it touches a Windows device path, "
                "which the LLM audit could not judge; asking (not sent to the LLM audit)"
            )
            decided_by = "gray-device-path"
            llm = {
                "backend": policy.llm_audit.backend,
                "outcome": "not-sent",
                "detail": "device-path",
            }
        else:
            # revision 61 (M3b review MB-2): a rewrite is a new request and a new draw of the
            # model; after a refusal the session gets no new draw for that program, after
            # `session_refusals` of them none at all. A cached answer is no new draw.
            keys = refusal_keys(result, tool)
            limited = refusal_limit(keys, facts, policy.llm_audit.session_refusals)
            audit = auditor.review if limited is None else auditor.cached
            outcome = audit(
                result.actions,
                tool=tool,
                facts=facts,
                sensitive_tags=policy.taint.sensitive_tags,
                home=home,
                env=env,
            )
            if outcome is None:
                reason = _not_sent_again(limited, keys, facts, policy)
                decided_by = "gray-llm-refused"
                llm = {
                    "backend": policy.llm_audit.backend,
                    "outcome": "not-sent",
                    "detail": limited,
                    "refusals": facts.refusals,
                }
            else:
                decision, reason, decided_by = _from_audit(outcome, policy)
                llm = outcome.record if limited is None else {**outcome.record, "limit": limited}
    programs = tuple(
        dict.fromkeys(_clean(a.program, GRAY_PART_CHARS) for a in result.actions if a.program)
    )[:8]
    gray = tuple(
        dict.fromkeys(_clean(r, GRAY_PART_CHARS) for a in result.actions for r in a.gray_reasons)
    )[:6]
    common: dict[str, Any] = {
        "verdict": result.verdict.decision,
        "rule_ids": result.verdict.rule_ids,
        "programs": programs,
        "gray_reasons": gray,
        "taint": taint,
        "llm": llm,
        "risk_tags": tuple(dict.fromkeys(t for a in result.actions for t in a.risk_tags)),
    }
    if mode == MODE_AUDIT_ONLY:
        would = decision if decision != protocol.DECISION_NONE else None
        return Decision(
            protocol.DECISION_NONE,
            "",
            "audit-only",
            would_be=would,
            would_be_by=decided_by,  # revision 65: the log viewer's "layer" in this mode
            **common,
        )
    return Decision(decision, reason, decided_by, **common)


def taint_settings(policy: Policy | None) -> tuple[tuple[str, ...], int]:
    """The taint sources and window to count with; the defaults when the policy is unusable (a
    broken policy must not stop the marking: the calls still happen once the user approves)."""
    if policy is None:
        return DEFAULT_TAINT_SOURCES, DEFAULT_TAINT_WINDOW
    return policy.taint.sources, policy.taint.window


# Sources of calls nobody reviewed: a shell call may have read remote text (revision 8), and of a
# call the daemon never saw the tool may not be known (revision 76)
SHELL_UNREVIEWED: Final = "shell-unreviewed"
MISSED_CALLS: Final = "missed-calls"


class MissedAccess(SessionAccess, Protocol):
    def every_session_read(self, name: str) -> bool: ...


def take_missed(
    calls: Sequence[Mapping[str, Any]],
    policy: Policy | None,
    session: MissedAccess,
    *,
    every: bool = False,
    platform: Platform | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
    session_start_expected: bool = False,
) -> bool:
    """Note the calls the daemon did not see (``boundkeep.missed``), as it would have done at their
    PreToolUse: a source marks its session, and what a session that read untrusted content may
    have written marks the project. The sources of all of them first, so that their order does not
    matter. ``every``: some call is not known at all, so every session counts. False: not all of it
    could be written, and the calls have to be kept."""
    sources, window = taint_settings(policy)
    done = session.every_session_read(MISSED_CALLS) if every else True
    for call in calls:
        sid, tool = call.get("session_id"), call.get("tool_name")
        if not isinstance(tool, str) or not tool:
            done = session.source_seen(sid, MISSED_CALLS) and done
        elif tool in SHELL_TOOLS:
            done = session.source_seen(sid, SHELL_UNREVIEWED) and done
        elif is_taint_source(tool, sources):
            done = session.source_seen(sid, tool) and done
    for call in calls:
        facts = session.tool_call(
            call.get("session_id"),
            "",  # only the state: what the call was is noted above
            sources=(),
            window=window,
            unknown_inherited=session_start_expected,
        )
        if not facts.read_untrusted or facts.sources == (NO_SESSION_START_SOURCE,):
            continue
        # the command is not in the file: any command line that may run code stands for it
        shell = call.get("tool_name") in SHELL_TOOLS
        payload = {**call, "tool_input": {"command": "python -"}} if shell else call
        places = written_places(
            normalize_event(
                payload,
                platform=platform or local_platform(),
                env=env if env is not None else os.environ,
                home=home,
                protected_globs=(),
            )
        )
        if places:
            done = session.mark_written(places, sources=facts.sources, kinds=places) and done
    return done


def _note_prompt(
    payload: Mapping[str, Any],
    policy: Policy | None,
    session: SessionAccess | None,
    *,
    unknown_inherited: bool,
) -> None:
    """Store the task intent, only while an LLM audit is configured and may send it."""
    if session is None or policy is None:
        return
    llm = policy.llm_audit
    if llm.backend == "none" or not llm.send_task_intent:
        return
    text = extract_intent(payload.get("prompt"), llm.intent_chars)
    if text:
        session.add_prompt(
            payload.get("session_id"),
            text,
            keep=llm.intent_prompts,
            unknown_inherited=unknown_inherited,
        )


def _note_shell_result(
    payload: Mapping[str, Any],
    session: SessionAccess,
    *,
    platform: Platform | None,
    env: Mapping[str, str] | None,
    home: str | None,
) -> None:
    """A shell call that reads remote text is marked at its PostToolUse too, like a source tool: its
    PreToolUse may never have reached the daemon (second re-review of M3a, S-3). The call ran, so
    no verdict matters here, and only the programs do: no look into directories. Only reaches the
    daemon where the matcher is ``*`` (``policy.loader.post_matcher_for``: an LLM backend)."""
    if not shell_command(payload):
        return
    actions = normalize_event(
        payload,
        platform=platform or local_platform(),
        env=env if env is not None else os.environ,
        home=home,
        protected_globs=(),
    )
    network = network_source(actions)
    if network is not None:
        session.source_seen(payload.get("session_id"), f"{NETWORK_SOURCE_PREFIX}{network}")


def decide(
    event: str,
    payload: Mapping[str, Any],
    *,
    mode: str,
    policy: Policy | None,
    policy_error: str | None,
    platform: Platform | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
    scan_disk: bool = True,
    session: SessionAccess | None = None,
    auditor: Auditor | None = None,
    session_start_expected: bool = False,
    console: ConsoleView | None = None,
    judging: Callable[[], AbstractContextManager[None]] = nullcontext,
) -> Decision:
    """The decision for one event. ``session`` None: no session layer (every call is judged as
    in a fresh session, nothing is recorded). ``auditor`` None: gray calls ask.
    ``session_start_expected``: every install registers SessionStart, so a session the store does
    not know missed it (revision 9, P-S1). ``console``: the open web console (revision 70).
    ``judging`` goes around what is judged here, against budgets counted in time (revision 80); the
    LLM is asked, and the session store read and written, outside of it."""
    sources, window = taint_settings(policy)
    if event == protocol.EVENT_PROMPT:
        _note_prompt(payload, policy, session, unknown_inherited=session_start_expected)
        return Decision(protocol.DECISION_NONE, "", "no-decision-for-event")
    if event == protocol.EVENT_POST:
        if session is not None:
            session.tool_result(
                payload.get("session_id"),
                payload.get("tool_name"),
                sources=sources,
                tool_use_id=payload.get("tool_use_id"),
            )
            _note_shell_result(payload, session, platform=platform, env=env, home=home)
        return Decision(protocol.DECISION_NONE, "", "no-decision-for-event")
    if event == protocol.EVENT_SESSION:
        if session is not None:
            session.session_start(payload.get("session_id"), payload.get("source"))
        return Decision(protocol.DECISION_NONE, "", "no-decision-for-event")
    if event != protocol.EVENT_PRE:
        return Decision(protocol.DECISION_NONE, "", "no-decision-for-event")
    facts = FRESH
    taint: Mapping[str, Any] | None = None
    if session is not None:
        # counted (and a source call marked) before anything else, also when the policy is broken
        facts = session.tool_call(
            payload.get("session_id"),
            payload.get("tool_name"),
            sources=sources,
            window=window,
            intents=auditor.wants_intents if auditor is not None else 0,
            unknown_inherited=session_start_expected,
        )
        taint = taint_record(facts)
    if policy_error is not None or policy is None:
        return Decision(
            protocol.DECISION_ASK,
            f"boundkeep: the policy file is not usable ({_clean(policy_error, 200)}); "
            "fix it or run 'boundkeep doctor'",
            "policy-invalid",
            taint=taint,
        )
    with judging():
        result = review(
            payload,
            policy,
            platform=platform,
            env=env,
            home=home,
            scan_disk=scan_disk,
            session=facts,
        )
    if (
        console is not None
        and result.verdict.decision != "deny"
        and reaches_console(result, payload, console.port)
    ):
        why = "the call names the port of boundkeep's web console, which is not for tool calls"
        result = Review(
            result.actions, Verdict("deny", (why,), (CONSOLE_PORT_ID,), result.verdict.actions)
        )
    tool = payload.get("tool_name")
    # P-R5: a shell call that reads remote text is a source by what it does (not when it is denied)
    network = network_source(result.actions) if result.verdict.decision != "deny" else None
    new_sources = [f"{NETWORK_SOURCE_PREFIX}{network}"] if network is not None else []
    if isinstance(tool, str) and is_taint_source(tool, sources):
        new_sources.append(tool)
    # P-S7: a call a rule denies never runs (in audit-only mode it does). P-S1: a session whose only
    # source is a missed SessionStart asks itself but leaves no mark: that the daemon started late
    # must not become a state of the project.
    denied = mode == MODE_ENFORCE and result.verdict.decision == "deny"
    read_it = facts.read_untrusted and facts.sources != (NO_SESSION_START_SOURCE,)
    if session is not None and not denied and (read_it or new_sources):
        # P-F1: what this session writes stays in the project after the session (marked at
        # PreToolUse like a source call: a write that is then refused is the safe direction).
        # A source call is judged in the state before it but marks in the state after it, so its
        # own write counts (revision 8, P-R6).
        decisions = {v.index: v.decision for v in result.verdict.actions}
        places = written_places(
            result.actions, tuple(decisions.get(i) for i in range(len(result.actions)))
        )
        if places:
            session.mark_written(places, sources=(*facts.sources, *new_sources), kinds=places)
    decision = _finish(
        result,
        mode,
        policy,
        facts=facts,
        auditor=auditor if policy.llm_audit.backend != "none" else None,
        tool=tool,
        home=home,
        env=env,
        taint=taint,
        console=console,
    )
    if console is not None and decision.decision == protocol.DECISION_ASK:
        block = web_block(result, payload, policy, platform or local_platform())
        decision = replace(decision, web_block=block, intents=facts.intents)
    if session is not None and mode == MODE_ENFORCE and used_taint_window(result, decision):
        # P-F6: only an ask the user actually gets uses up the window (audit-only asks nobody);
        # P-R3: and only once its tool ran, when the PostToolUse of this tool_use_id arrives
        session.taint_asked(payload.get("session_id"), payload.get("tool_use_id"))
    refused = not_allowed_by_audit(decision)
    if session is not None and mode == MODE_ENFORCE and refused is not None:
        # revision 61: an ask counts until its PostToolUse shows it was approved and ran
        # (audit-only asks nobody, as with the taint window)
        session.llm_refused(
            payload.get("session_id"),
            payload.get("tool_use_id"),
            refusal_keys(result, tool),
            asked=refused == "ask",
        )
    if session is not None and network is not None and decision.decision != protocol.DECISION_DENY:
        # after the verdict: an LLM deny stops the call too (in audit-only mode it runs)
        session.source_seen(payload.get("session_id"), new_sources[0])
    return decision
