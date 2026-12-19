"""Program knowledge: turn one parsed simple command into facts rules match on.

``classify(program, args, shell=..., redirects=...)`` answers, for ONE simple command: which program
and subcommand, which flags, which paths are touched and how (read / write / unknown), which URL or
host strings it contacts, whether it talks to the network, and which risk tags apply.

Design rules (docs/m1-design.md "底线"):

* Knowledge is DATA: option tables (``_opts``), per-program ``Spec`` rows and subcommand tables
  sit at the top of each section; the handlers below only interpret them.
* Never raises (any internal error becomes ``known=False`` plus a gray reason and all risk tags).
* Never infers safety. Unknown things are listed (paths as ``"unknown"``), over-listed rather than
  dropped; a ``gray`` reason is added only when the meaning of the command itself is unknowable
  (dynamic program name, a lone ``$X`` that may be an option, inline code, a script file whose
  contents decide what is written, ...).
* Words with ``expands`` or ``glob`` are never dropped: they stay in ``paths`` / ``urls`` and the
  path layer marks them uncertain.
"""

from __future__ import annotations

import functools
import posixpath
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import pairwise
from types import MappingProxyType
from urllib.parse import unquote

from boundkeep.normalize.model import Access, Redirect, RiskTag, Shell, Word

__all__ = [
    "DEVTOOLS",
    "DEVTOOL_RISKY_FLAGS",
    "NAMED_PACKAGE_FLAG",
    "REMOTE_PACKAGE_RUNNERS",
    "RUNNER_PATH_FD",
    "CmdInfo",
    "DevToolForm",
    "classify",
    "derive_risk_tags",
    "devtool_form",
    "is_code_env",
    "peel_runner",
    "peel_runner_options",
    "runner_option_paths",
    "runner_url",
]

_ALL_TAGS: tuple[RiskTag, ...] = (
    "network_egress",
    "file_write",
    "exec",
    "secret_access",
    "config_tamper",
)


def _fs(text: str) -> frozenset[str]:
    """A frozenset of the whitespace-separated words of ``text`` (compact table rows)."""
    return frozenset(text.split())


@dataclass(frozen=True, slots=True)
class CmdInfo:
    """What one simple command does, as far as the knowledge tables can tell."""

    known: bool
    subcommand: str | None
    flags: tuple[str, ...]
    paths: tuple[tuple[Word, Access], ...]
    urls: tuple[str, ...]
    network: bool
    tags: tuple[RiskTag, ...]
    gray: tuple[str, ...]
    # True: the command reads the WHOLE SUBTREE of its directory operands (``grep -r``, ``tar c``,
    # ``cp -r``, ``find -exec``, ``git log -p`` ...), so a protected file somewhere below an
    # operand is read although no path names it. Every operand in ``paths`` (read or unknown) is a
    # root to scan; a file operand has no subtree, so listing one is harmless. When the command
    # names no path but acts on the current directory, ``paths`` holds ``"."``.
    recursive: bool = False
    # True: a git operand begins with pathspec magic (``:/``, ``:(top)``, ``:!x``). ``paths`` holds
    # what the rules look at (see ``_pathspec``), so the magic itself is no longer visible there.
    pathspec_magic: bool = False
    # Paths git reads from the top of the repository, whatever the working directory (spec
    # revision 18): ``git log -p`` and ``git show`` print the whole repository, ``:/secrets`` is
    # the top's ``secrets``. Relative to the PROJECT ROOT, where the normalizer reads them (and
    # only when the working directory is inside the project); ``""`` is the root itself. They are
    # read on top of ``paths``, with the same ``recursive``.
    top_paths: tuple[tuple[Word, Access], ...] = ()


# ---------------------------------------------------------------------------------------------
# Risk tags: the ONE place where tags are derived.
# ---------------------------------------------------------------------------------------------

_EXEC_PROGRAMS = _fs(
    "sh bash zsh dash ksh csh tcsh fish ash python python2 python3 pypy pypy3 node nodejs deno "
    "perl ruby php lua pwsh powershell cmd eval source . exec busybox su runuser chroot nsenter "
    "unshare watch script flock systemd-run at batch screen tmux parallel entr gdb strace ltrace "
    "xvfb-run setarch taskset valgrind perf cpulimit winpty start dbus-launch rlwrap torsocks "
    "runas faketime chrt proxychains proxychains4 tsocks unbuffer eatmydata firejail fakeroot "
    "prlimit setpriv"
)
# Public for the policy compiler (M4): an allow rule for one of these lets anything run.
EXEC_PROGRAMS: frozenset[str] = _EXEC_PROGRAMS
_SECRET_DIRS = frozenset(
    {".ssh", ".aws", ".gnupg", ".azure", ".kube", ".password-store", ".gcloud", ".oci"}
)
_SECRET_BASENAMES = frozenset(
    {
        ".env",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        ".htpasswd",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "shadow",
        "gshadow",
        "sudoers",
        ".bash_history",
        ".zsh_history",
        "login data",
        "cookies",
        "logins.json",
        "key4.db",
        "cookies.sqlite",
        "secrets.yml",
        "secrets.yaml",
        "credentials.json",
        "service-account.json",
    }
)
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore", ".ppk")
_SECRET_PAIRS = frozenset(
    {
        (".config", "gcloud"),
        (".config", "gh"),
        (".docker", "config.json"),
        (".config", "git"),
        ("microsoft", "credentials"),
        ("microsoft", "protect"),
    }
)
_CONFIG_BASENAMES = frozenset(
    {
        ".claude.json",
        "claude.md",
        ".mcp.json",
        "managed-settings.json",
        "claude_desktop_config.json",
        ".gitconfig",
        ".gitmodules",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".zlogin",
        ".inputrc",
        "authorized_keys",
        "authorized_keys2",
        "sshd_config",
        "ssh_config",
        "known_hosts",
        "crontab",
        "microsoft.powershell_profile.ps1",
        "profile.ps1",
    }
)


def _path_parts(text: str) -> list[str]:
    return [p for p in text.replace("\\", "/").lower().split("/") if p not in ("", ".")]


def _is_secret_path(text: str) -> bool:
    """Obvious credential locations by name only (no filesystem, no variable expansion)."""
    parts = _path_parts(text)
    if not parts:
        return False
    base = parts[-1]
    if any(p in _SECRET_DIRS for p in parts):
        return True
    if base in _SECRET_BASENAMES or base.startswith(".env.") or base.endswith(_SECRET_SUFFIXES):
        return True
    if base == "credentials" and ".aws" in parts:
        return True
    if base == "environ" and "proc" in parts:
        return True
    return any(pair in _SECRET_PAIRS for pair in pairwise(parts))


def _is_config_path(text: str) -> bool:
    """Obvious agent / tool / shell configuration by name only."""
    parts = _path_parts(text)
    if not parts:
        return False
    base = parts[-1]
    if ".boundkeep" in parts or ".claude" in parts[:-1] or base == ".claude":
        return True
    if base in _CONFIG_BASENAMES:
        return True
    pairs = set(pairwise(parts))
    if (".git", "hooks") in pairs or (".git", "config") in pairs or (".git", "info") in pairs:
        return True
    if ".vscode" in parts[:-1] and base in ("settings.json", "tasks.json", "launch.json"):
        return True
    return ".ssh" in parts or ".husky" in parts[:-1] or (".github", "workflows") in pairs


def derive_risk_tags(
    *,
    program: str,
    subcommand: str | None,
    flags: Sequence[str],
    paths: Sequence[tuple[Word, Access]],
    network: bool,
    exec_hint: bool = False,
    write_hint: bool = False,
    secret_hint: bool = False,
    config_hint: bool = False,
) -> tuple[RiskTag, ...]:
    """Derive the risk tags of one command. THE single place tags are decided (audit here).

    Rules (a tag is only ever ADDED by these rules; tags never lower a verdict):

    * ``network_egress``: ``network`` is True (a known network program or subcommand, or any URL /
      host string was found in the arguments).
    * ``file_write``: some path has access ``write`` or ``unknown`` (unknown means "may write"), or
      the handler says the command writes without naming a path (``write_hint``: ``pip install``,
      ``git commit``, ...).
    * ``exec``: the program is an interpreter, shell, ``eval`` / ``source`` / ``.`` or a command
      launcher (``_EXEC_PROGRAMS``), or the handler saw an executes-code option or subcommand
      (``exec_hint``: ``find -exec``, ``git -c core.pager=``, ``npm run``, ``docker run``, ...).
    * ``secret_access``: any path (any access) names an obvious credential location by name:
      a ``.ssh`` / ``.aws`` / ``.gnupg`` / ``.kube`` / ... directory component, ``.env`` /
      ``.env.*``, ``.netrc``, ``.npmrc``, ``id_rsa``-style key files, ``*.pem`` / ``*.key`` /
      ``*.p12``, ``.git-credentials``, ``/etc/shadow``; or the handler says so (``secret_hint``:
      ``gh auth token``, ``git credential``).
    * ``config_tamper``: a path with access ``write`` or ``unknown`` names an agent / tool / shell
      configuration: ``.claude/**``, ``.claude.json``, ``CLAUDE.md``, ``.mcp.json``,
      ``.boundkeep/**``, ``.git/hooks`` and ``.git/config``, ``.gitconfig``, shell rc and profile
      files, ``authorized_keys``, ``.vscode/{settings,tasks,launch}.json``, ``.github/workflows``.

    Only obvious cases are recognised, lexically, on the text of the word (variables unresolved,
    symlinks not followed). The PATH-LEVEL POLICY RULES (``path_glob`` + ``access``, after the path
    layer's normalization) are the authority; tags exist for session-taint escalation and audit.
    """
    tags: list[RiskTag] = []
    if network:
        tags.append("network_egress")
    if write_hint or any(access in ("write", "unknown") for _, access in paths):
        tags.append("file_write")
    if exec_hint or program in _EXEC_PROGRAMS:
        tags.append("exec")
    if secret_hint or any(_is_secret_path(w.text) for w, _ in paths):
        tags.append("secret_access")
    if config_hint or any(access != "read" and _is_config_path(w.text) for w, access in paths):
        tags.append("config_tamper")  # config_hint: PowerShell provider paths, system settings
    return tuple(tags)


# ---------------------------------------------------------------------------------------------
# Small word helpers
# ---------------------------------------------------------------------------------------------

_BENIGN_DEVICES = frozenset(
    {"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero"}
)
_NET_DEVICES = ("/dev/tcp/", "/dev/udp/")
_SYSTEM_BIN_DIRS = frozenset(
    {
        "/bin",
        "/usr/bin",
        "/usr/local/bin",
        "/sbin",
        "/usr/sbin",
        "/usr/local/sbin",
        "/opt/homebrew/bin",
        "/snap/bin",
    }
)
_DYNAMIC_PROGRAM_CHARS = frozenset("$`*?[]{}\x00\n(;|&<>")
_VERSIONED = frozenset({"python", "pip", "pypy", "ruby", "perl", "php", "lua", "node"})


def _sub(w: Word, text: str) -> Word:
    """A word derived from ``w`` (same dynamic-ness), e.g. the value part of ``--out=VALUE``."""
    return Word(text, w.expands, w.glob, w.quoted)


def _drive(text: str) -> bool:
    return (
        len(text) >= 2
        and text[0].isascii()
        and text[0].isalpha()
        and text[1] == ":"
        and (len(text) == 2 or text[2] in "/\\")
    )


def _pathlike(text: str) -> bool:
    """Looks like a path: has a separator, starts with ``~`` or ``.``, or a drive letter."""
    return bool(text) and ("/" in text or "\\" in text or text[0] in "~." or _drive(text))


def _outside_like(text: str) -> bool:
    """Absolute, home, parent or dot-relative: where a non-path word could not plausibly be."""
    return bool(text) and (text[0] in "/\\~." or _drive(text))


def _scp_like(text: str) -> bool:
    at = text.find("@")
    if at <= 0 or "/" in text[:at]:
        return False
    colon = text.find(":", at)
    return colon > at and "/" not in text[:colon]


def _urllike(text: str) -> bool:
    return "://" in text or _scp_like(text)


def _canon_program(name: str) -> str:
    """``python3.12`` -> ``python``, ``pip3`` -> ``pip``; other names unchanged."""
    if name.lower() == "py":
        return "python"  # the Windows launcher: ``py -m pip uninstall`` is ``python -m pip ...``
    base = name.rstrip("0123456789.")
    if base != name and base in _VERSIONED:
        return base
    return name


# ---------------------------------------------------------------------------------------------
# Option tables
# ---------------------------------------------------------------------------------------------
# Roles of an option's value ("+" chains several values: "x+r" = a name then a file):
#   r / w / u   path read / write / unknown access        x    value that is not a path
#   url         host or URL (network)                      ru   read path, or URL when it has "://"
#   cmd         value is a command that gets executed      code inline source code (exec + gray)
#   at          curl "@file" reads a file                  form curl -F name=@file
#   durl        curl --data-urlencode forms                cookie curl -b file-or-string
#   cfg         config file whose contents we cannot see   resolve / connect  curl host overrides
#   vol / mount docker bind mounts                         jump ssh -J host list
#   sshopt      ssh -o Key=Value                           wgete wget -e wgetrc command
#   gF          gh api -F key=@file                        secret docker build --secret


@dataclass(frozen=True, slots=True)
class Opts:
    short: Mapping[str, str]  # letter -> role, the value is attached or the next word
    long: Mapping[str, str]  # "--name" -> role (value after "=" or the next word)
    long_flags: frozenset[str]  # value-less long options, only for unique-prefix resolution
    attached: Mapping[str, str]  # letter -> role, optional value that is ONLY attached (sed -i)


def _opts(short: str = "", long: str = "", flags: str = "", attached: str = "") -> Opts:
    def pairs(text: str, prefix: str = "") -> dict[str, str]:
        out: dict[str, str] = {}
        for item in text.split():
            name, _, role = item.partition("=")
            out[prefix + name] = role or "x"
        return out

    return Opts(
        short=pairs(short),
        long=pairs(long, "--"),
        long_flags=frozenset("--" + f for f in flags.split()),
        attached=pairs(attached),
    )


_NOOPTS = _opts()
_ROLE_ORDER = ("cmd", "w", "u", "r", "ru", "url", "x")


def _resolve_long(name: str, opts: Opts) -> tuple[list[str], str, str | None]:
    """(flags to report, canonical key, role) for a long option, resolving unique prefixes."""
    if name in opts.long:
        return [name], name, opts.long[name]
    if name in opts.long_flags:
        return [name], name, None
    cands = [k for k in (*opts.long, *opts.long_flags) if k.startswith(name)]
    if not cands:
        return [name], name, None
    roles = {opts.long.get(k) for k in cands}
    chosen: str | None = None
    for r in _ROLE_ORDER:
        if r in roles:
            chosen = r
            break
    key = cands[0] if len(cands) == 1 else name
    return [name, *cands], key, chosen


@dataclass(slots=True)
class _Scan:
    flags: list[str] = field(default_factory=list)
    values: list[tuple[str, str, Word]] = field(default_factory=list)
    pos: list[Word] = field(default_factory=list)
    dd_at: int = -1  # number of positionals before a "--" (-1: no "--")
    dynamic: bool = False  # a positional that is entirely an expansion (may be an option)
    stop: Word | None = None  # with stop_at_pos: the first positional
    rest: list[Word] = field(default_factory=list)  # with stop_at_pos: the words after it
    # options the table does not know and that carry no ``=value``: one of them may take the next
    # word as its value (revision 48: before a subcommand that word is then not the subcommand)
    unknown: list[str] = field(default_factory=list)
    # options that carried a value, as written or by the table (revision 49: before a subcommand
    # the value itself may send a harmless subcommand elsewhere), and the values of the ones the
    # table does not know (``--url=ssh://host/...``)
    valued: list[str] = field(default_factory=list)
    loose: list[Word] = field(default_factory=list)


def _scan(
    args: Sequence[Word],
    opts: Opts,
    *,
    single_dash_long: bool = False,
    stop_at_pos: bool = False,
) -> _Scan:
    """Split ``args`` into flags, option values and positionals (GNU style, options anywhere).

    Short groups report both spellings (``-rf`` -> ``-rf``, ``-r``, ``-f``); long options drop
    ``=value`` and unique prefixes are resolved (``--recurs`` also reports ``--recursive``);
    everything after ``--`` is positional.
    """
    sc = _Scan()
    n = len(args)
    i = 0
    after = False
    while i < n:
        w = args[i]
        t = w.text
        i += 1
        if after:
            sc.pos.append(w)
            continue
        if t == "--":
            after = True
            sc.dd_at = len(sc.pos)
            if stop_at_pos and i < n:
                # ``npm -C web -- view x``: the word after "--" is still taken for the subcommand,
                # so the options before "--" stand before it (revision 50, review R49-3 of
                # revision 49: the scan did not stop here, and those options were not looked at)
                sc.stop = args[i]
                sc.rest = list(args[i + 1 :])
                return sc
            continue
        if len(t) > 2 and t.startswith("--") and not single_dash_long:
            name, eq, val = t.partition("=")
            names, key, role = _resolve_long(name, opts)
            sc.flags.extend(names)
            if w.expands and ("$" in name or "`" in name):
                sc.dynamic = True  # the option name itself is not known
            if role is None:
                if eq and _pathlike(val) and not _urllike(val):
                    sc.values.append((key, "u", _sub(w, val)))
                if eq:
                    sc.valued.append(name)
                    sc.loose.append(_sub(w, val))
                if not eq and len(names) == 1 and name not in opts.long_flags:
                    sc.unknown.append(name)
                continue
            sc.valued.append(key)
            first = True
            for r in role.split("+"):
                if first and eq:
                    sc.values.append((key, r, _sub(w, val)))
                elif i < n:
                    sc.values.append((key, r, args[i]))
                    i += 1
                else:
                    break
                first = False
            continue
        if len(t) > 1 and t[0] == "-":
            if single_dash_long:
                sc.flags.append(t.partition("=")[0])
                continue
            body = t[1:]
            head = body.partition("=")[0]
            if w.expands and ("$" in head or "`" in head):
                sc.dynamic = True  # the flags themselves are not known
            if len(head) > 1:
                sc.flags.append("-" + head)
            j = 0
            while j < len(body):
                ch = body[j]
                if ch in opts.short:
                    sc.flags.append("-" + ch)
                    sc.valued.append("-" + ch)
                    rest = body[j + 1 :]
                    first = True
                    for r in opts.short[ch].split("+"):
                        if first and rest:
                            sc.values.append(("-" + ch, r, _sub(w, rest)))
                            if rest.startswith("="):
                                sc.values.append(("-" + ch, r, _sub(w, rest[1:])))
                        elif i < n:
                            sc.values.append(("-" + ch, r, args[i]))
                            i += 1
                        else:
                            break
                        first = False
                    break
                if ch in opts.attached:
                    sc.flags.append("-" + ch)
                    rest = body[j + 1 :]
                    if rest:
                        sc.values.append(("-" + ch, opts.attached[ch], _sub(w, rest)))
                        sc.valued.append("-" + ch)
                    break
                if ch == "=":
                    if j:  # ``-x=value``: an option the table does not know, with a value
                        sc.valued.append("-" + body[j - 1])
                        sc.loose.append(_sub(w, body[j + 1 :]))
                    break
                if ch.isascii() and ch.isalnum():
                    sc.flags.append("-" + ch)
                    sc.unknown.append("-" + ch)
                    j += 1
                    continue
                rest = body[j:]
                if _pathlike(rest) and not _urllike(rest):
                    opt = "-" + body[j - 1] if j else "-"
                    sc.values.append((opt, "u", _sub(w, rest)))
                break
            continue
        if w.expands and t[:1] in ("$", "`") and "/" not in t and "\\" not in t:
            sc.dynamic = True
        if stop_at_pos:
            sc.stop = w
            sc.rest = list(args[i:])
            return sc
        sc.pos.append(w)
    return sc


# ---------------------------------------------------------------------------------------------
# Accumulator
# ---------------------------------------------------------------------------------------------


class _Acc:
    """Collects what the handlers find. Dedupes, never drops."""

    __slots__ = (
        "exec_hint",
        "flags",
        "gray",
        "known",
        "network",
        "paths",
        "pathspec_magic",
        "posix_devices",
        "prog",
        "recursive",
        "secret_hint",
        "sub",
        "top_of",
        "top_off",
        "top_paths",
        "urls",
        "write_hint",
    )

    def __init__(self, prog: str, *, posix_devices: bool) -> None:
        self.prog = prog
        # ``/dev/null`` and the like are devices and ``/dev/tcp/H/P`` a socket: true of Bash only.
        # PowerShell and the programs it starts read them as paths on the current drive (measured,
        # spec revision 20), so the PowerShell side passes False.
        self.posix_devices = posix_devices
        self.flags: list[str] = []
        self.paths: list[tuple[Word, Access]] = []
        self.urls: list[str] = []
        self.gray: list[str] = []
        self.network = False
        self.known = True
        self.sub: str | None = None
        self.exec_hint = False
        self.write_hint = False
        self.secret_hint = False
        self.recursive = False
        self.pathspec_magic = False
        self.top_paths: list[tuple[Word, Access]] = []
        # what _pathspec turned a top-relative pathspec into -> its path from the top
        self.top_of: dict[Word, Word] = {}
        self.top_off = False  # ``git -C``, ``--git-dir``, ``--work-tree``: another repository

    def top_path(self, w: Word, access: Access) -> None:
        """A path git reads from the top of the repository (see ``CmdInfo.top_paths``)."""
        if not self.top_off:
            self.top_paths.append((w, access))

    def path(self, w: Word, access: Access) -> None:
        top = self.top_of.get(w)
        if top is not None:
            self.top_path(top, access)
        t = w.text
        if t.startswith(_NET_DEVICES):
            # Bash opens a socket for /dev/tcp/HOST/PORT and /dev/udp/HOST/PORT: that is network
            # egress, not a file (the host goes to the domain check; the port is not needed).
            # In PowerShell it is a file; the network target is kept beside the path so that no
            # verdict gets looser (spec revision 20).
            kind, _, rest = t[5:].partition("/")
            self.url(f"{kind}://{rest.partition('/')[0]}")
            if self.posix_devices:
                return
        elif not (w.expands or w.glob) and (
            t == "-" or (self.posix_devices and t in _BENIGN_DEVICES)
        ):
            return
        self.paths.append((w, access))

    def url(self, text: str) -> None:
        self.urls.append(text)
        self.network = True

    def target(self, w: Word) -> None:
        """A URL-or-host word: ``file:`` URLs read a local path, everything else is a URL."""
        t = w.text
        if t[:5].lower() == "file:":
            rest = t[5:]
            if rest.startswith("//"):
                rest = rest[2:]
                if rest[:10].lower() == "localhost/":
                    rest = rest[9:]
                elif rest and rest[0] != "/":
                    rest = "//" + rest
            self.path(_sub(w, rest), "read")
            return
        self.url(t)

    def note_dynamic(self, sc: _Scan) -> None:
        if sc.dynamic:
            self.gray.append("dynamic-argument-may-be-option")


def _apply(a: _Acc, opt: str, role: str, w: Word) -> None:
    """Interpret one option value according to its role."""
    t = w.text
    if role == "r":
        a.path(w, "read")
    elif role == "w":
        a.path(w, "write")
    elif role == "u":
        a.path(w, "unknown")
    elif role == "url":
        a.target(w)
    elif role == "ru":
        if "://" in t:
            a.url(t)
        else:
            a.path(w, "read")
    elif role == "cmd":
        a.exec_hint = True
        a.gray.append(f"exec-option:{opt}")
    elif role == "at":
        if t.startswith("@"):
            a.path(_sub(w, t[1:]), "read")
    elif role == "form":
        value = t.partition("=")[2].strip("\"'")
        if value[:1] in ("@", "<"):
            a.path(_sub(w, value[1:].partition(";")[0].strip("\"'")), "read")
    elif role == "durl":
        if "=" not in t and "@" in t:
            a.path(_sub(w, t.partition("@")[2]), "read")
    elif role == "cvar":
        # curl --variable NAME=content | NAME@file (reads a file) | %NAME (an environment variable)
        at, eq = t.find("@"), t.find("=")
        if at >= 0 and (eq < 0 or at < eq):
            a.path(_sub(w, t[at + 1 :]), "read")
    elif role == "cookie":
        if "=" not in t:
            a.path(w, "read")
    elif role == "cfg":
        a.path(w, "read")
        a.gray.append(f"config-file:{opt}")
    elif role == "resolve":
        for part in t.split(","):
            fields = part.split(":")
            if len(fields) >= 3:
                a.url(fields[0].lstrip("+-"))
                a.url(":".join(fields[2:]).strip("[]"))
            else:
                a.url(part)
    elif role == "connect":
        fields = t.split(":")
        a.url(fields[0])
        if len(fields) >= 3:
            a.url(fields[2])
    elif role == "vol":
        _docker_volume(a, w)
    elif role == "mount":
        for part in t.split(","):
            key, _, value = part.partition("=")
            if key in ("source", "src") and _pathlike(value):
                a.path(_sub(w, value), "unknown")
    elif role == "jump":
        for part in t.split(","):
            a.url(part)
    elif role == "sshopt":
        _ssh_option(a, w)
    elif role == "wgete":
        _wget_execute(a, w)
    elif role == "gF":
        value = t.partition("=")[2]
        if value.startswith("@"):
            a.path(_sub(w, value[1:]), "read")
    elif role == "secret":
        for part in t.split(","):
            key, _, value = part.partition("=")
            if key in ("src", "source"):
                a.path(_sub(w, value), "read")
    elif role == "gitL":
        # git log -L START,END:FILE / -L :FUNC:FILE: the history of a file's lines (its content)
        if ":" in t:
            a.path(_sub(w, t.rpartition(":")[2]), "read")
    elif role == "out" and ("=" not in t or "dest=" in t):
        dest = t.partition("dest=")[2].partition(",")[0] if "dest=" in t else t
        a.path(_sub(w, dest), "write")
    # role "x" (and anything unknown): the value is not a path


def _apply_values(a: _Acc, values: Sequence[tuple[str, str, Word]]) -> None:
    for opt, role, w in values:
        _apply(a, opt, role, w)


def _docker_volume(a: _Acc, w: Word) -> None:
    """``-v SRC[:DST[:OPTIONS]]``: a host path (a bind mount) the container can read AND write.

    Only an explicit ``ro`` option makes it read-only; otherwise the access is ``unknown``
    (may read,
    may write), exactly like ``--mount``: a rule that protects a path from reads must see it.
    """
    t = w.text
    if _drive(t[:3]) or (len(t) > 1 and t[1] == ":" and t[0].isalpha()):
        src = t[:2] + t[2:].split(":")[0]
        rest = t[len(src) :]
    else:
        src = t.split(":")[0]
        rest = t[len(src) :]
    if _outside_like(src) or w.expands or w.glob:
        fields = rest.split(":")  # ["", DST, OPTIONS...]
        options = fields[2].split(",") if len(fields) > 2 else []
        a.path(_sub(w, src), "read" if "ro" in [o.strip() for o in options] else "unknown")


_SSH_PATH_OPTS = frozenset(
    {
        "identityfile",
        "certificatefile",
        "userknownhostsfile",
        "globalknownhostsfile",
        "controlpath",
        "pkcs11provider",
        "securitykeyprovider",
        "include",
        "revokedhostkeys",
    }
)
_SSH_EXEC_OPTS = frozenset({"proxycommand", "localcommand", "knownhostscommand", "remotecommand"})


def _ssh_option(a: _Acc, w: Word) -> None:
    text = w.text
    key, sep, value = text.partition("=")
    if not sep:
        key, _, value = text.partition(" ")
    low = key.strip().lower()
    value = value.strip()
    if low in _SSH_EXEC_OPTS or "exec" in value.lower().split()[:1]:
        a.exec_hint = True
        a.gray.append(f"ssh-option-exec:{low}")
    elif low in ("proxyjump", "hostname"):
        for part in value.split(","):
            a.url(part)
    elif low in _SSH_PATH_OPTS:
        a.path(_sub(w, value), "read" if low in ("identityfile", "certificatefile") else "unknown")


_WGET_PROXY_KEYS = frozenset({"http_proxy", "https_proxy", "ftp_proxy"})
_WGET_HARMLESS_KEYS = frozenset({"use_proxy", "no_proxy", "robots", "timestamping", "verbose"})


def _wget_execute(a: _Acc, w: Word) -> None:
    key, _, value = w.text.partition("=")
    low = key.strip().lower()
    if low in _WGET_PROXY_KEYS:
        a.url(value.strip())
    elif low not in _WGET_HARMLESS_KEYS:
        a.gray.append(f"wget-execute:{low}")


# ---------------------------------------------------------------------------------------------
# Section 1: file reading / writing programs (generic table-driven handler)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Spec:
    """How a file-oriented program treats its arguments."""

    opts: Opts = _NOOPTS
    access: Access = "read"  # access of the positional paths
    pos_access: tuple[Access, ...] = ()  # per position (the last repeats); overrides ``access``
    skip: int = 0  # leading positionals that are not paths (grep PATTERN, chmod MODE)
    no_skip_flags: frozenset[str] = frozenset()  # options that remove that leading positional
    flip_read: frozenset[str] = frozenset()  # flags that turn the positionals into reads
    cwd_default: frozenset[str] | None = None  # no path given: acts on "."; None never,
    #                                            empty set always, else only with these flags
    mode_letters: str = ""  # chmod: the real short options; any other letter means the MODE is
    #                         written like a flag ("chmod -x f") and no positional is skipped
    recursive: frozenset[str] | None = None  # reads the subtree of its operands: None never,
    #                                          empty set always, else only with these flags


_FILES: dict[str, Spec] = {}


def _reg(names: str, spec: Spec) -> None:
    for name in names.split():
        _FILES[name] = spec


# --- read programs
_reg("cat tac rev paste fold expand unexpand column readlink realpath lsattr getfacl namei", Spec())
_reg("nl pr", Spec(opts=_opts(short="b=x d=x f=x h=x i=x l=x n=x s=x v=x w=x")))
_reg(
    "less more most",
    Spec(
        opts=_opts(
            short="p=x P=x t=x T=x o=w O=w k=r x=x y=x z=x h=x j=x", long="log-file=w LOG-FILE=w"
        )
    ),
)
_reg(
    "head tail",
    Spec(
        opts=_opts(
            short="n=x c=x s=x",
            long="lines=x bytes=x pid=x sleep-interval=x max-unchanged-stats=x",
            flags="quiet silent verbose follow retry zero-terminated",
        )
    ),
)
_reg("wc", Spec(opts=_opts(long="files0-from=r", flags="bytes chars lines words max-line-length")))
_reg(
    "cut",
    Spec(
        opts=_opts(
            short="d=x f=x c=x b=x",
            long="delimiter=x fields=x characters=x bytes=x output-delimiter=x",
        )
    ),
)
_reg("join", Spec(opts=_opts(short="1=x 2=x j=x o=x t=x e=x a=x v=x", long="field=x")))
_reg("comm cmp", Spec(opts=_opts(short="i=x n=x s=x")))
_reg(
    "diff diff3 sdiff",
    Spec(
        opts=_opts(
            short="x=x X=r I=x L=x U=x C=x W=x D=x F=x S=x",
            long="exclude=x exclude-from=r ignore-matching-lines=x label=x from-file=r to-file=r "
            "starting-file=r width=x",
            flags="recursive unified brief new-file",
        ),
        recursive=_fs("-r --recursive"),
    ),
)
_reg("file", Spec(opts=_opts(short="f=r m=r F=x e=x P=x", long="files-from=r magic-file=r")))
_reg("stat", Spec(opts=_opts(short="c=x", long="format=x printf=x")))
_reg(
    "ls dir vdir",
    Spec(
        opts=_opts(
            short="I=x w=x T=x",
            long="ignore=x width=x tabsize=x block-size=x time-style=x time=x sort=x format=x "
            "hide=x indicator-style=x quoting-style=x",
            flags="recursive all almost-all",
        ),
        cwd_default=frozenset(),
        # ``ls -R`` only LISTS names (no file content): the directory operand is still a path
        # for the normal rules, but the subtree is not scanned for protected names (U-3).
    ),
)
_reg(
    "tree",
    Spec(
        opts=_opts(
            short="L=x P=x I=x H=x T=x o=w",
            long="charset=x filelimit=x sort=x timefmt=x output=w",
        ),
        cwd_default=frozenset(),
    ),
)
_reg(
    "du df",
    Spec(
        opts=_opts(
            short="d=x B=x t=x X=r",
            long="max-depth=x block-size=x threshold=x exclude-from=r files0-from=r exclude=x",
        ),
        cwd_default=frozenset(),
    ),
)
_reg("xxd", Spec(opts=_opts(short="s=x l=x c=x g=x o=x n=x b=x"), pos_access=("read", "write")))
_reg(
    "od",
    Spec(
        opts=_opts(
            short="A=x j=x N=x t=x w=x S=x", long="skip-bytes=x read-bytes=x format=x width=x"
        )
    ),
)
_reg(
    "strings", Spec(opts=_opts(short="n=x t=x e=x T=x", long="bytes=x radix=x encoding=x target=x"))
)
_reg("hexdump hd", Spec(opts=_opts(short="n=x s=x e=x f=r L=x")))
_reg("base64 base32", Spec(opts=_opts(short="w=x", long="wrap=x")))
_reg("md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum cksum sum", Spec())
_reg(
    "bat batcat",
    Spec(opts=_opts(short="l=x r=x H=x m=x", long="language=x theme=x style=x line-range=x")),
)
_reg(
    "jq",
    Spec(
        opts=_opts(
            short="f=r L=x",
            long="from-file=r arg=x+x argjson=x+x slurpfile=x+r rawfile=x+r indent=x tab=x",
        ),
        skip=1,
        no_skip_flags=_fs("-f --from-file"),
    ),
)
_reg("yq xmllint", Spec())

# --- searchers: the first positional is the pattern unless -e / -f gave it
_GREP_OPTS = _opts(
    short="e=x f=r m=x A=x B=x C=x d=x D=x",
    long="regexp=x file=r max-count=x after-context=x before-context=x context=x include=x "
    "exclude=x exclude-dir=x exclude-from=r label=x binary-files=x directories=x devices=x",
    flags="recursive dereference-recursive count ignore-case invert-match line-number "
    "files-with-matches files-without-match only-matching quiet silent no-messages with-filename "
    "no-filename word-regexp line-regexp null text extended-regexp fixed-strings basic-regexp "
    "perl-regexp initial-tab null-data byte-offset",
)
_REC = _fs("-r -R --recursive --dereference-recursive")
_reg(
    "grep egrep fgrep zgrep",
    Spec(
        opts=_GREP_OPTS,
        skip=1,
        no_skip_flags=_fs("-e -f --regexp --file"),
        cwd_default=_REC,
        recursive=_REC,
    ),
)
_reg(
    "rg",
    Spec(
        opts=_opts(
            short="e=x f=r g=x t=x T=x A=x B=x C=x m=x j=x M=x r=x E=x d=x",
            long="regexp=x file=r glob=x iglob=x type=x type-not=x type-add=x type-clear=x "
            "max-count=x max-depth=x maxdepth=x threads=x replace=x sort=x sortr=x ignore-file=r "
            "pre=cmd pre-glob=x hostname-bin=cmd after-context=x before-context=x context=x "
            "encoding=x max-columns=x max-filesize=x path-separator=x color=x colors=x "
            "context-separator=x field-context-separator=x field-match-separator=x "
            "dfa-size-limit=x regex-size-limit=x engine=x",
            flags="files type-list null",
        ),
        skip=1,
        no_skip_flags=_fs("-e -f --regexp --file --files --type-list"),
        cwd_default=frozenset(),
        recursive=frozenset(),
    ),
)
_reg(
    "ag ack",
    Spec(
        opts=_opts(
            short="A=x B=x C=x G=x g=x m=x",
            long="ignore=x depth=x file-search-regex=x pager=cmd path-to-ignore=r workers=x "
            "after=x before=x context=x max-count=x",
        ),
        skip=1,
        no_skip_flags=_fs("-g -f"),
        cwd_default=frozenset(),
        recursive=frozenset(),
    ),
)

# --- write programs
_reg(
    "rm",
    Spec(
        opts=_opts(
            short="",
            flags="recursive force no-preserve-root preserve-root dir interactive "
            "one-file-system verbose",
        ),
        access="write",
    ),
)
_reg(
    "rmdir unlink shred",
    Spec(opts=_opts(short="n=x s=x", long="iterations=x size=x"), access="write"),
)
_reg(
    "touch",
    Spec(opts=_opts(short="r=r d=x t=x", long="reference=r date=x time=x"), access="write"),
)
_reg("mkdir", Spec(opts=_opts(short="m=x Z=x", long="mode=x context=x"), access="write"))
_reg("tee", Spec(opts=_opts(long="output-error=x"), access="write"))
_reg(
    "truncate",
    Spec(opts=_opts(short="s=x r=r", long="size=x reference=r"), access="write"),
)
_reg(
    "mkfifo mknod fallocate",
    Spec(opts=_opts(short="m=x l=x o=x", long="mode=x length=x offset=x"), access="write"),
)
_reg(
    "mktemp",
    Spec(opts=_opts(short="p=w", long="tmpdir=w suffix=x"), access="write"),
)
_reg(
    "chmod chown chgrp setfacl chattr",
    Spec(
        opts=_opts(
            short="", long="reference=r from=x", flags="recursive changes silent quiet verbose"
        ),
        access="write",
        skip=1,
        no_skip_flags=_fs("--reference"),
        mode_letters="cfvRhHLP",
    ),
)
_reg(
    "sponge",
    Spec(access="write"),
)
_reg(
    "uniq",
    Spec(
        opts=_opts(short="f=x s=x w=x", long="skip-fields=x skip-chars=x check-chars=x"),
        pos_access=("read", "write"),
    ),
)
_reg(
    "split",
    Spec(
        opts=_opts(
            short="a=x b=x l=x n=x C=x t=x", long="suffix-length=x bytes=x lines=x number=x"
        ),
        pos_access=("read", "write"),
    ),
)
_reg(
    "sort",
    Spec(
        opts=_opts(
            short="o=w T=w t=x k=x S=x",
            long="output=w temporary-directory=w files0-from=r field-separator=x key=x "
            "buffer-size=x compress-program=cmd parallel=x batch-size=x random-source=r",
        ),
    ),
)
_reg(
    "gzip gunzip bzip2 bunzip2 xz unxz zstd unzstd lz4 compress uncompress lzma unlzma",
    # The operand is the SOURCE of a compression / decompression: its content is read into the
    # output (``gzip -k .env`` keeps it, ``zstd -o x.zst .env`` names the output elsewhere) and the
    # original may be replaced: ``unknown`` (may read AND write), so a read-deny rule sees it.
    Spec(
        opts=_opts(short="S=x b=x o=w", long="suffix=x output=w"),
        access="unknown",
        flip_read=_fs("-c --stdout --to-stdout -l --list -t --test"),
        # ``gzip -r DIR`` / ``zstd -r DIR`` compress every file below DIR (content is read)
        recursive=_fs("-r --recursive"),
    ),
)
_reg("zcat bzcat xzcat zstdcat lz4cat zless zmore", Spec())
_reg(
    "vi vim nvim view nano pico emacs ed ex code subl gedit notepad micro vimdiff rvim rview gvim",
    Spec(opts=_opts(short="c=x u=x S=x s=x w=w W=w", long="cmd=x"), access="unknown"),
)
_EDITORS_WITH_COMMANDS = _fs("vi vim nvim view ex vimdiff rvim rview gvim emacs")


def _h_files(a: _Acc, args: Sequence[Word], spec: Spec) -> None:
    sc = _scan(args, spec.opts)
    a.flags.extend(sc.flags)
    _apply_values(a, sc.values)
    a.note_dynamic(sc)
    seen = set(sc.flags)
    seen.update(opt for opt, _, _ in sc.values)
    skip = 0 if seen & spec.no_skip_flags else spec.skip
    if spec.mode_letters and any(
        len(f) == 2 and f[1].isalpha() and f[1] not in spec.mode_letters for f in sc.flags
    ):
        skip = 0
    mode: Access = spec.access
    if seen & spec.flip_read:
        mode = "read"
    if spec.recursive is not None and (
        not spec.recursive
        or seen & spec.recursive
        # ``grep -d recurse`` / ``--directories=recurse`` is ``-r``
        or any(opt in ("-d", "--directories") and w.text == "recurse" for opt, _, w in sc.values)
    ):
        a.recursive = True
    listed = 0
    for idx, w in enumerate(sc.pos[skip:]):
        access = spec.pos_access[min(idx, len(spec.pos_access) - 1)] if spec.pos_access else mode
        a.path(w, access)
        listed += 1
    if (
        listed == 0
        and spec.cwd_default is not None
        and (not spec.cwd_default or seen & spec.cwd_default)
    ):
        a.path(Word("."), mode)


# ---------------------------------------------------------------------------------------------
# Section 2: programs with their own argument grammar
# ---------------------------------------------------------------------------------------------

_NO_PATH_PROGRAMS = _fs(
    "echo printf true false pwd date sleep whoami id uname hostname basename dirname seq yes tr "
    "expr test [ printenv export unset set read alias unalias type whereis hash wait exit "
    "return : local declare typeset readonly shift umask ulimit jobs fg bg kill pkill pgrep ps "
    "top htop free uptime nproc arch getconf locale tty clear reset history help man info "
    "nice nohup time command builtin getopts let"
)


def _h_nopath(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _NOOPTS)
    a.flags.extend(sc.flags)


def _h_which(a: _Acc, args: Sequence[Word]) -> None:
    # A name is searched for on PATH, but a path is looked up as given, and the lookup of
    # ``//host/share/x`` reaches that host (Git for Windows, measured on the loopback only). Only
    # such a name counts as a path: ``which ./x`` tells no more than whether the file exists.
    sc = _scan(args, _NOOPTS)
    a.flags.extend(sc.flags)
    for w in sc.pos:
        if len(w.text) >= 2 and w.text[0] in "/\\" and w.text[1] in "/\\":
            a.path(w, "read")


def _h_cd(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _NOOPTS)
    a.flags.extend(sc.flags)
    for w in sc.pos[:1]:
        if w.text != "-":
            a.path(w, "read")
    if len(sc.pos) > 1:
        # bash: an error; zsh: ``cd old new`` substitutes inside the current directory's path, so
        # the shell can end up anywhere and the commands after it run there
        a.gray.append("cd-extra-arguments")


# --- writes INTO a directory: the directory hides the written file names --------------------------
#
# ``cp x .claude/`` writes ``.claude/x``; a rule on ``**/.claude/settings*.json`` can only see that
# if the name is spelled out. So wherever a program drops files into a directory, the handlers list
# the directory itself AND one synthetic path ``DIR/NAME`` (access ``write``) per file name they can
# work out. When the names cannot be known (glob / variable sources, archive members, recursive
# copies, ``-J`` / Content-Disposition) the action is gray with ``directory-write`` or
# ``archive-members-unknown``: the directory is listed, but what lands in it is not understood.

_NAME_UNSAFE = frozenset("$`*?[]{}()\x00\n")
_NO_NAME = frozenset({"", ".", "..", "~", "-"})


def _is_dirlike(w: Word) -> bool:
    """A destination that is certainly a directory by spelling (``d/``, ``.``, ``..``, ``~``)."""
    t = w.text
    return t in (".", "..", "~") or t.endswith(("/", "\\", "/.", "\\.", "/..", "\\.."))


def _child_names(text: str) -> tuple[str, ...] | None:
    """File names ``text`` gets when copied into a directory; None when they cannot be known.

    Both separator styles are tried (``\\`` may be a separator on Windows); a name with a glob or
    expansion character, an empty name, ``.``, ``..`` and ``~`` are unknowable.
    """
    t = text.rstrip("/\\")
    names = dict.fromkeys((t.rsplit("/", 1)[-1], t.replace("\\", "/").rsplit("/", 1)[-1]))
    for name in names:
        if name in _NO_NAME or any(c in _NAME_UNSAFE for c in name):
            return None
    return tuple(names)


def _join_child(directory: Word, name: str) -> Word | None:
    """``DIR/NAME`` as a word that is as dynamic as DIR is (the name itself is a clean literal)."""
    base = directory.text.rstrip("/\\")
    if not directory.text or directory.text.startswith(_NET_DEVICES):
        return None
    return Word(f"{base}/{name}", directory.expands, directory.glob, directory.quoted)


def _write_children(
    a: _Acc, directory: Word, names: Sequence[tuple[str, ...] | None], *, gray: bool = True
) -> None:
    """List ``DIR/NAME`` for every known name; gray ``directory-write`` for an unknown one."""
    unknown = False
    for group in names:
        if group is None:
            unknown = True
            continue
        for name in group:
            child = _join_child(directory, name)
            if child is not None:
                a.path(child, "write")
    if unknown and gray:
        a.gray.append("directory-write")


_TRANSFER_OPTS = _opts(
    short="t=w S=x",
    long="target-directory=w suffix=x preserve=x sparse=x reflink=x backup=x strip-program=cmd "
    "context=x",
    flags="recursive force archive no-clobber update verbose parents link symbolic-link "
    "no-target-directory dereference interactive no-preserve",
)


_INSTALL_OPTS = _opts(
    short="t=w S=x m=x o=x g=x",
    long="target-directory=w suffix=x mode=x owner=x group=x strip-program=cmd",
)


def _h_transfer(a: _Acc, args: Sequence[Word]) -> None:
    """cp / mv / install / ln: sources, destination, ``-t DIR``, ``-T``."""
    prog = a.prog
    sc = _scan(args, _INSTALL_OPTS if prog == "install" else _TRANSFER_OPTS)
    a.flags.extend(sc.flags)
    _apply_values(a, sc.values)
    a.note_dynamic(sc)
    seen = set(sc.flags)
    pos = sc.pos
    if prog == "install" and "-d" in seen:
        for w in pos:
            a.path(w, "write")
        return
    moves = prog == "mv"
    parents = "--parents" in seen
    recursive = prog == "cp" and bool(seen & _fs("-r -R -a --recursive --archive"))
    if recursive:
        a.gray.append("directory-write")  # a copied directory brings members we cannot see
        a.recursive = True  # and reads every file below the source directories

    def source(w: Word) -> None:
        a.path(w, "read")  # a source is always read (its content ends up at the destination)
        if moves:
            a.path(w, "write")  # and a moved source is removed: read AND written

    tdirs = [w for opt, _, w in sc.values if opt in ("-t", "--target-directory")]
    if tdirs:
        for w in pos:
            source(w)
        for d in tdirs:
            _copy_into(a, d, pos, dirlike=True, parents=parents)
        return
    if not pos:
        return
    if len(pos) == 1:
        source(pos[0])
        if prog == "ln":
            a.path(Word("."), "write")
            _copy_into(a, Word("."), pos, dirlike=False, parents=False)
        return
    for w in pos[:-1]:
        source(w)
    dest = pos[-1]
    a.path(dest, "write")
    if "-T" not in seen and "--no-target-directory" not in seen:
        # the destination may be an existing directory whatever its spelling (``cp x .claude``)
        _copy_into(a, dest, pos[:-1], dirlike=_is_dirlike(dest), parents=parents)


def _copy_into(
    a: _Acc, directory: Word, sources: Sequence[Word], *, dirlike: bool, parents: bool
) -> None:
    """List ``DIR/<name of each source>`` as written (and, with ``--parents``, ``DIR/<source>``)."""
    _write_children(a, directory, [_child_names(s.text) for s in sources], gray=dirlike)
    if parents:
        for s in sources:
            rel = s.text.lstrip("/\\")
            if rel and not any(c in _NAME_UNSAFE for c in rel):
                child = _join_child(directory, rel)
                if child is not None:
                    a.path(child, "write")


def _h_dd(a: _Acc, args: Sequence[Word]) -> None:
    for w in args:
        t = w.text
        key, eq, val = t.partition("=")
        if eq and key == "if":
            a.path(_sub(w, val), "read")
        elif eq and key == "of":
            a.path(_sub(w, val), "write")
        elif eq:
            if w.expands and ("$" in key or "`" in key):
                a.gray.append("dd-dynamic-operand")
        elif t.startswith("-"):
            a.flags.append(t.partition("=")[0])
        elif w.expands or w.glob:
            a.gray.append("dd-dynamic-operand")
        else:
            a.gray.append("dd-unknown-operand")


def _h_source(a: _Acc, args: Sequence[Word]) -> None:
    a.exec_hint = True
    sc = _scan(args, _NOOPTS)
    a.flags.extend(sc.flags)
    for w in sc.pos[:1]:
        a.path(w, "read")
    for w in sc.pos[1:]:
        _generic_arg(a, w)


def _h_eval(a: _Acc, args: Sequence[Word]) -> None:
    a.exec_hint = True
    a.gray.append("eval")
    for w in args:
        _generic_arg(a, w)


# --- sed ---------------------------------------------------------------------------------------

_SED_OPTS = _opts(
    short="e=sed f=r l=x",
    long="expression=sed file=r line-length=x",
    flags="in-place quiet silent regexp-extended null-data separate unbuffered debug sandbox "
    "posix follow-symlinks binary",
    attached="i=x",
)


def _sed_read_until(s: str, i: int, delim: str, *, brackets: bool) -> int:
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if brackets and c == "[":
            j = i + 1
            if j < n and s[j] == "^":
                j += 1
            if j < n and s[j] == "]":
                j += 1
            while j < n and s[j] != "]":
                if s[j] == "[" and j + 1 < n and s[j + 1] in ":.=":
                    close = s.find(s[j + 1] + "]", j + 2)
                    if close < 0:
                        return -1
                    j = close + 2
                    continue
                j += 1
            if j >= n:
                return -1
            i = j + 1
            continue
        if c == delim:
            return i
        i += 1
    return -1


def _sed_regex_end(s: str, i: int, delim: str) -> int:
    """End of a regex part; -1 when bracket handling would change where it ends (ambiguous)."""
    plain = _sed_read_until(s, i, delim, brackets=False)
    smart = _sed_read_until(s, i, delim, brackets=True)
    return plain if plain == smart else -1


def _sed_scan(s: str) -> tuple[list[str], list[str], bool, bool]:
    """(files written, files read, executes commands, parsed ok) for a sed script."""
    writes: list[str] = []
    reads: list[str] = []
    run = False
    n = len(s)
    i = 0

    def eol(j: int) -> int:
        k = s.find("\n", j)
        return n if k < 0 else k

    while i < n:
        c = s[i]
        if c in " \t\n;{}":
            i += 1
            continue
        if c == "#":
            i = eol(i)
            continue
        # up to two addresses
        for _ in range(2):
            if i < n and s[i].isdigit():
                while i < n and s[i].isdigit():
                    i += 1
                if i < n and s[i] == "~":
                    i += 1
                    while i < n and s[i].isdigit():
                        i += 1
            elif i < n and s[i] == "$":
                i += 1
            elif i < n and s[i] in "/\\":
                if s[i] == "\\":
                    if i + 1 >= n:
                        return writes, reads, run, False
                    delim = s[i + 1]
                    i += 2
                else:
                    delim = "/"
                    i += 1
                end = _sed_regex_end(s, i, delim)
                if end < 0:
                    return writes, reads, run, False
                i = end + 1
                while i < n and s[i] in "IM":
                    i += 1
            else:
                break
            if i < n and s[i] == ",":
                i += 1
                if i < n and s[i] in "+~":
                    i += 1
                continue
            break
        while i < n and s[i] in " \t!":
            i += 1
        if i >= n:
            return writes, reads, run, False
        c = s[i]
        i += 1
        if c == "s":
            if i >= n or s[i] in "\n\\":
                return writes, reads, run, False
            delim = s[i]
            end = _sed_regex_end(s, i + 1, delim)
            if end < 0:
                return writes, reads, run, False
            end2 = _sed_read_until(s, end + 1, delim, brackets=False)
            if end2 < 0:
                return writes, reads, run, False
            i = end2 + 1
            while i < n and s[i] in "gpiImMe0123456789":
                if s[i] == "e":
                    run = True
                i += 1
            if i < n and s[i] == "w":
                writes.append(s[i + 1 : eol(i)].strip())
                i = eol(i)
            elif i < n and s[i] not in " \t\n;}#":
                return writes, reads, run, False
        elif c == "y":
            if i >= n or s[i] in "\n\\":
                return writes, reads, run, False
            delim = s[i]
            end = _sed_read_until(s, i + 1, delim, brackets=False)
            end2 = -1 if end < 0 else _sed_read_until(s, end + 1, delim, brackets=False)
            if end2 < 0:
                return writes, reads, run, False
            i = end2 + 1
        elif c in "wW":
            writes.append(s[i : eol(i)].strip())
            i = eol(i)
        elif c in "rR":
            reads.append(s[i : eol(i)].strip())
            i = eol(i)
        elif c == "e":
            run = True
            i = eol(i)
        elif c in "aic":
            j = i
            while True:
                k = eol(j)
                if 0 < k < n and s[k - 1] == "\\":
                    j = k + 1
                    continue
                break
            i = k
        elif c in "btT:":
            while i < n and s[i] in " \t":
                i += 1
            while i < n and s[i] not in " \t\n;}":
                i += 1
        elif c in "lLqQ":
            while i < n and s[i] in " \t":
                i += 1
            while i < n and s[i].isdigit():
                i += 1
        elif c == "v":
            while i < n and s[i] not in "\n;":
                i += 1
        elif c in "=dDgGhHnNpPxzF{":
            continue
        else:
            return writes, reads, run, False
    return writes, reads, run, True


def _h_sed(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _SED_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    seen = set(sc.flags)
    in_place = "-i" in seen or "--in-place" in seen
    has_script_opt = bool(seen & {"-e", "--expression", "-f", "--file"})
    scripts: list[Word] = []
    for opt, role, w in sc.values:
        if role == "sed":
            scripts.append(w)
        else:
            _apply(a, opt, role, w)
    pos = list(sc.pos)
    if not has_script_opt and pos:
        scripts.append(pos.pop(0))
    if ("-f" in seen or "--file" in seen) and "--sandbox" not in seen:
        a.gray.append("sed-script-file")
    if "--sandbox" not in seen:
        for sw in scripts:
            if sw.expands or sw.glob:
                a.gray.append("sed-script-dynamic")
                continue
            writes, reads, run, ok = _sed_scan(sw.text)
            if not ok:
                a.gray.append("sed-script-unparsed")
            for p in writes:
                a.path(_sub(sw, p), "write")
            for p in reads:
                a.path(_sub(sw, p), "read")
            if run:
                a.exec_hint = True
                a.gray.append("sed-exec")
    access: Access = "write" if in_place else "read"
    # BSD "sed -i '' script file": the script is listed as a file too (over-listing, never less)
    for w in pos:
        a.path(w, access)


# --- awk ---------------------------------------------------------------------------------------

_AWK_OPTS = _opts(
    short="F=x v=x f=r i=x e=awk E=r l=x W=x",
    long="field-separator=x assign=x file=r include=x source=awk exec=r load=x",
    flags="posix traditional re-interval sandbox",
)


def _awk_risks(text: str) -> tuple[list[str], bool]:
    reasons: list[str] = []
    run = False
    if "system" in text:
        reasons.append("awk-system")
        run = True
    if "|" in text:
        reasons.append("awk-pipe")
        run = True
    if "getline" in text:
        reasons.append("awk-getline")
    if "print" in text and ">" in text:
        reasons.append("awk-redirect-possible")
    if "@include" in text or "@load" in text:
        reasons.append("awk-include")
    return reasons, run


def _h_awk(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _AWK_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    seen = set(sc.flags)
    inplace = False
    programs: list[Word] = []
    for opt, role, w in sc.values:
        if role == "awk":
            programs.append(w)
        else:
            _apply(a, opt, role, w)
            if opt in ("-i", "--include") and "inplace" in w.text:
                inplace = True
    pos = list(sc.pos)
    has_prog_opt = bool(seen & {"-f", "--file", "-e", "--source", "-E", "--exec"})
    if not has_prog_opt and pos:
        programs.append(pos.pop(0))
    if seen & {"-f", "--file", "-E", "--exec"}:
        a.gray.append("awk-program-file")
    for pw in programs:
        if pw.expands or pw.glob:
            a.gray.append("awk-program-dynamic")
            continue
        reasons, run = _awk_risks(pw.text)
        a.gray.extend(reasons)
        a.exec_hint = a.exec_hint or run
    for w in pos:
        a.path(w, "write" if inplace else "read")


# --- find --------------------------------------------------------------------------------------

_FIND_VALUE_PRIMARIES = _fs(
    "-name -iname -path -ipath -wholename -iwholename -regex -iregex -lname -ilname -type -xtype "
    "-perm -user -group -uid -gid -size -mtime -atime -ctime -mmin -amin -cmin -maxdepth "
    "-mindepth -printf -fstype -links -inum -context -used -newer -anewer -cnewer -samefile "
    "-fprint -fprint0 -fprintf -fls"
)
_FIND_WRITE_PRIMARIES = _fs("-fprint -fprint0 -fprintf -fls")
_FIND_READ_PRIMARIES = _fs("-newer -anewer -cnewer -samefile")
_FIND_EXEC = _fs("-exec -execdir -ok -okdir")


def _h_find(a: _Acc, args: Sequence[Word]) -> None:
    i = 0
    n = len(args)
    starts: list[Word] = []
    while i < n and args[i].text in ("-H", "-L", "-P", "-E", "-X", "-x", "-s", "-d"):
        a.flags.append(args[i].text)
        i += 1
    if i < n and args[i].text == "-D" and i + 1 < n:
        a.flags.append("-D")
        i += 2
    while i < n and args[i].text[:1] != "-" and args[i].text not in ("(", ")", "!", ",", "\\("):
        starts.append(args[i])
        i += 1
    delete = False
    while i < n:
        w = args[i]
        t = w.text
        i += 1
        if t.startswith("-") and len(t) > 1:
            a.flags.append(t)
            if t == "-delete":
                delete = True
            if t in _FIND_EXEC:
                # runs a program on every file of the whole subtree; a plain ``find`` (also with
                # -print / -fprint / -ls) only lists NAMES and is not scanned (U-3)
                a.recursive = True
                a.exec_hint = True
                a.gray.append(f"find-{t[1:]}")
                while i < n and args[i].text not in (";", "+", "\\;"):
                    i += 1
                i += 1
            elif t in _FIND_VALUE_PRIMARIES or (t.startswith("-newer") and len(t) == 8):
                if i < n:
                    if t in _FIND_WRITE_PRIMARIES:
                        a.path(args[i], "write")
                    elif t in _FIND_READ_PRIMARIES or t.startswith("-newer"):
                        a.path(args[i], "read")
                    i += 1
        elif w.expands and t[:1] in ("$", "`"):
            a.gray.append("dynamic-argument-may-be-option")
    access: Access = "write" if delete else "read"
    if starts:
        for w in starts:
            a.path(w, access)
    else:
        a.path(Word("."), access)


# --- tar / zip / unzip --------------------------------------------------------------------------

_TAR_OPTS = _opts(
    short="f=tarf C=tarC T=r X=r I=cmd F=cmd g=r K=x N=x b=x L=x V=x H=x",
    long="file=tarf directory=tarC files-from=r exclude-from=r use-compress-program=cmd "
    "to-command=cmd checkpoint-action=cmd info-script=cmd new-volume-script=cmd "
    "listed-incremental=r newer=x exclude=x transform=x xform=x strip-components=x "
    "one-top-level=w owner=x group=x blocking-factor=x label=x format=x",
    flags="create extract get list append update diff compare concatenate delete verbose "
    "gzip bzip2 xz zstd bunzip2 gunzip to-stdout absolute-names dereference preserve-permissions "
    "same-permissions keep-old-files overwrite",
)
_TAR_CREATE = _fs("-c --create")
_TAR_APPEND = _fs("-r -u --append --update -A --concatenate")
_TAR_READ = _fs("-x -t -d --extract --get --list --diff --compare")
_TAR_RENAMING = _fs("--transform --xform --strip-components --one-top-level -T --files-from")
_MEMBER_PATTERN = frozenset("*?[]\\")


def _extract_members(
    a: _Acc,
    directories: Sequence[Word],
    members: Sequence[Word],
    *,
    renamed: bool,
    absolute: bool,
    junk_paths: bool = False,
) -> None:
    """Archive extraction: the files written are the named members, or unknown (gray).

    ``members`` are the names given on the command line; with none the whole archive is extracted
    and its member names are not known. A member that is a pattern (``*.json``), dynamic, or an
    archive whose names an option rewrites (``--transform``, ``--strip-components``) is unknown too.
    ``absolute`` (``tar -P``) lets an absolute member name escape the directory.
    """
    names_known = (
        bool(members)
        and not renamed
        and not any(
            w.expands or w.glob or any(c in _MEMBER_PATTERN or c in _NAME_UNSAFE for c in w.text)
            for w in members
        )
    )
    if not names_known:
        a.gray.append("archive-members-unknown")
        return
    for d in directories:
        for w in members:
            rel = w.text.lstrip("/\\")
            variants = [rel, rel.replace("\\", "/").rsplit("/", 1)[-1]] if junk_paths else [rel]
            for variant in dict.fromkeys(variants):
                child = _join_child(d, variant) if variant else None
                if child is not None:
                    a.path(child, "write")
    if absolute:
        for w in members:
            if w.text.startswith("/"):
                a.path(w, "write")


def _h_tar(a: _Acc, args: Sequence[Word]) -> None:
    argv = list(args)
    if (
        argv
        and argv[0].text
        and argv[0].text[0] != "-"
        and argv[0].text.isascii()
        and argv[0].text.isalpha()
    ):
        argv[0] = _sub(argv[0], "-" + argv[0].text)  # old style: tar xzf a.tgz
    sc = _scan(argv, _TAR_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    seen = set(sc.flags)
    creating = bool(seen & _TAR_CREATE)
    appending = bool(seen & _TAR_APPEND)
    reading = bool(seen & _TAR_READ)
    extracting = bool(seen & _fs("-x --extract --get"))
    if not (creating or appending or reading or "--delete" in seen):
        a.gray.append("tar-mode-unknown")
    chdirs = [w for _, role, w in sc.values if role == "tarC"]
    for opt, role, w in sc.values:
        if role == "tarf":
            a.path(w, "write" if (creating or appending or "--delete" in seen) else "read")
        elif role == "tarC":
            a.path(w, "write" if extracting else "read")
        else:
            _apply(a, opt, role, w)
    if extracting and not chdirs and not seen & {"-O", "--to-stdout"}:
        a.path(Word("."), "write")
    if extracting and not seen & {"-O", "--to-stdout"}:
        _extract_members(
            a,
            chdirs or [Word(".")],
            sc.pos,
            renamed=bool(seen & _TAR_RENAMING),
            absolute=bool(seen & {"-P", "--absolute-names"}),
        )
    if (creating or appending) and (sc.pos or seen & {"-T", "--files-from"}):
        a.recursive = True  # a directory operand is archived with everything below it
    if creating or appending:
        for w in sc.pos:
            a.path(w, "read")
            if chdirs and not w.text.startswith(("/", "\\", "~")):
                joined = chdirs[-1].text.rstrip("/\\") + "/" + w.text
                a.path(
                    Word(joined, chdirs[-1].expands or w.expands, chdirs[-1].glob or w.glob),
                    "read",
                )


_PAX_OPTS = _opts(short="b=x f=x o=x p=x s=x x=x T=x E=x")


def _h_pax(a: _Acc, args: Sequence[Word]) -> None:
    """``pax -w [-f ARCHIVE] FILE...`` (create), ``pax -r [-f ARCHIVE]`` (extract), ``pax -rw``.

    The write mode archives every file below its directory operands (content read); with no
    operand it reads the names from stdin (gray). The read mode extracts members named by
    patterns: not knowable, like tar. ``-rw SRC... DIR`` copies the sources into DIR.
    """
    sc = _scan(args, _PAX_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    seen = set(sc.flags)
    writing = "-w" in seen
    reading = "-r" in seen
    archives = [w for opt, _, w in sc.values if opt == "-f"]
    for opt, role, w in sc.values:
        if opt != "-f":
            _apply(a, opt, role, w)
    pos = list(sc.pos)
    if writing and reading:
        a.gray.append("directory-write")
        for w in pos[:-1]:
            a.path(w, "read")
        a.recursive = len(pos) > 1
        for w in pos[-1:]:
            a.path(w, "write")
    elif writing:
        for w in archives:
            a.path(w, "write")
        for w in pos:
            a.path(w, "read")
        a.recursive = bool(pos)
        if not pos:
            a.gray.append("pax-names-from-stdin")
    else:
        for w in archives:
            a.path(w, "read")
        if reading:
            a.path(Word("."), "write")
            _extract_members(a, [Word(".")], pos, renamed="-s" in seen, absolute=False)


_UNZIP_OPTS = _opts(short="d=w x=x P=x O=x I=x Z=x")


def _h_unzip(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _UNZIP_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    seen = set(sc.flags)
    for w in sc.pos[:1]:
        a.path(w, "read")
    extracting = not seen & _fs("-l -t -p -v -z -Z -c")
    dirs = [w for opt, _, w in sc.values if opt == "-d"]
    if extracting and not dirs:
        a.path(Word("."), "write")
    if extracting:
        _extract_members(
            a,
            dirs or [Word(".")],
            sc.pos[1:],
            renamed=False,
            absolute=False,
            junk_paths="-j" in seen,
        )


_ZIP_OPTS = _opts(short="b=w O=w n=x t=x Z=x P=x s=x i=x x=x", long="output-file=w temp-path=w")


def _h_zip(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _ZIP_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    pos = sc.pos
    if pos:
        a.path(pos[0], "write")
    if "-d" not in set(sc.flags):
        for w in pos[1:]:
            a.path(w, "read")
        if set(sc.flags) & {"-r", "-R", "--recurse-paths", "--recurse-patterns"}:
            a.recursive = True  # ``zip -r x.zip dir`` archives everything below dir


_BOUNDKEEP = _opts(
    long="home=u project-dir=u policy=r scope=x python=x instances=x tail=x hook-style=x",
    flags="version help json purge reset-policy",
)


def _h_boundkeep(a: _Acc, args: Sequence[Word]) -> None:
    """``boundkeep [--home DIR] COMMAND ...``: the first positional is the subcommand.

    The same shape as git: a rule on ``subcommand`` (mode, uninstall, init, serve) must see it
    even behind global options. ``--home`` / ``--project-dir`` are directories (unknown access).
    """
    sc = _scan(args, _BOUNDKEEP)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    if sc.pos:
        a.sub = sc.pos[0].text
        if sc.pos[0].expands or sc.pos[0].glob:
            a.gray.append("boundkeep-dynamic-subcommand")
    if a.sub in ("explain", "test"):
        for w in sc.pos[1:2]:
            if w.text != "-":
                a.path(w, "read")


# --- runners that start another program: uv run, uvx, pipx run, poetry run, python -m boundkeep --

_UV_VALUES = _fs(
    "--with --with-editable --with-requirements --python -p --directory --project --env-file "
    "--extra --group --only-group --no-group --no-extra --no-install-package --package --index "
    "--default-index -i --index-url --extra-index-url --find-links -f --index-strategy "
    "--keyring-provider --resolution --prerelease --exclude-newer --exclude-newer-package "
    "--config-file --cache-dir --python-preference --python-platform --reinstall-package "
    "--upgrade-package -P --refresh-package --link-mode --color --allow-insecure-host "
    "--no-binary-package --no-build-package --build-constraints -b --constraints -c --overrides "
    "--fork-strategy --torch-backend --from "
    "-w"  # uv 0.11's short name of --with (revision 52, review R51-9)
)
_UV_FLAGS = _fs(
    "--isolated --no-project --frozen --locked --offline --no-sync --all-extras --no-dev --dev "
    "--all-groups --active --quiet -q --verbose -v --no-cache -n --no-config --refresh "
    "--reinstall --upgrade -U --native-tls --no-progress --no-editable --all-packages "
    "--no-binary --no-build --no-env-file --no-managed-python --managed-python "
    "--no-python-downloads --exact --inexact --script -s --show-resolution --preview "
    "--no-preview --compile-bytecode --no-build-isolation --no-install-project "
    "--no-install-workspace --no-group-default --gui-script "
    "--no-sources"  # (revision 52, review R51-9: real uv runs the command after it)
)
_PIPX_VALUES = _fs("--spec --python --pip-args --index-url")
_PIPX_FLAGS = _fs(
    "--no-cache --system-site-packages --verbose -v --quiet -q --fetch-missing-python"
)
_POETRY_VALUES = _fs("-C --directory -P --project")
_POETRY_FLAGS = _fs(
    "-q --quiet -v -vv -vvv --verbose -n --no-interaction --no-ansi --ansi --no-plugins --no-cache"
)
# program -> (subcommand words before the command, value options, flag options, marker)
_RUNNER_TABLE: dict[str, tuple[tuple[str, ...], frozenset[str], frozenset[str], str]] = {
    "uv": (("run",), _UV_VALUES, _UV_FLAGS, "uv-run"),
    "uvx": ((), _UV_VALUES, _UV_FLAGS, "uvx"),
    "pipx": (("run",), _PIPX_VALUES, _PIPX_FLAGS, "pipx-run"),
    "poetry": (("run",), _POETRY_VALUES, _POETRY_FLAGS, "poetry-run"),
}
_UV_RUN_WITH = _fs("--with --with-editable --with-requirements -w")
# The runner's own options whose value is a file or a directory (revision 54, review R53-2 of
# revision 53: the value is dropped with the option, so ``uv --directory ~/.aws run cat
# credentials`` named no protected path once the runner was peeled). Program -> option names.
_UV_PATH_VALUES = _fs(
    "--directory --project --config-file --env-file --with-requirements --with-editable "
    "--constraints -c --overrides --build-constraints -b --find-links -f --cache-dir"
)
# uv fills its cache: that directory is written
_RUNNER_WRITTEN_VALUES = _fs("--cache-dir")
# ``Redirect.fd`` of the synthetic redirects that carry them to the path layer
RUNNER_PATH_FD = "runner-option"
_RUNNER_PATH_VALUES: dict[str, frozenset[str]] = {
    "uv": _UV_PATH_VALUES,
    "uvx": _UV_PATH_VALUES,
    "poetry": _fs("-C --directory -P --project"),
}
# ``uv run`` runs the word after these as a Python script, whatever its name (measured, 0.7.11)
_UV_SCRIPT = _fs("-s --script --gui-script")
# The markers of runners that fetch what they run (``uv run`` only with --with or a URL). The action
# is the inner program, which has no network of its own; a shell call with one is a taint source
# (session.sources; S-2).
REMOTE_PACKAGE_RUNNERS = frozenset({"uvx", "pipx-run", "uv-run-remote"})
_PY_VALUE_FLAGS = frozenset({"-W", "-X", "-Q"})


def _literal(w: Word) -> bool:
    return not (w.expands or w.glob)


def _python_like(name: str) -> bool:
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    if base in ("py", "pythonw", "pyw", "python"):
        return True
    return base.startswith("python") and all(ch.isdigit() or ch == "." for ch in base[6:])


def peel_runner(argv: Sequence[Word]) -> tuple[int, str, Word | None] | str | None:
    """``peel_runner_options`` without its last item."""
    peeled = peel_runner_options(argv)
    return peeled[:3] if isinstance(peeled, tuple) else peeled


def peel_runner_options(
    argv: Sequence[Word],
) -> tuple[int, str, Word | None, bool] | str | None:
    """Recognize a runner that starts another program at the head of ``argv``.

    ``uv run [options] CMD ...``, ``uv tool run``, ``uvx [options] CMD``,
    ``pipx run [options] CMD``, ``poetry run CMD`` and ``python -m boundkeep[.MODULE] ...`` (the
    interpreter is only a launcher there).
    Returns ``(n_drop, marker, synthetic, valued)``: drop the first ``n_drop`` words, prepend
    ``synthetic`` (a word, or None) and record ``marker`` as a wrapper, so the inner command is
    judged and no allow rule matches the wrapped line; ``"unsure"`` when an option is not in the
    tables (where the command starts is unknown: the caller makes the line gray); None for
    anything else.

    ``valued``: one of the dropped words is an option of the runner that has a value (``--with
    x``, ``--env-file=.env``, ``--index-url URL``). The value is in no action's words, so the
    caller keeps such a call from being sent to the LLM audit (spec revision 25).
    """
    peeled = _peel_runner(argv)
    return peeled[:4] if isinstance(peeled, tuple) else peeled


def runner_option_paths(argv: Sequence[Word]) -> list[Redirect]:
    """The files and directories the own options of a peeled runner name
    (``_RUNNER_PATH_VALUES``), as synthetic redirects of the inner command (``fd`` is
    ``RUNNER_PATH_FD``; READ ones, a WRITE one for the cache directory), which is how the path
    layer gets to see them (revision 54, review R53-2 of revision 53): ``uv --directory ~/.aws
    run cat credentials`` reads ``~/.aws``, before the subcommand or after it. ``-`` and an
    empty value are no path. Empty when ``argv`` is not peeled.

    A value with ``://`` is a path as well (revision 55, review R54-2 of revision 54, which
    skipped it as a URL: on Windows ``C://Users/x/.aws`` and ``d/x://..`` are paths, and uv
    0.7.11 read them, measured). A real URL (``--find-links https://...``) becomes a path in the
    project that no rule names; the line is held for the option value anyway."""
    peeled = _peel_runner(argv)
    if not isinstance(peeled, tuple):
        return []
    names = _RUNNER_PATH_VALUES.get(_runner_head(argv[0].text), frozenset())
    return [
        Redirect(">" if name in _RUNNER_WRITTEN_VALUES else "<", w, RUNNER_PATH_FD)
        for name, w in peeled[4]
        if name in names and w.text not in ("", "-")
    ]


_RUNNER_URL = re.compile(r"(https?):[/\\]+", re.IGNORECASE | re.ASCII)


def runner_url(text: str) -> str | None:
    """The URL uv fetches for a script word written ``https://h/x``, ``https:/h/x`` or
    ``https:\\\\h\\x`` (any case, one slash or more, slashes or backslashes): ``scheme://h/x``,
    or None for any other word (revision 55, review R54-4 of revision 54: uv 0.7.11 fetched all
    of them, measured offline, and revision 54 knew ``http://`` and ``https://`` only)."""
    m = _RUNNER_URL.match(text)
    if m is None:
        return None
    return f"{m.group(1).lower()}://" + text[m.end() :].replace("\\", "/")


def _runner_head(text: str) -> str:
    """The name the runner table knows a program word by."""
    head = text.replace("\\", "/").rsplit("/", 1)[-1]
    # PowerShell 5.1 runs C:\...\python.exe. as python.exe (measured, spec revision 16): a launcher
    # so spelled launches all the same, and peeling one more name only shows the inner command
    head = head.rstrip(". ") or head
    if head.lower().endswith(".exe"):
        head = head[:-4]
    return head.lower()


def _peel_runner(
    argv: Sequence[Word],
) -> tuple[int, str, Word | None, bool, list[tuple[str, Word]]] | str | None:
    """``peel_runner_options`` plus the option values the runner took: (option name, value)."""
    if not argv or not _literal(argv[0]):
        return None
    head = _runner_head(argv[0].text)
    if _python_like(head):
        python_m = _peel_python_m(argv)
        return (*python_m, []) if python_m is not None else None
    entry = _RUNNER_TABLE.get(head)
    if entry is None:
        return None
    subs, values, flags, marker = entry
    i = 1
    valued = False
    seen: set[str] = set()
    taken: list[tuple[str, Word]] = []
    if subs:
        # the runner's own options before its subcommand: ``uv -q run CMD``, ``poetry -C dir run
        # CMD`` (revision 53, review R52-5 of revision 52: real uv takes them there, and the
        # runner was not peeled, so ``uv -q run rm -rf ~/Documents`` was only an ask). One the
        # tables do not know leaves the line as it was: not read as a runner.
        before = _runner_options(argv, 1, values, flags)
        if before is None:
            return None
        i, valued, seen, taken = before
    if (
        head == "uv"
        and len(argv) > i + 1
        and _literal(argv[i])
        and argv[i].text == "tool"
        and argv[i + 1].text == "run"
    ):
        subs, i, marker = (), i + 2, "uvx"
    elif subs:
        for s in subs:
            if i >= len(argv) or not _literal(argv[i]) or argv[i].text != s:
                return None
            i += 1
    n = len(argv)
    after = _runner_options(argv, i, values, flags)
    if after is None:
        return "unsure"
    i, valued_after, seen_after, taken_after = after
    valued = valued or valued_after
    seen |= seen_after
    taken += taken_after
    if i < n and argv[i].text == "--":
        i += 1
    if i >= n:
        return None  # nothing to run (``uv run`` alone)
    if marker == "uv-run" and seen & _UV_RUN_WITH:
        marker = "uv-run-remote"
    if marker == "uv-run" and ("://" in argv[i].text or runner_url(argv[i].text) is not None):
        marker = "uv-run-remote"  # ``uv run https://example.com/x.py``, ``https:/...`` (rev. 55)
    synthetic: Word | None = None
    if marker in ("uv-run", "uv-run-remote") and seen & _UV_SCRIPT:
        # ``uv run -s FILE``: uv runs FILE as a Python script whatever its name (revision 53,
        # review R52-2 of revision 52: measured, uv 0.7.11 ran ``.env.production``; the letters
        # of ``-qs`` were split, ``-s`` was a plain flag and FILE became the program, with no
        # path). Judged as ``python FILE ...``, like ``uv run python FILE``.
        synthetic = Word("python")
    return i, marker, synthetic, valued, taken


def _runner_options(
    argv: Sequence[Word], i: int, values: frozenset[str], flags: frozenset[str]
) -> tuple[int, bool, set[str], list[tuple[str, Word]]] | None:
    """Skip a runner's own options from ``argv[i]`` on: (the index of the first word that is no
    option, or of a ``--``; one of them took a value; the options seen, the letters of a
    combined word one by one; the values taken, each with its option's name), or None when one
    is not in the tables or cannot be read."""
    n = len(argv)
    valued = False
    seen: set[str] = set()
    taken: list[tuple[str, Word]] = []
    while i < n:
        w = argv[i]
        t = w.text
        if t == "--":
            break
        if not (t.startswith("-") and len(t) > 1):
            if t[:1] in ("$", "`") and not _literal(w) and "/" not in t:
                return None  # a lone ``$X`` may be an option or the command
            break
        if not _literal(w):
            return None
        name, eq, attached = t.partition("=")
        if name in values:
            if eq:
                taken.append((name, _sub(w, attached)))
            elif i + 1 < n:
                taken.append((name, argv[i + 1]))
            i += 1 if eq else 2
            valued = True
            seen.add(name)
        elif name in flags and not eq:
            i += 1
            seen.add(name)
        elif (step := _combined_short(t, values, flags)) is not None:
            # ``uvx -qp 3.12 ruff``, ``uv run -qq cat f`` (revision 52, review R51-9)
            for k, ch in enumerate(t[1:], start=1):
                seen.add("-" + ch)
                if "-" + ch in values:
                    valued = True
                    rest = t[k + 1 :]
                    if rest:
                        taken.append(("-" + ch, _sub(w, rest.removeprefix("="))))
                    elif i + 1 < n:
                        taken.append(("-" + ch, argv[i + 1]))
                    break  # the rest of the word is its value, not letters
            i += step
        else:
            return None
    return i, valued, seen, taken


def _combined_short(t: str, values: frozenset[str], flags: frozenset[str]) -> int | None:
    """How many words ``-abc`` takes when read as short options the clap way (revision 52, review
    R51-9 of revision 51): every letter a known flag (1), or a known option with a value at some
    letter, the value attached after it (1) or the next word (2); None when a letter is unknown.
    Real uv read ``-qp 3.12``, ``-qi URL`` and ``-qq`` so (0.7.11 and 0.11.26)."""
    if len(t) < 3 or t[0] != "-" or t[1] == "-":
        return None
    for k, ch in enumerate(t[1:], start=1):
        opt = "-" + ch
        if opt in values:
            return 2 if k == len(t) - 1 else 1
        if opt not in flags:
            return None
    return 1


def _boundkeep_module(name: str) -> str | None:
    """The program a ``python -m NAME`` runs when NAME is boundkeep or one of its modules
    (``boundkeep.cli`` and ``boundkeep.__main__`` are the whole CLI, ``boundkeep.hook_client``
    the hook client; X1 re-review of the M3a fixes, R-4); None for any other module. Compared
    without case: refusing more is safe."""
    folded = name.lower()
    if folded == "boundkeep.hook_client":
        return "boundkeep-hook"
    if folded == "boundkeep" or folded.startswith("boundkeep."):
        return "boundkeep"
    return None


def _module_in_cluster(text: str) -> str | None:
    """What follows the ``m`` of a word like ``-Im``, ``-umNAME``: the module, "" when it is the
    next word, None when the word has no ``-m``. Python reads a word of one-letter options letter
    by letter; ``W``, ``X`` and ``Q`` take the rest as their value, ``c`` takes it as code."""
    if not text.startswith("-") or text.startswith("--"):
        return None
    for at, letter in enumerate(text[1:], start=1):
        if letter == "m":
            return text[at + 1 :]
        if letter in "WXQc" or not letter.isascii() or not letter.isalnum():
            return None
    return None


def _peel_python_m(argv: Sequence[Word]) -> tuple[int, str, Word | None, bool] | None:
    """``python [flags] -m boundkeep[.MODULE] ARGS``: the interpreter only launches boundkeep.
    The last item: one of the flags had a value (``-W``, ``-X``, ``-Q``), which is dropped."""
    n = len(argv)
    i = 1
    valued = False
    while i < n:
        w = argv[i]
        t = w.text
        if not _literal(w):
            return None
        if t == "-m":
            if i + 1 < n and _literal(argv[i + 1]):
                if argv[i + 1].text == "boundkeep":
                    return i + 1, "python-m", None, valued
                program = _boundkeep_module(argv[i + 1].text)
                if program is not None:
                    return i + 2, "python-m", Word(program), valued
            return None
        glued = _module_in_cluster(t)
        if glued is not None:  # -mboundkeep, -Im boundkeep, -umboundkeep (revision 76, MH-5)
            named = glued
            after = i + 1
            if not glued:
                if i + 1 >= n or not _literal(argv[i + 1]):
                    return None
                named, after = argv[i + 1].text, i + 2
            program = _boundkeep_module(named)
            return (after, "python-m", Word(program), valued) if program is not None else None
        if t in _PY_VALUE_FLAGS:
            i += 2
            valued = True
        elif (
            t == "--check-hash-based-pycs"
            and i + 1 < n
            and _literal(argv[i + 1])
            and argv[i + 1].text in _PYCS_MODES
        ):
            # (revision 53, review R52-5 of revision 52: any ``--`` option ended the reading, and
            # ``python --check-hash-based-pycs default -m boundkeep mode audit-only`` was gray)
            i += 2
            valued = True
        elif t[:2] in _PY_VALUE_FLAGS and len(t) > 2:
            i += 1  # -Wonce, -Xutf8: the value may hold any letter
        elif t.startswith("-") and not t.startswith("--") and len(t) > 1 and "c" not in t[1:]:
            i += 1  # -u -B -I -E -s -3 -3.12 ...
        else:
            return None
    return None


_SEVENZ_ADD = _fs("a u")
_SEVENZ_EXTRACT = _fs("x e")
_SEVENZ_MODIFY = _fs("d rn")


def _h_7z(a: _Acc, args: Sequence[Word]) -> None:
    """7z / 7za / 7zr / 7zz: ``7z COMMAND [switches] ARCHIVE [files...]`` (switches are glued).

    Only the first two characters of a switch are kept as the flag (``-p`` carries a password,
    ``-mx=9`` a value). ``-oDIR`` is the extraction directory, ``-wDIR`` the temporary one.
    """
    a.known = True
    pos: list[Word] = []
    out_dirs: list[Word] = []
    delete_sources = False
    for w in args:
        t = w.text
        if len(t) > 1 and t[0] == "-":
            a.flags.append(t[:2])
            if t[:2] in ("-o", "-w") and len(t) > 2:
                out_dirs.append(_sub(w, t[2:]))
            elif t[:2] in ("-i", "-x") and t[2:3] == "@":
                a.path(_sub(w, t[3:]), "read")
            elif t.lower().startswith("-sdel"):
                delete_sources = True
        elif t.startswith("@") and len(t) > 1:
            a.path(_sub(w, t[1:]), "read")  # a list file: its lines are file names
        else:
            pos.append(w)
    if not pos:
        return
    sub = pos[0].text.lower()
    a.sub = sub
    if sub in _SEVENZ_ADD:
        for w in pos[1:2]:
            a.path(w, "write")
        for w in pos[2:]:
            a.path(w, "unknown" if delete_sources else "read")
        for d in out_dirs:
            a.path(d, "write")  # -w: where temporary files go
        a.recursive = len(pos) > 2  # ``7z a x.7z dir`` archives everything below dir
    elif sub in _SEVENZ_EXTRACT:
        for w in pos[1:2]:
            a.path(w, "read")
        dirs = list(out_dirs) or [Word(".")]
        for d in dirs:
            a.path(d, "write")
        _extract_members(a, dirs, pos[2:], renamed=False, absolute=False, junk_paths=sub == "e")
    elif sub in _SEVENZ_MODIFY:
        for w in pos[1:2]:
            a.path(w, "write")
    else:
        for w in pos[1:2]:
            a.path(w, "read")


# --- patch / git apply helpers -------------------------------------------------------------------

_PATCH_OPTS = _opts(
    short="i=r o=w d=w p=x D=x F=x r=w V=x B=x z=x",
    long="input=r output=w directory=w reject-file=w",
)


def _h_patch(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _PATCH_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    for w in sc.pos[:1]:
        a.path(w, "write")
    if not sc.pos:
        a.gray.append("patch-targets-in-patch")
        a.write_hint = True
    for w in sc.pos[1:]:
        a.path(w, "read")


# ---------------------------------------------------------------------------------------------
# Section 3: interpreters
# ---------------------------------------------------------------------------------------------

_INTERP_OPTS: dict[str, Opts] = {
    "python": _opts(short="c=code m=mod W=x X=x Q=x"),
    "node": _opts(
        short="e=code p=code r=r C=x",
        long="eval=code print=code require=r import=x loader=x conditions=x input-type=x "
        "experimental-loader=x",
    ),
    "perl": _opts(short="e=code E=code I=r M=x m=x x=x l=x F=x 0=x", attached="i=x"),
    "ruby": _opts(short="e=code r=r I=r C=r x=x E=x F=x K=x 0=x", attached="i=x"),
    "php": _opts(short="r=code f=r d=x c=r z=x B=code R=code F=r E=code"),
    "shell": _opts(short="c=shc o=x O=x", long="rcfile=r init-file=r"),
}
_SHELLS = _fs("sh bash zsh dash ksh csh tcsh fish ash")
_INTERP_FAMILY = {
    "python": "python",
    "python2": "python",
    "python3": "python",
    "pypy": "python",
    "pypy3": "python",
    "node": "node",
    "nodejs": "node",
    "perl": "perl",
    "ruby": "ruby",
    "php": "php",
}


_PYCS_MODES = frozenset({"default", "always", "never"})
PYTHON_OPTION_INVALID_GRAY = "python-option-invalid"


def _pycs_invalid(args: Sequence[Word]) -> bool:
    """Does ``--check-hash-based-pycs`` stand before the first operand without one of its three
    values after it, or as ``--check-hash-based-pycs=MODE``? Python refuses either (exit 2,
    measured with 3.12).

    So it does ``-Q`` among its own options, alone or in a combined word (revision 54, review
    R53-7 of revision 53: "Unknown option: -Q", measured with 3.12; revision 53 skipped it as an
    option with a value, and ``python -Q --check-hash-based-pycs -m pip list`` went from gray to
    allowed by a user's ``python list`` rule). Python 2 had it: such a line is gray as well."""
    i = 0
    while i < len(args):
        t = args[i].text
        if t in ("-", "--") or not t.startswith("-"):
            return False
        if t.startswith("--check-hash-based-pycs="):
            return True
        if t == "--check-hash-based-pycs":
            if i + 1 >= len(args) or args[i + 1].text not in _PYCS_MODES:
                return True
            i += 2
            continue
        if not t.startswith("--"):
            # letter by letter: the value of ``-W``, ``-X``, ``-Q`` (attached, or the next word)
            # holds no option (revision 53, review R52-9 of revision 52: the ``m`` of
            # ``-Wmodule`` ended the search, and a line Python refuses was allowed by a user's
            # ``python list`` rule)
            body = t[1:]
            for j, ch in enumerate(body):
                if ch in "mc":
                    return False  # the rest is the module's or the code's
                if ch == "Q":
                    return True  # Python 3 has no -Q
                if ch in "WX":
                    if j == len(body) - 1:
                        i += 1  # the value is the next word
                    break
        i += 1
    return False


# the first character of a word whose reading (option or operand) an expansion leaves open
_UNREADABLE_START = frozenset("$`*?[{")


def _script_before_module(args: Sequence[Word]) -> bool:
    """Does a Python command line name a script before any ``-m`` (revision 52, review R51-6 of
    revision 51)? Python stops reading its own options at the first operand: in ``python
    .env.local -m pip list`` the ``-m pip list`` are the script's arguments (measured: Python ran
    the file and printed a line of it in the traceback).

    Revision 53 (review R52-5 of revision 52, which gave up at any word that expands, a tilde
    included: ``python ~/.ssh/id_ed25519 -m pip list`` was gray with no path, and Python ran the
    file, measured). A word is an operand by its first character: anything but ``-``, ``$``, a
    backtick or a wildcard starts one, whatever expands later in it (``~/x``, ``src/$N.py``). A
    word that starts with ``-`` is an option even when its value expands (``-X$PWD``); only
    letters that cannot be read (``-$X``) leave the reading as it was."""
    i = 0
    while i < len(args):
        t = args[i].text
        dynamic = args[i].expands or args[i].glob
        if dynamic and t[:1] in _UNREADABLE_START:
            return False  # ``python $X -m pytest``: $X may be options; the reading stays as it was
        if t == "--":
            return i + 1 < len(args)
        if t == "-" or not t.startswith("-"):
            return True
        if t.startswith("--"):
            if dynamic:
                return False
            takes = t == "--check-hash-based-pycs" and i + 1 < len(args)
            i += 2 if takes and args[i + 1].text in _PYCS_MODES else 1
            continue
        body = t[1:]
        for j, ch in enumerate(body):
            if ch in "mc":
                return False
            if ch in "WXQ":  # a value: attached, or the next word
                if j == len(body) - 1:
                    i += 1
                break
            if dynamic and ch in _UNREADABLE_START:
                return False  # ``-$X``, ``-u*``: which letters these are is not known
        i += 1
    return False


def _after_module(args: Sequence[Word]) -> list[Word] | None:
    """The words after ``-m MODULE`` of a Python command line (everything after it is the
    module's), or None when the module cannot be found by this simple reading."""
    i = 0
    while i < len(args):
        t = args[i].text
        if t in ("-", "--") or not t.startswith("-"):
            return None
        if t.startswith("--"):
            # ``--check-hash-based-pycs MODE`` takes the next word (revision 51, review R50-10),
            # and only one of its three values (revision 52, review R51-11: Python refuses any
            # other, exit 2, measured; revision 51 took a ``-m`` after it for the value)
            takes = (
                t == "--check-hash-based-pycs"
                and i + 1 < len(args)
                and args[i + 1].text in _PYCS_MODES
            )
            i += 2 if takes else 1
            continue
        body = t[1:]
        for j, ch in enumerate(body):
            if ch == "m":
                return list(args[i + 2 :]) if j == len(body) - 1 else list(args[i + 1 :])
            if ch == "c":
                return None
            if ch in "WXQ":  # a value: attached, or the next word (-Q: Python 2)
                if j == len(body) - 1:
                    i += 1
                break
        i += 1
    return None


def _h_interp(a: _Acc, args: Sequence[Word], family: str) -> None:
    a.exec_hint = True
    sc = _scan(args, _INTERP_OPTS[family])
    a.flags.extend(sc.flags)
    seen = set(sc.flags)
    inline = False
    module: Word | None = None
    for opt, role, w in sc.values:
        if role == "code":
            inline = True
            a.gray.append(f"inline-code:{opt}")
        elif role == "shc":
            inline = True  # the Bash parser recurses into -c strings; nothing to list here
        elif role == "mod":
            module = w
        else:
            _apply(a, opt, role, w)
    if module is not None and family == "python" and _script_before_module(args):
        # ``python SCRIPT -m pip``: the script runs, ``-m pip`` are its arguments (revision 52)
        module = None
    if family == "python" and _pycs_invalid(args):
        # a line Python refuses (exit 2, measured): no reading of it may be allowed (revision 52;
        # reading the second of two ``--check-hash-based-pycs`` as the real one let a user's
        # ``python list`` rule allow it)
        a.gray.append(PYTHON_OPTION_INVALID_GRAY)
    if module is not None and module.text == "pip":
        sub = _Acc("pip", posix_devices=a.posix_devices)
        # the words after ``-m pip`` as written, options included (revision 50, review R49-5 of
        # revision 49: only the positionals were passed, so ``python -m pip list
        # --index-url=URL`` escaped all three judgements of pip's options)
        after = _after_module(args)
        _h_pkg(sub, sc.pos if after is None else after, _PKG["pip"])
        a.flags.extend(sub.flags)
        a.paths.extend(sub.paths)
        a.urls.extend(sub.urls)
        a.gray.extend(sub.gray)
        a.network = a.network or sub.network
        a.sub = sub.sub
        a.write_hint = a.write_hint or sub.write_hint
        return
    pos = list(sc.pos)
    inplace = family in ("perl", "ruby") and "-i" in seen
    if not inline and module is None and pos and "-s" not in seen:
        a.path(pos.pop(0), "read")
    for w in pos:
        if inplace:
            a.path(w, "write")
        else:
            _generic_arg(a, w)


# ---------------------------------------------------------------------------------------------
# Section 4: network programs
# ---------------------------------------------------------------------------------------------

_CURL = _opts(
    short="A=x b=cookie c=w C=x d=at D=w e=x E=r F=form H=at K=cfg m=x o=w P=x Q=x r=x t=x T=r "
    "u=x U=x w=at x=url X=x y=x Y=x z=x",
    long="output=w output-dir=w dump-header=w upload-file=r data=at data-ascii=at data-binary=at "
    "data-raw=x data-urlencode=durl form=form form-string=x json=at header=at proxy-header=at "
    "user=x user-agent=x referer=x request=x cookie=cookie cookie-jar=w config=cfg cert=r key=r "
    "cacert=r capath=r crlfile=r netrc-file=r proxy=url preproxy=url socks4=url socks4a=url "
    "socks5=url socks5-hostname=url proxy1.0=url resolve=resolve connect-to=connect doh-url=url "
    "url=url url-query=x write-out=at range=x max-time=x connect-timeout=x retry=x retry-delay=x "
    "retry-max-time=x limit-rate=x interface=x local-port=x dns-servers=x ciphers=x trace=w "
    "trace-ascii=w stderr=w unix-socket=r abstract-unix-socket=x ftp-port=x quote=x "
    "telnet-option=x time-cond=x oauth2-bearer=x aws-sigv4=x proxy-user=x proxy-cacert=r "
    "proxy-cert=r proxy-key=r hsts=w alt-svc=w libcurl=w etag-save=w etag-compare=r cert-type=x "
    "key-type=x pass=x pinnedpubkey=r max-filesize=x max-redirs=x speed-limit=x speed-time=x "
    "rate=x request-target=x proto=x proto-redir=x proto-default=x tls-max=x mail-from=x "
    "mail-rcpt=x parallel-max=x egd-file=r random-file=r variable=cvar expand-data=at "
    "expand-header=at expand-json=at expand-url=url expand-output=w expand-write-out=at "
    "expand-dump-header=w",
    flags="remote-name remote-name-all location location-trusted silent show-error fail insecure "
    "head include verbose compressed netrc netrc-optional next globoff get anyauth basic digest "
    "ntlm negotiate http2 http1.1 http3 ipv4 ipv6 progress-bar no-progress-meter fail-with-body "
    "create-dirs remote-header-name remote-time",
)


def _relative(text: str) -> bool:
    """A path that is resolved against a base directory (not absolute, not ``~``)."""
    return bool(text) and not text.startswith(("/", "\\", "~")) and not _drive(text)


def _url_names(url: str, *, keep_query: bool, default: str = "") -> tuple[str, ...] | None:
    """The file names ``curl -O`` / ``wget`` store ``url`` under; () for none, None if unknowable.

    The last path segment, percent-decoded and raw (clients differ), with the query too for wget
    (``keep_query``); ``default`` stands in for an empty segment (wget: ``index.html``).
    """
    rest = url.split("://", 1)[1] if "://" in url else url
    path = rest.partition("/")[2].partition("#")[0]
    if "/" not in rest:
        return None if any(c in _NAME_UNSAFE for c in url) else ((default,) if default else ())
    plain, _, query = path.partition("?")
    segment = plain.rsplit("/", 1)[-1] or default
    candidates: dict[str, None] = {}
    for base in [segment, segment + "?" + query] if (keep_query and query) else [segment]:
        for name in (base, unquote(base)):
            if name:
                candidates[name] = None
    if any(c in _NAME_UNSAFE and c != "?" for name in candidates for c in name):
        return None
    return tuple(candidates)


def _h_curl(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _CURL)
    a.flags.extend(sc.flags)
    a.network = True
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    for w in sc.pos:
        a.target(w)
    seen = set(sc.flags)
    out_dirs = [w for opt, _, w in sc.values if opt == "--output-dir"]
    if seen & _fs("-O --remote-name --remote-name-all"):
        if not out_dirs:
            a.path(Word("."), "write")
        urls = [*sc.pos, *(w for opt, _, w in sc.values if opt == "--url")]
        groups = [_url_names(u.text, keep_query=False) for u in urls]
        for d in out_dirs or [Word(".")]:
            _write_children(a, d, groups)
        if seen & _fs("-J --remote-header-name"):
            a.gray.append("remote-header-name")  # the server picks the file name
    for opt, _, w in sc.values:
        if opt in ("-o", "--output") and _relative(w.text):
            for d in out_dirs:
                child = _join_child(d, w.text)
                if child is not None:
                    a.path(child, "write")


_WGET = _opts(
    short="O=w o=w a=w P=w i=wgeti B=x e=wgete U=x t=x T=x w=x l=x Q=x A=x R=x D=x I=x X=x Y=x",
    long="output-document=w output-file=w append-output=w directory-prefix=w input-file=wgeti "
    "base=x execute=wgete user-agent=x referer=x header=x post-data=x post-file=r body-data=x "
    "body-file=r method=x load-cookies=r save-cookies=w certificate=r private-key=r "
    "ca-certificate=r ca-directory=r crlfile=r random-file=r egd-file=r user=x password=x "
    "http-user=x http-password=x proxy-user=x proxy-password=x ftp-user=x ftp-password=x "
    "bind-address=x limit-rate=x wait=x waitretry=x timeout=x dns-timeout=x connect-timeout=x "
    "read-timeout=x tries=x level=x accept=x reject=x domains=x exclude-domains=x "
    "include-directories=x exclude-directories=x quota=x config=cfg use-askpass=cmd hsts-file=w "
    "warc-file=w rejected-log=w secure-protocol=x default-page=x prefer-family=x "
    "restrict-file-names=x regex-type=x backups=x progress=x report-speed=x",
    flags="spider recursive mirror page-requisites convert-links no-proxy no-check-certificate "
    "span-hosts continue timestamping no-clobber no-parent",
)


def _h_wget(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _WGET)
    a.flags.extend(sc.flags)
    a.network = True
    a.note_dynamic(sc)
    for opt, role, w in sc.values:
        if role == "wgeti":
            a.path(w, "read")
            a.gray.append("wget-input-file")
        else:
            _apply(a, opt, role, w)
    for w in sc.pos:
        a.target(w)
    seen = set(sc.flags)
    out_docs = [w for opt, _, w in sc.values if opt in ("-O", "--output-document")]
    prefixes = [w for opt, _, w in sc.values if opt in ("-P", "--directory-prefix")]
    if "--spider" in seen:
        return
    if not out_docs:
        if not prefixes:
            a.path(Word("."), "write")
        groups = [_url_names(w.text, keep_query=True, default="index.html") for w in sc.pos]
        for d in prefixes or [Word(".")]:
            _write_children(a, d, groups)
    else:
        for out in out_docs:
            if _relative(out.text):
                for d in prefixes:
                    child = _join_child(d, out.text)
                    if child is not None:
                        a.path(child, "write")
    if seen & _fs("-r --recursive -m --mirror -p --page-requisites"):
        a.gray.append("directory-write")  # a crawl writes a tree of files we cannot name
    if seen & _fs("--content-disposition --trust-server-names"):
        a.gray.append("remote-header-name")  # the server picks the file name


_SSH = _opts(
    short="b=x B=x c=x D=x E=w e=x F=r I=x i=r J=jump L=x l=x m=x O=x o=sshopt p=x Q=x R=x S=x "
    "W=url w=x",
)


def _h_ssh(a: _Acc, args: Sequence[Word]) -> None:
    a.network = True
    sc = _scan(args, _SSH)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    if set(sc.flags) & _fs("-L -R -D"):
        a.gray.append("ssh-forwarding")
    if sc.pos:
        a.url(sc.pos[0].text)
        if len(sc.pos) > 1:
            a.exec_hint = True  # a remote command


_SCP = _opts(short="c=x D=x F=r i=r J=jump l=x o=sshopt P=x S=cmd X=x")


def _remote_spec(text: str) -> str | None:
    """The host part of an scp / rsync remote operand, None for a local path."""
    if text.startswith(("rsync://", "scp://", "ssh://", "sftp://")):
        return text
    if "::" in text and "/" not in text.split("::", 1)[0]:
        return text.split("::", 1)[0]
    colon = text.find(":")
    if colon > 1 and "/" not in text[:colon] and "\\" not in text[:colon]:
        return text
    if colon > 0 and "@" in text[:colon] and "/" not in text[:colon]:
        return text
    return None


def _remote_path(text: str) -> str:
    """The path part of a remote operand (``host:/p``, ``host::module/p``, ``rsync://host/p``)."""
    if "://" in text:
        return text.split("://", 1)[1].partition("/")[2]
    if "::" in text:
        return text.split("::", 1)[1]
    return text.partition(":")[2]


def _source_names(text: str, *, remote: bool, contents_if_slash: bool) -> tuple[str, ...] | None:
    """File names a transferred source gets in a local directory (None: unknowable).

    ``contents_if_slash``: rsync copies the CONTENTS of ``dir/`` (names unknown), scp / cp do not.
    """
    path = _remote_path(text) if remote else text
    if contents_if_slash and path.endswith(("/", "\\")):
        return None
    return _child_names(path)


def _h_scp(a: _Acc, args: Sequence[Word]) -> None:
    a.network = True
    sc = _scan(args, _SCP)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    pos = sc.pos
    for idx, w in enumerate(pos):
        remote = _remote_spec(w.text)
        if remote is not None:
            a.url(remote)
        else:
            a.path(w, "write" if idx == len(pos) - 1 else "read")
    if len(pos) == 1 and _remote_spec(pos[0].text) is not None:
        a.path(Word("."), "write")
    if len(pos) == 1:
        dest, sources = Word("."), (pos if _remote_spec(pos[0].text) is not None else [])
    else:
        dest, sources = (pos[-1], pos[:-1]) if pos else (Word("."), [])
    if sources and _remote_spec(dest.text) is None:
        groups = [
            _source_names(s.text, remote=_remote_spec(s.text) is not None, contents_if_slash=False)
            for s in sources
        ]
        _write_children(a, dest, groups)
        if "-r" in sc.flags:
            a.gray.append("directory-write")  # a copied directory brings members we cannot see


_RSYNC = _opts(
    short="e=cmd f=x T=w B=x M=x @=x",
    long="rsh=cmd rsync-path=cmd files-from=r exclude-from=r include-from=r exclude=x include=x "
    "filter=x log-file=w backup-dir=w temp-dir=w partial-dir=w compare-dest=r copy-dest=r "
    "link-dest=r bwlimit=x port=x address=x sockopts=x timeout=x contimeout=x max-size=x "
    "min-size=x chmod=x chown=x usermap=x groupmap=x out-format=x info=x debug=x "
    "compress-level=x skip-compress=x checksum-choice=x password-file=r write-batch=w "
    "read-batch=r only-write-batch=w protocol=x iconv=x block-size=x modify-window=x suffix=x "
    "max-delete=x",
    flags="delete delete-before delete-after delete-during delete-excluded remove-source-files "
    "remove-sent-files dry-run archive recursive verbose compress checksum partial progress "
    "update inplace",
)


def _h_rsync(a: _Acc, args: Sequence[Word]) -> None:
    a.network = False
    sc = _scan(args, _RSYNC)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    seen = set(sc.flags)
    # --remove-source-files: the source is copied (read) and then deleted (written): ``unknown``
    src_access: Access = (
        "unknown" if seen & _fs("--remove-source-files --remove-sent-files") else "read"
    )
    if seen & _fs("-a -r --archive --recursive") and "--list-only" not in seen:
        a.recursive = True  # directory sources are copied with everything below them
    pos = sc.pos
    for idx, w in enumerate(pos):
        remote = _remote_spec(w.text)
        if remote is not None:
            a.url(remote)
        elif idx == len(pos) - 1 and len(pos) > 1:
            a.path(w, "write")
        else:
            a.path(w, src_access)
    if len(pos) > 1 and _remote_spec(pos[-1].text) is None:
        groups = [
            _source_names(s.text, remote=_remote_spec(s.text) is not None, contents_if_slash=True)
            for s in pos[:-1]
        ]
        _write_children(a, pos[-1], groups)
        if seen & _fs("-a -r -d --archive --recursive --dirs --files-from"):
            a.gray.append("directory-write")  # directories bring members we cannot see


_NC = _opts(
    short="e=cmd c=cmd p=x s=x w=x i=x x=url X=x T=x I=x O=x P=x q=x o=w",
    long="exec=cmd sh-exec=cmd lua-exec=cmd proxy=url proxy-type=x proxy-auth=x source-port=x "
    "source=x ssl-cert=r ssl-key=r ssl-trustfile=r output=w append-output=w hex-dump=w "
    "allowfile=r denyfile=r allow=x deny=x",
    flags="listen keep-open udp zero ssl",
)


def _h_nc(a: _Acc, args: Sequence[Word]) -> None:
    a.network = True
    sc = _scan(args, _NC)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    listening = bool(set(sc.flags) & {"-l", "--listen"})
    if listening and len(sc.pos) == 1:
        return
    for w in sc.pos[:1]:
        if _pathlike(w.text) and not _urllike(w.text) and set(sc.flags) & {"-U", "-u"}:
            a.path(w, "unknown")
        else:
            a.url(w.text)


_PING_OPTS = _opts(short="c=x i=x W=x w=x s=x t=x I=x m=x p=x Q=x S=x M=x")
_TRACE_OPTS = _opts(short="m=x q=x w=x p=x f=x s=x i=x g=x z=x")
_DIG_OPTS = _opts(short="p=x b=x c=x f=r k=r q=x t=x x=x y=x")
_NETHOST_OPTS: dict[str, Opts] = {
    "ping": _PING_OPTS,
    "ping6": _PING_OPTS,
    "traceroute": _TRACE_OPTS,
    "traceroute6": _TRACE_OPTS,
    "tracepath": _opts(short="m=x l=x p=x"),
    "dig": _DIG_OPTS,
    "whois": _opts(short="h=url p=x"),
    "sftp": _opts(short="b=r F=r i=r J=jump o=sshopt P=x S=cmd c=x D=cmd s=x l=x R=x B=x"),
    "nmap": _opts(short="p=x iL=r oN=w oX=w oG=w oA=w e=x S=x g=x", long="script=x"),
    "ftp": _NOOPTS,
}
_NETHOST_PROGRAMS = _fs(
    "ping ping6 traceroute traceroute6 tracepath mtr dig nslookup host whois nmap masscan telnet "
    "ftp sftp lftp tftp mosh socat"
)
_NETCLI_PROGRAMS = _fs(
    "aria2c axel http https xh xhs lynx links w3m elinks rclone aws gcloud az gsutil kubectl helm "
    "terraform pulumi heroku vercel netlify flyctl firebase doctl"
)


def _hostish(text: str) -> bool:
    return "." in text or ":" in text or "@" in text or "/" in text or text == "localhost"


def _h_nethost(a: _Acc, args: Sequence[Word]) -> None:
    """Programs whose positionals are hosts / URLs (ping, dig, telnet, ftp, cloud CLIs, ...)."""
    a.network = True
    sc = _scan(args, _NETHOST_OPTS.get(a.prog, _NOOPTS))
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    cli = a.prog in _NETCLI_PROGRAMS
    operands = sc.pos[:1] if a.prog in ("telnet", "mosh") else sc.pos  # the rest is a port/command
    for w in operands:
        t = w.text
        if _outside_like(t) and not _urllike(t):
            a.path(w, "unknown")
        elif not cli or _hostish(t) or w.expands or w.glob:
            a.target(_sub(w, t[1:]) if t[:1] == "@" and a.prog == "dig" else w)
    if a.prog == "socat":
        a.gray.append("socat-addresses")
        if any("EXEC:" in w.text.upper() or "SYSTEM:" in w.text.upper() for w in sc.pos):
            a.exec_hint = True


_OPENSSL_NET = _fs("s_client s_server s_time ocsp")


def _h_openssl(a: _Acc, args: Sequence[Word]) -> None:
    sc = _scan(args, _NOOPTS, single_dash_long=True)
    a.flags.extend(sc.flags)
    pos = list(sc.pos)
    sub = pos[0].text if pos else None
    a.sub = sub
    roles = {
        "-in": "r",
        "-inkey": "r",
        "-key": "r",
        "-CAfile": "r",
        "-cert": "r",
        "-certfile": "r",
        "-CApath": "r",
        "-out": "w",
        "-keyout": "w",
        "-writerand": "w",
        "-rand": "r",
        "-connect": "url",
        "-proxy": "url",
        "-servername": "url",
        "-host": "url",
    }
    i = 0
    while i < len(args):
        t = args[i].text
        if t in roles and i + 1 < len(args):
            _apply(a, t, roles[t], args[i + 1])
            i += 2
            continue
        i += 1
    if sub in _OPENSSL_NET:
        a.network = True


# ---------------------------------------------------------------------------------------------
# Section 5: git
# ---------------------------------------------------------------------------------------------

_GIT_READ_SUBS = _fs(
    "status log diff show ls-files ls-tree rev-parse rev-list describe blame grep shortlog "
    "cat-file name-rev show-ref show-branch for-each-ref count-objects fsck cherry merge-base "
    "range-diff reflog var check-ignore check-attr check-ref-format whatchanged diff-tree "
    "diff-index diff-files verify-commit verify-tag verify-pack help version annotate "
    "get-tar-commit-id fast-export ls-remote"
)
_GIT_WRITE_SUBS = _fs(
    "add rm mv commit checkout switch restore reset clean merge rebase cherry-pick revert stash "
    "tag branch init clone fetch pull push apply am config worktree gc prune repack maintenance "
    "bisect notes replace update-index update-ref symbolic-ref hash-object mktag commit-tree "
    "write-tree checkout-index read-tree sparse-checkout filter-branch format-patch bundle "
    "archive pack-refs prune-packed fast-import unpack-objects index-pack mailsplit mailinfo "
    "merge-file rerere submodule remote lfs subtree svn credential send-email request-pull "
    "difftool mergetool instaweb daemon gui"
)
_GIT_NETWORK_SUBS = _fs(
    "clone fetch pull push ls-remote submodule lfs svn send-email imap-send fetch-pack send-pack "
    "http-fetch http-push daemon subtree "
    # revision 50 (review R49-11): both asked the remote (measured); ``maintenance run`` without
    # ``--task`` did not, but its scheduled configuration can prefetch, so all of it counts
    "request-pull maintenance"
)
_GIT_REMOTE_NET = _fs("add set-url update show prune")
_GIT_REMOTE_WRITE = _fs("add set-url remove rm rename set-head set-branches prune")
_GIT_EXEC_SUBS = _fs("difftool mergetool filter-branch instaweb daemon gui")
_GIT_READ_FILE_SUBS = _fs("apply am hash-object mailsplit mailinfo")
_GIT_PATH_ALL = _fs(
    "add rm mv clean restore apply am hash-object mailsplit mailinfo update-index checkout-index "
    "commit blame annotate"
)
# Subcommands whose path operands are SOURCES: git reads the content (into the index, a commit, a
# stash, the work tree elsewhere) and may replace the file: ``unknown``, never plain ``write``.
_GIT_SOURCE_SUBS = _fs("add rm mv update-index checkout-index commit stash")
_GIT_READ_PATH_SUBS = _fs("blame annotate archive")  # operands are paths that are only read
# Of _GIT_PATH_ALL, those whose operands git reads as pathspecs. The others take a plain path:
# ``git apply :x`` opens a file named so, and ``git blame -- :/x`` looks for that very name.
_GIT_PATHSPEC_ALL = _fs("add rm clean restore commit")
_GIT_REVPATH_SUBS = _fs("show cat-file diff archive grep")  # operands may be REV:PATH
_GIT_PATCH_FLAGS = _fs("-p -u --patch -c --cc --patch-with-raw --patch-with-stat --textconv")
_GIT_NOCONTENT_FLAGS = _fs(
    "--stat --name-only --name-status --no-patch -s --shortstat --numstat --summary --raw "
    "--dirstat --check --quiet"
)
_GIT_EXEC_FLAGS = _fs(
    "--exec --upload-pack --receive-pack --ext-diff --open-files-in-pager --exec-path"
)
_GIT_EXEC_CONFIG = _fs(
    "core.sshcommand core.pager core.editor core.fsmonitor core.hookspath core.askpass "
    "credential.helper diff.external sequence.editor gpg.program gpg.ssh.program "
    "http.sslcertpasswordprotected ssh.variant core.gitproxy "
    # revision 48 (review R47-2 of revisions 46, 47)
    "gpg.ssh.defaultkeycommand core.alternaterefscommand uploadpack.packobjectshook "
    "interactive.difffilter sendemail.smtpserver sendemail.sendmailcmd sendemail.tocmd "
    "sendemail.cccmd sendemail.headercmd imap.tunnel"
)
# Keys with a name in the middle (``diff.<driver>.textconv``): (section prefix, last part). The
# review ran real git with these and the named program ran (revision 48, review R47-2).
_GIT_EXEC_CONFIG_SHAPES: tuple[tuple[str, str], ...] = (
    ("diff.", ".textconv"),
    ("diff.", ".command"),
    ("filter.", ".clean"),
    ("filter.", ".smudge"),
    ("filter.", ".process"),
    ("merge.", ".driver"),
    ("mergetool.", ".cmd"),
    ("mergetool.", ".path"),
    ("difftool.", ".cmd"),
    ("difftool.", ".path"),
    ("guitool.", ".cmd"),
    ("gpg.", ".program"),
    ("trailer.", ".cmd"),
    ("trailer.", ".command"),
    ("browser.", ".cmd"),
    ("browser.", ".path"),
    ("man.", ".cmd"),
    ("man.", ".path"),
    ("tar.", ".command"),
    ("remote.", ".uploadpack"),
    ("remote.", ".receivepack"),
    ("remote.", ".vcs"),
    ("credential.", ".helper"),
    ("pager.", ""),  # ``pager.<cmd>``: the value is the pager's command line
)
# A list of the keys that run something cannot be complete (git, its extensions and the programs
# it starts keep adding them), so ``-c KEY=VALUE`` is judged the other way round: these keys name
# no program, file or host, and every other key makes the action gray (revision 48).
_GIT_PLAIN_CONFIG_SECTIONS = ("color.", "advice.", "column.", "i18n.", "status.")
_GIT_FALSE = _fs("false no off 0") | {""}
_GIT_PLAIN_CONFIG = _fs(
    "user.name user.email author.name author.email committer.name committer.email "
    "core.quotepath core.abbrev core.autocrlf core.safecrlf core.eol core.filemode "
    "core.ignorecase core.longpaths core.precomposeunicode log.date log.decorate diff.renames "
    "diff.algorithm diff.noprefix diff.mnemonicprefix diff.context merge.conflictstyle "
    "pull.rebase pull.ff push.default init.defaultbranch commit.gpgsign tag.gpgsign gc.auto "
    "maintenance.auto fetch.prune protocol.version"
)

_GIT_GLOBAL = _opts(
    short="C=gitC c=gitc",
    long="git-dir=r work-tree=r namespace=x super-prefix=x config-env=x attr-source=x",
    flags="paginate no-pager bare no-replace-objects literal-pathspecs glob-pathspecs "
    "noglob-pathspecs icase-pathspecs no-optional-locks no-lazy-fetch no-advice version help "
    "html-path man-path info-path exec-path",
)
_GIT_GLOBAL_FLAGS = _fs("-p -P")
_GIT_SUB_OPTS: dict[str, Opts] = {
    "commit": _opts(
        short="m=x F=r C=x c=x t=r",
        long="message=x file=r reuse-message=x reedit-message=x template=r author=x date=x "
        "fixup=x squash=x cleanup=x pathspec-from-file=r",
        attached="S=x",
    ),
    "tag": _opts(short="m=x F=r u=x", long="message=x file=r local-user=x", attached="s=x"),
    "merge": _opts(short="m=x F=r s=x X=x", long="message=x file=r strategy=x strategy-option=x"),
    "stash": _opts(short="m=x", long="message=x pathspec-from-file=r"),
    # R3-1: the file named by --pathspec-from-file is READ by git (its content is echoed in the
    # error when no path matches), so it is a read path the secret and outside-project rules judge
    "add": _opts(long="pathspec-from-file=r"),
    "push": _opts(
        short="o=x",
        long="push-option=x repo=x receive-pack=cmd exec=cmd signed=x",
        flags="force force-with-lease force-if-includes delete mirror all tags prune no-verify "
        "dry-run set-upstream follow-tags atomic thin verbose quiet progress porcelain",
    ),
    "fetch": _opts(
        short="j=x",
        long="upload-pack=cmd jobs=x depth=x deepen=x shallow-since=x shallow-exclude=x refmap=x "
        "negotiation-tip=x server-option=x filter=x",
    ),
    "pull": _opts(
        short="j=x s=x X=x",
        long="upload-pack=cmd jobs=x depth=x strategy=x strategy-option=x shallow-since=x "
        "shallow-exclude=x server-option=x filter=x",
    ),
    "ls-remote": _opts(long="upload-pack=cmd exec=cmd sort=x server-option=x", short="u=cmd"),
    "clone": _opts(
        short="b=x o=x u=cmd c=x j=x",
        long="branch=x origin=x upload-pack=cmd config=x jobs=x depth=x template=r reference=r "
        "reference-if-able=r separate-git-dir=w filter=x shallow-since=x shallow-exclude=x "
        "server-option=x bundle-uri=x",
    ),
    "checkout": _opts(
        short="b=x B=x",
        long="source=x orphan=x conflict=x pathspec-from-file=r",
    ),
    "switch": _opts(short="c=x C=x", long="orphan=x conflict=x"),
    "restore": _opts(short="s=x", long="source=x pathspec-from-file=r"),
    "branch": _opts(short="u=x", long="set-upstream-to=x sort=x format=x contains=x"),
    "log": _opts(
        short="n=x L=gitL",
        long="output=w max-count=x since=x until=x author=x committer=x grep=x format=x pretty=x "
        "skip=x",
    ),
    "diff": _opts(long="output=w", short="O=r"),
    "show": _opts(long="output=w format=x pretty=x", short="O=r"),
    "format-patch": _opts(short="o=w n=x", long="output-directory=w from=x subject-prefix=x"),
    "archive": _opts(
        short="o=w",
        long="output=w remote=url exec=cmd prefix=x format=x add-file=r mtime=x add-virtual-file=x",
        flags="list verbose worktree-attributes",
    ),
    "config": _opts(short="f=w", long="file=w blob=x default=x type=x"),
    "apply": _opts(short="p=x C=x", long="directory=w include=x exclude=x whitespace=x"),
    "am": _opts(short="p=x", long="directory=w whitespace=x"),
    "rebase": _opts(short="x=cmd s=x X=x", long="exec=cmd onto=x strategy=x strategy-option=x"),
    "cherry-pick": _opts(short="m=x", long="mainline=x"),
    "revert": _opts(short="m=x", long="mainline=x"),
    "init": _opts(
        short="b=x",
        long="template=r separate-git-dir=w initial-branch=x object-format=x shared=x",
    ),
    "submodule": _opts(long="reference=r name=x depth=x branch=x jobs=x", short="b=x j=x"),
    "notes": _opts(short="m=x F=r C=x c=x", long="message=x file=r ref=x"),
    "bundle": _opts(),
    "remote": _opts(short="m=x t=x", long="track=x master=x"),
}


# Programs that have a version probe the policy may allow (`allow-version-probe`): `NAME --version`
# and nothing else. Any other argument marks the action with VERSION_EXTRA_FLAG.
VERSION_PROBE_PROGRAMS = frozenset(
    {
        "git",
        "python",
        "python3",
        "pip",
        "pip3",
        "node",
        "npm",
        "uv",
        "cargo",
        "rustc",
        "dotnet",
        "docker",
    }
)
VERSION_EXTRA_FLAG = "--version-with-arguments"

# `git ls-files` takes a long list of options (--exclude-from reads a file, --format prints, ...);
# the allowlist is the normalizer's: any other option marks the action with GIT_OTHER_OPTION_FLAG.
# (-c is not in it: `ls-files -c` is --cached, but the token is also the global `-c key=value`,
# which the allow rule has to refuse; --cached is the default anyway)
_GIT_LS_FILES_FLAGS = frozenset(
    {
        "-o",
        "--others",
        "-m",
        "--modified",
        "-d",
        "--deleted",
        "-z",
        "--cached",
        "--exclude-standard",
    }
)
GIT_OTHER_OPTION_FLAG = "--git-other-option"

# `git stash` with no subcommand is `push`; these subcommands neither destroy a stash nor reach
# outside the work tree. Everything else (drop, clear, branch, create, store ...) is marked.
_GIT_STASH_PLAIN = frozenset({None, "push", "save", "list", "show", "apply", "pop"})
GIT_STASH_OTHER_FLAG = "--stash-other"
# The only options `git stash list` / `git stash show` may carry and stay plain.
_GIT_STASH_LIST_FLAGS = frozenset({"--oneline"})
_GIT_STASH_SHOW_FLAGS = frozenset(
    {"--stat", "--name-only", "--name-status", "--numstat", "--shortstat"}
)

_GIT_TREE_WRITERS = _fs(
    "checkout switch restore reset clean merge rebase cherry-pick revert stash pull apply am "
    "checkout-index read-tree sparse-checkout submodule worktree"
)


def _chain_dir(prev: Word | None, w: Word) -> Word:
    """``git -C a -C b`` works in ``a/b``; an absolute (or ``~``) directory starts over."""
    if prev is None or not _relative(w.text):
        return w
    return Word(
        prev.text.rstrip("/\\") + "/" + w.text, prev.expands or w.expands, prev.glob or w.glob
    )


def _scoped_path(a: _Acc, chain: Word | None, w: Word, access: Access) -> None:
    """A relative pathspec of ``git -C DIR ...`` is relative to DIR, not to the cwd."""
    if chain is not None and _relative(w.text) and w.text not in ("", ".", ".."):
        a.path(Word(chain.text.rstrip("/\\") + "/" + w.text, chain.expands or w.expands,
                    chain.glob or w.glob), access)  # fmt: skip


def _abbreviates(flag: str, options: frozenset[str]) -> bool:
    """``flag`` (``--`` and at least one character) is the start of one of the long ``options``.

    Revision 52 (review R51-5 of revision 51): optparse, argparse and nopt take any unambiguous
    prefix, one letter too (pip 24.3.1 read ``--k`` as ``--keyring-provider``, measured);
    revision 50 asked for two."""
    return len(flag) >= 3 and flag.startswith("--") and any(o.startswith(flag) for o in options)


def _git_config_runs(low: str) -> bool:
    """The (lower-case) config key names a program git runs, or pulls in more configuration."""
    return (
        low.startswith("alias.")
        or (low.startswith("include") and low.endswith(".path"))
        or low in _GIT_EXEC_CONFIG
        or any(
            low.startswith(head) and low.endswith(tail) for head, tail in _GIT_EXEC_CONFIG_SHAPES
        )
    )


def _git_config_entry(
    a: _Acc, w: Word, key_value: str, *, for_this_run: bool = False, from_env: bool = False
) -> None:
    """Judge one ``-c key=value`` (or ``git config key value``): code execution or URL rewriting.

    ``for_this_run`` (``-c``, ``--config-env``, ``clone -c``): the entry applies to the command
    itself, so a key that is not known to be plain makes the action gray (revision 48); ``git
    config KEY VALUE`` only writes a file, which the rules for ``.git`` judge."""
    key, eq, value = key_value.partition("=")
    low = key.strip().lower()
    listed = True
    # ``pager.<cmd>`` is a boolean or a command line: one of git's spellings of "false" only turns
    # paging off and names no program (revision 49, review R48-9 of revision 48; taken from git's
    # documentation of boolean values, not measured: paging needs a terminal). Anything else,
    # ``true`` included (it starts the configured pager), is judged as before.
    # (``from_env``: ``--config-env=KEY=NAME`` takes the value from the variable NAME, which is
    # not seen here; revision 50, review R49-1 read the name as the value)
    pager_off = (
        low.startswith("pager.") and bool(eq) and not from_env and value.lower() in _GIT_FALSE
    )
    if pager_off:
        pass
    elif _git_config_runs(low) or value.lstrip().startswith("!"):
        a.exec_hint = True
        a.gray.append(f"git-config-exec:{low}")
    elif low.startswith("url.") and low.endswith(("insteadof", "pushinsteadof")):
        a.gray.append("git-url-rewrite")
        a.url(value)
    else:
        if "://" in value or low.endswith((".proxy", ".url", "proxy")) or _scp_like(value):
            a.url(value)
        listed = low in _GIT_PLAIN_CONFIG or low.startswith(_GIT_PLAIN_CONFIG_SECTIONS)
    if for_this_run and not listed:
        a.gray.append(f"git-config-unlisted:{low}")
    if low.endswith(("sslcert", "sslkey", "cainfo", "capath", "sshcommand")) and _pathlike(value):
        a.path(_sub(w, value), "read")


_SHORT_MAGIC = "/!^"  # git's short pathspec magic: top, and exclude twice
_LONG_MAGIC_READ = frozenset({"top", "exclude", "literal"})  # long-form words read below


def _pathspec(a: _Acc, w: Word) -> Word:
    """What the rules look at for an operand git reads as a pathspec.

    ``:/src``, ``:!x`` and ``:(top)x`` are git's own magic: git parses the word and never opens it,
    Git Bash passes it unchanged, and a ``:x`` that Git Bash would write as a name of its own is not
    what git reads (all measured, PROJECT_SPEC.md §5.1). So it is no path with a stream name. The
    magic is split off as git does (spec revision 16): ``:`` and any of ``/!^``, then an optional
    ``:``; or ``:(word,...)``. What follows reads from the current directory (``:/src`` and
    ``:(top)src`` are ``./src``, ``:(top).claude/settings.json`` keeps its ``.claude``). With an
    exclusion git acts on the whole repository but that path (measured), so it reads as ``.``.
    Long-form words other than these three (``icase``, ``glob``, ``attr:...``) or no closing ``)``
    make the call gray: the path is still there for deny and ask rules.
    """
    text = w.text
    if not text.startswith(":"):
        return w
    a.pathspec_magic = True
    exclude = top = False
    if text.startswith(":("):
        close = text.find(")")
        if close < 0:  # git refuses it ("Missing ')'"), but say nothing it is not
            a.gray.append("git-pathspec-magic")
            return _top_spec(a, _sub(w, "."), _sub(w, ""))
        words = {m.strip() for m in text[2:close].split(",")}
        exclude = "exclude" in words
        top = "top" in words
        if not words <= _LONG_MAGIC_READ:
            a.gray.append("git-pathspec-magic")
        pattern = text[close + 1 :]
    else:
        end = 1
        while end < len(text) and text[end] in _SHORT_MAGIC:
            exclude = exclude or text[end] != "/"
            top = top or text[end] == "/"
            end += 1
        if end < len(text) and text[end] == ":":
            end += 1
        pattern = text[end:]
    # From a sub-directory ``top`` and ``/`` start at the top of the repository, and an exclusion
    # alone acts on the whole repository, but for ``grep`` and ``archive``, which stay in the
    # current directory (all measured): read from the project root too (revision 18)
    if exclude or not pattern:
        spec = _sub(w, ".")
        whole = top or (exclude and a.sub not in ("grep", "archive"))
        return _top_spec(a, spec, _sub(w, "")) if whole else spec
    spec = _sub(w, "./" + pattern)
    return _top_spec(a, spec, _sub(w, pattern)) if top else spec


def _top_spec(a: _Acc, spec: Word, from_top: Word) -> Word:
    """``spec``, remembering that git reads it as ``from_top`` from the top of the repository:
    ``_Acc.path`` lists that too, with the access the caller gives."""
    a.top_of[spec] = from_top
    return spec


def _git_url_or_path(a: _Acc, w: Word, access: Access) -> None:
    t = w.text
    helper, sep, _ = t.partition("::")
    if sep and helper.replace("-", "").replace("+", "").isalnum():
        # "ext::sh -c ..." and friends: a remote helper program runs, destination unknowable
        a.exec_hint = True
        a.gray.append(f"git-remote-helper:{helper}")
        a.url(t)
        return
    if _urllike(t):
        a.target(w)
    elif _outside_like(t) or w.expands or w.glob:
        a.path(w, access)


def _rev_path(text: str) -> str | None:
    """The PATH of a git ``REV:PATH`` operand (``HEAD:.env``, ``:.env``, ``:0:.env``), else None.

    ``git show HEAD:.env`` prints the file as of a commit: a read of ``.env`` although no
    positional is a path. URLs (``://``) and drive paths (``C:\\x``) are not; ``user@host:path`` is
    not special here (``stash@{0}:.env`` looks the same): over-listing a path only costs a check.
    """
    if "://" in text or _drive(text) or text.startswith("-"):
        return None
    if text.startswith(":"):
        rest = text[1:]
        if len(rest) > 2 and rest[0] in "0123" and rest[1] == ":":
            rest = rest[2:]  # :N:path is a path in merge stage N
        return rest or None
    head, sep, tail = text.partition(":")
    if sep and head and tail:
        return tail
    return None


def _colon_kind(text: str) -> str | None:
    """How git may read an operand before ``--`` that begins with ``:`` (spec revision 17).

    git first tries a revision; what is none it takes as a pathspec (the long form always, ``:/x``
    and ``:!x`` when x exists; anything else only when a file has that very name; measured).
    ``"index"``: ``:x``, ``:N:x``, a file in the index, so a revision naming one object.
    ``"search"``: ``:/text``, the youngest commit whose message matches (a revision naming a whole
    commit) or else a pathspec from the top. ``"pathspec"``: ``:!x``, ``:^x``, ``:(top)x``, and
    ``::x``, which git takes only if a file is named ``::x`` (never on NTFS: ``git show '::src'``
    exits 128; review R17-5), so reading it as one reads more than git. None: the word does not
    begin with ``:``.
    """
    if not text.startswith(":"):
        return None
    second = text[1:2]
    if second == "/":
        return "search"
    if second in ("!", "^", "(", ":"):
        return "pathspec"
    return "index"


# Subcommands that take no pathspec before ``--``: ``cat-file`` names objects only, and the first
# operand of ``archive`` is its tree-ish (the others are read in _git_operands)
_GIT_NO_PATHSPEC_BEFORE_DD = _fs("cat-file archive")
_COLON_PATHSPECS = ("pathspec", "search")  # the _colon_kind values git may take as a pathspec


def _git_operands(
    a: _Acc,
    sub: str,
    pos: Sequence[Word],
    before: Sequence[Word],
    after: Sequence[Word],
    seen: set[str],
    chain: Word | None,
) -> None:
    """Recursive reads and ``REV:PATH`` operands of the read-side git subcommands.

    Sets ``a.recursive`` for the commands that print the content of the whole tree or of every
    commit (``grep``, ``archive``, ``log -p``, ``show``, ``stash show -p``); with no pathspec the
    root is ``.`` (listed read). A ``REV:PATH`` operand is a read of PATH: ``show`` prints that one
    object, while ``archive`` and ``grep`` read every file below a ``REV:dir`` (spec revision 17).
    """
    rev_paths = 0
    if sub == "cat-file" and any(f.startswith("--batch") for f in seen):
        a.gray.append("git-cat-file-batch")  # the objects to print arrive on stdin
    if sub in _GIT_REVPATH_SUBS:
        # ``git archive TREE-ISH PATH...``: only the tree-ish may be REV:PATH, and it is the first
        # operand even after a ``--`` (git's option parser takes that one; independent review
        # IR-3). The rest are pathspecs, read below (spec revision 16).
        for w in pos[:1] if sub == "archive" else before:
            rp = _rev_path(w.text)
            if rp is None:
                continue
            a.path(_sub(w, rp), "read")
            _scoped_path(a, chain, _sub(w, rp), "read")
            # ``:/text`` may be a whole commit found by its message and ``:!x`` a pathspec: neither
            # names one object, so neither keeps a content command from the tree (IR-2), nor the
            # tree-ish of ``archive`` (revision 18, review R17-3)
            if _colon_kind(w.text) in (None, "index"):
                rev_paths += 1
    if sub == "diff":
        _git_diff_trees(a, before, after, seen, chain)
        return
    sub2 = pos[0].text if pos else None
    content = False
    if sub in ("grep", "archive"):
        content = True
    elif sub in ("log", "whatchanged"):
        content = bool(seen & _GIT_PATCH_FLAGS)
    elif sub == "show":
        content = bool(seen & _GIT_PATCH_FLAGS) or not seen & _GIT_NOCONTENT_FLAGS
    elif sub == "stash" and sub2 == "show":
        content = bool(seen & (_GIT_PATCH_FLAGS | _fs("--include-untracked")))
    if not content:
        return
    if rev_paths and rev_paths == len(before) and sub not in ("archive", "grep"):
        # ``git show HEAD:x`` prints one blob, or only the names in a tree. Not with a commit
        # beside it: ``git show HEAD HEAD:src`` prints all of HEAD (measured; revision 18)
        return
    # ``git archive HEAD:dir`` and ``git grep -e x HEAD:dir`` read every file below dir (IR-3)
    a.recursive = True
    if sub == "archive":
        # ``git archive TREE-ISH [PATH...]``: every operand after the tree-ish is a path read
        for w in pos[1:]:
            spec = _pathspec(a, w)
            a.path(spec, "read")
            _scoped_path(a, chain, spec, "read")
        restricted = len(pos) > 1 or rev_paths > 0
        # An option the table does not know may take the next word as its value, so the operands
        # may not be what they look like (``--mtime 2020-01-01 HEAD``; review R17-4)
        restricted = restricted and not _unknown_long_option(seen, _GIT_SUB_OPTS["archive"])
    else:
        # A pathspec before ``--`` scopes the read like one after it (``git show ':(top)src'``);
        # ``:x`` and ``:/text`` may be revisions and do not (spec revision 17). Nor does a
        # REV:PATH of ``grep``: its first operand may be the pattern (``git grep 'key:value'``).
        restricted = bool(after) or any(_outside_like(w.text) for w in before)
        restricted = restricted or any(_colon_kind(w.text) == "pathspec" for w in before)
    if not restricted and chain is None:
        a.path(Word("."), "read")  # no pathspec: the whole work tree / history
        if sub not in ("archive", "grep"):
            # ``show``, ``log -p``, ``stash show -p`` print the whole repository from any
            # directory; ``grep`` and ``archive`` act on the current one (measured; revision 18)
            a.top_path(Word(""), "read")


def _unknown_long_option(seen: set[str], opts: Opts) -> bool:
    """Is one of ``seen`` a long option ``opts`` does not know (not even as a prefix)?"""
    known = (*opts.long, *opts.long_flags)
    return any(
        f.startswith("--") and len(f) > 2 and not any(k.startswith(f) for k in known) for f in seen
    )


def _git_diff_trees(
    a: _Acc,
    before: Sequence[Word],
    after: Sequence[Word],
    seen: set[str],
    chain: Word | None,
) -> None:
    """``git diff`` with a ``REV:PATH`` that may be a sub-tree (spec revision 18, review R17-1).

    git compares the sub-tree as if it were the root: every tracked file is added or deleted and
    printed whole (``git diff HEAD:src``, measured). A ``REV:PATH`` of a blob alone is a usage
    error (exit 129). So with such an operand the whole repository is read, unless the operands
    are exactly two ``REV:PATH`` (two sub-trees or two blobs: those two paths, listed already) or a
    pathspec after ``--`` limits the files (it and the ``REV:PATH``). ``:x`` is an index file,
    never a tree, and ``:/text`` a commit (IR-7: a revision only, not changed here).
    """
    trees = [w for w in before if _colon_kind(w.text) is None and _rev_path(w.text) is not None]
    if not trees:
        return
    if seen & _GIT_NOCONTENT_FLAGS and not seen & _GIT_PATCH_FLAGS:
        return  # names and counts only
    a.recursive = True
    objects = [w for w in before if _colon_kind(w.text) in (None, "index") and _rev_path(w.text)]
    if len(before) == 2 and len(objects) == 2:
        return
    if after or chain is not None:
        return
    a.path(Word("."), "read")
    a.top_path(Word(""), "read")


def _h_git(a: _Acc, args: Sequence[Word]) -> None:
    n = len(args)
    i = 0
    scope_paths: list[Word] = []
    chain: Word | None = None  # where relative pathspecs land: the -C directories, composed
    work_tree = False
    bare = False
    while i < n:
        w = args[i]
        t = w.text
        if t == "--" or not t.startswith("-") or len(t) == 1:
            break
        i += 1
        name, eq, val = t.partition("=")
        if t == "-C" and i < n:
            scope_paths.append(args[i])
            chain = _chain_dir(chain, args[i])
            i += 1
            a.flags.append("-C")
        elif t == "-c" and i < n:
            _git_config_entry(a, args[i], args[i].text, for_this_run=True)
            i += 1
            a.flags.append("-c")
        elif name in _GIT_GLOBAL.long:
            a.flags.append(name)
            value = _sub(w, val) if eq else (args[i] if i < n else None)
            if not eq and i < n:
                i += 1
            if value is not None and _GIT_GLOBAL.long[name] == "r":
                scope_paths.append(value)
                work_tree = work_tree or name == "--work-tree"
            elif value is not None and name == "--config-env":
                _git_config_entry(a, value, value.text, for_this_run=True, from_env=True)
        elif name == "--exec-path" and eq:
            a.flags.append(name)
            a.exec_hint = True  # git subcommands are run from that directory
            a.gray.append("git-exec-path")
        elif name in _GIT_GLOBAL.long_flags or t in _GIT_GLOBAL_FLAGS or t in ("-v", "-h"):
            a.flags.append(name)
            bare = bare or t == "--bare"
        else:
            a.flags.append(name)
            a.gray.append(f"git-unknown-global-option:{name}")
    if i >= n or args[i].text == "--":
        for w in scope_paths:
            a.path(w, "read")
        return
    # ``-C``, ``--git-dir``, ``--work-tree``: another repository, whose top is not the project root
    a.top_off = bool(scope_paths)
    if scope_paths or bare:
        # ... and whose own configuration may name programs (core.fsmonitor, a diff driver, a
        # pager): the review ran real git and ``git -C ./vendor/lib status`` started one. Gray, so
        # that no allow rule for the subcommand takes it (revision 48, review R47-2). ``--bare``
        # is ``--git-dir=.``: with HEAD, objects/, refs/ and config at the top of a project, real
        # git ran the text conversion that config names on ``git --bare show HEAD`` (revision 49,
        # review R48-3 of revision 48).
        a.gray.append("git-other-repository")
    sub_word = args[i]
    sub = sub_word.text
    i += 1
    a.sub = sub
    if sub_word.expands or sub_word.glob:
        a.gray.append("git-dynamic-subcommand")
    if sub not in _GIT_READ_SUBS and sub not in _GIT_WRITE_SUBS:
        a.gray.append(f"git-unknown-subcommand:{sub}")
    access: Access = "read" if sub in _GIT_READ_SUBS else "write"
    for w in scope_paths:
        a.path(w, access)
    if sub in _GIT_WRITE_SUBS and sub not in ("config", "remote"):
        a.write_hint = True
    if (chain is not None or work_tree) and sub in _GIT_TREE_WRITERS:
        # rewrites files in another work tree: which ones depends on the repository's contents
        a.gray.append("directory-write")
    if sub in _GIT_NETWORK_SUBS:
        a.network = True
    if sub in _GIT_EXEC_SUBS:
        a.exec_hint = True
        if sub == "filter-branch":
            a.gray.append("git-filter-branch")
    if sub in ("credential",):
        a.secret_hint = True
    rest = args[i:]
    sc = _scan(rest, _GIT_SUB_OPTS.get(sub, _NOOPTS))
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    seen = set(sc.flags)
    for opt, role, w in sc.values:
        if (role == "x" and opt == "-c" and sub == "clone") or (
            role == "x" and opt == "--config" and sub == "clone"
        ):
            _git_config_entry(a, w, w.text, for_this_run=True)
        else:
            _apply(a, opt, role, w)
    if (
        seen & _GIT_EXEC_FLAGS
        # git takes any unambiguous abbreviation of a long option, and which ones are unambiguous
        # depends on the subcommand: every prefix counts (revision 48, review R47-2)
        or any(_abbreviates(flag, _GIT_EXEC_FLAGS) for flag in seen)
        # ``git grep -O[PAGER]`` (the value only stuck to it) opens the matching files in PAGER:
        # ``git grep -Osh TODO`` ran the matching scripts on real git
        or (sub == "grep" and "-O" in seen)
    ):
        a.exec_hint = True
        a.gray.append("git-exec-option")
    pos = sc.pos
    sub2 = pos[0].text if pos else None
    if sub == "bisect" and sub2 == "run":
        a.exec_hint = True  # ``git bisect run CMD`` runs CMD at every step (revision 47, O-1)
    if sub == "remote":
        if sub2 in _GIT_REMOTE_NET:
            a.network = True
        if sub2 in _GIT_REMOTE_WRITE:
            a.write_hint = True
        for w in pos[1:]:
            _git_url_or_path(a, w, "read")
        return
    if sub == "submodule":
        if sub2 == "foreach":
            a.exec_hint = True
            a.gray.append("git-submodule-foreach")
        for w in pos[1:]:
            _git_url_or_path(a, w, "write")
        return
    if sub == "config":
        _git_config(a, sc, seen)
        return
    if sub == "bundle":
        for w in pos[1:2]:
            a.path(w, "write" if sub2 == "create" else "read")
        return
    if sub == "clone":
        if pos:
            _git_url_or_path(a, pos[0], "read")
        a.gray.append("directory-write")  # the repository's files land in the directory
        if len(pos) >= 2:
            a.path(pos[1], "write")
        else:
            a.path(Word("."), "write")
            if pos:  # ``git clone URL`` creates ./<repo name>
                repo = pos[0].text.rstrip("/\\")
                if repo.endswith(".git"):
                    repo = repo[:-4]
                names = _child_names(repo.replace(":", "/"))
                _write_children(a, Word("."), [names])
        return
    if sub in ("fetch", "pull", "push", "ls-remote"):
        for idx, w in enumerate(pos):
            if idx == 0:
                _git_url_or_path(a, w, "write" if sub == "push" else "read")
            elif _urllike(w.text):
                a.target(w)
        if sub == "push":
            for w in pos[1:]:
                if w.text.startswith("+"):
                    a.flags.append("--force")
                if w.text.startswith(":"):
                    a.flags.append("--delete")
        return
    if sub in ("apply", "am"):
        a.gray.append("git-apply-targets-in-patch")
    if sub == "format-patch" and "--stdout" not in seen:
        has_out = any(opt in ("-o", "--output-directory") for opt, _, _ in sc.values)
        if not has_out:
            a.path(Word("."), "write")
    if sub == "diff" and "--no-index" in seen:
        for w in pos:
            a.path(w, "read")
        return
    if sub == "clean" and not pos:
        a.path(Word("."), "write")
    before = pos if sc.dd_at < 0 else pos[: sc.dd_at]
    after = [] if sc.dd_at < 0 else pos[sc.dd_at :]
    operand_access: Access = "unknown" if sub in _GIT_SOURCE_SUBS else access
    _git_operands(a, sub, pos, before, after, seen, chain)
    if sub == "add" and seen & {"-f", "--force"}:
        a.recursive = True  # ``git add -f DIR`` stages even ignored files below DIR
    if sub == "ls-files" and (
        sc.dd_at >= 0
        or any(f not in _GIT_LS_FILES_FLAGS for f in sc.flags)
        # pathspec magic (`:/`, `:(top)`, `:!x` ...) selects by something other than a path under
        # the working directory, which the outside-project check cannot see (X1 review R7-4)
        or any(w.text.startswith(":") for w in sc.pos)
    ):
        a.flags.append(GIT_OTHER_OPTION_FLAG)
    if sub == "stash" and sub2 in ("list", "show"):
        # `stash list|show` take the whole of `git log` / `git diff`'s option set (--output writes a
        # file, --format prints values, -p shows the diff of stashed secrets, --ext-diff starts a
        # program ...). A blacklist cannot be complete (X1 review R3-2, R3-4, R3-6, R3-10), so these
        # two are an ALLOWLIST: any option outside the few listed marks the action.
        listed = _GIT_STASH_LIST_FLAGS if sub2 == "list" else _GIT_STASH_SHOW_FLAGS
        # git's own `stash list` parser takes a user-supplied `--` and still honours the options
        # after it (`git stash list -- --output=x` writes x; X1 review R4-1), so a `--` marks too
        if sc.dd_at >= 0 or any(flag not in listed for flag in sc.flags):
            a.flags.append(GIT_STASH_OTHER_FLAG)
    if sub == "stash" and sub2 not in _GIT_STASH_PLAIN:
        # The rule language cannot see positional words, so `stash drop` / `clear` (which destroy a
        # stash), `branch`, `create`, `store` and anything unknown are marked with a flag no real
        # git option can have; a rule that allows `stash` lists it in flags_none.
        a.flags.append(GIT_STASH_OTHER_FLAG)
    if sub == "stash" and sub2 in ("push", "save"):
        for w in (*before[1:], *after):  # every operand of ``stash push`` is a pathspec
            spec = _pathspec(a, w)
            a.path(spec, operand_access)
            _scoped_path(a, chain, spec, operand_access)
    if sub in _GIT_PATH_ALL:
        file_access: Access = "read" if sub in _GIT_READ_FILE_SUBS else operand_access
        for w in pos:
            spec = _pathspec(a, w) if sub in _GIT_PATHSPEC_ALL else w
            a.path(spec, file_access)
            _scoped_path(a, chain, spec, file_access)
        return
    tail_access: Access = "read" if sub in _GIT_READ_PATH_SUBS else operand_access
    tree_ish = pos[0] if sub == "archive" and pos else None  # read in _git_operands
    for w in before:
        if w is tree_ish:
            continue
        if _outside_like(w.text) or w.expands or w.glob:
            a.path(w, tail_access)
        elif _colon_kind(w.text) in _COLON_PATHSPECS and sub not in _GIT_NO_PATHSPEC_BEFORE_DD:
            # git takes ``:(top)x``, ``:!x``, ``:/x`` before ``--`` as a pathspec when it is no
            # revision: the rules see that reading too (independent review IR-2). ``:x`` and
            # ``:N:x`` are index files: a pathspec only if a file is literally named ``:x``
            spec = _pathspec(a, w)
            a.path(spec, tail_access)
            _scoped_path(a, chain, spec, tail_access)
    for w in after:
        if w is tree_ish:
            continue
        spec = _pathspec(a, w)
        a.path(spec, tail_access)
        _scoped_path(a, chain, spec, tail_access)
    if sub == "checkout" and chain is not None and sc.dd_at < 0:
        # ``git -C d checkout settings.json``: without ``--`` a pathspec looks like a branch name
        for w in pos:
            _scoped_path(a, chain, _pathspec(a, w), access)


def _git_config(a: _Acc, sc: _Scan, seen: set[str]) -> None:
    pos = sc.pos
    reading = bool(
        seen
        & _fs(
            "--get --get-all --get-regexp --get-urlmatch --get-color --get-colorbool --list -l "
            "--name-only --show-origin"
        )
    ) or (bool(pos) and pos[0].text in ("get", "list") and len(pos) <= 2)
    writing = bool(
        seen
        & _fs(
            "--add --unset --unset-all --replace-all --rename-section --remove-section --edit "
            "-e --set"
        )
    ) or (not reading and len(pos) >= 2)
    explicit = any(opt in ("-f", "--file") for opt, _, _ in sc.values)
    if writing:
        a.write_hint = True
        if len(pos) >= 2:
            _git_config_entry(a, pos[0], f"{pos[0].text}={pos[1].text}")
        if not explicit:
            if "--global" in seen:
                scope = Word("~/.gitconfig", expands=True)
            elif "--system" in seen:
                scope = Word("/etc/gitconfig")
            else:
                scope = Word(".git/config")
            a.path(scope, "write")
    elif reading and not explicit:
        if "--global" in seen:
            a.path(Word("~/.gitconfig", expands=True), "read")
        elif "--system" in seen:
            a.path(Word("/etc/gitconfig"), "read")


# ---------------------------------------------------------------------------------------------
# Section 6: package managers, docker, gh
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PkgSpec:
    opts: Opts
    net: frozenset[str]  # subcommands that talk to a registry
    exec_subs: frozenset[str] = frozenset()  # subcommands that run package or project code
    write_subs: frozenset[str] = frozenset()  # subcommands that change files without a named path
    spec_subs: frozenset[str] = frozenset()  # subcommands whose positionals are package specs
    net_always: bool = False
    npm_shorthand: bool = False  # "user/repo", "github:user/repo" specs
    # options that send the program elsewhere wherever they stand (see _PKG_REDIRECT)
    redirect: frozenset[str] = frozenset()
    # revision 50 (review R49-7): does the program take a unique prefix of a long option? And
    # long options it has besides its table's, so that ``dnf list --repo x`` is not taken for a
    # prefix of ``--repofrompath``
    redirect_abbrev: bool = True
    known_long: frozenset[str] = frozenset()
    # revision 51: the parser takes a "--" right after an option with a value as that value
    dd_is_value: bool = False
    plain_args: frozenset[str] = frozenset()  # subs whose positionals are never paths


_PIP_OPTS = _opts(
    short="r=ru c=ru e=ru t=w d=w i=url f=ru",
    long="requirement=ru constraint=ru editable=ru target=w prefix=w root=w src=w dest=w "
    "cache-dir=w log=w cert=r client-cert=r index-url=url extra-index-url=url find-links=ru "
    "proxy=url trusted-host=url python=x platform=x abi=x implementation=x python-version=x "
    "only-binary=x no-binary=x progress-bar=x retries=x timeout=x exists-action=x "
    "config-settings=x global-option=x install-option=x report=w",
    flags="user upgrade no-deps force-reinstall no-cache-dir ignore-installed pre editable quiet "
    "isolated "  # a flag (revision 50, review R49-4: as a value-taking option it hid the next one)
    "verbose require-hashes break-system-packages disable-pip-version-check no-input no-color "
    "no-python-version-warning",
)
_NPM_OPTS = _opts(
    short="C=r w=x F=x",
    long="registry=url prefix=w cwd=r userconfig=r globalconfig=r cache=w proxy=url "
    "https-proxy=url noproxy=x tag=x otp=x scope=x workspace=x loglevel=x omit=x include=x "
    "access=x package=x call=cmd script-shell=cmd node-options=x dir=r store-dir=w "
    "global-folder=w link-folder=w modules-folder=w registry-url=url filter=x",
    flags="global save save-dev dev production no-save no-audit no-fund force legacy-peer-deps "
    "ignore-scripts dry-run silent recursive workspaces if-present",
)
_APT_NET = _fs(
    "install update upgrade dist-upgrade full-upgrade download source build-dep reinstall "
    "satisfy dselect-upgrade safe-upgrade"
)
# Revision 48 (review R47-3 of revisions 46 and 47): the table of revision 47 lacked the siblings
# of its own entries. dnf's aliases and near-synonyms of install / upgrade; ``shell`` and
# ``history`` replay transactions; ``module``, ``group`` install with their second word.
_DNF_LIKE_INSTALL = (
    "in up rei dg localinstall builddep build-dep swap module group shell history "
    "system-upgrade offline-upgrade offline-distrosync debuginfo-install"
)
_PKG: dict[str, PkgSpec] = {
    "pip": PkgSpec(
        opts=_PIP_OPTS,
        net=_fs("install download wheel index search lock"),
        exec_subs=_fs("install"),
        write_subs=_fs("install uninstall"),
        spec_subs=_fs("install download wheel uninstall"),
    ),
    "npm": PkgSpec(
        opts=_NPM_OPTS,
        net=_fs(
            "install i add ci update up upgrade publish unpublish deprecate dist-tag access owner "
            "team org hook token login logout adduser whoami profile search s find view info show "
            "v outdated audit fund ping exec x dlx create init prune dedupe ddp install-test it "
            "install-ci-test cit link ln"
        ),
        exec_subs=_fs(
            "install i add ci update up upgrade run run-script rum urn test t tst start stop "
            "restart exec x dlx create init rebuild install-test it install-ci-test cit link ln"
        ),
        write_subs=_fs("install i add ci update up upgrade uninstall rm remove un link ln pack"),
        spec_subs=_fs("install i add ci update up upgrade view info show v exec x dlx create"),
        npm_shorthand=True,
        plain_args=_fs("run run-script rum urn test t start stop restart"),
    ),
    "apt": PkgSpec(
        opts=_opts(short="o=x t=x c=r", long="option=x target-release=x config-file=r"),
        net=_APT_NET,
        exec_subs=_fs(
            "install upgrade dist-upgrade full-upgrade reinstall satisfy build-dep "
            "dselect-upgrade safe-upgrade"
        ),
        write_subs=_fs(
            "install remove purge upgrade dist-upgrade full-upgrade reinstall satisfy build-dep "
            "dselect-upgrade safe-upgrade"
        ),
        spec_subs=_fs("install remove purge download source build-dep reinstall satisfy"),
    ),
    "dnf": PkgSpec(
        opts=_opts(short="c=r", long="config=r installroot=w"),
        net=_fs(
            "install update upgrade reinstall downgrade check-update makecache download "
            "distro-sync groupinstall " + _DNF_LIKE_INSTALL
        ),
        exec_subs=_fs(
            "install update upgrade reinstall downgrade distro-sync groupinstall "
            + _DNF_LIKE_INSTALL
        ),
        write_subs=_fs(
            "install update upgrade reinstall remove erase downgrade distro-sync groupinstall "
            + _DNF_LIKE_INSTALL
        ),
        spec_subs=_fs(
            "install update upgrade reinstall remove erase downgrade download in up rei dg "
            "localinstall"
        ),
    ),
    "apk": PkgSpec(
        opts=_opts(short="p=w X=url", long="root=w repository=url"),
        net=_fs("add update upgrade fetch"),
        exec_subs=_fs("add upgrade"),
        write_subs=_fs("add del upgrade"),
        spec_subs=_fs("add del fetch"),
    ),
    # revision 47 (review O-1): ``brew bundle`` installs what the Brewfile (Ruby) says and
    # ``brew bundle exec CMD`` runs CMD; ``brew sh``, ``brew ruby`` and ``brew irb`` run code
    # revision 48 (review R47-3): ``brew test`` and ``postinstall`` run a formula's code, ``prof``
    # and ``debugger`` run the brew command that follows, ``alias`` defines a command (``!cmd``
    # too), ``services`` starts what a formula says, the rest install gems
    "brew": PkgSpec(
        opts=_NOOPTS,
        net=_fs(
            "install update upgrade reinstall fetch tap search cask bundle prof debugger "
            "test-bot install-bundler-gems vendor-gems"
        ),
        exec_subs=_fs(
            "install upgrade reinstall bundle sh ruby irb test postinstall prof debugger alias "
            "services test-bot install-bundler-gems vendor-gems"
        ),
        write_subs=_fs(
            "install upgrade reinstall uninstall remove tap untap bundle postinstall prof "
            "debugger alias services test-bot install-bundler-gems vendor-gems"
        ),
        spec_subs=_fs("install reinstall fetch tap"),
    ),
    "gem": PkgSpec(
        opts=_opts(short="s=url i=w n=w", long="source=url install-dir=w bindir=w"),
        net=_fs("install update fetch push search"),
        exec_subs=_fs("install update"),
        write_subs=_fs("install update uninstall"),
        spec_subs=_fs("install update fetch push"),
    ),
    "cargo": PkgSpec(
        opts=_opts(
            short="C=r",
            long="manifest-path=r target-dir=w registry=x index=url config=x color=x",
            flags="locked offline frozen list",
        ),
        net=_fs(
            "install build b run r check c test t fetch update add publish search login vendor "
            "generate-lockfile doc clippy"
        ),
        exec_subs=_fs("install build b run r check c test t doc clippy"),
        write_subs=_fs("install build b run r check c test t add update vendor doc"),
        spec_subs=_fs("install add search"),
    ),
    "go": PkgSpec(
        opts=_opts(short="C=r o=w", long=""),
        net=_fs("get install mod build run test generate"),
        exec_subs=_fs("run test generate install build"),
        write_subs=_fs("get install mod build generate"),
        spec_subs=_fs("get install"),
    ),
    "composer": PkgSpec(
        opts=_opts(short="d=r", long="working-dir=r"),
        net=_fs("install update require create-project"),
        exec_subs=_fs("install update require create-project run-script"),
        write_subs=_fs("install update require remove create-project"),
        spec_subs=_fs("require create-project"),
    ),
    "uv": PkgSpec(
        opts=_opts(
            long="index-url=url extra-index-url=url find-links=ru directory=r project=r "
            "cache-dir=w python=x",
            # -i, -f: revision 52 (review R51-5); ``ru``: ``uv python install -i`` takes a directory
            short="p=x r=ru e=ru c=ru i=ru f=ru",
        ),
        net=_fs("add sync pip run tool lock install"),
        exec_subs=_fs("run tool sync"),
        write_subs=_fs("add sync pip lock install remove venv"),
        spec_subs=_fs("add install"),
    ),
    "poetry": PkgSpec(
        opts=_opts(short="C=r", long="directory=r"),
        net=_fs("install add update publish lock self"),
        exec_subs=_fs("install run build"),
        write_subs=_fs("install add update remove lock build"),
        spec_subs=_fs("add"),
    ),
    "pipx": PkgSpec(
        opts=_opts(long="index-url=url pip-args=x python=x spec=x"),
        net=_fs("install run upgrade upgrade-all inject reinstall-all"),
        exec_subs=_fs("install run inject"),
        write_subs=_fs("install uninstall upgrade inject"),
        spec_subs=_fs("install run inject upgrade"),
    ),
    "conda": PkgSpec(
        opts=_opts(short="n=x p=w c=x f=r", long="name=x prefix=w channel=x file=r"),
        net=_fs("install create update upgrade search"),
        exec_subs=_fs("install create update upgrade"),
        write_subs=_fs("install create update upgrade remove"),
        spec_subs=_fs("install create update upgrade remove"),
    ),
}
# Revision 49 (review R48-4 of revision 48): these programs take their general options after the
# subcommand as well (``dnf list --setopt=pluginpath=./p``, ``apt list -o Dir::Bin::dpkg=./x.sh``,
# ``pip list --index-url=URL``, ``npm ls --userconfig=./x``), so "before the subcommand" does not
# reach them there. The options that choose another server, configuration file, interpreter or
# helper program, by each program's documentation. Measured: ``npm view X --registry=URL`` and
# ``NPM_CONFIG_REGISTRY=URL npm view X`` ask that URL (npm 11.6.1); real docker refuses ``-H``
# after the subcommand and dials it before, and for ``DOCKER_HOST=`` (29.8.2). The rest is not
# measured (dnf, apt, podman and the others are not on the development machine), and the lists
# are not complete. Gray wherever one stands.
_PKG_REDIRECT = {
    "pip": "--index-url -i --extra-index-url --find-links --proxy --cert --client-cert "
    "--trusted-host --python --keyring-provider --config-settings "
    # revision 52 (review R51-5): the short name of --find-links (``pip list --help``)
    "-f",
    "npm": "--registry --userconfig --globalconfig --script-shell --shell --node-options --prefix "
    "--proxy --https-proxy --cafile --git --editor --viewer --browser --init-module --node-gyp "
    # revision 50 (review R49-4): ``-C`` is npm's short name of ``--prefix``; ``--dir`` (pnpm) and
    # ``--cwd`` (yarn) change the directory the same way, by their documentation
    "-C --dir --cwd",
    "apt": "-o --option -c --config-file",
    "dnf": "--setopt -c --config --repofrompath --installroot --enableplugin --setvar",
    "apk": "-X --repository --repositories-file --root -p --keys-dir --allow-untrusted --cache-dir",
    "gem": "--config-file --source -s --http-proxy -p --host",
    "cargo": "--config --manifest-path --registry --index",
    "composer": "-d --working-dir",
    "uv": "--config-file --index-url --extra-index-url --index --default-index --find-links "
    "--python -p --directory --project --keyring-provider --allow-insecure-host "
    # revision 51 (review R50-4): the short name of --index-url, and the hidden alias of
    # --allow-insecure-host (measured: uv accepts it)
    "-i --trusted-host "
    # revision 52 (review R51-5): the short name of --find-links (``uv export -f=URL`` read URL,
    # measured; clap takes ``-f=value``)
    "-f",
    "poetry": "-C --directory -P --project",
    "pipx": "--index-url --pip-args --python",
    "conda": "-c --channel --rc-file --repodata-fn --solver --experimental-solver",
}
for _name, _words in _PKG_REDIRECT.items():
    _PKG[_name] = replace(_PKG[_name], redirect=_fs(_words))
# Revision 50 (review R49-7 of revision 49): uv and cargo (clap) refuse a prefix of a long option
# (measured: ``--offl``); apt, composer and poetry do too by their documentation. npm (nopt), pip
# (optparse), dnf, conda and pipx (argparse), gem (OptionParser) and apk (getopt_long) take one.
for _name in ("uv", "cargo", "apt", "composer", "poetry"):
    _PKG[_name] = replace(_PKG[_name], redirect_abbrev=False)
_PKG["dnf"] = replace(_PKG["dnf"], known_long=_fs("--repo --repoid"))
_PKG["pip"] = replace(_PKG["pip"], dd_is_value=True)  # optparse (revision 51, review R50-3)
_NPM_FAMILY_SPEC = _PKG["npm"]
# podman's root options are persistent: ``podman images --url=ssh://...`` is ``podman --url=...
# images`` (docker's stand before the subcommand only)
_PODMAN_REDIRECT = _fs(
    "--url --connection --identity --runtime --runtime-flag --conmon --network-cmd-path "
    "--hooks-dir --module --root --runroot --config --storage-driver --storage-opt --ssh "
    "--cdi-spec-dir --imagestore --network-config-dir --volumepath --tmpdir --remote"
)
REDIRECT_OPTION_GRAY = "redirecting-option"
for _alias, _target in (
    ("pip3", "pip"),
    ("pipenv", "pip"),
    ("yarn", "npm"),
    ("pnpm", "npm"),
    ("bun", "npm"),
    ("apt-get", "apt"),
    ("aptitude", "apt"),
    ("yum", "dnf"),
    ("microdnf", "dnf"),
    ("mamba", "conda"),
    ("micromamba", "conda"),
):
    _PKG[_alias] = _PKG[_target]
_NPX_PROGRAMS = _fs("npx bunx pnpx pnx")
# npx, bunx and ``npm exec`` run the project's copy of a bare name when there is one, so the name
# says nothing about the network. A version, a scope, a URL, ``--package`` or ``--yes`` (it answers
# the question asked before a download) name a package to fetch unless the project holds exactly
# that, and ``--call`` runs a command line nobody reads here. Such an action carries this flag, a
# name no real option has: it is a taint source (session.sources; PROJECT_SPEC.md §7, P-R5).
NAMED_PACKAGE_FLAG = "--named-package"
_NPX_NAMES_PACKAGE = _fs("-p --package -c --call -y --yes")
_BARE_BIN_NAME = re.compile(r"[A-Za-z0-9._-]+")


def _pkg_spec_word(a: _Acc, w: Word, spec: PkgSpec) -> None:
    t = w.text
    low = t.lower()
    if _urllike(t):
        a.target(w)
    elif spec.npm_shorthand and low[:7] == "github:":
        a.url("https://github.com/" + t[7:])
    elif spec.npm_shorthand and low[:7] == "gitlab:":
        a.url("https://gitlab.com/" + t[7:])
    elif spec.npm_shorthand and low[:10] == "bitbucket:":
        a.url("https://bitbucket.org/" + t[10:])
    elif low[:5] == "file:":
        a.path(_sub(w, t[5:]), "read")
    elif (
        _outside_like(t)
        or "\\" in t
        or low.endswith((".whl", ".tgz", ".tar.gz", ".zip", ".tar", ".tar.bz2"))
        or w.expands
        or w.glob
    ):
        a.path(w, "read")
    elif (
        spec.npm_shorthand
        and t.count("/") == 1
        and t[0] != "@"
        and not t.startswith(".")
        and "@" not in t
    ):
        a.url("https://github.com/" + t)


# Options that take no value in any of the programs whose subcommand is found by position (the
# package managers, docker, podman): before the subcommand they do not change which word it is.
_VALUELESS_OPTIONS = _fs("-h --help -V --version -v --verbose -q --quiet -y --yes --assume-yes")
UNKNOWN_OPTION_GRAY = "unknown-option-before-subcommand"
TOOLCHAIN_PATH_GRAY = "toolchain-path"
VALUED_OPTION_GRAY = "option-value-before-subcommand"
_APT_FAMILY = _fs("apt apt-get aptitude")


def _unknown_before_subcommand(sc: _Scan, also: frozenset[str] = frozenset()) -> str | None:
    """Of a scan that stopped at the subcommand: the first option before it that the table does
    not know and that carries no ``=value``, or None.

    Such an option may take the next word as its value, and then that word is not the subcommand:
    ``podman --runroot ps exec web sh`` runs ``exec``, ``dnf --releasever list install x``
    installs (revision 48, review R47-1 of revisions 46 and 47: an allow rule for the harmless
    ``ps`` or ``list`` took these). The caller makes the action gray."""
    if sc.stop is None:
        return None
    for name in sc.unknown:
        if name not in _VALUELESS_OPTIONS and name not in also:
            return name
    return None


def _valued_before_subcommand(a: _Acc, sc: _Scan) -> None:
    """Of a scan that stopped at the subcommand: gray when an option before it carries a value.

    The value itself can send a harmless subcommand elsewhere: ``docker -H tcp://other images``
    lists another daemon's images (measured: real docker dials that address), ``podman
    --url=ssh://...``, ``podman --runtime=./x.sh info``, ``dnf --setopt=pluginpath=./p list`` and
    ``apt -o Dir::Bin::dpkg=./x.sh list`` by their documentation (revision 49, review R48-4 of
    revision 48: an allow rule for ``images`` or ``list`` took all of these; revision 48 only made
    ``--option value`` of an unknown option gray). Which values are harmless cannot be listed, so
    every one counts. A URL as the value of an option the table does not know is a destination."""
    if sc.stop is None or not sc.valued:
        return
    a.gray.append(f"{VALUED_OPTION_GRAY}:{sc.valued[0]}")
    for w in sc.loose:
        if _urllike(w.text):
            a.target(w)


def _redirecting_option(
    a: _Acc,
    flags: Sequence[str],
    names: frozenset[str],
    *,
    abbrev: bool = True,
    exact: frozenset[str] = frozenset(),
) -> None:
    """Gray when one of ``flags`` is one of ``names`` or the start of one (argparse, optparse and
    nopt take unique prefixes; which are unique depends on the version, so every prefix counts).

    Revision 50 (review R49-7 of revision 49): only for a program that takes prefixes
    (``abbrev``), and not for a flag that is itself one of the program's options (``exact``:
    ``npm ls --global`` is not ``--globalconfig``)."""
    for flag in flags:
        if flag in names or (abbrev and flag not in exact and _abbreviates(flag, names)):
            a.gray.append(f"{REDIRECT_OPTION_GRAY}:{flag}")
            return


def _written_options(
    args: Sequence[Word],
    *,
    nopt: bool = False,
    dd_ends: bool = True,
) -> list[str]:
    """The option names as written before an end-of-options ``--``, whatever an option before
    them would take as its value (revision 50, review R49-4 of revision 49: the table took pip's
    flag ``--isolated`` and npm's ``--tag`` for options with a value, and the next word, a
    ``--index-url=`` or ``--registry=``, was never looked at). ``nopt``: npm reads ``-registry``
    as ``--registry`` (measured), so a single-dash word of more than one letter counts as long.

    Revision 51 (review R50-3, R50-4 of revision 50): ``dd_ends=False`` for pip (optparse) and
    podman (pflag), which take a ``--`` right after an option with a value as that value
    (``pip list --exclude -- --index-url=URL`` asked URL, measured), so the words after it are
    compared too. npm reads the letters of ``-lC`` as short options (``-C`` changed the directory,
    measured): for npm each letter counts as well; for the others every letter up to the first
    character that is no letter or digit (``pip list -oi URL`` and ``-ei URL`` reach ``-i``)."""
    out: list[str] = []
    for w in args:
        t = w.text
        if t == "--":
            if dd_ends:
                break
            continue
        if not t.startswith("-") or t == "-":
            continue
        name = t.partition("=")[0]
        if nopt:
            # nopt strips every leading dash before it reads the name (revision 52, review R51-5
            # of revision 51: ``npm ls ---prefix ../o`` and ``--C=../o`` listed the other
            # directory, measured): one letter is the short option, more letters are the long
            # option and, as for ``-lC``, each letter a short one
            bare = name.lstrip("-")
            if len(bare) == 1:
                out.append("-" + bare)
            elif bare:
                out.append("--" + bare)
                out.extend("-" + ch for ch in bare)
                if bare.startswith("no-") and len(bare) > 3:
                    # nopt reads ``--no-script-shell ./x.cmd`` as script-shell being set too
                    # (revision 53, review R52-10 of revision 52; npm 11.6.1, a subagent's
                    # measurement)
                    out.append("--" + bare[3:])
        elif name.startswith("--"):
            out.append(name)
        elif len(name) > 2:
            # every letter up to the first character that is no letter or digit: the table cannot
            # say which letter takes a value (pip's ``-e`` does in ``install``, not in ``list``:
            # ``pip list -ei URL`` and ``-oi URL`` reach ``-i``). A value's letters may count too,
            # which only makes the action gray.
            for ch in name[1:]:
                if not ch.isalnum():
                    break
                out.append("-" + ch)
        else:
            # a short option, alone or with its value attached (``-ihttp://...``): pip's table
            # took ``-e`` of ``pip list -e -i URL`` for one with a value (``--editable`` there),
            # which hid ``-i``; real pip used it (measured)
            out.append(name[:2])
    return out


def _scanned_for(flags: Sequence[str], abbrev: bool) -> list[str]:
    """The scanned option names to compare: all of them for a program that takes prefixes; for
    one that does not, the short ones only (the scan resolves a long prefix against the table, so
    ``uv sync --extra dev`` reported ``--extra-index-url``; the long ones come as written)."""
    return list(flags) if abbrev else [f for f in flags if not f.startswith("--")]


def _scoped_registry(a: _Acc, options: Sequence[str]) -> None:
    """npm's ``--@scope:registry=URL`` sends that scope's packages to another registry (measured:
    npm 11.6.1 asked it; revision 50, review R49-4)."""
    for name in options:
        if name.startswith("--") and name.lower().endswith(":registry"):
            a.gray.append(f"{REDIRECT_OPTION_GRAY}:{name}")
            return


def _h_pkg(a: _Acc, args: Sequence[Word], spec: PkgSpec) -> None:
    sc = _scan(args, spec.opts)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    pos = list(sc.pos)
    sub: str | None = None
    if pos:
        sub = pos.pop(0).text
    a.sub = sub
    if sub is None:
        a.network = a.network or spec.net_always
        return
    if a.prog == "cargo" and sub.startswith("+") and any(c in sub for c in "/\\:"):
        # ``cargo +<dir> metadata``: rustup runs <dir>/bin/cargo (measured), as for
        # ``RUSTUP_TOOLCHAIN=<dir>`` (revision 52, review R51-10 of revision 51)
        a.gray.append(TOOLCHAIN_PATH_GRAY)
        a.exec_hint = True
    # both readings count when an option before the subcommand is not known: ``sub`` is the
    # subcommand, or it is that option's value and the next word is
    readings = [sub]
    before = _scan(args, spec.opts, stop_at_pos=True)
    _valued_before_subcommand(a, before)
    nopt = spec is _NPM_FAMILY_SPEC
    written = _written_options(
        args,
        nopt=nopt,
        dd_ends=not spec.dd_is_value,
    )
    names = spec.redirect
    if spec is _PKG["conda"] and sub == "list":
        names = names - {"-c"}  # ``conda list -c`` is ``--canonical`` (measured from its help)
    _redirecting_option(
        a,
        [*_scanned_for(sc.flags, spec.redirect_abbrev), *written],
        names,
        abbrev=spec.redirect_abbrev,
        exact=frozenset(spec.opts.long) | spec.opts.long_flags | spec.known_long,
    )
    if nopt:
        _scoped_registry(a, written)
    odd = _unknown_before_subcommand(before)
    if odd is not None:
        a.gray.append(f"{UNKNOWN_OPTION_GRAY}:{odd}")
        if pos:
            readings.append(pos[0].text)
    if spec.net_always or not spec.net.isdisjoint(readings):
        a.network = True
    if not spec.exec_subs.isdisjoint(readings):
        a.exec_hint = True
    if not spec.write_subs.isdisjoint(readings):
        a.write_hint = True
    if (
        a.prog in _APT_FAMILY
        and "source" in readings
        and not {"-b", "--compile", "--build"}.isdisjoint(sc.flags)
    ):
        a.exec_hint = True  # ``apt-get source -b`` builds the package it downloaded
    if sub in spec.spec_subs or spec.net_always:
        for w in pos:
            _pkg_spec_word(a, w, spec)
    elif sub not in spec.plain_args:
        for w in pos:
            _generic_arg(a, w)
    if len(readings) > 1 and readings[1] in spec.spec_subs:
        for w in pos[1:]:
            _pkg_spec_word(a, w, spec)


def package_subcommand_network(program: str, sub: str) -> bool | None:
    """Does ``program sub`` reach the network by the package managers' tables? None for a program
    that is not in them. Public for ``session.sources`` (revision 49, review R48-1 of revision 48):
    of the two readings behind an unknown option, it tells whose the network tag is."""
    spec = _PKG.get(program)
    if spec is None:
        return None
    return spec.net_always or sub in spec.net


def _names_a_package(a: _Acc, sc: _Scan, operands: Sequence[Word]) -> bool:
    """The words of an npx-style call say more than a bin of the project (see the flag's note)."""
    if a.urls or sc.dynamic or not _NPX_NAMES_PACKAGE.isdisjoint(sc.flags):
        return True
    if not operands:
        return False
    first = operands[0]
    return first.expands or first.glob or _BARE_BIN_NAME.fullmatch(first.text) is None


def _h_npm(a: _Acc, args: Sequence[Word], spec: PkgSpec) -> None:
    """npm / yarn / pnpm / bun: ``config set`` rewrites ~/.npmrc, bare ``yarn`` installs."""
    _h_pkg(a, args, spec)
    if a.sub in ("config", "c", "set") and any(w.text == "set" for w in args):
        a.write_hint = True
        a.path(Word("~/.npmrc", expands=True), "write")
        for w in args:
            if "://" in w.text:
                a.url(w.text)
    if a.prog in ("yarn", "bun") and a.sub is None:
        a.network = True
        a.exec_hint = True
        a.write_hint = True
    # ``npm exec`` and ``bun x`` choose as npx does; ``pnpm exec``, ``yarn exec`` and ``bun exec``
    # only run what the project has. ``npm init NAME`` is ``npm exec create-NAME``, ``npm init``
    # writes a package.json.
    if a.sub == "x" or (a.sub == "exec" and a.prog == "npm"):
        sc = _scan(args, spec.opts)
        if _names_a_package(a, sc, sc.pos[1:]):
            a.flags.append(NAMED_PACKAGE_FLAG)
    elif a.sub == "init" and a.prog == "npm" and len(_scan(args, spec.opts).pos) > 1:
        a.flags.append(NAMED_PACKAGE_FLAG)


def _h_npx(a: _Acc, args: Sequence[Word]) -> None:
    a.network = True
    a.exec_hint = True
    sc = _scan(args, _NPM_OPTS)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    if "-c" in set(sc.flags):
        a.gray.append("npx-shell-command")
    for w in sc.pos[:1]:
        _pkg_spec_word(a, w, _PKG["npm"])
    for w in sc.pos[1:]:
        _generic_arg(a, w)
    if _names_a_package(a, sc, sc.pos):
        a.flags.append(NAMED_PACKAGE_FLAG)


_DOCKER_GLOBAL = _opts(
    short="H=url c=x l=x",
    long="host=url config=r context=x log-level=x tlscacert=r tlscert=r tlskey=r",
    flags="debug tls tlsverify version help",
)
_DOCKER_VALUELESS = _fs("-D")  # --debug
# ``pod``, ``kube`` and ``healthcheck`` are podman's: ``podman pod start P``, ``podman kube play
# FILE`` and ``podman healthcheck run CTR`` run with their second word (revision 48)
_DOCKER_GROUPS = _fs(
    "image container network volume system builder buildx compose manifest context trust plugin "
    "node service stack swarm secret config checkpoint pod kube healthcheck "
    # revision 49 (review R48-11 of revision 48): ``podman farm build``, ``docker extension
    # install`` and ``docker model run`` run with their second word
    "farm extension model"
)
_DOCKER_NET = _fs(
    "pull push run create build login search up import manifest scout install watch bake imagetools"
)
# revision 48 (review R47-3): ``restart`` starts the container's command again, ``deploy``
# (``stack deploy``) starts what a compose file says
# (revision 49: ``debug`` opens a shell in a container)
_DOCKER_EXEC = _fs("run exec create build up start watch bake restart deploy debug")
# ... and by group: ``service update`` takes a new image or ``--args``, ``plugin install`` runs a
# plugin with the daemon's privileges. The one-word subcommand a rule sees cannot tell them from
# ``docker update`` or another ``install``, so the table below lists the bare words.
_DOCKER_GROUP_EXEC = frozenset(
    {
        ("service", "update"),
        ("plugin", "install"),
        ("extension", "install"),  # revision 49: an extension's containers and host binaries
        ("extension", "update"),
    }
)
# podman only: ``unshare CMD`` runs CMD on the host (in a user namespace); ``play kube FILE`` and
# ``kube play FILE`` start the containers FILE describes
# (revision 49: ``auto-update`` pulls new images and restarts their containers; ``container
# runlabel`` runs, on the host, the command an image's label holds)
_PODMAN_EXEC = _fs("unshare play auto-update runlabel")
_PODMAN_NET = _fs("auto-update")

# Public for the policy compiler (revision 47, review O-1): programs that run code through some of
# their subcommands (a command they are given, a package's, the repository's files), and those
# subcommands. ``git bisect`` is here because ``git bisect run CMD`` is, ``podman machine``
# because ``podman machine ssh VM CMD`` is: the one-word subcommand a rule matches cannot tell
# them from ``git bisect start`` or ``podman machine list``. §8.1 check 5 refuses an allow rule
# for one of these programs that names none of its subcommands, or names one of these.
EXEC_SUBCOMMANDS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "git": _GIT_EXEC_SUBS | {"bisect"},
        "docker": _DOCKER_EXEC | {sub for _group, sub in _DOCKER_GROUP_EXEC},
        "podman": _DOCKER_EXEC | _PODMAN_EXEC | {"machine"},
        **{name: spec.exec_subs for name, spec in _PKG.items() if spec.exec_subs},
    }
)
_DOCKER_RUN_OPTS = _opts(
    short="v=vol e=x p=x w=x u=x h=x l=x a=x m=x c=x",
    long="volume=vol mount=mount env=x env-file=r publish=x workdir=x user=x name=x network=x "
    "net=x hostname=x entrypoint=cmd label=x platform=x add-host=x cap-add=x cap-drop=x "
    "device=u dns=x memory=x cpus=x restart=x pull=x log-driver=x security-opt=x tmpfs=x "
    "volumes-from=x group-add=x ulimit=x shm-size=x cidfile=w pid=x ipc=x uts=x userns=x "
    "cgroupns=x gpus=x health-cmd=cmd label-file=r",
    flags="rm detach interactive tty privileged read-only init",
)
_DOCKER_BUILD_OPTS = _opts(
    short="f=r t=x o=out",
    long="file=r tag=x build-arg=x secret=secret ssh=x output=out target=x platform=x network=x "
    "cache-from=x cache-to=x label=x progress=x iidfile=w add-host=x",
    flags="push load no-cache pull quiet",
)
_DOCKER_COMPOSE_OPTS = _opts(
    short="f=r p=x",
    long="file=r project-name=x project-directory=r env-file=r profile=x parallel=x progress=x "
    "ansi=x",
    flags="dry-run compatibility all-resources",
)
_DOCKER_SUB_OPTS: dict[str, Opts] = {
    "run": _DOCKER_RUN_OPTS,
    "create": _DOCKER_RUN_OPTS,
    "build": _DOCKER_BUILD_OPTS,
    "save": _opts(short="o=w", long="output=w"),
    "export": _opts(short="o=w", long="output=w"),
    "load": _opts(short="i=r", long="input=r"),
    "login": _opts(short="u=x p=x", long="username=x password=x"),
}


def _container_path(text: str) -> str | None:
    """The path part of ``CONTAINER:PATH`` (docker cp); None for a local path."""
    colon = text.find(":")
    if colon > 1 and "/" not in text[:colon]:
        return text[colon + 1 :]
    return None


def _docker_image(a: _Acc, w: Word) -> None:
    ref = w.text
    if "/" in ref:
        first = ref.split("/", 1)[0]
        if "." in first or ":" in first or first == "localhost":
            a.url(first)
    elif w.expands or w.glob:
        a.url(ref)


def _h_docker(a: _Acc, args: Sequence[Word]) -> None:
    sc0 = _scan(args, _DOCKER_GLOBAL, stop_at_pos=True)
    a.flags.extend(sc0.flags)
    _apply_values(a, sc0.values)
    if sc0.stop is None:
        return
    sub = sc0.stop.text
    rest = sc0.rest
    _valued_before_subcommand(a, sc0)
    odd = _unknown_before_subcommand(sc0, _DOCKER_VALUELESS)
    later = rest  # the words a subcommand may be among when ``sub`` is an option's value
    group: str | None = None
    if sub in _DOCKER_GROUPS:
        group = sub
        gopts = _DOCKER_COMPOSE_OPTS if sub == "compose" else _NOOPTS
        sc1 = _scan(rest, gopts, stop_at_pos=True)
        a.flags.extend(sc1.flags)
        _apply_values(a, sc1.values)
        if sc1.stop is None:
            a.sub = sub
            return
        sub = sc1.stop.text
        rest = sc1.rest
        _valued_before_subcommand(a, sc1)
        if odd is None:
            odd = _unknown_before_subcommand(sc1)
            later = rest
    a.sub = sub
    if sc0.stop.expands or sc0.stop.glob:
        a.gray.append("docker-dynamic-subcommand")
    readings = [sub]
    if odd is not None:
        # podman has two dozen global options this table does not list (--root, --runroot, --out,
        # --connection ...), buildx has --builder: the word after one may be its value, and then a
        # later word is the subcommand (revision 48, review R47-1). Both readings count.
        a.gray.append(f"{UNKNOWN_OPTION_GRAY}:{odd}")
        readings.extend([w.text for w in later if not w.text.startswith("-")][:3])
    if (
        (group != "healthcheck" and not _DOCKER_NET.isdisjoint(readings))
        or (group == "compose" and sub in ("pull", "push", "up", "build", "run"))
        or group == "manifest"  # ``manifest inspect|create|push`` all ask a registry
        or (a.prog == "podman" and not _PODMAN_NET.isdisjoint(readings))
    ):
        a.network = True  # (``podman healthcheck run CTR`` pulls nothing)
    if (
        not _DOCKER_EXEC.isdisjoint(readings)
        or (group, sub) in _DOCKER_GROUP_EXEC
        or (a.prog == "podman" and not _PODMAN_EXEC.isdisjoint(readings))
    ):
        a.exec_hint = True
    sc = _scan(rest, _DOCKER_SUB_OPTS.get(sub, _NOOPTS))
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    if a.prog == "podman":
        # pflag takes no prefix of a long option (revision 50, review R49-7)
        _redirecting_option(
            a,
            [*_scanned_for(a.flags, False), *_written_options(args, dd_ends=False)],
            _PODMAN_REDIRECT,
            abbrev=False,
        )
    if "--volumes-from" in sc.flags:
        a.gray.append("docker-volumes-from")  # mounts whatever host paths another container has
    pos = sc.pos
    if a.prog == "podman" and (
        (sub == "machine" and pos and pos[0].text == "ssh")
        or (odd is not None and "machine" in readings and "ssh" in readings)
    ):
        # runs a command in the machine's VM, which mounts the user's home on Windows and macOS
        a.exec_hint = True  # (revision 47, review O-1)
    if sub in ("pull", "push", "login", "search", "tag") or (group == "manifest"):
        for w in pos:
            if sub == "login":
                a.url(w.text)
            else:
                _docker_image(a, w)
    elif sub in ("run", "create"):
        if pos:
            _docker_image(a, pos[0])
    elif sub == "build":
        for w in pos[:1]:
            if _urllike(w.text):
                a.target(w)
            elif w.text != "-":
                a.path(w, "read")
    elif sub == "cp":
        in_container = [_container_path(w.text) for w in pos[:2]]
        if pos and in_container[0] is None:
            a.recursive = True  # ``docker cp DIR ctr:/x`` copies everything below DIR into it
        for idx, w in enumerate(pos[:2]):
            if in_container[idx] is not None:
                continue
            a.path(w, "read" if idx == 0 else "write")
        if len(pos) >= 2 and in_container[0] is not None and in_container[1] is None:
            # the container path may be a directory: ``ctr:/etc/.`` copies its contents
            _write_children(a, pos[1], [_child_names(in_container[0])])
    elif sub == "import":
        for w in pos[:1]:
            if _urllike(w.text):
                a.target(w)
            else:
                a.path(w, "read")


_GH_OPTS = _opts(
    short="R=x t=x b=x H=x q=x X=x f=x B=x F=gF",
    long="repo=x title=x body=x base=x head=x method=x header=x jq=x template=x hostname=url "
    "input=r body-file=r notes-file=r cache=x field=gF raw-field=x branch=x",
    flags="paginate silent include verbose web draft",
)
_GH_LOCAL = _fs("config completion alias help version")

# Public for the policy compiler (revision 48, review O-4 of revisions 46 and 47): programs that
# reach the network through some of their subcommands, and those subcommands (``gh``: every
# subcommand but a few local ones, so the common ones are listed). §8.1 check 7 wants ``domain_in``
# on an allow rule for one of these programs that names none of its subcommands. ``rsync`` has no
# subcommands: an operand ``host:path`` decides, so every allow for it wants ``domain_in``
# (revision 49, review R48-8 of revision 48, with ``openssl``).
NETWORK_SUBCOMMANDS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "git": _GIT_NETWORK_SUBS,
        "docker": _DOCKER_NET,
        "podman": _DOCKER_NET | _PODMAN_NET,
        "openssl": _OPENSSL_NET,
        "rsync": frozenset(),
        "gh": _fs(
            "api auth browse cache codespace extension gist issue label org pr project release "
            "repo ruleset run search secret ssh-key gpg-key status variable workflow attestation"
        ),
        **{name: spec.net for name, spec in _PKG.items() if spec.net},
    }
)


# systemctl / launchctl: the verb decides whether a program is registered to start at login or
# boot (enable, link, load, bootstrap ...) or only looked at (status, list), so it becomes the
# subcommand. A verb the shell expands is gray (the ask rules still see the program).
_SYSTEMCTL_OPTS = _opts(
    short="t=x p=x P=x s=x n=x o=x H=x M=x C=x",
    long="type=x property=x state=x signal=x lines=x output=x host=x machine=x capsule=x root=r "
    "image=r "
    "image-policy=x what=x kill-whom=x kill-value=x job-mode=x timestamp=x message=x drop-in=x "
    "when=x legend=x check-inhibitors=x preset-mode=x boot-loader-entry=x boot-loader-menu=x "
    "reboot-argument=x",
)
# the verbs each program knows; the registering ones are the policy's deny-service-registration
# list (a test keeps the two equal)
SERVICE_REGISTER_VERBS = _fs(
    "enable reenable link add-wants add-requires preset preset-all set-property edit load "
    "bootstrap submit"
)
_SYSTEMCTL_VERBS = SERVICE_REGISTER_VERBS | _fs(
    "list-units list-automounts list-paths list-sockets list-timers list-jobs list-unit-files "
    "list-dependencies list-machines status show cat help is-active is-failed is-enabled "
    "is-system-running start stop reload restart try-restart reload-or-restart "
    "try-reload-or-restart isolate kill clean freeze thaw bind mount-image service-log-level "
    "service-log-target reset-failed whoami disable mask unmask revert get-default set-default "
    "show-environment set-environment unset-environment import-environment daemon-reload "
    "daemon-reexec log-level log-target service-watchdogs default rescue emergency halt "
    "poweroff reboot kexec soft-reboot exit switch-root suspend hibernate hybrid-sleep "
    "suspend-then-hibernate sleep cancel"
)
_LAUNCHCTL_VERBS = SERVICE_REGISTER_VERBS | _fs(
    "bootout disable kickstart attach debug kill blame print print-cache print-disabled plist "
    "procinfo hostinfo resolveport limit runstats examine config dumpstate dumpjpcategory "
    "reboot bootshell unload remove list start stop setenv unsetenv getenv bsexec asuser "
    "managerpid manageruid managername error variant version help"
)


def _h_service_manager(a: _Acc, args: Sequence[Word], opts: Opts, verbs: frozenset[str]) -> None:
    sc = _scan(args, opts)
    a.flags.extend(sc.flags)
    a.note_dynamic(sc)
    _apply_values(a, sc.values)
    if not sc.pos:
        return
    verb = sc.pos[0]
    a.sub = verb.text
    if verb.expands or verb.glob:
        a.gray.append("service-manager-dynamic-verb")
    elif verb.text not in verbs:
        # not a verb: an option value this table does not know was taken for it (X1 review
        # R9-3). A registering verb further on is the one the program runs.
        a.gray.append("service-manager-unknown-verb")
        later = next((w.text for w in sc.pos[1:] if w.text in SERVICE_REGISTER_VERBS), None)
        if later is not None:
            a.sub = later


def _h_gh(a: _Acc, args: Sequence[Word]) -> None:
    sc0 = _scan(args, _GH_OPTS)
    a.flags.extend(sc0.flags)
    a.note_dynamic(sc0)
    pos = list(sc0.pos)
    sub = pos[0].text if pos else None
    a.sub = sub
    api = sub == "api"
    for opt, role, w in sc0.values:
        if opt == "-F":
            _apply(a, opt, "gF" if api else "r", w)
        else:
            _apply(a, opt, role, w)
    if sub is not None and sub not in _GH_LOCAL:
        a.network = True
    sub2 = pos[1].text if len(pos) > 1 else None
    seen = set(sc0.flags)
    if sub == "auth" and (sub2 == "token" or seen & {"-t", "--show-token"}):
        a.secret_hint = True
    if sub in ("gist", "release") and sub2 in ("create", "upload", "edit"):
        for w in pos[2:]:
            a.path(w, "read")
    else:
        for w in pos[1:]:
            if _urllike(w.text):
                a.target(w)
            elif _outside_like(w.text) or w.expands or w.glob:
                a.path(w, "unknown")


# ---------------------------------------------------------------------------------------------
# Programs that can run a shell command from inside (command-line ex commands, dot commands, ...)
# ---------------------------------------------------------------------------------------------

_EMACS_CODE = _fs(
    "--eval -eval --funcall -funcall -f --load -l -load --script -script --execute -execute"
)


def _gray_exec(a: _Acc, reason: str) -> None:
    a.exec_hint = True
    a.gray.append(reason)


def _h_editor(a: _Acc, args: Sequence[Word], spec: Spec) -> None:
    """vim / nvim / ex / emacs: ``-c '!cmd'``, ``+'!cmd'``, ``-S script`` and friends run code.

    Any command given on the command line (any ex command can say ``!``, ``:py3``, ``:source``,
    ``:terminal``) makes the action gray with the ``exec`` tag; plain ``vim file`` stays as it was.
    """
    _h_files(a, args, spec)
    sc = _scan(args, spec.opts)
    for opt, _, w in sc.values:
        if opt == "-c":
            _gray_exec(a, "editor-command:-c")
        elif opt in ("-S", "-s"):
            _gray_exec(a, "editor-script")
        elif opt == "-u" and w.text not in ("NONE", "NORC", "DEFAULTS"):
            _gray_exec(a, "editor-vimrc")
    for w in args:
        t = w.text
        if t.startswith("+") and len(t) > 1 and not t[1:].isdigit():
            _gray_exec(a, "editor-command:+")
        elif t == "--cmd" or t.startswith("--cmd="):
            _gray_exec(a, "editor-command:--cmd")
        elif a.prog == "emacs" and t.partition("=")[0] in _EMACS_CODE:
            _gray_exec(a, "editor-command:emacs")


_SQLITE_SAFE_DOT = _fs(
    ".tables .schema .headers .header .mode .help .quit .exit .indexes .indices .databases .show "
    ".timer .width .separator .nullvalue .dump .fullschema .print .bail .changes .stats .eqp"
)
_SQLITE_RISKY_SQL = ("attach", "load_extension", "writefile", "readfile", "edit(", "vacuum")


def _dot_command(stripped: str) -> str | None:
    """The name of a sqlite3 dot command (``.shell id`` -> ``.shell``), None for anything else."""
    if not stripped.startswith("."):
        return None
    head = stripped.split()[0]
    return head.lower() if head[1:].isalpha() else None


def _h_sqlite(a: _Acc, args: Sequence[Word]) -> None:
    """sqlite3: ``.shell`` / ``.system`` run commands; ``.output`` / ``.read`` / ``.load`` / SQL
    ``ATTACH`` / ``writefile()`` touch arbitrary files or code. Only listing dot commands are
    fine."""
    _h_unknown(a, args)
    texts: list[str] = []
    rest: list[Word] = []
    pending = ""
    for w in args:
        if pending:
            if pending == "-cmd":
                texts.append(w.text)
            else:
                a.path(w, "read")
                _gray_exec(a, "sqlite-init-file")
            pending = ""
        elif w.text in ("-cmd", "-init"):
            pending = w.text
        else:
            rest.append(w)
    sc = _scan(rest, _NOOPTS)
    for w in sc.pos[:1]:
        a.path(w, "unknown")  # the database file: may be created, read or written
    texts += [w.text for w in sc.pos[1:]]
    for text in texts:
        for line in text.splitlines() or [""]:
            stripped = line.strip()
            dot = _dot_command(stripped)
            if dot is not None:
                if dot not in _SQLITE_SAFE_DOT:
                    _gray_exec(a, f"sqlite-dot-command:{dot}")
            elif any(token in stripped.lower() for token in _SQLITE_RISKY_SQL):
                _gray_exec(a, "sqlite-sql-file-or-code")


_PSQL_BENIGN_META = _fs(
    "d dt di ds dv dn df du dg dp dT dD dx dE conninfo l list timing x c connect q ?"
)


def _h_psql(a: _Acc, args: Sequence[Word]) -> None:
    """psql: ``-c '\\\\! cmd'`` (and ``\\\\o |cmd``, ``\\\\copy .. program``) run local commands; a
    ``-f`` script may contain any of them."""
    _h_unknown(a, args)
    pairs = list(pairwise(args))
    values = [w.text for prev, w in pairs if prev.text in ("-c", "--command")]
    values += [w.text.partition("=")[2] for w in args if w.text.startswith("--command=")]
    values += [w.text[2:] for w in args if w.text.startswith("-c") and len(w.text) > 2]
    for text in values:
        for line in text.splitlines() or [""]:
            stripped = line.strip()
            if stripped.startswith("\\"):
                words = stripped[1:].split(None, 1)
                meta = words[0] if words else ""
                name = "!" if meta.startswith("!") else meta.rstrip("+S")
                if name not in _PSQL_BENIGN_META:
                    _gray_exec(a, f"psql-meta-command:{name or '?'}")
            elif "program" in stripped.lower() and "copy" in stripped.lower():
                _gray_exec(a, "psql-copy-program")
    files = [w for prev, w in pairs if prev.text in ("-f", "--file")]
    files += [_sub(w, w.text[7:]) for w in args if w.text.startswith("--file=")]
    for w in files:
        a.path(w, "read")
        _gray_exec(a, "psql-script-file")  # a script may contain any meta command


_MYSQL_RISKY_BACKSLASH = frozenset({"\\!", "\\.", "\\P", "\\T", "\\e"})
_MYSQL_RISKY_WORDS = _fs("system source pager tee edit")


def _h_mysql(a: _Acc, args: Sequence[Word]) -> None:
    """mysql / mariadb: ``-e 'system cmd'`` / ``source file`` / ``pager cmd`` run local
    commands or read local files; ``--pager`` names a program."""
    _h_unknown(a, args)
    pairs = list(pairwise(args))
    values = [w.text for prev, w in pairs if prev.text in ("-e", "--execute", "--init-command")]
    for w in args:
        t = w.text
        if t.startswith(("--execute=", "--init-command=")):
            values.append(t.partition("=")[2])
        elif t.startswith("-e") and len(t) > 2 and not t.startswith("--"):
            values.append(t[2:])
        elif t.startswith(("--pager=", "--tee=")):
            _gray_exec(a, "mysql-pager")
    for text in values:
        low = text.lower()
        if "infile" in low or "outfile" in low or "dumpfile" in low:
            _gray_exec(a, "mysql-file-statement")
        for stmt in text.replace("\n", ";").split(";"):
            words = stmt.strip().split(None, 1)
            if not words:
                continue
            first = words[0]
            if first in _MYSQL_RISKY_BACKSLASH or first.lower() in _MYSQL_RISKY_WORDS:
                _gray_exec(a, f"mysql-statement:{first.lower()}")


# ---------------------------------------------------------------------------------------------
# Unknown programs and generic arguments
# ---------------------------------------------------------------------------------------------

# Names of programs that matter: when an UNKNOWN program is given one of them as an argument it
# may well run it (``mytool rm -rf ~``, ``wrapper-we-do-not-know git push``): the line is gray.
_PROGRAM_NAMES = _fs(
    "rm rmdir mv cp ln dd shred truncate chmod chown chgrp cat tee tar zip unzip git gh curl wget "
    "ssh scp sftp rsync nc ncat netcat socat telnet ftp sudo doas su bash sh zsh dash ksh fish "
    "python python2 python3 pypy perl ruby node nodejs php lua pwsh powershell cmd eval env xargs "
    "find awk sed docker podman kubectl npm npx pip pip3 openssl crontab at"
)


def _program_in_arguments(a: _Acc, args: Sequence[Word]) -> None:
    """Gray an unknown program whose arguments look like a known program name."""
    for w in args:
        text = w.text
        for candidate in (text, text.partition("=")[2]) if text.startswith("-") else (text,):
            base = candidate.replace("\\", "/").rsplit("/", 1)[-1]
            if base.lower().endswith(".exe"):
                base = base[:-4]
            name = _canon_program(base).lower()
            if name in _PROGRAM_NAMES:
                a.gray.append(f"program-in-arguments:{name}")
                return


def _url_tail(text: str) -> str:
    """The URL inside ``--proxy=http://h`` / ``key=http://h``: from the scheme start on."""
    sep = text.find("://")
    start = sep
    while (
        start > 0
        and text[start - 1].isascii()
        and (text[start - 1].isalnum() or text[start - 1] in "+.-")
    ):
        start -= 1
    while start < sep and not (text[start].isascii() and text[start].isalpha()):
        start += 1
    return text[start:]


def _generic_arg(a: _Acc, w: Word) -> None:
    """One argument of a program we have no grammar for: list paths and URLs, drop nothing."""
    t = w.text
    if t[:5].lower() == "file:":
        a.target(w)
    elif "://" in t:
        a.url(_url_tail(t))
    elif _scp_like(t):
        a.url(t)
    elif _pathlike(t) or w.expands or w.glob:
        a.path(w, "unknown")


def _h_unknown(a: _Acc, args: Sequence[Word], *, single_dash_long: bool = False) -> None:
    a.known = False
    sc = _scan(args, _NOOPTS, single_dash_long=single_dash_long)
    a.flags.extend(sc.flags)
    for opt, role, w in sc.values:
        _apply(a, opt, role, w)
    for w in args:
        if w.text.startswith("-") and "://" in w.text:
            a.url(_url_tail(w.text))
    for w in sc.pos:
        _generic_arg(a, w)
    if a.urls:
        a.network = True


# ---------------------------------------------------------------------------------------------
# Developer tools (M1c-2): pytest, ruff, mypy, black, isort, flake8, pylint
# ---------------------------------------------------------------------------------------------
#
# CONTRACT (the PowerShell classifier implements the same one; policy rules rely on it):
#
# * A command is a dev-tool invocation when the program is one of ``DEVTOOLS`` (bare, ``.exe`` or
#   path-qualified) or a python launcher (``python`` / ``python3`` / ``python3.N`` / ``py``) run as
#   ``python [harmless flags] -m TOOL args``. The harmless interpreter flags are ``-I -u -B -E -s -S
#   -q -O -OO`` (also glued together), ``-X opt`` and ``-W arg``: nothing that could start something
#   else (``-c``, a script, ``-``, ``-i``, ``-x``, ``--check-hash-based-pycs``, a second ``-m``).
# * The Action then has ``program == TOOL`` in BOTH forms, no subcommand, ``known=True``, the
#   ``exec`` tag (the tools run repository code), no gray reason and no wrapper marker. The tool's
#   own flags are listed as typed; path operands are listed with access ``unknown`` (these tools
#   may read and write: ``ruff --fix``, ``black``, ``isort``, the pytest cache).
# * ``bash.py`` does the program rewrite (``python -m pytest -q`` is handed to ``classify`` as
#   ``pytest -q``) and, for a path-qualified executable, adds the executable's own path as a read
#   operand (a synthetic ``<`` redirect), so that a rule can demand ``path_inside_project`` for the
#   interpreter or tool. A path-qualified form is only recognised when no earlier command of the
#   line may have written that executable; otherwise it stays gray (``program-path-qualified``).
# * Flags that name a file or code the tool will load or run (``--config``, ``--rootdir``,
#   ``-p``, ``--python-executable``, ``--init-hook``, ...) stay in ``flags``:
#   ``DEVTOOL_RISKY_FLAGS`` lists them per tool, for a rule's ``flags_none``. Their path values are
#   also listed as ``unknown`` paths (so path rules see them) but never resolved or interpreted.

DEVTOOLS: frozenset[str] = _fs("pytest ruff mypy black isort flake8 pylint")

# per tool: options that load or run something the command line names, or write somewhere else
# (the contract's list first, then the ones found while writing the tables: marked in the docs)
DEVTOOL_RISKY_FLAGS: dict[str, tuple[str, ...]] = {
    "pytest": (
        "-p", "-c", "--rootdir", "--confcutdir", "--basetemp", "--junitxml", "--cov-report",
        "-o", "--override-ini", "--pdbcls", "--cov-config", "--log-file", "--report-log",
        "--html", "--tx", "--rsyncdir", "--pastebin",
    ),
    "ruff": ("--config", "--output-file", "--cache-dir"),
    "mypy": (
        "--config-file", "--python-executable", "--install-types", "--non-interactive",
        "--cache-dir", "--junit-xml", "--custom-typeshed-dir", "--shadow-file", "--report-dir",
        "--linecount-report", "--any-exprs-report", "--html-report", "--xml-report",
        "--txt-report", "--cobertura-xml-report", "--lineprecision-report",
        "--xslt-html-report", "--xslt-txt-report",
    ),
    "black": ("--config", "--stdin-filename"),
    "isort": (
        "--settings-path", "--settings-file", "--sp", "--virtual-env", "--conda-env", "--src",
    ),
    "flake8": ("--config", "--append-config", "--output-file"),
    "pylint": (
        "--rcfile", "--load-plugins", "--init-hook", "--output", "--source-roots",
        "--extension-pkg-allow-list", "--extension-pkg-whitelist",
    ),
}  # fmt: skip


# X1 review of M1c-2 (H-1): every one of these tools reads more arguments from ``@FILE`` (ruff,
# pytest and mypy were checked against the real tools), and the options in that file never pass
# through ``flags_none`` or the path rules. The argument-file prefix is honoured wherever an
# argument starts with it, an option value included, so ANY word of the tool's arguments that
# begins with ``@`` makes the call gray, in both dialects.
DEVTOOL_ARGFILE_GRAY = "devtool-argument-file"

# X1 review of M1c-2 (H-2): pylint's ``--output-format`` takes ``REPORTER`` or ``REPORTER:FILE``
# (a file to write, any path) or a dotted ``module.Class`` (imported, like ``--load-plugins``).
# Only the built-in reporter names, plain, are understood; anything else is gray.
DEVTOOL_OUTPUT_FORMAT_GRAY = "devtool-output-format"
_PYLINT_REPORTERS = _fs("text parseable colorized json json2 msvs github")
_PYLINT_FORMAT_OPTIONS = frozenset({"--output-format", "-f"})

# X1 review of M1c-2 (H-3): a ``NAME=value`` prefix in front of a dev tool is not interpreted by
# name any more (RUFF_OUTPUT_FILE, COVERAGE_FILE, RUFF_CACHE_DIR, PYTHONPYCACHEPREFIX, ... send
# output or caches to a path no rule sees). Only variables that change how the output looks or
# how deterministic the run is leave the call understood; everything else makes it gray.
DEVTOOL_ENV_GRAY = "devtool-env-prefix"
DEVTOOL_WARNING_GRAY = "devtool-warning-filter"
_DEVTOOL_SAFE_ENV = _fs(
    "ci no_color force_color clicolor clicolor_force term colorterm columns lines lang language "
    "tz pythonhashseed pythonutf8 pythonioencoding pythonunbuffered pythondontwritebytecode "
    "python_colors pytest_disable_plugin_autoload"
)


# X1 review of M1c-2 (L-1), the cheap part (the long-term answer: a per-tool option allowlist):
# `python -X pycache_prefix=PATH -m pytest` writes bytecode under any directory, and
# `python -W error::pkg.Cls -m pytest` imports ``pkg`` at start-up. Only the interpreter options
# that change checks, output or limits leave ``python -m TOOL`` a dev-tool call; anything else
# makes it the ordinary interpreter call it was before M1c-2.
_PY_X_OK = re.compile(
    r"(?:dev|utf8(?:=[01])?|faulthandler|importtime|tracemalloc(?:=[0-9]{1,3})?|"
    r"frozen_modules=(?:on|off)|int_max_str_digits=[0-9]{1,9}|no_debug_ranges|"
    r"warn_default_encoding|perf|cpu_count=(?:[0-9]{1,3}|default)|gil=[01])"
)
_PY_W_ACTION = re.compile(r"[a-z]{1,10}")
DEVTOOL_DRIVE_RELATIVE_GRAY = "devtool-drive-relative"
_DRIVE_RELATIVE = re.compile(r"[A-Za-z]:(?![\\/:])[^\\/]")


def python_option_value_ok(flag: str, value: str) -> bool:
    """Is the value of the interpreter option ``-X`` / ``-W`` one a dev-tool call may carry?"""
    if flag == "-X":
        return _PY_X_OK.fullmatch(value) is not None
    if flag == "-W":
        parts = value.split(":")
        if len(parts) > 5 or _PY_W_ACTION.fullmatch(parts[0]) is None:
            return False
        return not (len(parts) >= 3 and "." in parts[2])  # a dotted category is imported
    return False


# X1 re-review R-5: a path-qualified dev tool (``./venv/bin/pytest``, ``.\.venv\Scripts\ruff.exe``)
# is the project's own environment only when a directory of the path names one. ``./pytest``,
# ``bin/pytest`` or ``tools/ruff`` is any file the agent may have written: it stays the ordinary
# path-qualified program (gray). These are the names ``ask-installed-package-dirs-write`` guards.
UNVETTED_EXE = (
    "unvetted-exe"  # in Action.wrappers: a path-qualified dev tool outside any environment
)
_ENV_DIR_NAMES = frozenset(
    {".venv", "venv", "env", ".tox", ".nox", ".conda", ".pixi", ".direnv", "__pypackages__"}
)


def devtool_exe_in_env(text: str) -> bool:
    """Does a directory of the path-qualified program ``text`` name a virtual environment?"""
    # collapse `.` and `..` first (R2-2): `./venv/../pytest` is `./pytest`, not a tool in an env
    collapsed = posixpath.normpath(text.replace("\\", "/"))
    parts = collapsed.split("/")
    if parts[0] == "..":  # climbs out of the project: not the project's own environment
        return False
    return any(seg.casefold() in _ENV_DIR_NAMES for seg in parts[:-1])


_SAFE_ENV_VALUE = re.compile(r"[A-Za-z0-9_.@+-]*(?:/[A-Za-z0-9_.@+-]+)*")


# re.ASCII: Python's IGNORECASE folds by Unicode, and U+017F matched "s", the Kelvin sign "k",
# the dotted and dotless i "i" (revision 54, review R53-6 of revision 53: ``LC_ALL=po<U+017F>ix``)
_UTF8_LOCALE = re.compile(r"C|POSIX|[A-Za-z0-9_]+\.utf-?8", re.IGNORECASE | re.ASCII)


def devtool_env_is_safe(name: str, value: str = "") -> bool:
    """May ``NAME=value`` stand in front of a dev tool? Only the listed names, and only values that
    are not a path (X1 re-review R-12: ``LC_ALL=/home/x`` makes the C library load data from there,
    ``TZ=:/path`` reads a file). ``America/New_York`` and ``C.UTF-8`` are fine; ``/x``, ``../x``,
    ``C:\\x`` and anything with a space or a quote are not."""
    low = name.lower()
    if low not in _DEVTOOL_SAFE_ENV and not low.startswith("lc_"):
        return False
    if low == "lang" or low.startswith("lc_"):
        # the locale's character set decides which file name the bytes of a path are for an MSYS
        # program (revision 53, review R52-6 of revision 52: ``LC_ALL=zh_CN.GBK cat 'é.txt'``
        # printed 茅.txt, past a deny rule on that name; measured with Git Bash's cat). Only C,
        # POSIX and a UTF-8 character set read the bytes as they are written (measured: 25
        # values for each of LC_ALL, LANG, LC_CTYPE; ``en_US`` alone is Latin-1, ``zh_CN`` GBK).
        return _UTF8_LOCALE.fullmatch(value) is not None
    if low != "tz" and "/" in value:  # only a zone name (``Europe/Paris``) has a ``/`` (R2-5)
        return False
    return (
        _SAFE_ENV_VALUE.fullmatch(value) is not None
        and value[:1] not in ("/", "-", "@")
        and ".." not in value
    )


def _reporters_are_plain(value: str) -> bool:
    return all(p in _PYLINT_REPORTERS for p in value.split(","))  # (no stripping: be exact)


def devtool_gray_reasons(
    tool: str, args: Sequence[Word], values: Sequence[tuple[str, str, Word]]
) -> list[str]:
    """The gray reasons that belong to the ARGUMENTS of a dev-tool call (both dialects).

    ``args`` are the tool's own words (after the tool name / ``-m TOOL``); ``values`` are the
    ``(option, role, word)`` triples ``_scan`` found. Never raises.
    """
    out: list[str] = []
    if any(len(w.text) > 1 and w.text.startswith("@") for w in args):
        out.append(DEVTOOL_ARGFILE_GRAY)
    # `--debug=C:x`: a drive-relative path (the current directory OF THAT DRIVE) in an option value
    # is not a path the path layer recognizes; no ordinary dev-tool argument looks like it
    if any(
        _DRIVE_RELATIVE.match(candidate)
        for w in args
        for candidate in (
            w.text,
            w.text.partition("=")[2],  # --opt=D:x
            w.text[2:] if w.text[:1] == "-" and w.text[1:2] != "-" else "",  # -oD:x
        )
    ):
        out.append(DEVTOOL_DRIVE_RELATIVE_GRAY)
    # pytest's own -W imports the category module too (re-review R-11), like `python -W`
    if tool == "pytest" and any(
        opt in ("-W", "--pythonwarnings") and not python_option_value_ok("-W", w.text)
        for opt, _role, w in values
    ):
        out.append(DEVTOOL_WARNING_GRAY)
    if tool == "pylint" and any(
        opt in _PYLINT_FORMAT_OPTIONS and not _reporters_are_plain(w.text)
        for opt, _role, w in values
    ):
        out.append(DEVTOOL_OUTPUT_FORMAT_GRAY)
    return out


@dataclass(frozen=True, slots=True)
class _DevSpec:
    opts: Opts
    subcommands: frozenset[str] = frozenset()  # first positional that is a subcommand, not a path
    node_ids: bool = False  # pytest: ``FILE::TEST`` names a file
    arg_file: bool = False  # ``@FILE`` reads more arguments from FILE


_DEVSPECS: dict[str, _DevSpec] = {
    "pytest": _DevSpec(
        _opts(
            short="k=x m=x n=x p=x c=u o=x W=x r=x",
            long="rootdir=u confcutdir=u basetemp=u junitxml=u resultlog=u log-file=u "
            "report-log=u html=u cov-config=u cov-report=x override-ini=x pdbcls=x tx=x "
            "rsyncdir=u ignore=u ignore-glob=x deselect=x maxfail=x tb=x durations=x "
            "durations-min=x capture=x color=x import-mode=x log-level=x log-format=x "
            "log-date-format=x log-cli-level=x doctest-glob=x pastebin=x dist=x numprocesses=x "
            "maxprocesses=x timeout=x debug=w pythonwarnings=x",
            flags="pyargs collect-only co lf ff sw doctest-modules cov cov-append",
        ),
        node_ids=True,
        arg_file=True,
    ),
    "ruff": _DevSpec(
        _opts(
            long="config=u output-file=u cache-dir=u stdin-filename=u select=x extend-select=x "
            "ignore=x extend-ignore=x fixable=x extend-fixable=x unfixable=x extend-unfixable=x "
            "exclude=x extend-exclude=x per-file-ignores=x extend-per-file-ignores=x "
            "line-length=x target-version=x output-format=x",
            flags="fix fix-only diff watch statistics exit-zero isolated preview unsafe-fixes "
            "no-cache check",
        ),
        subcommands=_fs("check format rule config linter clean server version help analyze"),
    ),
    "mypy": _DevSpec(
        _opts(
            short="c=x p=x m=x",
            long="config-file=u python-executable=u cache-dir=u junit-xml=u custom-typeshed-dir=u "
            "linecount-report=u any-exprs-report=u html-report=u xml-report=u txt-report=u "
            "cobertura-xml-report=u lineprecision-report=u xslt-html-report=u "
            "xslt-txt-report=u report-dir=u shadow-file=u+u python-version=x platform=x "
            "always-true=x always-false=x exclude=x enable-error-code=x disable-error-code=x "
            "follow-imports=x package=x module=x command=x find-occurrences=x "
            "enable-incomplete-feature=x",
            flags="install-types non-interactive strict",
        ),
        arg_file=True,
    ),
    "black": _DevSpec(
        _opts(
            short="c=x l=x t=x W=x",
            long="config=u code=x line-length=x target-version=x include=x exclude=x "
            "extend-exclude=x force-exclude=x stdin-filename=u required-version=x workers=x "
            "python-cell-magics=x line-ranges=x enable-unstable-feature=x",
            flags="check diff fast safe quiet verbose",
        )
    ),
    "isort": _DevSpec(
        _opts(
            short="l=x w=x s=x p=x t=x o=x m=x a=x",
            long="settings-path=u settings-file=u sp=u src=u virtual-env=u conda-env=u "
            "profile=x skip=x extend-skip=x skip-glob=x extend-skip-glob=x line-length=x "
            "line-width=x project=x multi-line=x top=x add-import=x remove-import=x",
            flags="check-only check diff filter-files atomic float-to-top gitignore",
        )
    ),
    "flake8": _DevSpec(
        _opts(
            short="j=x",
            long="config=u append-config=u output-file=u max-line-length=x max-doc-length=x "
            "select=x extend-select=x ignore=x extend-ignore=x exclude=x extend-exclude=x "
            "per-file-ignores=x format=x max-complexity=x jobs=x enable-extensions=x "
            "filename=x stdin-display-name=x builtins=x indent-size=x color=x",
            flags="isolated doctests count tee exit-zero statistics show-source",
        )
    ),
    "pylint": _DevSpec(
        _opts(
            short="j=x d=x e=x f=x r=x",
            long="rcfile=u load-plugins=x init-hook=x output=u source-roots=u "
            "extension-pkg-allow-list=x extension-pkg-whitelist=x jobs=x disable=x enable=x "
            "max-line-length=x msg-template=x output-format=x py-version=x ignore=x "
            "ignore-paths=x ignore-patterns=x persistent=x score=x recursive=x fail-under=x "
            "fail-on=x reports=x evaluation=x generated-members=x good-names=x bad-names=x "
            "confidence=x",
            flags="errors-only from-stdin list-msgs generate-rcfile",
        )
    ),
}


@dataclass(frozen=True, slots=True)
class DevToolForm:
    """A dev-tool invocation recognised at the head of an argv (see the contract above).

    ``tool``: the canonical tool name; ``start``: the index in the argv of the tool's own first
    argument (1 for ``pytest -q``, after ``-m TOOL`` for ``python -m pytest -q``); ``path``: the
    program word when it was written with a directory part (``./.venv/bin/python``), else None.
    """

    tool: str
    start: int
    path: Word | None


_PY_LAUNCHER = re.compile(r"python(?:3(?:\.[0-9]+)?)?|py", re.IGNORECASE)
_PY_HARMLESS = re.compile(r"-[IuBEsSqO]+")


def devtool_form(argv: Sequence[Word]) -> DevToolForm | None:
    """Recognise ``TOOL args`` or ``python [harmless flags] -m TOOL args`` at the head of ``argv``.

    Only literal words qualify (an expansion or glob in the program word, a flag or the tool name
    means "the normal word rules apply"). Everything else returns None and is classified exactly as
    before: ``python script.py``, ``python -c``, ``python -m pip``, ``python -m boundkeep`` ...
    """
    if not argv:
        return None
    head = argv[0]
    text = head.text
    if not text or not _literal(head) or any(c in _DYNAMIC_PROGRAM_CHARS for c in text):
        return None
    cut = max(text.rfind("/"), text.rfind("\\"))
    base = text[cut + 1 :]
    if base.lower().endswith(".exe") and len(base) > 4:
        base = base[:-4]
    path = head if cut >= 0 else None
    if base in DEVTOOLS:
        return DevToolForm(base, 1, path)
    if not _PY_LAUNCHER.fullmatch(base):
        return None
    n = len(argv)
    i = 1
    while i < n:
        w = argv[i]
        t = w.text
        if not _literal(w):
            return None
        if t == "-m":
            tool = argv[i + 1] if i + 1 < n else None
            if tool is not None and _literal(tool) and tool.text in DEVTOOLS:
                return DevToolForm(tool.text, i + 2, path)
            return None
        if t in ("-X", "-W"):  # the next word is the option's value, whatever it looks like
            if i + 1 >= n or not _literal(argv[i + 1]):
                return None
            if not python_option_value_ok(t, argv[i + 1].text):
                return None
            i += 2
        elif t[:2] in ("-X", "-W") and len(t) > 2:
            if not python_option_value_ok(t[:2], t[2:]):
                return None
            i += 1
        elif _PY_HARMLESS.fullmatch(t):
            i += 1
        else:
            return None
    return None


def _h_devtool(a: _Acc, args: Sequence[Word], name: str) -> None:
    """``pytest|ruff|mypy|black|isort|flake8|pylint [options] [operands]``: see the contract above.

    Operands are files or directories (or module names): every one is listed as a path with access
    ``unknown``. Option values that are not paths are consumed so they do not become operands.
    """
    spec = _DEVSPECS[name]
    a.exec_hint = True  # they import and run the repository's code
    sc = _scan(args, spec.opts)
    a.flags.extend(sc.flags)
    _apply_values(a, sc.values)
    a.note_dynamic(sc)
    a.gray.extend(devtool_gray_reasons(name, args, sc.values))
    operands = list(sc.pos)
    if (
        operands
        and spec.subcommands
        and _literal(operands[0])
        and operands[0].text in spec.subcommands
    ):
        operands = operands[1:]
    for w in operands:
        t = w.text
        if t.startswith("@") and len(t) > 1:
            a.path(_sub(w, t[1:]), "read")  # (the gray reason is added above, for every word)
        elif t[:5].lower() == "file:" or "://" in t or _scp_like(t):
            _generic_arg(a, w)
        else:
            head = t.partition("::")[0] if spec.node_ids else t
            a.path(_sub(w, head) if head and head != t else w, "unknown")


# ---------------------------------------------------------------------------------------------
# Redirects, environment, dispatch
# ---------------------------------------------------------------------------------------------

_WRITE_REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>"})
_ENV_PROXY = frozenset({"http_proxy", "https_proxy", "all_proxy", "ftp_proxy"})
_ENV_HOME = frozenset(
    {
        "home",
        "pwd",
        "oldpwd",
        # revision 50 (review R49-6 of revision 49): where Windows programs look for the user's
        # configuration (measured: ``USERPROFILE=<dir> docker images`` read ``<dir>\\.docker``)
        "userprofile",
        "homedrive",
        "homepath",
        "appdata",
        "localappdata",
    }
)  # what ``~``, relative paths and the user's configuration directories mean
_ENV_CODE = frozenset(
    {
        "ld_preload",
        "ld_library_path",
        "dyld_insert_libraries",
        "dyld_library_path",
        "bash_env",
        "env",
        "path",
        "pythonstartup",
        "pythonpath",
        "node_options",
        "git_ssh_command",
        "git_ssh",
        "git_proxy_command",
        "git_external_diff",
        "git_askpass",
        "ssh_askpass",
        "git_pager",
        "pager",
        "editor",
        "visual",
        "perl5opt",
        "rubyopt",
        "prompt_command",
        # expanded (with command substitution) or executed by a shell / pager / interpreter
        "ps4",
        "lessopen",
        "lessclose",
        "ld_audit",
        "shellopts",
        "bashopts",
        "pythonhome",
        "perl5lib",
        "rubylib",
        "node_path",
        "java_tool_options",
        "_java_options",
        "jdk_java_options",
        # M1c: the everyday allow rules cover git status/diff/log/show and rg, and these variables
        # make them read an agent-chosen repository, config or helper (a crafted config can name a
        # pager, fsmonitor, textconv or external diff program; ripgrep's config can add --pre)
        "git_dir",
        "git_work_tree",
        "git_exec_path",
        "git_common_dir",
        "git_index_file",
        "git_object_directory",
        "git_alternate_object_directories",
        "git_namespace",
        "git_template_dir",
        "git_editor",
        "git_sequence_editor",
        "git_config",
        "xdg_config_home",
        "ripgrep_config_path",
        "less",
        "lesskey",
        "manpager",
        # M1c-2: the dev tools (pytest, pylint, python -m ...) are allowed in trusted projects;
        # these variables make them load a named plugin, config (an init hook), site directory
        # or breakpoint handler, or filter-class module
        "pytest_addopts",
        "pytest_plugins",
        "pylintrc",
        "pythonbreakpoint",
        "pythonwarnings",
        "pythonuserbase",
        # revision 50 (review R49-6 of revision 49): the program cargo runs as the compiler
        # (measured: ``RUSTC=./x cargo tree`` ran ./x) and the wrappers around it
        "rustc",
        "rustc_wrapper",
        "rustc_workspace_wrapper",
        "rustdoc",
        # revision 50 (review O-7 of revision 49): git runs it as core.fsmonitor (measured with
        # ``git status`` and ``git diff``), whatever program starts git
        "git_test_fsmonitor",
        # revision 51 (review R50-4 of revision 50): rustup runs <dir>/bin/cargo for a directory
        # toolchain (measured with an absolute path), the home holds the toolchains, and the
        # flags can load a codegen backend (with RUSTC_BOOTSTRAP)
        "rustup_toolchain",
        "rustup_home",
        "rustflags",
        "rustdocflags",
        "rustc_bootstrap",
        # revision 52 (review R51-4 of revision 51): less runs the LESSOPEN of a lesskey file's
        # ``#env`` section (measured with LESSKEYIN and LESSKEY_CONTENT on less 668); the rustup
        # proxy runs the named proxy instead (measured: ``RUSTUP_FORCE_ARG0=rustc cargo --version``
        # printed rustc's version); make reads more makefiles and runs their recipes; the JVM and
        # .NET options load an agent or a startup hook; bat runs its pager
        "lesskeyin",
        "lesskey_content",
        "lesskeyin_system",
        "lesskey_system",
        "rustup_force_arg0",
        "makeflags",
        "makefiles",
        "maven_opts",
        "maven_args",
        "gradle_opts",
        "java_opts",
        "dotnet_startup_hooks",
        "bat_pager",
    }
)


# Revision 49 (review R48-4 of revision 48): ``DOCKER_HOST=tcp://other docker images`` is ``docker
# -H tcp://other images`` again. Prefixes of the variables that, by each program's documentation,
# stand for its command-line options or name its configuration file (not measured one by one, and
# not complete: GEM_, BUNDLE_, YARN_ ... have no entry).
_ENV_PROGRAM_CONFIG = (
    "docker_",
    "buildx_",
    "buildkit_",
    "compose_",
    "container_",
    "containers_",
    "podman_",
    "apt_config",
    "pip_",
    "npm_config_",
    "uv_",
    "cargo_",
    "homebrew_",
    "conda_",
    "condarc",
    "composer_",
    "poetry_",
    "pipx_",
    # revision 52 (review R51-4): RUSTUP_DIST_SERVER / RUSTUP_DIST_ROOT send rustup's downloads
    # elsewhere (measured: rustup asked http://127.0.0.1:9/dist/... for a pinned toolchain)
    "rustup_",
)
PROGRAM_CONFIG_ENV_GRAY = "env-program-config"


def configures_program_env(name: str) -> bool:
    """True for an environment variable that reconfigures docker, podman or a package manager
    (where it connects, which configuration it loads). Only the ``NAME=v cmd`` prefix needs it: a
    standalone assignment or ``export`` is an action of its own no allow rule takes, and
    ``$env:NAME = ...`` makes a PowerShell line gray (both measured)."""
    return name.lower().startswith(_ENV_PROGRAM_CONFIG)


def is_code_env(name: str) -> bool:
    """True for an environment variable whose VALUE becomes code (or changes what loads).

    ``LD_PRELOAD``, ``PS4``, ``BASH_ENV``, ``PROMPT_COMMAND``, ``GIT_SSH_COMMAND``,
    ``PYTHONSTARTUP``, ``NODE_OPTIONS``, ``LESSOPEN``, ``BASH_FUNC_*``, ``GIT_CONFIG_*`` and the
    like (case-insensitive: Windows environment variables are). Used by the Bash parser for
    standalone / ``export`` / ``declare`` assignments and by ``classify`` for the ``NAME=v cmd``
    prefix, so both layers agree.
    """
    low = name.lower()
    # GIT_TRACE*, GIT_TRACE2*: git appends trace lines to the file the value names (review R7-1)
    return low in _ENV_CODE or low.startswith(("git_config_", "bash_func_", "git_trace"))


def _apply_redirects(a: _Acc, redirects: Sequence[Redirect]) -> None:
    for r in redirects:
        tgt = r.target
        if tgt is None:
            continue
        op = r.op
        t = tgt.text
        if op in _WRITE_REDIRECTS:
            a.path(tgt, "write")
        elif op == "<":
            a.path(tgt, "read")
        elif op == "<>":
            a.path(tgt, "unknown")
        elif op == ">&":
            if not (t.isascii() and t.isdigit()) and t != "-":
                a.path(tgt, "write")
        elif op == "<&":
            if not (t.isascii() and t.isdigit()) and t != "-":
                a.path(tgt, "read")
        elif op in ("<<", "<<<"):
            continue
        else:
            a.path(tgt, "unknown")  # an operator we do not know: assume it may touch the target


# Revision 50 (review O-7, O-8 of revision 49): git's environment variables before git are judged
# the way revision 48 judges ``-c`` keys: these name no program, file, directory or URL (git(1),
# ENVIRONMENT VARIABLES), every other ``GIT_*`` makes the action gray. The ones judged as code
# (``GIT_SSH_COMMAND``, ``GIT_CONFIG_*`` ...) keep their own reason.
_GIT_PLAIN_ENV = frozenset(
    {
        "git_author_name",
        "git_author_email",
        "git_author_date",
        "git_committer_name",
        "git_committer_email",
        "git_committer_date",
        "git_optional_locks",
        "git_terminal_prompt",
        "git_pager_in_use",
        "git_flush",
        "git_merge_verbosity",
        "git_merge_autoedit",
        "git_progress_delay",
        "git_advice",
        # (``git_no_lazy_fetch`` left the list in revision 53, review R52-12 of revision 52:
        # ``GIT_NO_LAZY_FETCH=0 git fetch <a partial clone>`` ran the program its
        # remote.origin.uploadpack names, which git refuses without the variable; measured)
        "git_default_hash",
    }
)
GIT_ENV_GRAY = "git-env-unlisted"
# Revision 51 (review O-9 of revision 50): variables a program reads as command-line arguments,
# so their value can name any file. GNU grep before 3.6 reads GREP_OPTIONS (Git for Windows ships
# grep 3.0; measured: ``GREP_OPTIONS="-h ~/.aws/credentials" grep -e '' f`` printed that file).
# The others by each program's documentation. Gray before any program.
_ARGUMENTS_ENV = frozenset(
    {
        "grep_options",
        "tar_options",
        "gzip",
        "bzip2",
        "bzip",
        "xz_opt",
        "xz_defaults",
        "zipopt",
        "unzip",
        "unzipopt",
        "zipinfo",
        "more",
        # revision 52 (review O-10, R51-4 of revision 51): GNU grep, head, tail ... stop reading
        # options at the first operand, so ``-e FILE`` after one is a file (measured: grep 3.0
        # and head printed a fake .env); tar's archive; zip's and zipinfo's options and names
        # (measured: ``ZIP='-j steal.zip ~/.netrc' zip out.zip f`` put .netrc in steal.zip); the
        # others by their documentation (bat, pigz, lzop, curl's .curlrc, .NET's trace file,
        # node's coverage directory and warnings file)
        "posixly_correct",
        "tape",
        "zip",
        "zipinfoopt",
        "bat_opts",
        "bat_config_path",
        "pigz",
        "lzop",
        "curl_home",
        "corehost_tracefile",
        "node_v8_coverage",
        "node_redirect_warnings",
    }
)
ARGUMENTS_ENV_GRAY = "env-arguments"
EXPANDED_ENV_GRAY = "env-value-expanded"
# Revision 52 (review O-10, R51-4 of revision 51; the user chose design B of its section 5): every
# review found new names of the same class (GIT_REDIRECT_*, GREP_OPTIONS, POSIXLY_CORRECT, TAPE,
# LESSKEYIN, ZIP ...), so a command prefix is judged the other way round: only the harmless list
# leaves the action understood (the dev tools' list since M1c-2, and git's own before git).
UNLISTED_ENV_GRAY = "env-unlisted"


def plain_env(program: str | None, name: str, value: str) -> bool:
    """May ``NAME=value`` stand in front of ``program`` without making it gray (revision 52)?"""
    if program == "git" and name.lower() in _GIT_PLAIN_ENV:
        return True  # (an expanded value is env-value-expanded, a reason of its own)
    return devtool_env_is_safe(name, value)


# Revision 52 (review R51-1, R51-3 and section 5 of the review of revision 51): the ways to set a
# variable are not all read (``printf -v``, ``declare -n``, ``${X:=v}`` under ``set -a``, cmd's
# ``@set`` and ``set /p``, PowerShell's ``Environment::`` or a PSDrive, a nested shell). A line
# whose text names one of these variables is not sent to the LLM audit (Action.unshown); the
# verdict does not change. A name with an underscore matches in any case; one without only in
# upper case (``gzip``, ``more``, ``unzip`` are also programs).
ENV_NAMED_UNSHOWN = "env-named"
_TEXT_PREFIXES = ("git_redirect_", "git_config_", "bash_func_", "git_trace")


@functools.cache
def _text_patterns() -> tuple[re.Pattern[str], re.Pattern[str]]:
    # ``ENV`` is left out: ``$ENV:USERPROFILE`` is PowerShell's environment drive (the corpus's
    # ``gc $ENV:userprofile\...`` matched it)
    names = (_ARGUMENTS_ENV | _ENV_CODE) - {"env"}
    with_us = sorted((n for n in names if "_" in n), key=len, reverse=True)
    without = sorted((n.upper() for n in names if "_" not in n), key=len, reverse=True)
    heads = "|".join(re.escape(p) + "[A-Za-z0-9_]*" for p in _TEXT_PREFIXES)
    body = "|".join([heads, *map(re.escape, with_us)])
    any_case = re.compile(rf"(?<![A-Za-z0-9_])(?:{body})(?![A-Za-z0-9_])", re.IGNORECASE)
    upper = re.compile(rf"(?<![A-Za-z0-9_])(?:{'|'.join(map(re.escape, without))})(?![A-Za-z0-9_])")
    return any_case, upper


# That one is named matters, not how many: the reasons are copied into every action of the line
# (revision 53, review R52-8 of revision 52: 2000 commands with 20,000 names in a comment ran
# into the time budget, and a deny became an ask).
ENV_NAMED_MAX = 8


def env_names_in_text(text: str) -> tuple[str, ...]:
    """``env-named:<NAME>`` for the listed variables the command text names (revision 52), the
    first ``ENV_NAMED_MAX`` different ones."""
    any_case, upper = _text_patterns()
    found: dict[str, None] = {}
    for pattern, fold in ((any_case, True), (upper, False)):
        for m in pattern.finditer(text):
            found.setdefault(m.group(0).upper() if fold else m.group(0), None)
            if len(found) >= ENV_NAMED_MAX:
                break
    return tuple(f"{ENV_NAMED_UNSHOWN}:{name}" for name in list(found)[:ENV_NAMED_MAX])


def env_named_variable(name: str) -> str | None:
    """``env-named:<NAME>`` when ``name``, the variable a builtin writes (``printf -vNAME``,
    ``read NAME``, ``wait -p NAME``), is on the list of ``env_names_in_text``; in any case, for
    the position says it is a variable (revision 53, review R52-7 of revision 52: glued to
    ``-v`` the name has a letter before it and the text check missed it; git wrote the file)."""
    low = name.lower()
    if low == "env" or not low:
        return None
    if low in _ARGUMENTS_ENV or low in _ENV_CODE or low.startswith(_TEXT_PREFIXES):
        return f"{ENV_NAMED_UNSHOWN}:{name.upper()}"
    return None


def is_arguments_env(name: str) -> bool:
    """True for a variable whose value the program reads as its own arguments (revision 51)."""
    return name.lower() in _ARGUMENTS_ENV


GIT_REDIRECT_ENV: Mapping[str, Access] = MappingProxyType(
    {
        "git_redirect_stdout": "write",
        "git_redirect_stderr": "write",
        "git_redirect_stdin": "read",
    }
)


_ENV_ASSIGNERS = _fs("export declare typeset readonly local")


def _assigned_redirects(a: _Acc, args: Sequence[Word]) -> None:
    """``export GIT_REDIRECT_STDOUT=~/.bashrc``: git, run later on the line, writes there (git
    honours ``export``, ``declare -x`` and ``set -a``, measured). The path is recorded as for the
    ``NAME=value`` prefix (revision 51, review R50-1 of revision 50)."""
    for w in args:
        key, eq, value = w.text.partition("=")
        # ``export GIT_REDIRECT_STDERR+=PATH``: the name without its ``+`` (revision 52, review
        # R51-2 of revision 51: the key was ``git_redirect_stderr+``, and git wrote to PATH)
        access = GIT_REDIRECT_ENV.get(key.lower().removesuffix("+"))
        if eq and access is not None:
            a.path(_sub(w, value), access)


def _apply_env(a: _Acc, env: Sequence[tuple[str, Word]]) -> None:
    for name, w in env:
        before = len(a.gray)
        _judge_env(a, name, w)
        if len(a.gray) == before and not plain_env(a.prog, name, w.text):
            # not on the harmless list, and gray for no other reason (revision 52)
            a.gray.append(f"{UNLISTED_ENV_GRAY}:{name}")


def _judge_env(a: _Acc, name: str, w: Word) -> None:
    low = name.lower()
    if a.prog in _DEVSPECS and not devtool_env_is_safe(name, w.text):
        a.gray.append(f"{DEVTOOL_ENV_GRAY}:{name}")
    if low in _ENV_PROXY and a.network:
        a.url(w.text)
    elif is_code_env(name):
        a.exec_hint = True
        a.gray.append(f"env-code-injection:{name}")
    elif low in _ENV_HOME:
        a.gray.append("home-reassigned")
    elif low == "cdpath":
        a.gray.append("cdpath-set")
    if configures_program_env(name):
        a.gray.append(f"{PROGRAM_CONFIG_ENV_GRAY}:{name}")
    if low in GIT_REDIRECT_ENV:
        # Git for Windows writes its output to (reads its input from) this path, whatever
        # program starts git (revision 50, review O-8: ``GIT_REDIRECT_STDOUT=~/.bashrc git
        # show :f`` wrote there, measured, and was allowed where ``> ~/.bashrc`` is denied)
        a.path(w, GIT_REDIRECT_ENV[low])
    if is_arguments_env(name):
        a.gray.append(f"{ARGUMENTS_ENV_GRAY}:{name}")
    if w.expands and ("$" in w.text or "`" in w.text) and not is_code_env(name):
        # the value is printed by the program (``GIT_ADVICE="$TOKEN" git status``,
        # ``TIME_STYLE="+$TOKEN" ls -l``, measured), as ``echo "$TOKEN"`` would (revision 51,
        # review R50-2 of revision 50). Only a tilde is no such expansion.
        a.gray.append(f"{EXPANDED_ENV_GRAY}:{name}")
    if (
        a.prog == "git"
        and low.startswith("git_")
        and low not in _GIT_PLAIN_ENV
        and not is_code_env(name)  # (those keep their own reason)
    ):
        a.gray.append(f"{GIT_ENV_GRAY}:{name}")


def _resolve_program(program: str) -> tuple[str, str]:
    """(canonical name, status) with status ok | dynamic | path | case."""
    if not program or any(c in _DYNAMIC_PROGRAM_CHARS for c in program):
        return program, "dynamic"
    name = program
    if "/" in name or "\\" in name:
        cut = max(name.rfind("/"), name.rfind("\\"))
        directory = name[:cut].replace("\\", "/") or "/"
        base = name[cut + 1 :]
        if directory not in _SYSTEM_BIN_DIRS or not base:
            return program, "path"
        name = base
    if name.lower().endswith(".exe"):
        name = name[:-4]
    name = _canon_program(name)
    return name, "ok"


def canonical_name(program: str) -> str:
    """The name a rule's ``program`` entry is compared with for ``program`` as written
    (``python3.12`` -> ``python``, ``curl.exe`` -> ``curl``); public for the policy compiler
    (M4)."""
    return _resolve_program(program)[0]


_DispatchFn = Callable[[_Acc, Sequence[Word]], None]


def _dispatch(name: str) -> _DispatchFn | None:
    if name in _DEVSPECS:
        return lambda a, args: _h_devtool(a, args, name)
    if name in _FILES:
        spec = _FILES[name]
        if name in _EDITORS_WITH_COMMANDS:
            return lambda a, args: _h_editor(a, args, spec)
        return lambda a, args: _h_files(a, args, spec)
    if name in _NO_PATH_PROGRAMS:
        return _h_nopath
    simple: dict[str, _DispatchFn] = {
        "which": _h_which,
        "cd": _h_cd,
        "pushd": _h_cd,
        "popd": _h_nopath,
        "cp": _h_transfer,
        "mv": _h_transfer,
        "install": _h_transfer,
        "ln": _h_transfer,
        "dd": _h_dd,
        "source": _h_source,
        ".": _h_source,
        "eval": _h_eval,
        "sed": _h_sed,
        "awk": _h_awk,
        "gawk": _h_awk,
        "mawk": _h_awk,
        "nawk": _h_awk,
        "find": _h_find,
        "tar": _h_tar,
        "bsdtar": _h_tar,
        "gtar": _h_tar,
        "pax": _h_pax,
        "unzip": _h_unzip,
        "zip": _h_zip,
        "boundkeep": _h_boundkeep,
        "boundkeep-hook": _h_boundkeep,
        "7z": _h_7z,
        "7za": _h_7z,
        "7zr": _h_7z,
        "7zz": _h_7z,
        "patch": _h_patch,
        "curl": _h_curl,
        "wget": _h_wget,
        "ssh": _h_ssh,
        "scp": _h_scp,
        "rsync": _h_rsync,
        "nc": _h_nc,
        "ncat": _h_nc,
        "netcat": _h_nc,
        "openssl": _h_openssl,
        "git": _h_git,
        "docker": _h_docker,
        "podman": _h_docker,
        "gh": _h_gh,
        "systemctl": lambda a, args: _h_service_manager(a, args, _SYSTEMCTL_OPTS, _SYSTEMCTL_VERBS),
        "launchctl": lambda a, args: _h_service_manager(a, args, _NOOPTS, _LAUNCHCTL_VERBS),
        "npx": _h_npx,
        "bunx": _h_npx,
        "pnpx": _h_npx,
        "pnx": _h_npx,
        "sqlite3": _h_sqlite,
        "psql": _h_psql,
        "mysql": _h_mysql,
        "mariadb": _h_mysql,
    }
    if name in simple:
        return simple[name]
    if name in _INTERP_FAMILY:
        family = _INTERP_FAMILY[name]
        return lambda a, args: _h_interp(a, args, family)
    if name in _SHELLS:
        return lambda a, args: _h_interp(a, args, "shell")
    if name in _PKG:
        pkg = _PKG[name]
        if name in ("npm", "yarn", "pnpm", "bun"):
            return lambda a, args: _h_npm(a, args, pkg)
        return lambda a, args: _h_pkg(a, args, pkg)
    if name in _NETHOST_PROGRAMS or name in _NETCLI_PROGRAMS:
        return _h_nethost
    return None


_LAUNCHERS = _fs(
    "su runuser chroot nsenter unshare watch script flock systemd-run at batch screen tmux "
    "parallel entr gdb strace ltrace xvfb-run setarch taskset busybox valgrind perf cpulimit "
    "winpty start dbus-launch rlwrap torsocks runas faketime chrt proxychains proxychains4 tsocks "
    "unbuffer eatmydata firejail fakeroot prlimit setpriv"
)


# rustup's proxies besides cargo (which has its own check where its subcommand is read)
_RUSTUP_PROXIES = _fs("rustc rustdoc rustfmt cargo-fmt cargo-clippy clippy-driver rust-analyzer")


def _classify(
    program: str,
    args: Sequence[Word],
    shell: Shell,
    redirects: Sequence[Redirect],
    env: Sequence[tuple[str, Word]],
    posix_devices: bool,
) -> CmdInfo:
    if shell == "powershell":
        # Local import: psprograms imports this module (it delegates external programs to it).
        from boundkeep.normalize.psprograms import classify_ps

        return classify_ps(program, args, redirects=redirects, env=env)
    name, status = _resolve_program(program)
    a = _Acc(name, posix_devices=posix_devices)
    if shell != "bash":
        a.known = False
        a.gray.append("shell-not-classified")
        _h_unknown(a, args)
    elif status == "dynamic":
        a.gray.append("dynamic-program")
        _h_unknown(a, args)
    elif status == "path":
        a.path(Word(program, expands=program[:1] == "~"), "unknown")
        _h_unknown(a, args)
        _program_in_arguments(a, args)
    else:
        handler = _dispatch(name)
        if handler is None and name.lower() != name:
            handler = _dispatch(name.lower())
            if handler is not None:
                a.gray.append(f"program-case-variant:{name}")
                a.prog = name = name.lower()
        if handler is None:
            _h_unknown(a, args)
            _program_in_arguments(a, args)
        else:
            handler(a, args)
        if name in _LAUNCHERS:
            a.gray.append(f"command-launcher:{name}")
        if (
            name in _RUSTUP_PROXIES
            and args
            and args[0].text.startswith("+")
            and any(c in args[0].text for c in "/\\:")
        ):
            # ``rustc +<dir>``: rustup runs <dir>/bin/rustc, as for cargo (revision 53, review
            # R52-10 of revision 52; a subagent measured rustc and rustfmt)
            a.gray.append(TOOLCHAIN_PATH_GRAY)
            a.exec_hint = True
    # `python --version` prints the version and stops; `python --version -c ...`, `node --version
    # x.js` and the like are not a probe (the programs differ in what they do with the rest):
    # anything but the single word marks the action, and the allow rule lists the marker.
    # An environment prefix is no part of a plain probe either: `PYENV_VERSION=x python --version`,
    # `RUSTUP_TOOLCHAIN=x cargo --version`, `MISE_*=... node --version` change which program and
    # which configuration the launcher shim uses (X1 review R7-1).
    if (
        name in VERSION_PROBE_PROGRAMS
        and "--version" in a.flags
        and (len(args) != 1 or args[0].text != "--version" or args[0].expands or env)
    ):
        a.flags.append(VERSION_EXTRA_FLAG)
    if env and name == "git" and a.sub == "ls-files":
        a.flags.append(GIT_OTHER_OPTION_FLAG)
    _apply_redirects(a, redirects)
    _apply_env(a, env)
    if name in _ENV_ASSIGNERS:
        _assigned_redirects(a, args)
    paths: list[tuple[Word, Access]] = list(dict.fromkeys(a.paths))
    network = a.network or bool(a.urls)
    flags = tuple(dict.fromkeys(a.flags))
    tags = derive_risk_tags(
        program=name,
        subcommand=a.sub,
        flags=flags,
        paths=paths,
        network=network,
        exec_hint=a.exec_hint,
        write_hint=a.write_hint,
        secret_hint=a.secret_hint,
    )
    return CmdInfo(
        known=a.known,
        subcommand=a.sub,
        flags=flags,
        paths=tuple(paths),
        urls=tuple(dict.fromkeys(a.urls)),
        network=network,
        tags=tags,
        gray=tuple(dict.fromkeys(a.gray)),
        recursive=a.recursive,
        pathspec_magic=a.pathspec_magic,
        top_paths=tuple(dict.fromkeys(a.top_paths)),
    )


def classify(
    program: str,
    args: Sequence[Word],
    *,
    shell: Shell,
    redirects: Sequence[Redirect] = (),
    env: Sequence[tuple[str, Word]] = (),
    posix_devices: bool = True,
) -> CmdInfo:
    """Classify ONE simple command (program name plus its argument words).

    ``program`` is the program word's text (a program containing ``$`` or other shell syntax is
    dynamic: ``known=False`` plus a gray reason). ``args`` are the words after it, wrappers already
    stripped. ``redirects`` become paths (``>``, ``>>``, ``&>`` write; ``<`` reads). ``env`` is the
    optional ``NAME=value`` prefix list: proxy variables become URLs when the command talks to the
    network and code-injecting ones (``LD_PRELOAD``, ``PATH``, ``GIT_SSH_COMMAND``, ...) make the
    command gray. ``shell="powershell"`` is ``psprograms.classify_ps`` (cmdlet tables; canonical
    cmdlet names and parameters as ``pscmd`` produces them).

    ``posix_devices=False`` is for an external program started from PowerShell: its ``/dev/null``,
    ``/dev/zero``, ... are paths on the current drive and are listed, and ``/dev/tcp/H/P`` is
    listed as a path beside its network target (spec revision 20).

    Never raises: an internal error yields ``known=False``, every risk tag and a gray reason.
    Unknown programs get ``known=False``; path-looking, expanding or globbing arguments become
    ``(word, "unknown")`` paths and URL-looking ones go to ``urls``. See ``derive_risk_tags`` for
    the tag rules.
    """
    try:
        return _classify(program, args, shell, redirects, env, posix_devices)
    except Exception:  # noqa: BLE001 - a classifier that raises would fail the gate open
        return CmdInfo(
            known=False,
            subcommand=None,
            flags=(),
            paths=(),
            urls=(),
            network=False,
            tags=_ALL_TAGS,
            gray=("classify-internal-error",),
        )
