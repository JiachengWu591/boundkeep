"""Parse, load, edit and ship the boundkeep policy file.

The policy file is security configuration and hostile input: it may be edited by the user, by a
tool the agent ran, or by an attacker who got a write primitive. Everything here fails closed.
The daemon treats any ``PolicyError`` as "ask"; ``doctor`` reports it.

YAML hardening, all in ``_StrictLoader`` and ``parse_policy_text``:

* safe construction only (``SafeLoader`` subclass, pure Python, no arbitrary tags); explicit tags
  (``!!int``, ``!!bool``, ``!!python/...``) are refused altogether, since the schema never needs
  them and PyYAML's constructors for them raise plain ``KeyError`` / ``IndexError`` on bad input;
* duplicate keys are errors (PyYAML silently keeps the last one, so ``mode: audit-only`` after
  ``mode: enforce`` would win without anyone noticing);
* anchors, aliases and merge keys are errors (alias expansion is a denial-of-service vector and
  the schema has no use for them);
* booleans are only ``true`` / ``false`` (YAML 1.1 ``yes`` / ``on`` are plain strings here, so
  ``emit_allow: yes`` is a type error instead of silently switching off Claude Code's own
  confirmation prompt; a ``%YAML 1.2`` directive is therefore not misleading in the dangerous
  direction);
* nesting depth, scalar length and node count are bounded (PyYAML is pure Python and quadratic on
  some inputs, for example ``1:1:1:...``), and multi-document streams are errors;
* U+0085, U+2028 and U+2029 are refused: YAML treats them as line breaks, so they can end a
  comment and let a ``mode: audit-only`` hide inside what every line-based tool shows as a
  comment. A lone CR (not followed by LF) is a line break to PyYAML but not to line-based tools:
  refused too. A U+FEFF anywhere but the very start is refused for the same hiding-place reason.

The loader is cheap for a real policy but not free for a hostile one near the size limit; the
daemon already re-reads the file only when its mtime or size changes, and it must keep doing so.
"""

from __future__ import annotations

import contextlib
import importlib.resources
import os
import re
import stat
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from typing import Any

import yaml
from pydantic import ValidationError

from boundkeep.policy.schema import MAX_TAINT_SOURCES, Mode, Policy, check_taint_source
from boundkeep.policy.secretscan import find_secret, skip_policy_test_inputs

MAX_POLICY_BYTES = 256 * 1024

# ``set_mode`` and the shipped-default check validate a policy without caring where "~" points;
# a fixed stand-in keeps them independent of the environment (and equal across two parses).
_NEUTRAL_HOME = "/home/boundkeep-policy-check"

_MAX_DEPTH = 32
_MAX_SCALAR_CHARS = 1024  # the longest legitimate value is a 128-character taint source
# Raised from 10_000 when the shipped default.yaml, tests: included, reached 9849 nodes
# (2026-10-29). MAX_POLICY_BYTES binds first there: about 19 bytes a node, so near 14_000.
_MAX_NODES = 20_000
_MAX_MESSAGE_CHARS = 300
_MAX_PATH_CHARS = 400
_MAX_REPORTED_ERRORS = 5
_MODES: tuple[str, ...] = ("enforce", "audit-only")
SCANNED_TOOL = "Read"  # the tool whose text the content scan looks at (spec §7, revision 78)
_MERGE_TAG = "tag:yaml.org,2002:merge"
_BOOL_TAG = "tag:yaml.org,2002:bool"
_TRUE_FALSE = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
_DEFAULT_RESOURCE_PACKAGE = "boundkeep"
_DEFAULT_RESOURCE_NAME = "data/default.yaml"

# Characters PyYAML treats as line breaks although a line-based tool does not (see module docs).
_HIDDEN_BREAKS = re.compile(r"[\x85\u2028\u2029]")
_ANY_LINE_BREAK = re.compile(r"\r\n|\n|\r")
_LONE_CR = re.compile(r"\r(?!\n)")

# os.replace over a file that another process has open fails on Windows (Python opens files
# without FILE_SHARE_DELETE). Readers (the daemon, an editor, a virus scanner) hold files only
# briefly, so a short bounded retry turns a random failure into a success. Total wait about 1 s.
_REPLACE_RETRY_DELAYS: tuple[float, ...] = (0.05, 0.1, 0.2, 0.2, 0.2, 0.3)
_RETRY_REPLACE = sys.platform == "win32"


class PolicyError(Exception):
    """An unusable policy. ``str(error)`` is safe to print: bounded, printable, no file content.

    ``path`` keeps the caller's raw value; the message shows it cleaned and truncated, because a
    path can carry terminal escapes, lone surrogates (unencodable on a gbk console) or be huge.
    """

    def __init__(self, reason: str, *, path: str | None = None, line: int | None = None) -> None:
        self.reason = reason
        self.path = path
        self.line = line
        where = ""
        if path is not None:
            where = _clean(path, _MAX_PATH_CHARS)
        if line is not None:
            where = f"{where}:{line}" if where else f"line {line}"
        super().__init__(f"{where}: {reason}" if where else reason)

    def with_path(self, path: str) -> PolicyError:
        """The same error, tagged with the file it came from."""
        return PolicyError(self.reason, path=path, line=self.line)


def _clean(text: object, limit: int = _MAX_MESSAGE_CHARS) -> str:
    """Printable, bounded rendering of text that may come from a hostile file."""
    raw = str(text)
    out = "".join(ch if ch.isprintable() else "?" for ch in raw[: limit + 1])
    return out[: limit - 3] + "..." if len(out) > limit else out


def _escape(text: object, limit: int) -> str:
    """Bounded pure-ASCII rendering: non-ASCII becomes ``\\uXXXX``.

    Used for keys, so a look-alike (a Cyrillic "o" in ``mode``) is visibly different from the
    word the user thinks they typed instead of printing as "unknown key 'mode'".
    """
    raw = str(text)
    return ascii(raw[:limit])[1:-1] + ("..." if len(raw) > limit else "")


def _check_path(path: object) -> None:
    """Refuse values that are not a usable file name before any OS call sees them."""
    if not isinstance(path, str):
        raise PolicyError("the policy path must be a string")
    if "\0" in path:
        # The OS layer raises ValueError for this; a bad path must be a PolicyError like any
        # other policy failure so callers have one exception type to fail closed on.
        raise PolicyError("the policy path contains a NUL character", path=path)


# --------------------------------------------------------------------------- YAML


def _mark_line(mark: Any) -> int | None:
    return int(mark.line) + 1 if mark is not None else None


def _strict_bool_resolvers() -> dict[Any, list[tuple[str, re.Pattern[str]]]]:
    """SafeLoader's implicit resolvers with the YAML 1.1 boolean rule narrowed to true / false."""
    table: dict[Any, list[tuple[str, re.Pattern[str]]]] = {
        first: [(tag, regexp) for tag, regexp in resolvers if tag != _BOOL_TAG]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    for first in "tTfF":
        table.setdefault(first, []).insert(0, (_BOOL_TAG, _TRUE_FALSE))
    return table


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys, anchors, aliases, merge keys, explicit tags,
    1.1-only booleans and oversized or deeply nested documents."""

    yaml_implicit_resolvers = _strict_bool_resolvers()

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        line = _mark_line(event.start_mark)
        if isinstance(event, yaml.events.AliasEvent):
            raise PolicyError("YAML aliases are not allowed", line=line)
        if getattr(event, "anchor", None) is not None:
            raise PolicyError("YAML anchors are not allowed", line=line)
        if getattr(event, "tag", None) is not None:
            raise PolicyError("YAML tags are not allowed", line=line)
        value = getattr(event, "value", None)
        if isinstance(value, str) and len(value) > _MAX_SCALAR_CHARS:
            # Checked before the scalar is resolved or constructed: PyYAML's integer
            # construction of a sexagesimal ``1:1:1:...`` token is quadratic in its length.
            raise PolicyError(f"a value is longer than {_MAX_SCALAR_CHARS} characters", line=line)
        self._nodes += 1
        if self._nodes > _MAX_NODES:
            raise PolicyError(f"YAML has more than {_MAX_NODES} nodes", line=line)
        self._depth += 1
        if self._depth > _MAX_DEPTH:
            raise PolicyError(f"YAML is nested deeper than {_MAX_DEPTH} levels", line=line)
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        for key_node, _ in node.value:
            if key_node.tag == _MERGE_TAG:
                raise PolicyError(
                    "YAML merge keys ('<<') are not allowed", line=key_node.start_mark.line + 1
                )
        mapping: dict[Any, Any] = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            seen: set[Any] = set()
            for key_node, _ in node.value:
                marker = (type(key_node).__name__, getattr(key_node, "value", None))
                if isinstance(key_node.value, str) and marker in seen:
                    raise PolicyError(
                        f"duplicate key '{_escape(key_node.value, 60)}'",
                        line=key_node.start_mark.line + 1,
                    )
                seen.add(marker)
            # Keys that are different spellings of one value (1 and 1.0, say).
            raise PolicyError("duplicate keys in a mapping", line=node.start_mark.line + 1)
        return mapping


def _node_line(root: yaml.Node, loc: Sequence[Any]) -> int | None:
    """Best-effort line (1-based) of the node a pydantic error location points at."""
    node: yaml.Node = root
    line: int | None = node.start_mark.line + 1
    for part in loc:
        if isinstance(node, yaml.MappingNode):
            for key_node, value_node in node.value:
                if isinstance(key_node, yaml.ScalarNode) and key_node.value == str(part):
                    line = key_node.start_mark.line + 1
                    node = value_node
                    break
            else:
                return line
        elif isinstance(node, yaml.SequenceNode) and isinstance(part, int):
            if not 0 <= part < len(node.value):
                return line
            node = node.value[part]
            line = node.start_mark.line + 1
        else:
            return line
    return line


def _format_loc(loc: Sequence[Any]) -> str:
    out = ""
    for part in loc:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += ("." if out else "") + _escape(part, 60)
    return out or "(top level)"


def _describe_validation_error(
    exc: ValidationError, root: yaml.Node, what: str = "policy"
) -> PolicyError:
    """Short messages from pydantic: location and message only, never the offending input.

    A custom schema error may carry an ``at`` context: a path below ``loc`` (a list index, a key)
    that pins the error to the exact entry, for the field path and for the line number.
    """
    errors = exc.errors(include_input=False, include_url=False, include_context=True)
    parts: list[str] = []
    first_line: int | None = None
    for index, err in enumerate(errors[:_MAX_REPORTED_ERRORS]):
        loc = tuple(err["loc"])
        extra = (err.get("ctx") or {}).get("at")
        if isinstance(extra, tuple):
            loc = loc + extra
        line = _node_line(root, loc)
        if index == 0:
            first_line = line
        message = err["msg"].removeprefix("Value error, ")
        if err["type"] == "extra_forbidden":
            text = f"unknown key '{_format_loc(loc)}'"
        else:
            text = f"{_format_loc(loc)}: {_clean(message, 260)}"
        if index > 0 and line is not None:
            text += f" (line {line})"
        parts.append(text)
    if len(errors) > _MAX_REPORTED_ERRORS:
        parts.append(f"and {len(errors) - _MAX_REPORTED_ERRORS} more")
    return PolicyError(f"invalid {what}: " + "; ".join(parts), line=first_line)


def describe_validation_error(
    exc: ValidationError, root: yaml.Node, what: str = "policy"
) -> PolicyError:
    """``PolicyError`` for a pydantic error on a document read by ``read_strict_mapping``: field
    path and line, never the offending input (the M4 proposal reader shares it)."""
    return _describe_validation_error(exc, root, what)


def secret_location(location: Sequence[Any]) -> str:
    """``rules[2].match.path_glob[0]`` for a ``find_secret`` location."""
    return _format_loc(location)


def node_line(root: yaml.Node, location: Sequence[Any]) -> int | None:
    """Best-effort 1-based line of the node at ``location`` (keys and list indexes)."""
    return _node_line(root, location)


def _describe_yaml_error(exc: yaml.YAMLError) -> PolicyError:
    mark = getattr(exc, "problem_mark", None)
    line = mark.line + 1 if mark is not None else None
    problem = getattr(exc, "problem", None) or getattr(exc, "reason", None)
    if problem is None:
        return PolicyError("invalid YAML", line=line)
    return PolicyError(f"invalid YAML: {_clean(problem, 160)}", line=line)


def _refuse_hidden_line_breaks(text: str) -> None:
    """Reject characters YAML treats as line breaks (or BOMs) but line-based tools do not show."""
    match = _HIDDEN_BREAKS.search(text)
    if match is not None:
        raise PolicyError(
            f"the character U+{ord(match.group()):04X} is a YAML line break that most tools "
            "show as part of the line; it is not allowed in a policy",
            line=len(_ANY_LINE_BREAK.findall(text, 0, match.start())) + 1,
        )
    bom = text.find("\ufeff", 1)  # one leading BOM is the file's own business (load_policy)
    if bom != -1:
        raise PolicyError(
            "the character U+FEFF is not allowed inside a policy",
            line=len(_ANY_LINE_BREAK.findall(text, 0, bom)) + 1,
        )
    lone = _LONE_CR.search(text)
    if lone is not None:
        raise PolicyError(
            "a lone carriage return (U+000D not followed by a line feed) is a YAML line break "
            "that line-based tools do not show as one; use LF or CRLF line endings",
            line=len(_ANY_LINE_BREAK.findall(text, 0, lone.start())) + 1,
        )


def parse_policy_text(text: str, *, home: str | None = None) -> Policy:
    """Parse and validate a policy. Raises only ``PolicyError`` for any input.

    ``home`` is the user's home directory (any native spelling); a leading ``~`` in a ``path_glob``
    or a ``trusted_projects`` entry is replaced by its key while loading (``trusted_projects``
    entries are validated and stored as canonical path keys, once, here). ``None`` means the
    current user's home directory (``os.path.expanduser``); a policy with neither a ``~`` glob nor
    ``trusted_projects`` never needs it. Errors name the line
    and the field path (``rules[2].match.path_glob[0]``); a string that looks like a secret is
    reported by location only, never echoed.
    """
    data, root = read_strict_mapping(text, limit=MAX_POLICY_BYTES)
    secret = find_secret(data, skip=skip_policy_test_inputs)
    if secret is not None:
        location, kind = secret
        raise PolicyError(
            f"invalid policy: {_format_loc(location)}: looks like {kind}; never put secrets "
            "in a policy (name an environment variable with api_key_env)",
            line=_node_line(root, location),
        )
    try:
        return Policy.model_validate(data, context={"home": home})
    except ValidationError as exc:
        raise _describe_validation_error(exc, root) from None
    except Exception as exc:  # noqa: BLE001 - the contract is "PolicyError or a Policy"
        # A validator bug or an exotic input must still fail closed as a PolicyError; only the
        # class name is kept, since the text may echo file content.
        raise PolicyError(f"invalid policy: {_clean(type(exc).__name__)}") from None


def read_strict_mapping(
    text: str, *, limit: int, what: str = "policy"
) -> tuple[dict[Any, Any], yaml.MappingNode]:
    """The constructed top-level mapping of ``text`` and its node (marks give the lines), read by
    ``_StrictLoader`` with every hardening of the module docstring. Raises only ``PolicyError``.

    ``limit`` bounds the length of ``text`` in characters; ``what`` names the document in errors.
    """
    if not isinstance(text, str):
        # PyYAML would happily sniff the encoding of bytes (UTF-16 included); never let it.
        raise PolicyError(f"the {what} text must be a string")
    if len(text) > limit:
        raise PolicyError(f"{what} is larger than {limit} bytes")
    _refuse_hidden_line_breaks(text)
    loader: _StrictLoader | None = None
    try:
        # The constructor already reads the text, so control characters fail here.
        loader = _StrictLoader(text)
        root = loader.get_single_node()
        if root is None:
            raise PolicyError(f"the {what} file is empty")
        if not isinstance(root, yaml.MappingNode):
            raise PolicyError(
                f"the top level of a {what} must be a mapping", line=root.start_mark.line + 1
            )
        data = loader.construct_document(root)
    except PolicyError:
        raise
    except yaml.YAMLError as exc:
        raise _describe_yaml_error(exc) from None
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all, see below
        # Why a blanket catch: PyYAML's constructors leak plain exceptions of any type on
        # hostile scalars (ValueError / OverflowError for the timestamp 2001-13-45 or a
        # 5000-digit integer; KeyError, IndexError and AttributeError historically for bad
        # explicit-tag values), and RecursionError / MemoryError are possible for shapes the
        # limits did not foresee. The contract is "PolicyError or a Policy, nothing else":
        # the daemon fails closed on PolicyError only. Only the exception's class name is
        # kept, never its text, which may echo file content.
        raise PolicyError(f"invalid YAML: {_clean(type(exc).__name__)}") from None
    finally:
        if loader is not None:
            loader.dispose()
    if not isinstance(data, dict):  # a mapping node always constructs to a dict
        raise PolicyError(f"the top level of a {what} must be a mapping")
    return data, root


# --------------------------------------------------------------------------- files


def _read_policy_bytes(path: str) -> bytes:
    _check_path(path)
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise PolicyError("not a regular file", path=path)
        if info.st_size > MAX_POLICY_BYTES:
            raise PolicyError(f"larger than {MAX_POLICY_BYTES} bytes", path=path)
        with open(path, "rb") as handle:
            data = handle.read(MAX_POLICY_BYTES + 1)
    except FileNotFoundError:
        raise PolicyError("policy file not found", path=path) from None
    except OSError as exc:
        raise PolicyError(
            f"cannot read policy file ({_clean(exc.strerror or 'I/O error')})", path=path
        ) from None
    except ValueError as exc:
        # Other bad path strings the OS layer rejects with ValueError ("path too long for
        # Windows", a lone surrogate that cannot be encoded).
        raise PolicyError(f"invalid policy path ({_clean(exc, 80)})", path=path) from None
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyError(f"larger than {MAX_POLICY_BYTES} bytes", path=path)
    return data


def _decode(data: bytes, path: str) -> tuple[str, str]:
    """(BOM, text). The BOM is returned separately so an edit can put it back unchanged."""
    bom = ""
    if data.startswith(b"\xef\xbb\xbf"):
        bom = "\ufeff"
        data = data[3:]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError("not valid UTF-8", path=path) from None
    if text.startswith("\ufeff"):
        raise PolicyError("the file starts with more than one byte order mark", path=path)
    return bom, text


def load_policy(path: str, *, home: str | None = None) -> Policy:
    """Read and validate the policy at ``path`` (a UTF-8 BOM is tolerated).

    ``home`` is passed on to ``parse_policy_text`` (it expands ``~`` in ``path_glob``).
    """
    _, text = _decode(_read_policy_bytes(path), path)
    try:
        return parse_policy_text(text, home=home)
    except PolicyError as exc:
        raise exc.with_path(path) from None


def _replace_with_retry(source: str, target: str, before: Callable[[], None] | None = None) -> None:
    """``os.replace``, retried briefly on Windows while another process holds ``target`` open.

    Without the retry, ``boundkeep mode audit-only`` fails at random whenever the daemon, an
    editor or a scanner is reading the policy at that instant - exactly when a user is trying to
    get out of a blocking state. A PermissionError because ``target`` is a directory is final
    at once, and so is every error on other platforms (there it means real missing permission).
    ``before`` runs before every attempt, and what it raises is final.
    """
    delays = iter(_REPLACE_RETRY_DELAYS if _RETRY_REPLACE else ())
    while True:
        if before is not None:
            before()
        try:
            os.replace(source, target)
            return
        except PermissionError:
            delay = next(delays, None)
            if delay is None or os.path.isdir(target):
                raise
            time.sleep(delay)


def _atomic_write(path: str, data: bytes, before: Callable[[], None] | None = None) -> None:
    """Write ``data`` to ``path`` through a temp file in the same directory and ``os.replace``.

    The temp file is created by ``mkstemp`` (private to the current user on POSIX); a reader sees
    either the old file or the new one, never a half-written policy. ``before``: see
    ``_replace_with_retry``.
    """
    _check_path(path)
    tmp_path: str | None = None
    try:
        directory = os.path.dirname(os.path.abspath(path))
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".policy-", suffix=".tmp")
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace_with_retry(tmp_path, path, before)
        tmp_path = None
    except OSError as exc:
        hint = "; is the file open in another program?" if isinstance(exc, PermissionError) else ""
        raise PolicyError(
            f"cannot write policy file ({_clean(exc.strerror or 'I/O error')}{hint})", path=path
        ) from None
    except ValueError as exc:
        raise PolicyError(f"invalid policy path ({_clean(exc, 80)})", path=path) from None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


# --------------------------------------------------------------------------- the one writer

LOCK_WAIT_S = 5.0
_LOCK_POLL_S = 0.05


def _try_lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


@contextlib.contextmanager
def policy_lock(path: str) -> Iterator[None]:
    """Exclusive among the boundkeep processes (and threads) that write the policy at ``path``.

    A lock on ``<path>.lock``, which goes with the process that holds it; the empty file stays.
    Raises ``PolicyError`` after ``LOCK_WAIT_S``."""
    _check_path(path)
    lock_path = f"{os.path.abspath(path)}.lock"
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise PolicyError(
            f"cannot lock the policy file ({_clean(exc.strerror or 'I/O error')})", path=path
        ) from None
    except ValueError as exc:  # "path too long for Windows"
        raise PolicyError(f"invalid policy path ({_clean(exc, 80)})", path=path) from None
    try:
        deadline = time.monotonic() + LOCK_WAIT_S
        while not _try_lock(fd):
            if time.monotonic() >= deadline:
                raise PolicyError(
                    "another boundkeep command is writing the policy file; try again. If none is "
                    f"running, some program holds {_clean(lock_path, 300)}: end that program, or "
                    "delete that file",
                    path=path,
                )
            time.sleep(_LOCK_POLL_S)
        yield  # closing the descriptor below gives the lock back
    finally:
        os.close(fd)


def raw_policy(path: str) -> bytes | None:
    """The file's bytes as ``replace_policy`` compares them (one more than a policy may have at
    most), None when there is no file. For a file that need not load (``init --reset-policy``)."""
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_POLICY_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PolicyError(
            f"cannot read policy file ({_clean(exc.strerror or 'I/O error')})", path=path
        ) from None
    except ValueError as exc:
        raise PolicyError(f"invalid policy path ({_clean(exc, 80)})", path=path) from None


def replace_policy(
    path: str,
    data: bytes,
    *,
    expected: bytes | None,
    before_write: Callable[[], None] | None = None,
) -> None:
    """The one way a policy file is written: ``mode``, ``trust``, ``policy``, ``init`` and the web
    console (spec §11, revision 70). Under ``policy_lock``, and only when the file still holds
    ``expected`` (None: there is none), so that no writer drops what another one just wrote.
    ``before_write`` runs last, right before the file is replaced (again before every further
    attempt, when another program holds the file); what it raises stops the write.
    """
    with policy_lock(path):
        if raw_policy(path) != expected:
            raise PolicyError(
                "the file changed meanwhile, so nothing was written; run the command again",
                path=path,
            )
        _atomic_write(path, data, before_write)


_LINE_SPLIT = re.compile(r"(\r\n|\n|\r)")
_MODE_LINE = re.compile(
    r"^(?P<indent> *)(?P<key>mode[ \t]*:[ \t]*)(?P<quote>[\"']?)(?P<value>[^\s\"'#]+)(?P=quote)"
    r"(?P<rest>[ \t]*(?:#.*)?)$"
)
_MODE_KEY_START = re.compile(r"^ *mode[ \t]*:")


def _content_lines(lines: list[str]) -> Iterator[tuple[int, str]]:
    """Lines (index, text) that are neither blank, comments, directives nor document markers."""
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "%")) or stripped in ("---", "..."):
            continue
        yield index, line


def _replace_mode_line(text: str, mode: str) -> str:
    """Return ``text`` with only the value of the top-level ``mode:`` line replaced."""
    pieces = _LINE_SPLIT.split(text)  # even indexes: lines, odd indexes: their line endings
    lines = pieces[0::2]
    content = list(_content_lines(lines))
    if not content:
        raise PolicyError("no top-level 'mode:' line to edit")
    top_indent = len(content[0][1]) - len(content[0][1].lstrip(" "))
    candidates = [
        index
        for index, line in content
        if len(line) - len(line.lstrip(" ")) == top_indent and _MODE_KEY_START.match(line)
    ]
    if not candidates:
        raise PolicyError("no top-level 'mode:' line to edit (add one by hand)")
    if len(candidates) > 1:
        raise PolicyError("more than one top-level 'mode:' line; refusing to guess")
    index = candidates[0]
    match = _MODE_LINE.match(lines[index])
    if match is None:
        raise PolicyError("the 'mode:' line has an unusual form; edit it by hand", line=index + 1)
    quote = match.group("quote")
    lines[index] = (
        f"{match.group('indent')}{match.group('key')}{quote}{mode}{quote}{match.group('rest')}"
    )
    pieces[0::2] = lines
    return "".join(pieces)


def set_mode(path: str, mode: Mode) -> None:
    """Switch the policy's ``mode`` by editing only that line.

    Comments, key order, newline style (also mixed), a BOM and a trailing inline comment are kept
    byte for byte. The edit is validated before anything is replaced: the new text must parse and
    must equal the old policy except for ``mode`` (so a ``mode:`` look-alike inside a multi-line
    string is caught), and the file is replaced atomically. Raises ``PolicyError`` when the
    current file is invalid or has no top-level ``mode:`` line (nothing is inserted: guessing
    where could change meaning), or when another command changed the file meanwhile.
    """
    if mode not in _MODES:
        raise PolicyError(f"unknown mode {_clean(repr(mode), 40)}; expected one of {_MODES}")
    bom, text = _decode(_read_policy_bytes(path), path)
    try:
        current = parse_policy_text(text, home=_NEUTRAL_HOME)
        new_text = _replace_mode_line(text, mode)
        updated = parse_policy_text(new_text, home=_NEUTRAL_HOME)
        if updated != current.model_copy(update={"mode": mode}):
            raise PolicyError("the edit would change more than 'mode'; refusing")
    except PolicyError as exc:
        raise exc.with_path(path) from None
    if new_text == text:
        return
    replace_policy(path, (bom + new_text).encode("utf-8"), expected=(bom + text).encode("utf-8"))


# --------------------------------------------------------------------------- shipped default


def _repo_default_path() -> str:
    # src/boundkeep/policy/loader.py -> repo root is three directories above this package.
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(os.path.dirname(here)))
    return os.path.join(root, "policies", "default.yaml")


def _read_default_bytes() -> bytes:
    try:
        resource = importlib.resources.files(_DEFAULT_RESOURCE_PACKAGE).joinpath(
            *_DEFAULT_RESOURCE_NAME.split("/")
        )
        return resource.read_bytes()
    except (OSError, ModuleNotFoundError, ValueError):
        pass  # Not in a wheel: fall back to the source checkout below.
    try:
        with open(_repo_default_path(), "rb") as handle:
            return handle.read(MAX_POLICY_BYTES + 1)
    except OSError:
        raise PolicyError("the shipped default policy is missing") from None


def default_policy_text() -> str:
    """The shipped default policy, with LF newlines and no BOM; verified to parse.

    Read from package data (the wheel carries ``policies/default.yaml`` as
    ``boundkeep/data/default.yaml``), falling back to ``<repo root>/policies/default.yaml``.
    """
    data = _read_default_bytes()
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyError("the shipped default policy is too large")
    _, text = _decode(data, "default policy")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        parse_policy_text(text, home=_NEUTRAL_HOME)
    except PolicyError as exc:
        raise PolicyError(f"the shipped default policy is invalid: {exc.reason}") from None
    return text


def write_default_policy(
    path: str, *, overwrite: bool = False, replacing: bytes | None = None
) -> bool:
    """Write the default policy to ``path``. False (and nothing written) if it exists.

    ``init`` must never silently replace a policy the user has edited; ``overwrite=True`` is for
    an explicit reset, and ``replacing`` is then what the caller read and kept a copy of
    (``raw_policy``): a file that changed since is not replaced. Parent directories are created.
    """
    _check_path(path)
    text = default_policy_text()
    if os.path.lexists(path) and not overwrite:
        return False
    if overwrite and replacing is None:
        replacing = raw_policy(path)
    parent = path
    try:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
    except OSError as exc:
        raise PolicyError(
            f"cannot create directory ({_clean(exc.strerror or 'I/O error')})", path=parent
        ) from None
    except ValueError as exc:
        raise PolicyError(f"invalid policy path ({_clean(exc, 80)})", path=path) from None
    replace_policy(path, text.encode("utf-8"), expected=replacing)
    return True


# --------------------------------------------------------------------------- matcher


def taint_sources_to_matcher(sources: Sequence[str]) -> str:
    """The Claude Code PostToolUse matcher for ``sources``.

    Claude Code treats a matcher made only of letters, digits, underscore, hyphen, comma, space
    and ``|`` as an exact, case-sensitive list of tool names; anything else is a JavaScript
    regular expression. So plain names give ``A|B|C``, and any glob (or a name containing ``.``,
    which would be a regex wildcard in the list form) gives an anchored regex
    ``^(?:A|B|prefix.*)$`` with ``.`` escaped and a trailing ``*`` turned into ``.*``. Names are
    de-duplicated, order kept. An empty list raises: an empty matcher means "all tools", which is
    not what ``taint.sources`` means. ``sources`` must be a list or tuple of names, at most
    ``MAX_TAINT_SOURCES`` of them, like the schema; a bare string (which is also a ``Sequence``
    of one-character strings) is refused, since ``"WebFetch"`` would otherwise silently become the
    matcher ``W|e|b|F|t|c|h`` and the real tool would never be watched.
    """
    if isinstance(sources, (str, bytes, bytearray)) or not isinstance(sources, Sequence):
        raise PolicyError("taint sources must be a list of names, not a single string")
    if len(sources) > MAX_TAINT_SOURCES:
        raise PolicyError(f"at most {MAX_TAINT_SOURCES} taint sources are allowed")
    names: dict[str, None] = {}
    for source in sources:
        try:
            names.setdefault(check_taint_source(source), None)
        except ValueError as exc:
            raise PolicyError(f"invalid taint source: {_clean(exc)}") from None
    if not names:
        raise PolicyError("no taint sources: an empty matcher would match every tool")
    return _matcher_of(tuple(names))


def _matcher_of(names: Sequence[str]) -> str:
    if all(re.fullmatch(r"[A-Za-z0-9_\-]+", name) for name in names):
        return "|".join(names)
    alternatives: list[str] = []
    for name in names:
        prefix = name.removesuffix("*")
        alternatives.append(prefix.replace(".", r"\.") + (".*" if name.endswith("*") else ""))
    return "^(?:" + "|".join(alternatives) + ")$"


def post_matcher_for(policy: Policy, *, web_approval: bool = False) -> str:
    """The PostToolUse matcher ``init`` writes for ``policy`` (PROJECT_SPEC.md §5, revision 8,
    P-R3): ``*`` when an LLM backend is configured, because the taint window then counts an ask
    when the PostToolUse of the same ``tool_use_id`` arrives, whatever the tool; otherwise the
    taint sources (without a backend the taint step never asks, and every tool call would pay for
    one more hook process for nothing). ``*`` too with ``web_approval`` (revision 70): the
    PostToolUse is how the daemon knows that a question was answered in Claude Code, that an
    approved call ran, and that a browser call has finished. With ``content_scan`` (revision 78)
    ``Read`` is one of the tools: its answer is what gets scanned. Raises ``PolicyError`` like
    ``taint_sources_to_matcher``."""
    if policy.llm_audit.backend != "none" or web_approval:
        return "*"
    if not policy.content_scan.enabled:
        return taint_sources_to_matcher(policy.taint.sources)
    if not policy.taint.sources:
        return SCANNED_TOOL
    taint_sources_to_matcher(policy.taint.sources)  # its checks
    return _matcher_of(tuple(dict.fromkeys((*policy.taint.sources, SCANNED_TOOL))))
