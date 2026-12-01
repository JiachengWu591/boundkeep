"""Shell calls that read remote text into the agent's context are taint sources (PROJECT_SPEC.md
§7, revision 8, P-R5; X1 re-review of the M3a fixes, R-5).

What ``gh issue view``, ``curl``, ``Invoke-RestMethod``, ``npm view`` or ``ssh host cmd`` print is
written by someone else, and "read the issue, then fix it" is the most common way an injection
reaches a coding agent. So a shell call with a network action (``network`` set or ``domains`` not
empty) is a source, unless every such action only moves code: git's sync subcommands, and the
install, sync, build and run subcommands of package managers, whose network use is fetching
packages (what they print is progress, build and test output). Anything not in the tables counts:
a missing entry only makes the session ask more. Accepted residue: install scripts and git print
text a remote wrote too.

Running a package from a registry is a source as well: its output is text someone else wrote
(second re-review of M3a, S-2). That is ``pnpm dlx``, ``yarn dlx``, ``pnpx``, the ``create`` family,
``npm init <initializer>``, ``go run pkg@version``, ``pipx run``, ``uvx``, ``uv tool run``, ``uv run
--with`` and ``uv run URL`` (the normalizer peels these runners off, so the action is the inner
program, with no network at all: ``normalize.programs.REMOTE_PACKAGE_RUNNERS`` are their markers).
npx, bunx and ``npm exec`` take the project's copy of a bare name, so ``npx prettier`` stays out,
and what the words cannot tell stays a residue: ``npx cowsay`` in a project without cowsay downloads
it. A version, a scope, a URL or ``--package`` names a package
(``normalize.programs.NAMED_PACKAGE_FLAG``) and counts, also when the project happens to hold
exactly that.

Pure functions, no I/O; nothing here imports the policy package.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from boundkeep.normalize.model import Action
from boundkeep.normalize.programs import (
    NAMED_PACKAGE_FLAG,
    REMOTE_PACKAGE_RUNNERS,
    UNKNOWN_OPTION_GRAY,
    package_subcommand_network,
)

SHELL_SOURCE_TOOLS: Final = frozenset({"Bash", "PowerShell"})
NETWORK_SOURCE_PREFIX: Final = "shell-network:"

_GIT_SYNC: Final = frozenset({"clone", "fetch", "pull", "push"})


def _subs(text: str, *, bare: bool = False) -> frozenset[str | None]:
    words: set[str | None] = set(text.split())
    if bare:
        words.add(None)  # the command with no subcommand (``yarn``, ``npx tool``)
    return frozenset(words)


_PIP_MOVES: Final = _subs("install download wheel lock")
# package manager -> the subcommands whose network use is fetching packages (the subcommand sets
# with network in ``normalize.programs._PKG``, minus the ones that print what a registry holds:
# view, info, search, audit, outdated, publish and the account commands still count; and minus the
# ones that always run a package from a registry: dlx, create)
_MOVES_CODE: Final[dict[str, frozenset[str | None]]] = {
    "pip": _PIP_MOVES,
    "python": _PIP_MOVES,  # python -m pip install ...
    "py": _PIP_MOVES,
    "npm": _subs(
        "install i add ci update up upgrade dedupe ddp prune install-test it install-ci-test cit "
        "link ln exec x init",
        bare=True,
    ),
    "npx": _subs("", bare=True),
    "cargo": _subs(
        "install build b run r check c test t fetch update add vendor generate-lockfile doc clippy"
    ),
    "go": _subs("get install mod build run test generate"),
    "uv": _subs("add sync pip run tool lock install"),
    "poetry": _subs("install add update lock"),
    "composer": _subs("install update require create-project"),
    "conda": _subs("install create update upgrade"),
    "gem": _subs("install update fetch"),
    # revision 48 (review R47-4 of revisions 46 and 47): ``brew bundle`` installs what a Brewfile
    # lists; revision 47 gave it the network tag without listing it here, so ``brew bundle list``
    # counted as reading remote text while ``brew install`` did not. The same for the subcommands
    # revision 48 marks (dnf's aliases, ``apt satisfy`` ...): they install, like their siblings.
    "brew": _subs(
        "install update upgrade reinstall fetch tap cask bundle prof debugger test-bot "
        "install-bundler-gems vendor-gems"
    ),
    "apt": _subs(
        "install update upgrade dist-upgrade full-upgrade download source build-dep reinstall "
        "satisfy dselect-upgrade safe-upgrade"
    ),
    "dnf": _subs(
        "install update upgrade reinstall downgrade check-update makecache download distro-sync "
        "groupinstall in up rei dg localinstall builddep build-dep swap module group shell "
        "history system-upgrade offline-upgrade offline-distrosync debuginfo-install"
    ),
    "apk": _subs("add update upgrade fetch"),
    "pipx": _subs("install upgrade upgrade-all inject reinstall-all"),
}
_ALIASES: Final = {
    "pipenv": "pip",
    "yarn": "npm",
    "pnpm": "npm",
    "bun": "npm",
    "bunx": "npx",
    "apt-get": "apt",
    "aptitude": "apt",
    "yum": "dnf",
    "microdnf": "dnf",
    "mamba": "conda",
    "micromamba": "conda",
}
_VERSION_SUFFIX: Final = re.compile(r"[0-9.]+$")


def _family(program: str | None) -> str:
    """``pip3.12.exe`` -> ``pip``, ``python3`` -> ``python``, ``pnpm`` -> ``npm``."""
    name = (program or "").casefold()
    name = name.removesuffix(".exe")
    name = _VERSION_SUFFIX.sub("", name) or name
    return _ALIASES.get(name, name)


def _next_word_after_subcommand(action: Action) -> str | None:
    """The word after the subcommand that is no option, when the normalizer said an unknown option
    stands before the subcommand; else None (a string no table holds would do as well)."""
    if not any(r.startswith(UNKNOWN_OPTION_GRAY + ":") for r in action.gray_reasons):
        return None
    words = list(action.args)
    if action.subcommand not in words:
        return None
    for word in words[words.index(action.subcommand) + 1 :]:
        if not word.startswith("-"):
            return word
    return None


def moves_code(action: Action) -> bool:
    """The action's network use is fetching or pushing code, not reading remote text."""
    family = _family(action.program)
    if family == "git":
        return action.subcommand in _GIT_SYNC
    subs = _MOVES_CODE.get(family)
    if subs is None or NAMED_PACKAGE_FLAG in action.flags:
        return False
    if action.subcommand not in subs:
        # Revision 48: behind an option the normalizer does not know, the word it took for the
        # subcommand may be that option's value (``pnpm --filter web install``). The normalizer
        # then tags the action for both readings, so ``dnf -x search install`` carries the
        # network tag of ``install`` and the next word decides here too.
        # Revision 49 (review R48-1 of revision 48): only when the first reading does not reach
        # the network by itself. ``npm -s view install`` IS ``npm view install`` (``-s`` takes no
        # value): it reads what a registry holds, whatever the operand is called. Revision 48
        # took it for moving code. A source if either reading is network without moving code.
        after = _next_word_after_subcommand(action)
        if after is None or after not in subs:  # (None in ``subs`` means "no subcommand")
            return False
        first = action.subcommand
        program = (action.program or "").casefold().removesuffix(".exe")
        reaches = None if first is None else package_subcommand_network(program, first)
        if reaches is None and first is not None:
            reaches = package_subcommand_network(family, first)
        return reaches is False
    # Revision 50 (review R49-12 of revision 49): the other way round too. ``npm --before install
    # view x``: the first reading installs, but real npm takes ``install`` for the (invalid) value
    # of ``--before`` and runs ``view``, reading the registry (measured). A source when the next
    # word reaches the network by the package tables and does not move code.
    after = _next_word_after_subcommand(action)
    if after is not None and after not in subs:
        program = (action.program or "").casefold().removesuffix(".exe")
        reaches = package_subcommand_network(program, after)
        if reaches is None:
            reaches = package_subcommand_network(family, after)
        if reaches:
            return False
    if family == "uv" and action.subcommand == "tool":
        return "run" not in action.args  # ``uv --quiet tool run x``: not peeled by the normalizer
    if family == "go" and action.subcommand == "run":
        return not any("@" in word for word in action.args)  # ``go run pkg@version``
    return True


def network_source(actions: Sequence[Action]) -> str | None:
    """The program of the first shell action that may read remote text (a taint source), or
    None when no action of a shell call reaches the network except to move code."""
    for action in actions:
        if action.tool not in SHELL_SOURCE_TOOLS:
            continue
        if not REMOTE_PACKAGE_RUNNERS.isdisjoint(action.wrappers):
            return action.program or "?"
        if (action.network or action.domains) and not moves_code(action):
            return action.program or "?"
    return None
