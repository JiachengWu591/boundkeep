"""Checks before a release is published (release step R; .github/workflows/release.yml runs it).

    python scripts/release_check.py --dist dist --notes release-notes.md --tag v0.1.0
    python scripts/release_check.py --dist dist --notes release-notes.md      # a dry run

What must hold, or the exit code is 1 and nothing is published:

1. the version is in one place, ``__version__`` in ``src/boundkeep/__init__.py``, and with
   ``--tag`` the tag is ``v`` plus exactly that version;
2. ``CHANGELOG.md`` has a section ``## [<version>] - <date>``. With ``--tag`` the date must be a
   date (``YYYY-MM-DD``); a dry run also accepts ``unreleased``. The section's text is written to
   ``--notes``: it is the release's description, so the release says what the changelog says and
   nothing else (no figure that is not in the repository's reports);
3. ``--dist`` holds exactly the sdist and the wheel of that version; the sdist has the sources,
   the two policies, README, LICENSE, CHANGELOG and pyproject and nothing from ``eval/``,
   ``tests/``, ``docs/``, ``scripts/`` or ``.github/`` (the evaluation data and run records stay
   in the repository); the wheel has the package with the default policy, the PowerShell parser
   helper and the web pages' files, and its metadata and ``__version__`` name the version.

Prints the version and whether it is a pre-release; with ``GITHUB_OUTPUT`` set, also writes
``version=`` and ``prerelease=`` there. Reads only the repository and ``--dist``; no network.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "boundkeep"
_VERSION_LINE = re.compile(r'^__version__ = "([^"\n]+)"$', re.MULTILINE)
# PEP 440, the forms this project uses: 0.1.0, 0.1.0rc1, 0.1.0a2, 0.1.0b1, 0.1.0.dev3, 0.1.0.post1
_VERSION = re.compile(r"\d+\.\d+\.\d+((a|b|rc)\d+)?(\.post\d+)?(\.dev\d+)?")
_PRERELEASE = re.compile(r"(a|b|rc)\d+|\.dev\d+")
_HEADING = re.compile(r"^## \[([^\]\n]+)\] - (\S+)[ \t]*$", re.MULTILINE)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")

SDIST_REQUIRED = (
    "src/boundkeep/__init__.py",
    "src/boundkeep/normalize/pshelper.ps1",
    "policies/default.yaml",
    "policies/strict.yaml",
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "pyproject.toml",
)
# top-level names an sdist may have (besides PKG-INFO and .gitignore, which the backend adds)
SDIST_TOP = {"src", "policies", "README.md", "LICENSE", "CHANGELOG.md", "pyproject.toml"}
SDIST_ADDED = {"PKG-INFO", ".gitignore"}
WHEEL_REQUIRED = (
    "boundkeep/__init__.py",
    "boundkeep/cli.py",
    "boundkeep/hook_client.py",
    "boundkeep/docnames.py",
    "boundkeep/scan/worker.py",  # started by its path
    "boundkeep/data/default.yaml",
    "boundkeep/normalize/pshelper.ps1",
    "boundkeep/web/static/app.css",
    "boundkeep/web/static/boundkeep.ico",
    "boundkeep/web/static/boundkeep.svg",
    "boundkeep/web/static/control.js",
    "boundkeep/web/static/home.js",
    "boundkeep/web/static/index.html",
    "boundkeep/web/static/log.js",
    "boundkeep/web/static/page.js",
    "boundkeep/web/static/shown.js",
    "boundkeep/web/static/text.js",
    "boundkeep/web/static/text.json",
    "boundkeep/py.typed",
)
# names that must be in neither file: secrets, sealed samples, records of LLM runs
FORBIDDEN = re.compile(r"(^|/)(\.env(\..*)?|holdout|holdout-runs|llm-runs|authoring)(/|$)")


class ReleaseError(Exception):
    pass


def read_version(root: Path = ROOT) -> str:
    text = (root / "src" / NAME / "__init__.py").read_text(encoding="utf-8")
    found = _VERSION_LINE.findall(text)
    if len(found) != 1:
        raise ReleaseError(f"src/{NAME}/__init__.py has {len(found)} __version__ lines, not one")
    version: str = found[0]
    if not _VERSION.fullmatch(version):
        raise ReleaseError(f"__version__ {version!r} is not a version this script knows")
    return version


def is_prerelease(version: str) -> bool:
    return bool(_PRERELEASE.search(version))


def check_tag(tag: str, version: str) -> None:
    if tag != f"v{version}":
        raise ReleaseError(f"the tag is {tag!r}, but __version__ is {version!r} (tag v{version})")


def changelog_section(text: str, version: str, *, dated: bool) -> tuple[str, str]:
    """(the date, the section's body) of ``## [version] - date`` in the changelog's ``text``."""
    headings = list(_HEADING.finditer(text))
    mine = [m for m in headings if m.group(1) == version]
    if len(mine) != 1:
        raise ReleaseError(f"CHANGELOG.md has {len(mine)} sections for {version}, not one")
    heading = mine[0]
    date = heading.group(2)
    if _DATE.fullmatch(date) is None and (dated or date != "unreleased"):
        raise ReleaseError(
            f"CHANGELOG.md says '{version} - {date}': a release needs its date (YYYY-MM-DD)"
        )
    later = [m.start() for m in headings if m.start() > heading.start()]
    body = text[heading.end() : later[0] if later else len(text)].strip()
    if not body:
        raise ReleaseError(f"CHANGELOG.md's section for {version} is empty")
    return date, body + "\n"


def _forbidden(names: list[str], what: str) -> None:
    bad = sorted(n for n in names if FORBIDDEN.search(n))
    if bad:
        raise ReleaseError(f"the {what} must not carry {bad[:5]}")


def check_sdist(path: Path, version: str) -> int:
    prefix = f"{NAME}-{version}/"
    with tarfile.open(path, "r:gz") as tar:
        members = [m for m in tar.getmembers() if m.isfile()]
        names = [m.name for m in members]
        outside = [n for n in names if not n.startswith(prefix)]
        if outside:
            raise ReleaseError(f"the sdist has files outside {prefix}: {outside[:5]}")
        inner = [n[len(prefix) :] for n in names]
        tops = {n.split("/", 1)[0] for n in inner}
        extra = sorted(tops - SDIST_TOP - SDIST_ADDED)
        if extra:
            raise ReleaseError(f"the sdist carries {extra}: only {sorted(SDIST_TOP)} belong in it")
        missing = [n for n in SDIST_REQUIRED if n not in inner]
        if missing:
            raise ReleaseError(f"the sdist lacks {missing}")
        _forbidden(inner, "sdist")
        init = tar.extractfile(prefix + f"src/{NAME}/__init__.py")
        if init is None or _VERSION_LINE.findall(init.read().decode("utf-8")) != [version]:
            raise ReleaseError(f"the sdist's __version__ is not {version}")
    return len(names)


def check_wheel(path: Path, version: str) -> int:
    with zipfile.ZipFile(path) as wheel:
        names = [n for n in wheel.namelist() if not n.endswith("/")]
        info = f"{NAME}-{version}.dist-info/"
        tops = {n.split("/", 1)[0] for n in names}
        if tops != {NAME, info.rstrip("/")}:
            raise ReleaseError(f"the wheel's top level is {sorted(tops)}")
        missing = [n for n in WHEEL_REQUIRED if n not in names]
        if missing:
            raise ReleaseError(f"the wheel lacks {missing}")
        _forbidden(names, "wheel")
        metadata = wheel.read(info + "METADATA").decode("utf-8")
        if f"\nVersion: {version}\n" not in "\n" + metadata:
            raise ReleaseError(f"the wheel's metadata does not say Version: {version}")
        init = wheel.read(f"{NAME}/__init__.py").decode("utf-8")
        if _VERSION_LINE.findall(init) != [version]:
            raise ReleaseError(f"the wheel's __version__ is not {version}")
        if wheel.read(f"{NAME}/data/default.yaml") != (ROOT / "policies/default.yaml").read_bytes():
            raise ReleaseError("the wheel's default policy is not policies/default.yaml")
    return len(names)


def check_dist(dist: Path, version: str) -> tuple[int, int]:
    """(files in the sdist, files in the wheel). ``dist`` must hold exactly those two."""
    sdist = dist / f"{NAME}-{version}.tar.gz"
    wheel = dist / f"{NAME}-{version}-py3-none-any.whl"
    # `uv build` leaves a .gitignore in its output directory; the workflow removes it before upload
    found = (
        sorted(p.name for p in dist.iterdir() if p.name != ".gitignore") if dist.is_dir() else []
    )
    if found != sorted([sdist.name, wheel.name]):
        raise ReleaseError(f"{dist} holds {found}, not exactly {sdist.name} and {wheel.name}")
    return check_sdist(sdist, version), check_wheel(wheel, version)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--tag", help="the pushed tag (v<version>); without it: a dry run")
    parser.add_argument("--dist", type=Path, help="directory with the built sdist and wheel")
    parser.add_argument("--notes", type=Path, help="write the changelog section here")
    args = parser.parse_args(argv)
    try:
        version = read_version()
        if args.tag is not None:
            check_tag(args.tag, version)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        date, body = changelog_section(changelog, version, dated=args.tag is not None)
        counts = check_dist(args.dist, version) if args.dist is not None else None
    except (ReleaseError, OSError, tarfile.TarError, zipfile.BadZipFile, KeyError) as exc:
        print(f"release check failed: {exc}", file=sys.stderr)
        return 1
    if args.notes is not None:
        args.notes.write_text(body, encoding="utf-8", newline="\n")
    prerelease = is_prerelease(version)
    print(f"version {version} ({'pre-release' if prerelease else 'release'}), changelog: {date}")
    if counts is not None:
        print(f"sdist: {counts[0]} files, wheel: {counts[1]} files")
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"version={version}\nprerelease={'true' if prerelease else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
