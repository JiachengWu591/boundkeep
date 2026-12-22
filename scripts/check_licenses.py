"""Licences of boundkeep's runtime dependencies, as installed (release step R).

    uv run python scripts/check_licenses.py            # prints each package and fails on a bad or unknown licence
    python scripts/check_licenses.py ipiscan           # another root: the optional extra ``scan``,
                                                       # in an environment that has it

Walks the requirements of the installed ``boundkeep`` distribution (with the ``web`` extra) through
the installed metadata, and reads each package's licence from License-Expression, the License
field or the trove classifiers. Allowed: permissive licences and MPL-2.0 (file-level copyleft,
fine for a dependency that is not modified or vendored). Anything else, or a package whose licence
cannot be read, fails the check: look at it by hand and extend the table only with a reason.
"""

from __future__ import annotations

import re
import sys
from importlib import metadata

from packaging.markers import default_environment
from packaging.requirements import Requirement

ALLOWED = (
    "MIT",
    "BSD",
    "Apache",
    "ISC",
    "PSF",
    "Python Software Foundation",
    "MPL-2.0",
    "Mozilla Public License 2.0",
    "Unlicense",
    "0BSD",
)
REFUSED = re.compile(r"\b(A?GPL|LGPL|General Public License|SSPL|BUSL|Commons Clause)\b", re.I)


def licence(dist: metadata.Distribution) -> str:
    meta = dist.metadata
    expression = meta.get("License-Expression")
    if expression:
        return expression.strip()
    classifiers = [c for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
    if classifiers:
        return "; ".join(c.split("::")[-1].strip() for c in classifiers)
    text = (meta.get("License") or "").strip()
    return text.splitlines()[0][:80] if text else ""


def walk(root: str, extras: set[str]) -> dict[str, metadata.Distribution]:
    seen: dict[str, metadata.Distribution] = {}
    todo: list[tuple[str, set[str]]] = [(root, extras)]
    while todo:
        name, wanted = todo.pop()
        key = name.lower().replace("_", "-")
        if key in seen and not wanted:
            continue
        dist = metadata.distribution(name)
        seen[key] = dist
        for line in dist.requires or []:
            req = Requirement(line)
            if req.marker is not None:
                envs = [dict(default_environment(), extra=e) for e in (wanted or {""})]
                if not any(req.marker.evaluate(env) for env in envs):
                    continue
            todo.append((req.name, set(req.extras)))
    return seen


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "boundkeep"
    found = walk(root, {"web"} if root == "boundkeep" else set())
    bad = []
    for key in sorted(found):
        if key == "boundkeep":
            continue
        text = licence(found[key])
        ok = (
            bool(text)
            and not REFUSED.search(text)
            and any(a.lower() in text.lower() for a in ALLOWED)
        )
        print(
            f"{'ok ' if ok else 'BAD'} {key} {found[key].version}: {text or '(no licence found)'}"
        )
        if not ok:
            bad.append(key)
    if bad:
        print(f"licence check failed for: {', '.join(bad)}", file=sys.stderr)
        return 1
    print(f"{len(found) - 1} runtime dependencies, all allowed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
