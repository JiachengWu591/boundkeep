"""Which files count as documentation for the content scan (spec §7 "内容扫描", revision 78).

Decided by the name alone: no look at the disk and none at the folder. The hook client drops the
text of every other file before it hands a ``Read`` over, and the daemon asks the same question
again, so both use this module. Standard library only, and it imports nothing.
"""

from __future__ import annotations

DOC_SUFFIXES = (".md", ".rst", ".txt")
DOC_NAMES = ("readme",)


def is_document(path: object) -> bool:
    """True for a path whose last part ends in ``.md``, ``.rst`` or ``.txt``, or is ``README``.

    In any case. A name that merely looks like one to some program (``a.md.``, ``a.md:x``) is not
    one: it is then not scanned, which never says that nothing was found."""
    if not isinstance(path, str):
        return False
    name = path.replace("\\", "/").rpartition("/")[2].lower()
    return name in DOC_NAMES or name.endswith(DOC_SUFFIXES)
