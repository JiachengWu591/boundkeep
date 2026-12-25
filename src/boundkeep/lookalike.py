"""Characters that show as something else than they are (spec §11, revisions 70 and 71).

Two questions about a text that somebody else wrote and a person is about to agree to: does it hold
characters nobody can see, and characters that can pass for ASCII ones? The web pages answer them in
``web/static/shown.js``; this is the same answer for the terminal, and a test compares the two over
every code point. Standard library only.
"""

from __future__ import annotations

import unicodedata
from typing import Final

__all__ = ["backtick", "hidden", "lookalikes", "named", "visible"]

# Unicode's Default_Ignorable_Code_Point (no glyph, so a renderer shows nothing), which Python
# has no function for, and the blank Braille pattern. ``str.isprintable`` lets most of them by.
_IGNORABLE: Final = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x2800, 0x2800),
    (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)  # fmt: skip
# Letters, digits and punctuation that nobody takes for ASCII: Chinese characters, kana, Hangul
# syllables, bopomofo and the punctuation that goes with them ...
_DISTINCT: Final = (
    (0x2E80, 0x2FDF), (0x3001, 0x3003), (0x3005, 0x3011), (0x3014, 0x301B), (0x3021, 0x3029),
    (0x3041, 0x312F), (0x31A0, 0x31BF), (0x31F0, 0x31FF), (0x3400, 0x4DBF), (0x4E00, 0x9FFF),
    (0xAC00, 0xD7A3), (0xF900, 0xFAFF), (0x20000, 0x3FFFF),
)  # fmt: skip
# ... but for two that are strokes: a slash and a backslash
_STROKES: Final = frozenset("\u4e36\u4e3f")
# Symbols that look like ASCII punctuation (letters, digits and punctuation need no list)
_SYMBOLS: Final = frozenset(
    "\u00a8\u00af\u00b4\u00b8\u00d7\u02c2\u02c3\u02c4\u02c5\u02d7\u02dc\u02f7\u2044\u2052\u2212"
    "\u2215\u2216\u2217\u2223\u2236\u223c\u2500\u2502\u2571\u2572\u2573\u2758\u29f5\u29f8\u29f9"
    "\uff04\uff0b\uff1c\uff1d\uff1e\uff3e\uff40\uff5c\uff5e\uffe8"
)


# What can pass for a backtick: Unicode's confusables of the grave accent and the apostrophe that
# are not letters (a letter reads as part of a name), with the combining marks that did not go into
# a letter. The ASCII apostrophe is not one of them: names have it, and it stands upright.
_BACKTICKS: Final = frozenset(
    "`\u00b4\u02b9\u02bb\u02bc\u02bd\u02be\u02bf\u02c8\u02ca\u02cb\u02ce\u02cf\u02f4\u0300"
    "\u0301\u030d\u0312\u0313\u0314\u0315\u031b\u0340\u0341\u0343\u0374\u0384\u055a"
    "\u055b\u055d\u05f3\u07f4\u07f5\u1fbd\u1fbf\u1fef\u1ffd\u1ffe\u2018\u2019\u201b\u2032"
    "\u2035\ua717\ua718\ua78b\ua78c\uff07\uff40"
)


def _in(ranges: tuple[tuple[int, int], ...], code: int) -> bool:
    return any(low <= code <= high for low, high in ranges)


def hidden(ch: str) -> bool:
    """Is ``ch`` a character that a terminal or a page shows as nothing, or that moves others?"""
    return not ch.isprintable() or _in(_IGNORABLE, ord(ch))


def backtick(ch: str) -> bool:
    """Is ``ch`` a backtick or one that can pass for it? For a text that is shown between two."""
    return ch in _BACKTICKS


def _accented(ch: str) -> bool:
    """An accented letter of western and central Europe: its mark is plain to see."""
    return (
        "\u00c0" <= ch <= "\u017f"
        and len(unicodedata.normalize("NFD", ch)) > 1
        and unicodedata.normalize("NFD", ch)[0].isascii()
    )


def _passes(ch: str) -> bool:
    if ch.isascii() or hidden(ch):
        return False
    if ch in _STROKES or ch in _SYMBOLS:
        return True
    if unicodedata.category(ch)[0] not in "LMP" and unicodedata.category(ch) not in ("Nd", "Nl"):
        return False
    return not _in(_DISTINCT, ord(ch)) and not _accented(ch)


def lookalikes(text: str) -> list[str]:
    """The characters of ``text`` that can pass for ASCII ones, each once, in order.

    By exclusion, not by a list of scripts (revision 71, MC-4): any letter, digit, mark or
    punctuation that is not ASCII counts unless it is plainly something else."""
    return [ch for ch in dict.fromkeys(text) if _passes(ch)]


def named(found: list[str], limit: int = 8) -> str:
    """``found`` as one line: each character and its code point."""
    shown = ", ".join(f"{ch} U+{ord(ch):04X}" for ch in found[:limit])
    return shown + (", ..." if len(found) > limit else "")


def visible(text: str) -> str:
    """``text`` with every character that does not show written as ``\\uXXXX``."""
    return "".join(f"\\u{ord(ch):04x}" if hidden(ch) else ch for ch in text)
