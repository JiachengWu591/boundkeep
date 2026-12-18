"""Draws ``boundkeep.ico`` (the icon on the desktop) from ``boundkeep.svg`` (the one on the page).

    uv run python scripts/make_icon.py

Run by hand when the drawing changes; the result is in the repository. Uses the installed Edge
through Playwright to draw, and writes the ICO container itself: PNG pictures in six sizes.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "src" / "boundkeep" / "web" / "static"
SIZES = (16, 24, 32, 48, 64, 256)


def main() -> int:
    from playwright.sync_api import sync_playwright

    svg = (STATIC / "boundkeep.svg").read_text(encoding="utf-8")
    pictures: list[bytes] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        for size in SIZES:
            page = browser.new_page(viewport={"width": size, "height": size})
            page.set_content(
                f"<style>*{{margin:0}}svg{{display:block;width:{size}px;height:{size}px}}</style>"
                + svg
            )
            pictures.append(page.screenshot(omit_background=True))
            page.close()
        browser.close()
    head = struct.pack("<HHH", 0, 1, len(SIZES))
    at = len(head) + 16 * len(SIZES)
    entries = b""
    for size, picture in zip(SIZES, pictures, strict=True):
        side = size % 256  # 0 stands for 256
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(picture), at)
        at += len(picture)
    target = STATIC / "boundkeep.ico"
    target.write_bytes(head + entries + b"".join(pictures))
    print(f"{target}: {target.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
