"""Is there a PowerShell for the parser helper on this machine? (for the tests)

On Windows there always is: Windows PowerShell 5.1 comes with the system. Elsewhere boundkeep runs
the first ``pwsh`` on PATH (``psparse.find_powershell``): GitHub's ``ubuntu-latest`` has PowerShell
7, a bare Linux machine has none. The fixture that keeps the helper warm, and the tests that expect
a PowerShell command to be gray without a helper, ask here instead of looking at the platform. They
used to look at the platform, so on the Ubuntu runners a test that came after one that left the
helper shut down got ``ps-helper-not-ready`` (the informational Ubuntu jobs failed that way from
the first CI run on, a different set of tests each run).
"""

from __future__ import annotations

import functools
import sys


@functools.cache
def powershell_here() -> bool:
    """True on Windows; elsewhere, whether ``psparse.find_powershell`` finds a ``pwsh``."""
    if sys.platform == "win32":
        return True
    from boundkeep.normalize import psparse

    try:
        psparse.find_powershell()
    except FileNotFoundError:
        return False
    return True
