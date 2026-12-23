"""Windows: how much memory the system can still commit, and a job for the child of the content
scan: a memory limit, a low priority and the power saving mode (spec §11 "内容扫描", revisions 78
and 79). ctypes on kernel32, psapi and ntdll only.

Everywhere else ``free_commit`` does not know and there is no job: the child has a session of its
own there and its process group is ended (not tried on Linux yet, spec §16 item 34).
"""

from __future__ import annotations

import ctypes
import sys
import time
from typing import Any, Final

_KILL_ON_CLOSE: Final = 0x2000  # the children end with the handle, so with the daemon
_JOB_MEMORY: Final = 0x200  # what the whole job may commit
_PRIORITY: Final = 0x20  # one priority class for every process of the job, which none can raise
_LIMITS: Final = 9  # JobObjectExtendedLimitInformation
_ACCOUNTING: Final = 1  # JobObjectBasicAccountingInformation
_SET_QUOTA_TERMINATE_QUERY: Final = 0x0100 | 0x0001 | 0x1000
_SET_INFORMATION_QUERY: Final = 0x0200 | 0x1000
_SUSPEND_RESUME: Final = 0x0800
BELOW_NORMAL: Final = 0x4000
CREATE_SUSPENDED: Final = 0x0004
_POWER_THROTTLING: Final = 4  # ProcessPowerThrottling
_EXECUTION_SPEED: Final = 1  # EcoQoS: the efficient cores, at an efficient speed


class _System(ctypes.Structure):  # PERFORMANCE_INFORMATION; counted in pages
    _fields_ = (
        ("cb", ctypes.c_uint32),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", ctypes.c_uint32),
        ("ProcessCount", ctypes.c_uint32),
        ("ThreadCount", ctypes.c_uint32),
    )


class _ExtendedLimits(ctypes.Structure):  # JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    _fields_ = (
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
        ("IoInfo", ctypes.c_uint64 * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    )


class _Power(ctypes.Structure):  # PROCESS_POWER_THROTTLING_STATE
    _fields_ = (
        ("Version", ctypes.c_uint32),
        ("ControlMask", ctypes.c_uint32),
        ("StateMask", ctypes.c_uint32),
    )


class _Accounting(ctypes.Structure):  # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
    _fields_ = (
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", ctypes.c_uint32),
        ("TotalProcesses", ctypes.c_uint32),
        ("ActiveProcesses", ctypes.c_uint32),
        ("TotalTerminatedProcesses", ctypes.c_uint32),
    )


def _kernel32() -> Any:
    lib = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    handle, dword, pointer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p
    lib.CreateJobObjectW.argtypes = [pointer, ctypes.c_wchar_p]
    lib.CreateJobObjectW.restype = handle
    lib.SetInformationJobObject.argtypes = [handle, ctypes.c_int, pointer, dword]
    lib.QueryInformationJobObject.argtypes = [handle, ctypes.c_int, pointer, dword, pointer]
    lib.AssignProcessToJobObject.argtypes = [handle, handle]
    lib.IsProcessInJob.argtypes = [handle, handle, pointer]
    lib.TerminateJobObject.argtypes = [handle, dword]
    lib.OpenProcess.argtypes = [dword, ctypes.c_int, dword]
    lib.OpenProcess.restype = handle
    lib.CloseHandle.argtypes = [handle]
    lib.GetPriorityClass.argtypes = [handle]
    lib.GetPriorityClass.restype = dword
    return lib


def resume(pid: int) -> None:
    """Let a process run that was started with ``CREATE_SUSPENDED``. Raises ``OSError``.

    ``subprocess`` closes the handle of the one thread, and the documented way to it goes through
    every thread of the system, one call each: with the daemon busy each call waits for its turn,
    and all of them took over 30 seconds (measured). ``NtResumeProcess`` is one call. It is not
    documented; debuggers and psutil use it, and if it is ever gone, nothing is scanned."""
    lib = _kernel32()
    process = lib.OpenProcess(_SUSPEND_RESUME, False, pid)
    if not process:
        raise OSError("the process cannot be opened")
    try:
        call = ctypes.WinDLL("ntdll").NtResumeProcess  # type: ignore[attr-defined,unused-ignore]
        call.argtypes, call.restype = [ctypes.c_void_p], ctypes.c_int32
        if call(process) < 0:
            raise OSError("the process does not start")
    except AttributeError:
        raise OSError("this Windows cannot resume a process") from None
    finally:
        lib.CloseHandle(process)


def free_commit() -> int | None:
    """How many bytes the system can still commit; None when it cannot be said."""
    if sys.platform != "win32":
        return None
    info = _System(cb=ctypes.sizeof(_System))
    if not ctypes.WinDLL("psapi").GetPerformanceInfo(ctypes.byref(info), info.cb):
        return None
    return int((info.CommitLimit - info.CommitTotal) * info.PageSize)


class LimitedJob:
    """A job whose processes may commit ``limit`` bytes together and end with this process. They
    have a low priority if the system takes that; ``slow_down`` says whether it did. Raises
    ``OSError`` when it cannot be made: the child is then not started without a limit."""

    def __init__(self, limit: int) -> None:
        self._lib = _kernel32()
        self._handle: Any = self._lib.CreateJobObjectW(None, None)
        if not self._handle:
            raise OSError("no job object")
        info = _ExtendedLimits(LimitFlags=_KILL_ON_CLOSE | _JOB_MEMORY, JobMemoryLimit=limit)
        if not self._lib.SetInformationJobObject(
            self._handle, _LIMITS, ctypes.byref(info), ctypes.sizeof(info)
        ):
            self.close()
            raise OSError("the job object takes no limits")
        info.LimitFlags |= _PRIORITY
        info.PriorityClass = BELOW_NORMAL
        self._lib.SetInformationJobObject(
            self._handle, _LIMITS, ctypes.byref(info), ctypes.sizeof(info)
        )

    def add(self, pid: int) -> None:
        """Put a process, and with it those it starts from now on, into the job. Only one that
        has not run yet: what it started before stays outside, and can keep it from being put in
        at all (the launcher of a virtual environment has a job of its own). Raises ``OSError``."""
        process = self._lib.OpenProcess(_SET_QUOTA_TERMINATE_QUERY, False, pid)
        if not process:
            raise OSError("the process cannot be opened")
        try:
            if not self._lib.AssignProcessToJobObject(self._handle, process):
                raise OSError("the process cannot be put into the job")
        finally:
            self._lib.CloseHandle(process)

    def _inside(self, process: Any) -> bool:
        inside = ctypes.c_int(0)
        asked = self._lib.IsProcessInJob(process, self._handle, ctypes.byref(inside))
        return bool(asked and inside.value)

    def slow_down(self, pid: int) -> tuple[str, ...] | None:
        """Put a process of the job into the power saving mode, and see whether it and the job's
        low priority are in force: which are not (``priority``, ``power``). None when there is no
        such process in the job, and then nothing was done to it. Raises ``OSError`` when it
        cannot be opened: it is gone, or was never ours."""
        process = self._lib.OpenProcess(_SET_INFORMATION_QUERY, False, pid)
        if not process:
            raise OSError("the process cannot be opened")
        try:
            if not self._inside(process):
                return None
            missing = []
            if self._lib.GetPriorityClass(process) != BELOW_NORMAL:
                missing.append("priority")
            if not self._save_power(process):
                missing.append("power")
            return tuple(missing)
        finally:
            self._lib.CloseHandle(process)

    def _save_power(self, process: Any) -> bool:
        """True when the system says afterwards that it is so (Windows 10 1709 and newer)."""
        wanted = _Power(1, _EXECUTION_SPEED, _EXECUTION_SPEED)
        back = _Power(1, 0, 0)
        size = ctypes.sizeof(_Power)
        try:
            for call, value in (
                (self._lib.SetProcessInformation, wanted),
                (self._lib.GetProcessInformation, back),
            ):
                call.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
                if not call(process, _POWER_THROTTLING, ctypes.byref(value), size):
                    return False
        except AttributeError:  # not in this Windows
            return False
        return bool(back.ControlMask & back.StateMask & _EXECUTION_SPEED)

    def terminate(self) -> None:
        if self._handle:
            self._lib.TerminateJobObject(self._handle, 1)

    def wait_empty(self, timeout_s: float) -> bool:
        """True once no process of the job is left (its memory is free then)."""
        until = time.monotonic() + timeout_s
        while True:
            info = _Accounting()
            known = self._lib.QueryInformationJobObject(
                self._handle, _ACCOUNTING, ctypes.byref(info), ctypes.sizeof(info), None
            )
            if known and info.ActiveProcesses == 0:
                return True
            if time.monotonic() >= until:
                return False
            time.sleep(0.02)

    def close(self) -> None:
        if self._handle:
            self._lib.CloseHandle(self._handle)
            self._handle = None
