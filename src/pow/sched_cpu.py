"""The CPU the calling thread is running on (owner decision 2 of 2026-11-12; A44).

Python 3.12 has no ``os.sched_getcpu``; this is the same libc call, ``sched_getcpu(3)``,
reached through ctypes. Each solver worker (the Equi-X backend's and the VDF solver's) reads it
once when a solve starts and once when it ends, outside the timed windows of the solve, so a
per-solve row names the CPU the solve ran on inside the CPU set its node is pinned to.
"""

import ctypes

try:
    _SCHED_GETCPU = ctypes.CDLL(None, use_errno=True).sched_getcpu
    _SCHED_GETCPU.restype = ctypes.c_int
    _SCHED_GETCPU.argtypes = ()
except (OSError, AttributeError):  # no libc with sched_getcpu: the fields stay null
    _SCHED_GETCPU = None


def current_cpu():
    """The number of the CPU this thread runs on at the call, or None when libc cannot say.
    Never raises."""
    if _SCHED_GETCPU is None:
        return None
    try:
        cpu = _SCHED_GETCPU()
    except Exception:
        return None
    return cpu if cpu >= 0 else None
