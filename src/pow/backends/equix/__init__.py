"""Equi-X (Equihash over HashX) PoW backend package (plan section 6.1).

Re-exports selected public names after importing ``.errors``, ``.mapping`` and
then ``.backend``; defines nothing itself.
"""

from .errors import (
    NativeCallError,
    NativeInitializationError,
    NativeLibraryUnavailableError,
    UnsupportedCpuError,
)
from .mapping import EquixCalibration, EquixWork
from .backend import EquixBackend, EquixSolution

__all__ = [
    "EquixBackend",
    "EquixCalibration",
    "EquixSolution",
    "EquixWork",
    "NativeCallError",
    "NativeInitializationError",
    "NativeLibraryUnavailableError",
    "UnsupportedCpuError",
]
