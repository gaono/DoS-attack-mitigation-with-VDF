"""Equi-X exception taxonomy (plan section 8.4).

This leaf module imports only the generic contract module, so that ``native.py``
and ``backend.py`` can both raise these classes without a circular import.
"""

from src.pow.backends.base import BackendLifecycleError, UnsupportedBackendError


class NativeLibraryUnavailableError(UnsupportedBackendError):
    """The library file is missing or unloadable, lacks a symbol, or the probe failed."""


class UnsupportedCpuError(UnsupportedBackendError):
    """``equix_alloc`` returned ``EQUIX_NOTSUPP`` for the requested HashX mode."""


class NativeInitializationError(BackendLifecycleError):
    """A native context could not be allocated inside ``start()``."""


class NativeCallError(RuntimeError):
    """A native call returned an impossible value; always caught inside solve()/verify()."""
