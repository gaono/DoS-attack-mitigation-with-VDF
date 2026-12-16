"""Shared VDF research trace logger configuration."""
import logging
import os
from typing import Optional

_TRACE_LOGGER_NAME = "vdf.research_trace"


def configure_vdf_trace(trace_path: Optional[str] = None) -> None:
    """Configure the VDF research trace logger.

    Args:
        trace_path: Explicit file path for the trace log. If None,
            falls back to the VDF_TRACE_FILE environment variable.
            If both are None, tracing remains disabled.

    Raises:
        OSError: If the trace file cannot be opened (missing parent
            directory, permission denied, path is a directory, etc.).
        ValueError: If the resolved trace path is an empty string.
    """
    resolved = trace_path
    if resolved is None:
        resolved = os.environ.get("VDF_TRACE_FILE")

    if resolved is None:
        return

    if resolved == "":
        raise ValueError(
            "VDF trace path must not be empty. "
            "Provide a valid file path via --vdf-trace-file or VDF_TRACE_FILE."
        )

    logger = logging.getLogger(_TRACE_LOGGER_NAME)

    for h in list(logger.handlers):
        if getattr(h, "_vdf_trace_owned", False):
            if (isinstance(h, logging.FileHandler)
                    and os.path.abspath(h.baseFilename) == os.path.abspath(resolved)):
                return
            h.flush()
            h.close()
            logger.removeHandler(h)

    handler = logging.FileHandler(resolved, mode="a", encoding="utf-8")
    handler.setFormatter(logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    ))
    handler._vdf_trace_owned = True

    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
