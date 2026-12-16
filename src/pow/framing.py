"""PoW split-protocol grammar: Phase A/B line parsers, builders and bounds.

Grammar (ASCII, LF-terminated, read with ``read_framed_line``):

    phase_a_request   = "A" LF
    phase_a_response  = handle "|" token LF  |  "Welcome!" LF  |  "Error" ... LF
    handle            = token                 ; the token IS the handle
    phase_b_request   = "B" handle "|" token "," solution LF
    solution          = 1*1366 B64URL         ; base64url no-pad of 1..1024 bytes

Framing primitives and verdict bytes are imported unchanged from
``src.dos.split_framing`` so that verdicts are byte-identical to the VDF
split protocol.
"""

from typing import Optional

from src.dos.split_framing import (  # noqa: F401  (re-exported neutral symbols)
    FramingError,
    MAX_LINE,
    PHASE_A_TAG,
    PHASE_B_TAG,
    SPLIT_READ_TIMEOUT_DEFAULT,
    VERDICT_CAPACITY,
    VERDICT_INVALID,
    VERDICT_WELCOME,
    parse_phase_a_request,
    read_framed_line,
)
from src.vdf_selector.constants import BASE64URL_NOPAD_ALPHABET
from src.pow.token import (
    HEADER_SIZE,
    MAX_PAYLOAD_BYTES,
    MAX_TOKEN_B64_LEN,
    MIN_TOKEN_B64_LEN,
    TAG_SIZE,
)

MAX_SOLUTION_BYTES = 1024
MAX_SOLUTION_B64_LEN = 1366

assert (MAX_SOLUTION_BYTES * 4 + 2) // 3 == MAX_SOLUTION_B64_LEN

_B64URL_CHARS = frozenset(BASE64URL_NOPAD_ALPHABET)


def b64url_nopad_length(n_bytes: int) -> int:
    """Length of the base64url-no-pad encoding of ``n_bytes`` bytes."""
    return (n_bytes * 4 + 2) // 3


def _is_b64url(text: str) -> bool:
    return all(c in _B64URL_CHARS for c in text)


def validate_pow_handle(handle: str) -> bool:
    if not isinstance(handle, str):
        return False
    if not (MIN_TOKEN_B64_LEN <= len(handle) <= MAX_TOKEN_B64_LEN):
        return False
    return _is_b64url(handle)


def parse_phase_b_pow(data: bytes) -> Optional[dict]:
    """Parse ``B<handle>|<token>,<solution_b64>``.

    Returns ``{"handle", "token", "solution_b64"}`` for a well-formed line,
    ``{"handle", "token_mismatch": True}`` when the body token differs from
    the handle, and ``None`` for any other failure (no partial information).
    The solution is decoded, and its byte length capped, by the selector.
    """
    try:
        text = data.decode("ascii")
    except (UnicodeDecodeError, AttributeError):
        return None
    if not text or text[0] != "B":
        return None
    rest = text[1:]
    pipe_idx = rest.find("|")
    if pipe_idx < 0:
        return None
    handle = rest[:pipe_idx]
    if not validate_pow_handle(handle):
        return None
    body = rest[pipe_idx + 1:]
    parts = body.split(",")
    if len(parts) != 2:
        return None
    token_str, solution_b64 = parts
    if token_str != handle:
        return {"handle": handle, "token_mismatch": True}
    if not solution_b64 or len(solution_b64) > MAX_SOLUTION_B64_LEN:
        return None
    if not _is_b64url(solution_b64):
        return None
    return {"handle": handle, "token": token_str, "solution_b64": solution_b64}


def build_pow_challenge_response(token_b64: str) -> bytes:
    return f"{token_b64}|{token_b64}\n".encode("ascii")


def parse_phase_a_body(body: str) -> Optional[str]:
    """Client side: the Phase A body must be exactly one valid token."""
    if not isinstance(body, str) or not validate_pow_handle(body):
        return None
    return body


def validate_startup_framing_pow(backend) -> dict:
    """Compute the Phase A/B line bounds for ``backend`` and fail closed.

    Mirrors the shape of ``split_framing.validate_startup_framing``; takes the
    selected backend (for its payload and solution caps) instead of a modulus.
    Raises ``ValueError`` if any legal line could reach ``MAX_LINE``.
    """
    payload_max = backend.challenge_payload_max_bytes
    solution_max = backend.solution_max_bytes
    if payload_max > MAX_PAYLOAD_BYTES:
        raise ValueError(
            f"backend challenge_payload_max_bytes {payload_max} exceeds {MAX_PAYLOAD_BYTES}"
        )
    if solution_max > MAX_SOLUTION_BYTES:
        raise ValueError(
            f"backend solution_max_bytes {solution_max} exceeds {MAX_SOLUTION_BYTES}"
        )
    backend_token_b64 = b64url_nopad_length(HEADER_SIZE + payload_max + TAG_SIZE)
    backend_solution_b64 = b64url_nopad_length(solution_max) if solution_max else 0

    sizes = {
        "backend_token_b64_len": backend_token_b64,
        "backend_solution_b64_len": backend_solution_b64,
        "max_token_b64_len": MAX_TOKEN_B64_LEN,
        "max_solution_b64_len": MAX_SOLUTION_B64_LEN,
    }
    sizes["backend_a_response"] = backend_token_b64 + 1 + backend_token_b64 + 1
    sizes["backend_b_request"] = (
        1 + backend_token_b64 + 1 + backend_token_b64 + 1 + backend_solution_b64 + 1
    )
    sizes["max_a_response"] = MAX_TOKEN_B64_LEN + 1 + MAX_TOKEN_B64_LEN + 1
    sizes["max_b_request"] = (
        1 + MAX_TOKEN_B64_LEN + 1 + MAX_TOKEN_B64_LEN + 1 + MAX_SOLUTION_B64_LEN + 1
    )
    sizes["max_any"] = max(
        sizes["backend_a_response"], sizes["backend_b_request"],
        sizes["max_a_response"], sizes["max_b_request"],
    )
    if sizes["max_any"] >= MAX_LINE:
        raise ValueError(
            f"Startup framing validation failed: largest legal message is "
            f"{sizes['max_any']} bytes but MAX_LINE is {MAX_LINE}."
        )
    return sizes
