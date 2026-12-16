import socket
from typing import Optional

from src.vdf_selector.constants import TOKEN_V1_B64URL_LENGTH
from src.vdf_selector.growth import MAX_TIME_PARAMETER
from src.dos.pending_store import STATEFUL_HANDLE_LENGTH

MAX_LINE = 4096
SPLIT_READ_TIMEOUT_DEFAULT = 5.0

PHASE_A_TAG = b"A"
PHASE_B_TAG = b"B"

VERDICT_WELCOME = b"Welcome!\n"
VERDICT_INVALID = b"Error: invalid or unavailable challenge\n"
VERDICT_CAPACITY = b"Error: service temporarily unavailable\n"


class FramingError(Exception):
    pass


def read_framed_line(
    sock: socket.socket,
    max_bytes: int = MAX_LINE,
    timeout: Optional[float] = None,
) -> bytes:
    if timeout is not None:
        sock.settimeout(timeout)

    buf = bytearray()
    while True:
        try:
            chunk = sock.recv(1)
        except socket.timeout:
            raise FramingError("read timeout")
        except OSError as e:
            raise FramingError(f"socket error: {e}")

        if not chunk:
            raise FramingError("EOF before newline")

        buf.extend(chunk)
        if buf[-1:] == b"\n":
            return bytes(buf[:-1])

        if len(buf) >= max_bytes:
            raise FramingError(f"line exceeds {max_bytes} bytes")


class FramedReader:
    """F-02 (campaign fixes, stage 6): a buffered reader of one connection. ``read_line`` reads
    the socket in chunks (at most what the line's cap still allows, so the buffer never holds
    more than ``max_bytes``) instead of one byte per ``recv``, and keeps the bytes after the
    newline; ``recv`` hands those leftover bytes out first, then reads the socket. The framing
    rules are read_framed_line's: a line is returned without its newline; a line of
    ``max_bytes`` bytes or more without a newline, EOF before the newline, a timeout and a socket
    error raise FramingError with read_framed_line's messages. One reader per connection."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self._buf = bytearray()
        self.recv_calls = 0

    @property
    def leftover(self) -> bytes:
        """The bytes read past the last line, not handed out yet."""
        return bytes(self._buf)

    def read_line(self, max_bytes: int = MAX_LINE, timeout: Optional[float] = None) -> bytes:
        if timeout is not None:
            self.sock.settimeout(timeout)
        while True:
            end = self._buf.find(b"\n", 0, max_bytes)
            if end >= 0:
                line = bytes(self._buf[:end])
                del self._buf[:end + 1]
                return line
            if len(self._buf) >= max_bytes:
                raise FramingError(f"line exceeds {max_bytes} bytes")
            try:
                chunk = self.sock.recv(max_bytes - len(self._buf))
            except socket.timeout:
                raise FramingError("read timeout")
            except OSError as e:
                raise FramingError(f"socket error: {e}")
            self.recv_calls += 1
            if not chunk:
                raise FramingError("EOF before newline")
            self._buf.extend(chunk)

    def recv(self, bufsize: int) -> bytes:
        """At most ``bufsize`` bytes: the leftover bytes first (without reading the socket),
        else one ``sock.recv(bufsize)`` (its exceptions propagate, as a plain recv's)."""
        if self._buf:
            out = bytes(self._buf[:bufsize])
            del self._buf[:bufsize]
            return out
        self.recv_calls += 1
        return self.sock.recv(bufsize)


def validate_startup_framing(loaded_n: int) -> dict:
    max_group_digits = len(str(loaded_n - 1))
    max_t_digits = len(str(MAX_TIME_PARAMETER))

    sizes = {}
    sizes["max_group_digits"] = max_group_digits
    sizes["max_t_digits"] = max_t_digits

    sizes["max_stateful_a_response"] = (
        STATEFUL_HANDLE_LENGTH + 1 + max_group_digits + 1 + max_group_digits + 1 + max_t_digits + 1
    )
    sizes["max_stateless_a_response"] = (
        TOKEN_V1_B64URL_LENGTH + 1 + TOKEN_V1_B64URL_LENGTH + 1 + max_group_digits + 1
    )
    sizes["max_stateful_b_request"] = (
        1 + STATEFUL_HANDLE_LENGTH + 1
        + max_group_digits + 1 + max_group_digits + 1 + max_t_digits + 1
        + max_group_digits + 1 + max_group_digits + 1
    )
    sizes["max_stateless_b_request"] = (
        1 + TOKEN_V1_B64URL_LENGTH + 1
        + TOKEN_V1_B64URL_LENGTH + 1
        + max_group_digits + 1 + max_group_digits + 1
    )

    sizes["max_any"] = max(
        sizes["max_stateful_a_response"],
        sizes["max_stateless_a_response"],
        sizes["max_stateful_b_request"],
        sizes["max_stateless_b_request"],
    )

    if sizes["max_any"] >= MAX_LINE:
        raise ValueError(
            f"Startup framing validation failed: largest legal message is "
            f"{sizes['max_any']} bytes but MAX_LINE is {MAX_LINE}. "
            f"Modulus has {max_group_digits} decimal digits, "
            f"T has {max_t_digits} decimal digits."
        )

    return sizes


def validate_stateful_handle(handle: str) -> bool:
    return len(handle) == STATEFUL_HANDLE_LENGTH


def validate_stateless_handle(handle: str) -> bool:
    return len(handle) == TOKEN_V1_B64URL_LENGTH


def validate_numeric_field(
    field: str,
    max_digits: int,
    *,
    min_value: Optional[int] = None,
    max_value: Optional[int] = None,
) -> Optional[int]:
    if not field or len(field) > max_digits:
        return None
    if not field.isdigit():
        return None
    value = int(field)
    if min_value is not None and value < min_value:
        return None
    if max_value is not None and value > max_value:
        return None
    return value


def parse_phase_a_request(data: bytes) -> bool:
    return data == PHASE_A_TAG


def parse_phase_b_stateful(
    data: bytes,
    max_group_digits: int,
    max_t_digits: int,
) -> Optional[dict]:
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
    if not validate_stateful_handle(handle):
        return None

    body = rest[pipe_idx + 1 :]
    parts = body.split(",")
    if len(parts) != 5:
        return None

    n_str, g_str, t_str, y_str, pi_str = parts

    n_val = validate_numeric_field(n_str, max_group_digits, min_value=1)
    g_val = validate_numeric_field(g_str, max_group_digits, min_value=1)
    t_val = validate_numeric_field(t_str, max_t_digits, min_value=1, max_value=MAX_TIME_PARAMETER)
    y_val = validate_numeric_field(y_str, max_group_digits, min_value=1)
    pi_val = validate_numeric_field(pi_str, max_group_digits, min_value=1)

    if any(v is None for v in (n_val, g_val, t_val, y_val, pi_val)):
        return None

    return {
        "handle": handle,
        "n": n_val,
        "g": g_val,
        "t": t_val,
        "y": y_val,
        "pi": pi_val,
    }


def parse_phase_b_stateless(
    data: bytes,
    max_group_digits: int,
) -> Optional[dict]:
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
    if not validate_stateless_handle(handle):
        return None

    body = rest[pipe_idx + 1 :]
    parts = body.split(",")
    if len(parts) != 3:
        return None

    token_str, y_str, pi_str = parts

    if token_str != handle:
        return {"handle": handle, "token_mismatch": True}

    y_val = validate_numeric_field(y_str, max_group_digits, min_value=1)
    pi_val = validate_numeric_field(pi_str, max_group_digits, min_value=1)

    if any(v is None for v in (y_val, pi_val)):
        return None

    return {
        "handle": handle,
        "token": token_str,
        "y": y_val,
        "pi": pi_val,
    }


def build_stateful_challenge_response(handle: str, n: int, g: int, t: int) -> bytes:
    return f"{handle}|{n},{g},{t}\n".encode("ascii")


def build_stateless_challenge_response(token_b64: str, n: int) -> bytes:
    return f"{token_b64}|{token_b64},{n}\n".encode("ascii")
