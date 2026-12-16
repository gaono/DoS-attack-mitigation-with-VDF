"""Unit tests for split protocol framing and parsing (§10, §42.1)."""

import socket
import threading
import time
import unittest

from src.dos.split_framing import (
    read_framed_line,
    validate_startup_framing,
    validate_stateful_handle,
    validate_stateless_handle,
    validate_numeric_field,
    parse_phase_a_request,
    parse_phase_b_stateful,
    parse_phase_b_stateless,
    build_stateful_challenge_response,
    build_stateless_challenge_response,
    FramingError,
    MAX_LINE,
)
from src.vdf_selector.growth import MAX_TIME_PARAMETER
from src.dos.pending_store import STATEFUL_HANDLE_LENGTH
from src.vdf_selector.constants import TOKEN_V1_B64URL_LENGTH


def _make_socket_pair():
    """Create a connected socket pair for testing."""
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]

    client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_sock.connect(("127.0.0.1", port))
    peer_sock, _ = server_sock.accept()
    server_sock.close()
    return client_sock, peer_sock


class TestReadFramedLine(unittest.TestCase):

    def test_complete_line(self):
        c, s = _make_socket_pair()
        try:
            c.sendall(b"hello\n")
            result = read_framed_line(s, timeout=2.0)
            self.assertEqual(result, b"hello")
        finally:
            c.close()
            s.close()

    def test_fragmented_reads(self):
        c, s = _make_socket_pair()
        try:
            c.sendall(b"hel")
            time.sleep(0.01)
            c.sendall(b"lo\n")
            result = read_framed_line(s, timeout=2.0)
            self.assertEqual(result, b"hello")
        finally:
            c.close()
            s.close()

    def test_newline_split_across_receives(self):
        c, s = _make_socket_pair()
        try:
            c.sendall(b"data")
            time.sleep(0.01)
            c.sendall(b"\n")
            result = read_framed_line(s, timeout=2.0)
            self.assertEqual(result, b"data")
        finally:
            c.close()
            s.close()

    def test_eof_before_newline(self):
        c, s = _make_socket_pair()
        try:
            c.sendall(b"partial")
            c.close()
            with self.assertRaises(FramingError):
                read_framed_line(s, timeout=2.0)
        finally:
            s.close()

    def test_oversized_line(self):
        c, s = _make_socket_pair()
        try:
            c.sendall(b"x" * (MAX_LINE + 1))
            with self.assertRaises(FramingError):
                read_framed_line(s, max_bytes=MAX_LINE, timeout=2.0)
        finally:
            c.close()
            s.close()

    def test_read_timeout(self):
        c, s = _make_socket_pair()
        try:
            with self.assertRaises(FramingError):
                read_framed_line(s, timeout=0.1)
        finally:
            c.close()
            s.close()

    def test_empty_line(self):
        c, s = _make_socket_pair()
        try:
            c.sendall(b"\n")
            result = read_framed_line(s, timeout=2.0)
            self.assertEqual(result, b"")
        finally:
            c.close()
            s.close()


    # ---- §42.1.9: the accept/reject boundary the implementation defines ----
    # read_framed_line tests for the terminator (split_framing.py:44-45)
    # *before* the length bound (split_framing.py:47-48). The largest accepted
    # frame is therefore MAX_LINE bytes in total including the newline, i.e.
    # MAX_LINE-1 payload bytes; MAX_LINE payload bytes trips the bound on the
    # byte before its terminator would arrive.

    def test_total_exactly_max_line_accepted(self):
        c, s = _make_socket_pair()
        try:
            payload = b"x" * (MAX_LINE - 1)
            c.sendall(payload + b"\n")            # 4096 bytes on the wire
            result = read_framed_line(s, max_bytes=MAX_LINE, timeout=5.0)
            self.assertEqual(len(result), MAX_LINE - 1)
            self.assertEqual(result, payload)
        finally:
            c.close()
            s.close()

    def test_total_one_byte_over_max_line_rejected(self):
        # Same shape as the accepted case, one payload byte longer. Distinct
        # from test_oversized_line, which sends no terminator at all: here a
        # newline *is* present and the frame is still refused.
        c, s = _make_socket_pair()
        try:
            c.sendall(b"x" * MAX_LINE + b"\n")     # 4097 bytes on the wire
            with self.assertRaises(FramingError) as ctx:
                read_framed_line(s, max_bytes=MAX_LINE, timeout=5.0)
            self.assertIn("exceeds", str(ctx.exception))
        finally:
            c.close()
            s.close()

    # ---- §42.1.18: slowloris as a scenario ----
    # A peer that dribbles bytes and never terminates the frame is bounded on
    # two independent axes. Which one fires depends on the dribble rate, so
    # both are exercised: neither alone bounds the attack.

    def _dribbler(self, sock, gap, stop_event):
        def run():
            try:
                while not stop_event.is_set():
                    sock.sendall(b"x")
                    stop_event.wait(gap)
            except OSError:
                pass
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t

    def _read_with_watchdog(self, sock, max_bytes, timeout, deadline):
        """Run read_framed_line on a worker and require it to finish within
        `deadline`. Returns the FramingError it raised.

        The watchdog is the point of the test: an unbounded slowloris peer
        makes the reader hang rather than return a wrong answer, and a test
        that simply waits for the call would hang with it instead of failing.
        """
        outcome = {}

        def run():
            try:
                outcome["value"] = read_framed_line(sock, max_bytes=max_bytes,
                                                    timeout=timeout)
            except BaseException as exc:  # noqa: BLE001 - recorded, re-raised below
                outcome["exc"] = exc

        worker = threading.Thread(target=run, daemon=True)
        start = time.monotonic()
        worker.start()
        worker.join(deadline)
        elapsed = time.monotonic() - start
        self.assertFalse(
            worker.is_alive(),
            f"reader still blocked after {elapsed:.2f}s: the dribbling peer "
            f"is not being cut off")
        self.assertNotIn(
            "value", outcome,
            f"reader returned a frame from an unterminated dribble: "
            f"{outcome.get('value')!r}")
        exc = outcome["exc"]
        self.assertIsInstance(exc, FramingError)
        return exc

    def test_slowloris_slow_dribble_cut_off_by_read_timeout(self):
        """Inter-byte gap longer than the read timeout: bounded by time."""
        c, s = _make_socket_pair()
        stop = threading.Event()
        t = self._dribbler(c, gap=1.0, stop_event=stop)
        try:
            exc = self._read_with_watchdog(
                s, max_bytes=MAX_LINE, timeout=0.2, deadline=10.0)
            self.assertIn("timeout", str(exc))
        finally:
            stop.set()
            t.join(timeout=5)
            c.close()
            s.close()

    def test_slowloris_fast_dribble_cut_off_by_buffer_bound(self):
        """Inter-byte gap shorter than the read timeout, so the timeout never
        fires: bounded instead by max_bytes. A small bound keeps the test
        quick; the mechanism is the same one MAX_LINE provides in production.
        """
        c, s = _make_socket_pair()
        stop = threading.Event()
        t = self._dribbler(c, gap=0.001, stop_event=stop)
        try:
            exc = self._read_with_watchdog(
                s, max_bytes=64, timeout=5.0, deadline=10.0)
            self.assertIn("exceeds", str(exc))
        finally:
            stop.set()
            t.join(timeout=5)
            c.close()
            s.close()


class TestHandleValidation(unittest.TestCase):

    def test_valid_stateful_handle(self):
        import secrets
        h = secrets.token_urlsafe(16)
        self.assertEqual(len(h), STATEFUL_HANDLE_LENGTH)
        self.assertTrue(validate_stateful_handle(h))

    def test_short_stateful_handle(self):
        self.assertFalse(validate_stateful_handle("a" * 21))

    def test_long_stateful_handle(self):
        self.assertFalse(validate_stateful_handle("a" * 23))

    def test_valid_stateless_handle(self):
        self.assertTrue(validate_stateless_handle("a" * TOKEN_V1_B64URL_LENGTH))

    def test_short_stateless_handle(self):
        self.assertFalse(validate_stateless_handle("a" * (TOKEN_V1_B64URL_LENGTH - 1)))

    def test_long_stateless_handle(self):
        self.assertFalse(validate_stateless_handle("a" * (TOKEN_V1_B64URL_LENGTH + 1)))

    def test_empty_handle(self):
        self.assertFalse(validate_stateful_handle(""))
        self.assertFalse(validate_stateless_handle(""))


class TestNumericValidation(unittest.TestCase):

    def test_valid_field(self):
        self.assertEqual(validate_numeric_field("12345", 10), 12345)

    def test_too_many_digits(self):
        self.assertIsNone(validate_numeric_field("12345", 4))

    def test_non_digit(self):
        self.assertIsNone(validate_numeric_field("12a45", 10))

    def test_empty(self):
        self.assertIsNone(validate_numeric_field("", 10))

    def test_min_value(self):
        self.assertIsNone(validate_numeric_field("0", 10, min_value=1))
        self.assertEqual(validate_numeric_field("1", 10, min_value=1), 1)

    def test_max_value(self):
        self.assertIsNone(validate_numeric_field("100", 10, max_value=99))
        self.assertEqual(validate_numeric_field("99", 10, max_value=99), 99)

    def test_t_range_validation(self):
        max_t_digits = len(str(MAX_TIME_PARAMETER))
        self.assertIsNone(validate_numeric_field("0", max_t_digits, min_value=1, max_value=MAX_TIME_PARAMETER))
        self.assertEqual(
            validate_numeric_field(str(MAX_TIME_PARAMETER), max_t_digits,
                                   min_value=1, max_value=MAX_TIME_PARAMETER),
            MAX_TIME_PARAMETER
        )
        self.assertIsNone(
            validate_numeric_field(str(MAX_TIME_PARAMETER + 1), max_t_digits + 1,
                                   min_value=1, max_value=MAX_TIME_PARAMETER)
        )


class TestPhaseAParsing(unittest.TestCase):

    def test_valid(self):
        self.assertTrue(parse_phase_a_request(b"A"))

    def test_invalid(self):
        self.assertFalse(parse_phase_a_request(b"B"))
        self.assertFalse(parse_phase_a_request(b"AB"))
        self.assertFalse(parse_phase_a_request(b""))


class TestPhaseBStatefulParsing(unittest.TestCase):

    def setUp(self):
        self.max_group = 617
        self.max_t = len(str(MAX_TIME_PARAMETER))

    def test_valid_proof(self):
        handle = "a" * STATEFUL_HANDLE_LENGTH
        data = f"B{handle}|123,456,1000,789,101".encode("ascii")
        result = parse_phase_b_stateful(data, self.max_group, self.max_t)
        self.assertIsNotNone(result)
        self.assertEqual(result["handle"], handle)
        self.assertEqual(result["n"], 123)
        self.assertEqual(result["t"], 1000)

    def test_wrong_handle_length(self):
        handle = "a" * (STATEFUL_HANDLE_LENGTH - 1)
        data = f"B{handle}|123,456,1000,789,101".encode("ascii")
        result = parse_phase_b_stateful(data, self.max_group, self.max_t)
        self.assertIsNone(result)

    def test_wrong_field_count(self):
        handle = "a" * STATEFUL_HANDLE_LENGTH
        data = f"B{handle}|123,456,1000,789".encode("ascii")
        result = parse_phase_b_stateful(data, self.max_group, self.max_t)
        self.assertIsNone(result)

    def test_missing_pipe(self):
        handle = "a" * STATEFUL_HANDLE_LENGTH
        data = f"B{handle}123,456,1000,789,101".encode("ascii")
        result = parse_phase_b_stateful(data, self.max_group, self.max_t)
        self.assertIsNone(result)

    def test_t_above_max(self):
        handle = "a" * STATEFUL_HANDLE_LENGTH
        big_t = MAX_TIME_PARAMETER + 1
        data = f"B{handle}|123,456,{big_t},789,101".encode("ascii")
        result = parse_phase_b_stateful(data, self.max_group, self.max_t + 1)
        self.assertIsNone(result)

    def test_oversized_group_element(self):
        handle = "a" * STATEFUL_HANDLE_LENGTH
        big_n = "9" * 618
        data = f"B{handle}|{big_n},456,1000,789,101".encode("ascii")
        result = parse_phase_b_stateful(data, 617, self.max_t)
        self.assertIsNone(result)

    def test_non_ascii_rejected(self):
        result = parse_phase_b_stateful(b"\xff" * 50, self.max_group, self.max_t)
        self.assertIsNone(result)

    def test_not_phase_b(self):
        result = parse_phase_b_stateful(b"A\n", self.max_group, self.max_t)
        self.assertIsNone(result)


class TestPhaseBStatelessParsing(unittest.TestCase):

    def setUp(self):
        self.max_group = 617

    def test_valid_proof(self):
        token = "t" * TOKEN_V1_B64URL_LENGTH
        data = f"B{token}|{token},12345,67890".encode("ascii")
        result = parse_phase_b_stateless(data, self.max_group)
        self.assertIsNotNone(result)
        self.assertNotIn("token_mismatch", result)
        self.assertEqual(result["handle"], token)

    def test_token_mismatch(self):
        handle = "a" * TOKEN_V1_B64URL_LENGTH
        token = "b" * TOKEN_V1_B64URL_LENGTH
        data = f"B{handle}|{token},12345,67890".encode("ascii")
        result = parse_phase_b_stateless(data, self.max_group)
        self.assertIsNotNone(result)
        self.assertTrue(result.get("token_mismatch"))

    def test_wrong_handle_length(self):
        token = "t" * (TOKEN_V1_B64URL_LENGTH - 1)
        data = f"B{token}|{token},12345,67890".encode("ascii")
        result = parse_phase_b_stateless(data, self.max_group)
        self.assertIsNone(result)


class TestStartupValidation(unittest.TestCase):

    def test_2048_bit_modulus_passes(self):
        n = (1 << 2048) - 1
        sizes = validate_startup_framing(n)
        self.assertLess(sizes["max_any"], MAX_LINE)

    def test_64_bit_modulus_passes(self):
        n = (1 << 64) - 1
        sizes = validate_startup_framing(n)
        self.assertLess(sizes["max_any"], MAX_LINE)

    def test_oversized_modulus_fails(self):
        n = (1 << 16384) - 1
        with self.assertRaises(ValueError):
            validate_startup_framing(n)


class TestResponseBuilders(unittest.TestCase):

    def test_stateful_response_format(self):
        resp = build_stateful_challenge_response("h" * 22, 123, 456, 1000)
        self.assertTrue(resp.endswith(b"\n"))
        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        self.assertEqual(len(handle), 22)
        parts = body.split(",")
        self.assertEqual(len(parts), 3)
        self.assertEqual(parts[0], "123")
        self.assertEqual(parts[1], "456")
        self.assertEqual(parts[2], "1000")

    def test_stateless_response_format(self):
        token = "t" * TOKEN_V1_B64URL_LENGTH
        resp = build_stateless_challenge_response(token, 123)
        self.assertTrue(resp.endswith(b"\n"))
        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        self.assertEqual(len(handle), TOKEN_V1_B64URL_LENGTH)
        parts = body.split(",")
        self.assertEqual(len(parts), 2)
        self.assertEqual(parts[0], token)


if __name__ == "__main__":
    unittest.main()
