"""Tests for the --abandon mode in vdf_client.py."""
import json
import socket
import threading
import time
import unittest

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))

from src.dos.vdf_client import (
    _parse_args,
    do_one_request,
    do_one_abandon_request,
    REASON_ABANDONED,
    REASON_COMPLETED_GRANTED,
    REASON_MALFORMED,
    REASON_EMPTY,
    REASON_CONNECTION_REFUSED,
    PHASE_CHALLENGE_RECV,
    main,
)


def _start_mock_server(host="127.0.0.1", port=0, response=b"123,456,100"):
    """Start a simple mock TCP server that sends a challenge and optionally reads a proof."""
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((host, port))
    server_sock.listen(5)
    actual_port = server_sock.getsockname()[1]

    connections_received = []
    proofs_received = []

    def accept_loop():
        server_sock.settimeout(10)
        while True:
            try:
                conn, addr = server_sock.accept()
            except (socket.timeout, OSError):
                break
            connections_received.append(addr)
            try:
                conn.sendall(response)
                conn.settimeout(3)
                try:
                    data = conn.recv(4096)
                    if data:
                        proofs_received.append(data)
                except (socket.timeout, ConnectionResetError, BrokenPipeError):
                    pass
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()

    return server_sock, actual_port, connections_received, proofs_received, thread


class TestAbandonArgDefault(unittest.TestCase):
    def test_abandon_defaults_to_false(self):
        args = _parse_args(["-t", "localhost"])
        self.assertFalse(args.abandon)

    def test_abandon_flag_sets_true(self):
        args = _parse_args(["-t", "localhost", "--abandon"])
        self.assertTrue(args.abandon)


class TestDoOneAbandonRequest(unittest.TestCase):
    def test_abandon_receives_stateful_challenge(self):
        server_sock, port, conns, proofs, thread = _start_mock_server(
            response=b"123,456,100"
        )
        try:
            result = do_one_abandon_request("127.0.0.1", port, 5.0)

            self.assertEqual(result["outcome"], REASON_ABANDONED)
            self.assertTrue(result["challenge_received"])
            self.assertEqual(result["T"], 100)
            self.assertEqual(result["challenge_mode"], "stateful")
            self.assertIsNone(result["eval_duration_s"])
            self.assertIsNone(result["proof_duration_s"])
            self.assertIsNotNone(result["total_duration_s"])

            time.sleep(0.5)
            self.assertEqual(len(proofs), 0, "No proof should be sent in abandon mode")
        finally:
            server_sock.close()
            thread.join(timeout=2)

    def test_abandon_welcome_not_counted_as_abandoned(self):
        server_sock, port, conns, proofs, thread = _start_mock_server(
            response=b"Welcome! No challenge."
        )
        try:
            result = do_one_abandon_request("127.0.0.1", port, 5.0)
            self.assertEqual(result["outcome"], REASON_COMPLETED_GRANTED)
            self.assertFalse(result.get("challenge_received", False))
        finally:
            server_sock.close()
            thread.join(timeout=2)

    def test_abandon_empty_response_not_abandoned(self):
        server_sock, port, conns, proofs, thread = _start_mock_server(response=b"")
        try:
            result = do_one_abandon_request("127.0.0.1", port, 5.0)
            self.assertEqual(result["outcome"], REASON_EMPTY)
            self.assertFalse(result.get("challenge_received", False))
        finally:
            server_sock.close()
            thread.join(timeout=2)

    def test_abandon_malformed_not_abandoned(self):
        server_sock, port, conns, proofs, thread = _start_mock_server(
            response=b"garbage data here"
        )
        try:
            result = do_one_abandon_request("127.0.0.1", port, 5.0)
            self.assertNotEqual(result["outcome"], REASON_ABANDONED)
        finally:
            server_sock.close()
            thread.join(timeout=2)

    def test_abandon_connection_refused(self):
        result = do_one_abandon_request("127.0.0.1", 1, 2.0)
        self.assertEqual(result["outcome"], REASON_CONNECTION_REFUSED)
        self.assertFalse(result.get("challenge_received", False))

    def test_no_vdf_solve_called(self):
        """Verify that VDF functions are not invoked during abandon."""
        server_sock, port, conns, proofs, thread = _start_mock_server(
            response=b"123,456,500"
        )
        try:
            import src.dos.vdf_client as client_mod
            original_eval = None
            eval_called = []

            if hasattr(client_mod, 'vdf_lib'):
                original_eval = client_mod.vdf_lib.evaluate_vdf
                def mock_eval(*args, **kwargs):
                    eval_called.append(True)
                    return original_eval(*args, **kwargs)
                client_mod.vdf_lib.evaluate_vdf = mock_eval

            result = do_one_abandon_request("127.0.0.1", port, 5.0)

            self.assertEqual(result["outcome"], REASON_ABANDONED)
            self.assertEqual(len(eval_called), 0, "evaluate_vdf should not be called in abandon mode")

            if original_eval is not None:
                client_mod.vdf_lib.evaluate_vdf = original_eval
        finally:
            server_sock.close()
            thread.join(timeout=2)


class TestNormalFlowUnchanged(unittest.TestCase):
    def test_normal_request_still_works(self):
        """Normal (non-abandon) requests should still attempt VDF solve."""
        server_sock, port, conns, proofs, thread = _start_mock_server(
            response=b"Welcome! Access granted."
        )
        try:
            result = do_one_request("127.0.0.1", port, 5.0)
            self.assertEqual(result["outcome"], REASON_COMPLETED_GRANTED)
        finally:
            server_sock.close()
            thread.join(timeout=2)


class TestAbandonMainIntegration(unittest.TestCase):
    def test_main_abandon_produces_jsonl(self):
        server_sock, port, conns, proofs, thread = _start_mock_server(
            response=b"999,777,200"
        )
        try:
            import io
            old_stdout = sys.stdout
            sys.stdout = captured = io.StringIO()

            exit_code = main([
                "-t", "127.0.0.1",
                "-p", str(port),
                "--abandon",
                "--count", "2",
                "--interval", "0",
                "--tag", "test_abandon",
                "--seed", "42",
            ])

            sys.stdout = old_stdout
            output = captured.getvalue()

            lines = [l for l in output.strip().split("\n") if l.strip()]
            self.assertEqual(len(lines), 2)

            for line in lines:
                record = json.loads(line)
                self.assertEqual(record["outcome"], REASON_ABANDONED)
                self.assertEqual(record["tag"], "test_abandon")
                self.assertIn("start_unix_s", record)
                self.assertIn("total_duration_s", record)
                self.assertTrue(record.get("challenge_received", False))

            time.sleep(0.5)
            self.assertEqual(len(proofs), 0)
        finally:
            server_sock.close()
            thread.join(timeout=2)


class TestAbandonPacingArgs(unittest.TestCase):
    def test_interval_and_jitter_respected(self):
        args = _parse_args([
            "-t", "localhost",
            "--abandon",
            "--count", "3",
            "--interval", "0.1",
            "--jitter", "0.5",
            "--seed", "1",
        ])
        self.assertTrue(args.abandon)
        self.assertEqual(args.count, 3)
        self.assertAlmostEqual(args.interval, 0.1)
        self.assertAlmostEqual(args.jitter, 0.5)

    def test_initial_delay_max_respected(self):
        args = _parse_args([
            "-t", "localhost",
            "--abandon",
            "--initial-delay-max", "2.5",
        ])
        self.assertTrue(args.abandon)
        self.assertAlmostEqual(args.initial_delay_max, 2.5)


if __name__ == "__main__":
    unittest.main()
