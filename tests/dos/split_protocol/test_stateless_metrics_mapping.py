"""F2 regression tests: stateless replay/rejection metrics reach the canonical
CSV fields with real values.

``Server._collect_metrics_snapshot`` is the production collection path (it is
the ``snapshot_fn`` the server hands to ``MetricsSampler``). These tests drive
the stateless selector through the real split-protocol ``SplitHandler`` on an
in-process stateless ``Server`` and assert that the canonical fields
(``replay_current``, ``replay_rejections``, ``invalid_token_auth``,
``stale_token``, ``future_token``, ``policy_mismatch``, ``binding_mismatch``)
carry the selector's actual counters rather than constant zeros.
"""

import contextlib
import csv
import io
import logging
import os
import sys
import unittest
from unittest.mock import patch

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib
from src.vdf.wesolowski_library import evaluate_vdf, generate_wesolowski_proof
from src.vdf_selector.crypto_utils import derive_vdf_input_x, base64url_decode_nopad
from src.vdf_selector.stateless_token import TokenParser
from src.dos.split_framing import VERDICT_WELCOME, VERDICT_INVALID
from src.dos.metrics_sampler import MetricsSampler, FIELD_NAMES

TEST_N_BITS = 64
TEST_MAX_CONN = 1
TEST_WINDOW = 60
FIXED_T = 100
EPOCH_DURATION = 60
CLIENT_IP = "10.4.4.4"
CLIENT_ADDR = (CLIENT_IP, 41000)

MAPPED_FIELDS = ("replay_current", "replay_rejections", "invalid_token_auth",
                 "stale_token", "future_token", "policy_mismatch", "binding_mismatch")


class _ReqSocket:
    """Minimal socket double serving one framed request and recording sends."""

    def __init__(self, request: bytes):
        self._buf = bytearray(request)
        self.sent = []

    def settimeout(self, _t):
        pass

    def recv(self, n):
        if not self._buf:
            return b""
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    def sendall(self, data):
        self.sent.append(bytes(data))

    def close(self):
        pass


def _build_server(tmpdir, selector_mode):
    from src.dos.detection_server import Server
    N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
    params_file = os.path.join(tmpdir, "params.txt")
    with open(params_file, "w") as f:
        f.write(f"{N}\n2\n")
    key_file = os.path.join(tmpdir, "master.key")
    with open(key_file, "wb") as f:
        f.write(os.urandom(32))
    return Server(
        host="127.0.0.1", port=0, time_window=TEST_WINDOW,
        max_conn=TEST_MAX_CONN, growth_model="constant",
        randomness_factor=0.0, hold_time=0,
        selector_mode=selector_mode, protocol_mode="split",
        master_key_file=key_file, epoch_duration=EPOCH_DURATION,
        params_file=params_file, base_t=FIXED_T,
        record_lists="off", metrics_interval=0,
        metrics_csv_path=os.path.join(tmpdir, "metrics.csv"),
        stream_start_csv_path=os.path.join(tmpdir, "start.csv"),
        stream_end_csv_path=os.path.join(tmpdir, "end.csv"),
        run_id="f2-stateless-metrics-mapping",
        logs_dir=os.path.join(tmpdir, "server_logs"),
    )


def _close_server_loggers():
    """Closes the handlers setup_logging attached to the server's process-global loggers."""
    for name in ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger"):
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


class _Base(unittest.TestCase):
    selector_mode = "stateless"

    @pytest.fixture(autouse=True)
    def _tmp(self, tmp_path):
        self._tmp_path = tmp_path  # pytest-managed, set before setUp (F-16)

    def setUp(self):
        self.tmpdir = str(self._tmp_path)
        self.server = _build_server(self.tmpdir, self.selector_mode)
        self.addCleanup(_close_server_loggers)
        self.addCleanup(self.server._close_verdict_writer)
        self.addCleanup(self.server._stream_start_file.close)
        self.addCleanup(self.server._stream_end_file.close)

    def _request(self, payload: bytes) -> _ReqSocket:
        """Run one connection through the real SplitHandler.handle()."""
        from src.dos.detection_server import SplitHandler
        sock = _ReqSocket(payload)
        with self.server.active_connection_lock:
            self.server.active_connection_count += 1
        with contextlib.redirect_stdout(io.StringIO()):
            SplitHandler(sock, CLIENT_ADDR, self.server, 0).handle()
        return sock

    def _phase_a_token(self) -> str:
        """Issue challenges until one is returned; return the token handle."""
        for _ in range(TEST_MAX_CONN + 1):
            sock = self._request(b"A\n")
        self.assertEqual(len(sock.sent), 1)
        resp = sock.sent[0]
        self.assertNotEqual(resp, VERDICT_WELCOME, "expected a challenge")
        handle, _rest = resp.rstrip(b"\n").split(b"|")
        return handle.decode("ascii")

    def _solve(self, token_b64: str):
        sel = self.server.vdf_selector
        token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
            client_binding=token.client_binding, scope_hash=token.scope_hash,
            params_id=token.params_id, policy_version=token.policy_version,
            n=sel._n)
        y = evaluate_vdf(sel._n, x, token.difficulty_t)
        pi, _l = generate_wesolowski_proof(sel._n, x, token.difficulty_t, y)
        return y, pi

    def _phase_b(self, token_b64: str, y, pi) -> _ReqSocket:
        return self._request(f"B{token_b64}|{token_b64},{y},{pi}\n".encode("ascii"))

    def _snap(self) -> dict:
        return self.server._collect_metrics_snapshot()


class TestStatelessMetricsMapping(_Base):

    # 1/2. A valid redemption makes replay_current nonzero and reflects
    #      actual replay cache entries.
    def test_valid_redemption_makes_replay_current_nonzero(self):
        self.assertEqual(self._snap()["replay_current"], 0)
        token = self._phase_a_token()
        y, pi = self._solve(token)
        sock = self._phase_b(token, y, pi)
        self.assertEqual(sock.sent, [VERDICT_WELCOME])
        snap = self._snap()
        self.assertEqual(snap["replay_current"], 1)
        self.assertEqual(snap["replay_current"],
                         self.server.vdf_selector._replay_cache.entry_count())
        self.assertEqual(snap["replay_rejections"], 0)

    # 3. Abandonment alone leaves replay_current at zero.
    def test_abandonment_leaves_replay_current_zero(self):
        self._phase_a_token()
        self._phase_a_token()
        snap = self._snap()
        self.assertEqual(snap["replay_current"], 0)
        self.assertEqual(self.server.vdf_selector._replay_cache.entry_count(), 0)
        self.assertGreaterEqual(snap["phase_a_challenge_issued"], 2)

    # 4. Replay rejection increments replay_rejections.
    def test_replay_rejection_increments_replay_rejections(self):
        token = self._phase_a_token()
        y, pi = self._solve(token)
        self.assertEqual(self._phase_b(token, y, pi).sent, [VERDICT_WELCOME])
        self.assertEqual(self._phase_b(token, y, pi).sent, [VERDICT_INVALID])
        snap = self._snap()
        self.assertEqual(snap["replay_rejections"], 1)
        self.assertEqual(snap["replay_current"], 1)

    # 5. Bad HMAC increments invalid_token_auth.
    def test_bad_hmac_increments_invalid_token_auth(self):
        token = self._phase_a_token()
        y, pi = self._solve(token)
        # Corrupt the trailing (tag) character while keeping a valid handle shape.
        last = token[-1]
        bad = token[:-1] + ("A" if last != "A" else "B")
        self.assertEqual(self._phase_b(bad, y, pi).sent, [VERDICT_INVALID])
        snap = self._snap()
        self.assertEqual(snap["invalid_token_auth"], 1)
        self.assertEqual(snap["replay_current"], 0)

    # 6. Stale token increments stale_token.
    def test_stale_token_increments_stale_token(self):
        token = self._phase_a_token()
        y, pi = self._solve(token)
        sel = self.server.vdf_selector
        real_time = sel._time_fn
        later = real_time() + EPOCH_DURATION * 10
        with patch.object(sel, "_time_fn", lambda: later):
            self.assertEqual(self._phase_b(token, y, pi).sent, [VERDICT_INVALID])
        snap = self._snap()
        self.assertEqual(snap["stale_token"], 1)
        self.assertEqual(snap["replay_current"], 0)

    # 7. The server/sampler path surfaces these under the canonical CSV fields.
    def test_sampler_csv_row_carries_mapped_values(self):
        token = self._phase_a_token()
        y, pi = self._solve(token)
        self._phase_b(token, y, pi)
        self._phase_b(token, y, pi)  # replay
        csv_path = os.path.join(self.tmpdir, "sampled.csv")
        sampler = MetricsSampler(csv_path=csv_path, interval=60.0,
                                 snapshot_fn=self.server._collect_metrics_snapshot,
                                 run_id="f2")
        sampler.start()
        sampler.stop(final_snapshot=True)
        with open(csv_path) as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(list(row.keys()), FIELD_NAMES)
        self.assertEqual(int(row["replay_current"]), 1)
        self.assertEqual(int(row["replay_rejections"]), 1)
        self.assertEqual(int(row["invalid_token_auth"]), 0)
        # 9. No raw token, handle, or proof appears in metrics output.
        # The token handle is a long opaque string; y/pi with a tiny test
        # modulus can be single digits that legitimately appear as counters,
        # so only check them when they are unambiguous.
        text = open(csv_path).read()
        self.assertNotIn(token, text)
        for val in (y, pi):
            if len(str(val)) >= 4:
                self.assertNotIn(str(val), text)
        # Every data cell must be numeric (no handle/token/proof material).
        for k, v in row.items():
            if k == "run_id":
                continue
            float(v)

    # 9 (snapshot form). Mapped values are plain integers, never token material.
    def test_snapshot_values_are_numeric_only(self):
        token = self._phase_a_token()
        y, pi = self._solve(token)
        self._phase_b(token, y, pi)
        snap = self._snap()
        for k in MAPPED_FIELDS + ("replay_peak",):
            self.assertIn(k, snap)
            self.assertIsInstance(snap[k], int, k)
        self.assertNotIn(token, repr(snap))

    def test_all_mapped_keys_exist_on_selector_snapshot(self):
        """The mapping must read keys the selector really exposes."""
        sm = self.server.vdf_selector.get_metrics_snapshot()
        for k in ("replay_cache_entries", "reject_replay_total",
                  "reject_bad_hmac_total", "reject_stale_epoch_total",
                  "reject_future_epoch_total", "reject_wrong_policy_total",
                  "reject_wrong_binding_total"):
            self.assertIn(k, sm)


class TestStatefulMetricsUnchanged(_Base):
    selector_mode = "stateful"

    # 8. Stateful metrics behavior is unchanged: replay fields are all zero
    #    and the pending-store fields still flow.
    def test_stateful_replay_fields_zero_and_pending_flows(self):
        self._phase_a_token()
        snap = self._snap()
        for k in MAPPED_FIELDS + ("replay_peak",):
            self.assertEqual(snap[k], 0, k)
        self.assertEqual(snap["pending_current"], 1)
        self.assertEqual(snap["phase_a_challenge_issued"], 1)


if __name__ == "__main__":
    unittest.main()
