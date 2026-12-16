"""F-01 verification (Wave 2): the INLINE (non-split) server path, both selector modes.

Gaps G1/G2/G9 of the Wave 1 analysis: no F-01 test covered the inline
ClientHandler path, none asserted that a forged proof is rejected before
hash-to-prime at server level, and none checked that a rejected inline forgery
leaves the challenge redeemable.

In-process: real selectors, real ClientHandler._perform_vdf_challenge, a fake
socket and a minimal fake server (pattern of tests/dos/server/
test_server_correctness_fixes.py). No sockets, no subprocess, no logs/ writes.
T = 400 so the honest pi is nontrivial.

From the P1 remediation session's F-01 verification (2026-10-04); added to the suite in
the 2026-10 repository cleanup.
"""
import logging
import os
import sys
import threading
from unittest import mock
from unittest.mock import MagicMock

import pytest


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

import src.vdf_selector.stateless_vdf_selector as sl_mod  # noqa: E402
import src.vdf_selector.stateful_vdf_selector as sf_mod  # noqa: E402
from src.dos.constants import SELECTOR_MODE_STATEFUL, SELECTOR_MODE_STATELESS  # noqa: E402
from src.dos.detection_server import ClientHandler  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.constants import (  # noqa: E402
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
)
from src.vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector  # noqa: E402
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector  # noqa: E402

T = 400
IP = "10.0.0.1"
ERR = b"Error: Invalid VDF proof.\n"


def _modulus():
    while True:
        n = vdf_lib.generate_rsa_modulus_for_setup(32)
        if len(str(2 * n)) == len(str(n - 1)):
            return n


N = _modulus()


class FakeConn:
    def __init__(self, recv_data=b""):
        self._recv = recv_data
        self.sent = []

    def settimeout(self, _t):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _n):
        return self._recv

    def close(self):
        pass


class FakeServer:
    def __init__(self, selector_mode, vdf_selector):
        self.selector_mode = selector_mode
        self.vdf_selector = vdf_selector
        self.hold_time = 0
        self.connection_state = MagicMock()
        self.active_connection_count = 1
        self.active_connection_lock = threading.Lock()
        self.attack_logger = MagicMock()
        self.metrics = {}

    def _inc_server_metric(self, key):
        self.metrics[key] = self.metrics.get(key, 0) + 1


def _attempt(server, challenge_t, challenge_bytes, payload: bytes):
    conn = FakeConn(payload)
    handler = ClientHandler(conn, (IP, 5555), server, 0)
    # A25-01: a stateful proof is checked against the challenge's server-side input, here
    # the 2 of the hand-built N,2,T challenge (verify_proof fails closed without one).
    challenge_input = server.vdf_selector._g if server.selector_mode == SELECTOR_MODE_STATEFUL else None
    accepted, _dur = handler._perform_vdf_challenge(challenge_t, challenge_bytes,
                                                    challenge_input=challenge_input)
    return accepted, conn.sent


def test_patch_targets_are_the_live_objects():
    assert sf_mod.vdf_lib is vdf_lib
    assert sl_mod.verify_wesolowski_proof is vdf_lib.verify_wesolowski_proof


# ---------------------------------------------------------------- stateful inline

@pytest.fixture()
def stateful():
    sel = StatefulVDFSelector(N, 2, logging.getLogger("f01_inline_sf"), growth_model="constant",
                              randomness_factor=0.0, base_t=T)
    challenge_t, challenge = sel.generate_challenge(IP, 1)
    assert challenge_t == T and challenge == f"{N},2,{T}".encode()
    y = vdf_lib.evaluate_vdf(N, 2, T)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, 2, T, y)
    assert pi not in (0, 1)
    return {"sel": sel, "server": FakeServer(SELECTOR_MODE_STATEFUL, sel), "t": challenge_t,
            "challenge": challenge, "y": y, "pi": pi}


def _sf_forgeries(y, pi):
    return [
        ("y0_pi0", f"{N},2,{T},0,0"),
        ("y0_honest_pi", f"{N},2,{T},0,{pi}"),
        ("y0_other_pi", f"{N},2,{T},0,12345"),
        ("honest_y_pi0", f"{N},2,{T},{y},0"),
        ("y_equals_N", f"{N},2,{T},{N},{pi}"),
        ("pi_equals_N", f"{N},2,{T},{y},{N}"),
        ("y_plus_N", f"{N},2,{T},{y + N},{pi}"),
        ("pi_plus_N_congruent", f"{N},2,{T},{y},{pi + N}"),
        ("pi_minus_N_negative", f"{N},2,{T},{y},{pi - N}"),
        ("y_negative", f"{N},2,{T},-1,{pi}"),
        ("y_fullwidth_zero", f"{N},2,{T},０,{pi}"),
        ("pi_arabic_indic_zero", f"{N},2,{T},{y},٠"),
        ("y_plus_zero", f"{N},2,{T},+0,{pi}"),
        ("y_space_zero", f"{N},2,{T}, 0,{pi}"),
        ("y_underscore_zero", f"{N},2,{T},0_0,{pi}"),
        ("y_hex_zero", f"{N},2,{T},0x0,{pi}"),
        ("missing_pi_field", f"{N},2,{T},{y}"),
        ("extra_field", f"{N},2,{T},{y},{pi},1"),
        ("trailing_comma", f"{N},2,{T},{y},{pi},"),
        ("empty_y", f"{N},2,{T},,{pi}"),
        ("garbage", "not-a-proof"),
    ]


@pytest.mark.parametrize("idx", range(21))
def test_stateful_inline_forgery_rejected_before_verification_and_not_consumed(stateful, idx):
    case_id, payload = _sf_forgeries(stateful["y"], stateful["pi"])[idx]
    sel, server = stateful["sel"], stateful["server"]
    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p, \
            mock.patch.object(vdf_lib, "verify_wesolowski_proof", wraps=vdf_lib.verify_wesolowski_proof) as lib_verify, \
            mock.patch.object(sel, "verify_proof", wraps=sel.verify_proof) as sel_verify:
        accepted, sent = _attempt(server, stateful["t"], stateful["challenge"], payload.encode("utf-8"))
    assert accepted is False, case_id
    assert sent[-1] == ERR, case_id
    h2p.assert_not_called()
    lib_verify.assert_not_called()
    sel_verify.assert_not_called()  # parse_proof rejected it: verify_proof never ran
    # Not consumed: the honest proof for the same challenge is still accepted.
    honest = f"{N},2,{T},{stateful['y']},{stateful['pi']}".encode()
    accepted2, sent2 = _attempt(server, stateful["t"], stateful["challenge"], honest)
    assert accepted2 is True and ERR not in sent2


def test_stateful_inline_honest_accepted(stateful):
    honest = f"{N},2,{T},{stateful['y']},{stateful['pi']}".encode()
    accepted, sent = _attempt(stateful["server"], stateful["t"], stateful["challenge"], honest)
    assert accepted is True and sent == [stateful["challenge"]]


def test_stateful_inline_wrong_t_rejected_after_parse(stateful):
    """Parameter mismatch is rejected by verify_proof's (N, g, T) check, before the library."""
    y, pi = stateful["y"], stateful["pi"]
    with mock.patch.object(vdf_lib, "verify_wesolowski_proof", wraps=vdf_lib.verify_wesolowski_proof) as lib_verify:
        accepted, sent = _attempt(stateful["server"], stateful["t"], stateful["challenge"],
                                  f"{N},2,{T + 1},{y},{pi}".encode())
    assert accepted is False and sent[-1] == ERR
    lib_verify.assert_not_called()


def test_stateful_inline_encoding_leniency_of_honest_values_is_not_a_forgery(stateful):
    """OBSERVATION (pre-existing parser leniency, outside F-01): the inline stateful
    parse_proof accepts non-canonical encodings of the HONEST values (Unicode decimal
    digits for y/pi; '+', surrounding spaces and '_' in the N/g/T echo fields), because
    it uses str.isdigit()/int(). The client still computed the honest proof, so this
    is not a soundness bypass. Forged values in the same encodings are rejected above."""
    y, pi = stateful["y"], stateful["pi"]
    fullwidth_y = str(y).translate({ord(c): 0xFF10 + int(c) for c in "0123456789"})
    underscored_t = "_".join(str(T))  # "4_0_0" == 400 for int()
    for payload in (f"{N},2,{T},{fullwidth_y},{pi}", f"+{N},2,{T},{y},{pi}", f"{N},2,{underscored_t},{y},{pi}"):
        accepted, _ = _attempt(stateful["server"], stateful["t"], stateful["challenge"], payload.encode("utf-8"))
        # Pins current lenient behaviour — open finding N-08. Update this assertion when N-08 is fixed.
        assert accepted is True, payload[:40]


# ---------------------------------------------------------------- stateless inline

def _stateless_selector():
    from tests.vdf_selector.stateless.constants import (
        TEST_CLIENT_BINDING_STRATEGY, TEST_MASTER_KEY, TEST_PARAMETER_VERSION,
        TEST_POLICY_VERSION, TEST_SCOPE_ID)
    return StatelessVDFSelector(
        n=N, g=2, master_key=TEST_MASTER_KEY, logger=logging.getLogger("f01_inline_sl"),
        min_difficulty_t=T, max_difficulty_t=T * 1000, scope_id=TEST_SCOPE_ID,
        epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS, accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
        policy_version=TEST_POLICY_VERSION, parameter_version=TEST_PARAMETER_VERSION,
        time_fn=lambda: 1000.0, growth_model="constant", randomness_factor=0.0,
        client_binding_strategy=TEST_CLIENT_BINDING_STRATEGY)


@pytest.fixture()
def stateless():
    sel = _stateless_selector()
    challenge_t, challenge = sel.issue_challenge(IP, 1)
    assert challenge_t == T
    token_b64 = challenge.decode("ascii").split(",")[0]
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    x = derive_vdf_input_x(ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                           client_binding=token.client_binding, scope_hash=token.scope_hash,
                           params_id=token.params_id, policy_version=token.policy_version, n=N)
    y = vdf_lib.evaluate_vdf(N, x, token.difficulty_t)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, x, token.difficulty_t, y)
    assert pi not in (0, 1)
    return {"sel": sel, "server": FakeServer(SELECTOR_MODE_STATELESS, sel), "t": challenge_t,
            "challenge": challenge, "token": token_b64, "y": y, "pi": pi}


def _sl_forgeries(tok, y, pi):
    return [
        ("y0_pi0", f"{tok},0,0", "y_pi_out_of_range"),
        ("y0_honest_pi", f"{tok},0,{pi}", "y_pi_out_of_range"),
        ("honest_y_pi0", f"{tok},{y},0", "y_pi_out_of_range"),
        ("y_equals_N", f"{tok},{N},{pi}", "y_pi_out_of_range"),
        ("pi_equals_N", f"{tok},{y},{N}", "y_pi_out_of_range"),
        ("pi_plus_N_congruent", f"{tok},{y},{pi + N}", "y_pi_out_of_range"),
        ("pi_minus_N_negative", f"{tok},{y},{pi - N}", "bad_y_pi_format"),
        ("y_negative", f"{tok},-1,{pi}", "bad_y_pi_format"),
        ("y_plus_sign", f"{tok},+{y},{pi}", "bad_y_pi_format"),
        ("y_underscore", f"{tok},{y}_0,{pi}", "bad_y_pi_format"),
        ("y_fullwidth_zero", f"{tok},０,{pi}", "bad_format"),
        ("missing_field", f"{tok},{y}", "bad_format"),
        ("extra_field", f"{tok},{y},{pi},1", "bad_format"),
    ]


@pytest.mark.parametrize("idx", range(13))
def test_stateless_inline_forgery_rejected_before_verification_and_not_consumed(stateless, idx):
    sel, server, tok = stateless["sel"], stateless["server"], stateless["token"]
    case_id, payload, reason = _sl_forgeries(tok, stateless["y"], stateless["pi"])[idx]
    results = []
    real = sel.verify_challenge_result

    def capture(*a, **k):
        r = real(*a, **k)
        results.append(r)
        return r

    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p, \
            mock.patch.object(sl_mod, "verify_wesolowski_proof", wraps=sl_mod.verify_wesolowski_proof) as lib_verify, \
            mock.patch.object(sl_mod, "derive_vdf_input_x", wraps=sl_mod.derive_vdf_input_x) as derive, \
            mock.patch.object(sel, "verify_challenge_result", side_effect=capture):
        accepted, sent = _attempt(server, stateless["t"], stateless["challenge"], payload.encode("utf-8"))
    assert accepted is False, case_id
    assert sent[-1] == ERR
    assert len(results) == 1 and results[0].reject_reason == reason, (case_id, results[0].reject_reason)
    h2p.assert_not_called()
    lib_verify.assert_not_called()
    derive.assert_not_called()
    snap = sel.get_metrics_snapshot()
    assert snap["vdf_verify_count"] == 0 and snap["replay_cache_entries"] == 0
    # Not consumed: the honest proof is accepted once, then replay-rejected.
    honest = f"{tok},{stateless['y']},{stateless['pi']}".encode()
    assert _attempt(server, stateless["t"], stateless["challenge"], honest)[0] is True
    assert sel.verify_challenge_result(honest, IP).reject_reason == "replay"


def test_stateless_inline_honest_accepted_once(stateless):
    honest = f"{stateless['token']},{stateless['y']},{stateless['pi']}".encode()
    assert _attempt(stateless["server"], stateless["t"], stateless["challenge"], honest)[0] is True
    accepted, sent = _attempt(stateless["server"], stateless["t"], stateless["challenge"], honest)
    assert accepted is False and sent[-1] == ERR
