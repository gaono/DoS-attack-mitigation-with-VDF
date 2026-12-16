"""A3 (batch item W3a, finding A25-05): the server-only gmpy2 verifier.

src/vdf/wesolowski_library.py gains hash_for_challenge_l_gmpy2 and verify_wesolowski_proof_gmpy2:
the same equation, transcript, candidate order and primality rule (sieve_base trial division,
then 84 random-base Miller-Rabin rounds) in GMP arithmetic, with gmpy2 imported inside them only.
The server's --verifier {library,gmpy2} (default library) reaches both stateless paths (inline
and split). The stateful selector verifies with the library only (PLAN.md section 5 approves it
for W1, not W3), so stateful with gmpy2 refuses the start, as does a gmpy2 that cannot be
imported.

The equivalence tier compares, input by input, the library, the gmpy2 verifier and an
independent reference written here from the construction (B. Wesolowski, "Efficient verifiable
delay functions", 2019: accept iff pi^l * x^r = y mod N with r = 2^T mod l, l the first prime of
the transcript's candidate sequence) that imports no project module and no pycryptodome. l must
be bit-identical and every decision identical. The suite runs >= 500 inputs;
READINESS_A3_EQUIV_INPUTS raises the count (the one-off >= 10,000 run) and
READINESS_A3_EQUIV_SUMMARY names a JSON file for that run's counts.
"""
import ast
import contextlib
import hashlib
import inspect
import io
import json
import logging
import math
import os
import random
import subprocess
import sys
import time
from unittest import mock

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
import src.vdf_selector.stateless_vdf_selector as sl_mod  # noqa: E402
from src.vdf import wesolowski_library as wl  # noqa: E402
from src.vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x  # noqa: E402
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402

PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
LIBRARY_PATH = os.path.join(PROJECT_ROOT, "src", "vdf", "wesolowski_library.py")
SUITE_INPUTS = 500
EQUIV_INPUTS = max(SUITE_INPUTS, int(os.environ.get("READINESS_A3_EQUIV_INPUTS", SUITE_INPUTS)))


def _campaign_n():
    with open(PARAMS) as f:
        return int(f.readline().strip())


# --------------------------------------------------------------------------- independent reference
# From the construction and the project's documented transcript (domain tag, then x, y and T each
# as a 4-byte big-endian length and its minimal big-endian bytes, then a 4-byte counter; the
# candidate is SHA-256 of that with bits 255 and 0 set). Primality: trial division by the primes
# below 2000, then Baillie-PSW (a strong base-2 Miller-Rabin test and a strong Lucas test with
# Selfridge's parameters), from the textbook definitions.

def _ref_small_primes(limit):
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\x00\x00"
    for i in range(2, math.isqrt(limit) + 1):
        if flags[i]:
            flags[i * i::i] = bytearray(len(flags[i * i::i]))
    return [i for i, f in enumerate(flags) if f]


_REF_PRIMES = _ref_small_primes(2000)


def _ref_strong_probable_prime(n, a):
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    z = pow(a, d, n)
    if z in (1, n - 1):
        return True
    for _ in range(s - 1):
        z = z * z % n
        if z == n - 1:
            return True
    return False


def _ref_jacobi(a, n):
    a %= n
    result = 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a %= n
    return result if n == 1 else 0


def _ref_strong_lucas_probable_prime(n):
    if math.isqrt(n) ** 2 == n:
        return False
    d_param = 5
    while True:
        j = _ref_jacobi(d_param, n)
        if j == -1:
            break
        if j == 0 and abs(d_param) != n:
            return False
        d_param = -d_param - 2 if d_param > 0 else -d_param + 2
    p, q = 1, (1 - d_param) // 4
    d, s = n + 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    def half(v):
        v %= n
        return v // 2 if v % 2 == 0 else (v + n) // 2

    u, v, qk = 1, p, q % n
    for bit in bin(d)[3:]:
        u, v, qk = u * v % n, (v * v - 2 * qk) % n, qk * qk % n
        if bit == "1":
            u, v = half(p * u + v), half(d_param * u + p * v)
            qk = qk * q % n
    if u == 0 or v == 0:
        return True
    for _ in range(s - 1):
        v, qk = (v * v - 2 * qk) % n, qk * qk % n
        if v == 0:
            return True
    return False


def _ref_is_prime(n):
    if n < 2:
        return False
    for p in _REF_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    return _ref_strong_probable_prime(n, 2) and _ref_strong_lucas_probable_prime(n)


def _ref_len_prefixed(v):
    b = b"\x00" if v == 0 else v.to_bytes((v.bit_length() + 7) // 8, "big")
    return len(b).to_bytes(4, "big") + b


def _ref_ell(x, y, t):
    prefix = b"WESOLOWSKI_CHALLENGE_L_V1" + _ref_len_prefixed(x) + _ref_len_prefixed(y) + _ref_len_prefixed(t)
    counter = 0
    while True:
        c = int.from_bytes(hashlib.sha256(prefix + counter.to_bytes(4, "big")).digest(), "big")
        c |= (1 << 255) | 1
        if _ref_is_prime(c):
            return c
        counter += 1


def _ref_verify(n, x, t, y, pi):
    if not (1 <= y < n and 1 <= pi < n):
        return False
    ell = _ref_ell(x, y, t)
    return pow(pi, ell, n) * pow(x, pow(2, t, ell), n) % n == y


def test_the_reference_primality_test_on_known_values():
    """Self-check of the reference: no error below 200,000 against a sieve; base-2 strong
    pseudoprimes and strong Lucas pseudoprimes are rejected by the combination."""
    truth = set(_ref_small_primes(200_000))
    assert [n for n in range(2, 200_000) if _ref_is_prime(n) != (n in truth)] == []
    spsp2 = [2047, 3277, 4033, 4681, 8321, 15841, 29341, 42799, 49141, 52633, 65281, 74665, 80581]
    lucas_psp = [5459, 5777, 10877, 16109, 18971, 22499, 24569, 25199, 40309, 58519, 75077, 97439]
    assert all(_ref_strong_probable_prime(n, 2) for n in spsp2)
    assert all(_ref_strong_lucas_probable_prime(n) for n in lucas_psp)
    assert not any(_ref_is_prime(n) for n in spsp2 + lucas_psp)
    assert all(_ref_is_prime(p) for p in (2 ** 127 - 1, 2 ** 521 - 1, (1 << 255) - 19))


# --------------------------------------------------------------------------- equivalence tier

def _proof(gmpy2, n, x, t):
    two_t = 1 << t
    y = int(gmpy2.powmod(x, two_t, n))
    ell = _ref_ell(x, y, t)
    pi = int(gmpy2.powmod(x, two_t // ell, n))
    return y, pi


def _cases(count, seed):
    """At least `count` inputs: (kind, x, T, y, pi, expected decision or None for agreement only)."""
    import gmpy2
    n = _campaign_n()
    rng = random.Random(seed)
    t_cycle = [5000, 1000, 1, 2, 255, 256, 257, 5000, 4999, 3000, 20000, 5000]
    cases = []
    base = 0
    while len(cases) < count:
        t = t_cycle[base % len(t_cycle)]
        x = 2 + rng.randrange(n - 3)
        y, pi = _proof(gmpy2, n, x, t)
        flipped = n - y
        ell_flipped = _ref_ell(x, flipped, t)
        pi_flipped = (n - int(gmpy2.powmod(x, (1 << t) // ell_flipped, n))) % n
        cases += [
            ("valid", x, t, y, pi, True),
            ("tampered_y", x, t, y % (n - 1) + 1, pi, False),
            ("tampered_pi", x, t, y, pi % (n - 1) + 1, None if pi == 1 and t <= 255 else False),
            ("swapped", x, t, pi, y, None),
            ("wrong_t", x, t + 1, y, pi, None),
            ("wrong_x", x % (n - 3) + 2, t, y, pi, False),
            ("sign_flip_same_pi", x, t, flipped, pi, None),
            ("sign_flip_fresh_proof", x, t, flipped, pi_flipped, True),
        ]
        if base % 5 == 0:
            garbage_y, garbage_pi = 1 + rng.randrange(n - 1), 1 + rng.randrange(n - 1)
            cases += [
                ("y0_pi0", x, t, 0, 0, False), ("y_equals_n", x, t, n, pi, False),
                ("pi_equals_n", x, t, y, n, False), ("y_negative", x, t, -1, pi, False),
                ("pi_negative", x, t, y, -1, False), ("y_plus_n", x, t, y + n, pi, False),
                ("pi_plus_n", x, t, y, pi + n, False), ("garbage", x, t, garbage_y, garbage_pi, None),
                ("y_one_pi_one", x, t, 1, 1, None), ("y_n_minus_1", x, t, n - 1, pi, None),
            ]
        base += 1
    return n, cases


def _outcome(fn, *args):
    try:
        return ("ok", bool(fn(*args)))
    except Exception as exc:  # compared as a type: both verifiers must fail alike
        return ("raise", type(exc).__name__)


def test_equivalence_library_gmpy2_and_reference():
    n, cases = _cases(EQUIV_INPUTS, seed=20261026)
    assert len(cases) >= EQUIV_INPUTS >= SUITE_INPUTS
    mismatches, kinds, ell_compared = [], {}, 0
    ell_cache = {}
    for kind, x, t, y, pi, expected in cases:
        lib = _outcome(wl.verify_wesolowski_proof, n, x, t, y, pi)
        fast = _outcome(wl.verify_wesolowski_proof_gmpy2, n, x, t, y, pi)
        ref = ("ok", _ref_verify(n, x, t, y, pi))
        problems = []
        if not (lib == fast == ref):
            problems.append(("decision", lib, fast, ref))
        if expected is not None and ref != ("ok", expected):
            problems.append(("expected", expected, ref))
        if 1 <= y < n and 1 <= pi < n:
            key = (x, y, t)
            if key not in ell_cache:
                ells = (wl.hash_for_challenge_l(x, y, t), wl.hash_for_challenge_l_gmpy2(x, y, t), _ref_ell(x, y, t))
                ell_cache[key] = ells
                ell_compared += 1
            ells = ell_cache[key]
            if not (ells[0] == ells[1] == ells[2]):
                problems.append(("ell", ells))
        if problems:
            mismatches.append({"kind": kind, "T": t, "problems": repr(problems)[:400]})
        kinds[kind] = kinds.get(kind, 0) + 1
    summary_path = os.environ.get("READINESS_A3_EQUIV_SUMMARY")
    if summary_path:
        with open(summary_path, "x") as f:
            json.dump({"inputs": len(cases), "distinct_ell_triples": ell_compared, "kinds": kinds,
                       "mismatches": len(mismatches), "first_mismatches": mismatches[:20]}, f, indent=2)
    assert mismatches == []


def test_raising_inputs_raise_alike_in_both_verifiers():
    """Inputs the transcript cannot encode (a negative base or T, a bool) raise the same
    exception type in both verifiers, after the same range check."""
    import gmpy2
    n = _campaign_n()
    x, t = 3, 50
    y, pi = _proof(gmpy2, n, x, t)
    for args in ((n, -2, t, y, pi), (n, x, -1, y, pi), (n, x, t, True, pi), (n, True, t, y, pi)):
        lib = _outcome(wl.verify_wesolowski_proof, *args)
        fast = _outcome(wl.verify_wesolowski_proof_gmpy2, *args)
        assert lib == fast and lib[0] == "raise", (args[1:3], lib, fast)


def test_the_round_count_is_isprimes_rule_for_the_library_probability():
    """The gmpy2 test's Miller-Rabin round count is the one the installed isPrime derives from the
    library's false-positive probability (PyCryptodome 3.22.0, Crypto/Util/number.py isPrime)."""
    from Crypto.Util import number
    assert "rounds = int(math.ceil(-math.log(false_positive_prob)/math.log(4)))" in inspect.getsource(number.isPrime)
    p = wl._CHALLENGE_L_FALSE_POSITIVE_PROB
    assert wl._CHALLENGE_L_MR_ROUNDS == int(math.ceil(-math.log(p) / math.log(4))) == 84


# --------------------------------------------------------------------------- import discipline

def test_no_module_level_gmpy2_import():
    tree = ast.parse(open(LIBRARY_PATH).read())
    top = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    names = [alias.name for node in top for alias in node.names]
    modules = [node.module for node in top if isinstance(node, ast.ImportFrom)]
    assert "gmpy2" not in names and "gmpy2" not in modules


def _python(code, env_extra=None):
    env = dict(os.environ)
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def test_the_library_and_the_clients_load_without_gmpy2():
    """With gmpy2 blocked, the library and the client modules import and the library verifier
    runs; campaign fixes stage 5 (D-8 revised, 2026-11-07): the clients' eval and proof run on
    gmpy2 integers, so they raise ImportError (loudly, no fallback), as the gmpy2 verifier does.
    The proof checked here is computed with Python ints (the pre-stage-5 code)."""
    code = (
        "import sys; sys.modules['gmpy2'] = None\n"
        "from src.vdf import wesolowski_library as wl\n"
        "import src.dos.vdf_client, src.split_client.client, src.split_client.solvers.vdf_solver\n"
        "n = 1000000016000000063\n"
        "y = 3\n"
        "for _ in range(100): y = pow(y, 2, n)\n"
        "l = wl.hash_for_challenge_l(3, y, 100); pi = pow(3, (1 << 100) // l, n)\n"
        "assert wl.verify_wesolowski_proof(n, 3, 100, y, pi) is True\n"
        "for name, call in (('eval', lambda: wl.evaluate_vdf(n, 3, 100)),\n"
        "                   ('proof', lambda: wl.generate_wesolowski_proof(n, 3, 100, y)),\n"
        "                   ('gmpy2-verifier', lambda: wl.verify_wesolowski_proof_gmpy2(n, 3, 100, y, pi))):\n"
        "    try:\n"
        "        call()\n"
        "    except ImportError:\n"
        "        print(name + '-refused')\n"
        "print('ok')\n")
    res = _python(code)
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == ["eval-refused", "proof-refused", "gmpy2-verifier-refused", "ok"]


def test_a_client_loads_gmpy2_only_when_it_solves():
    """Stage 5 (D-8 revised): importing the library and the clients leaves gmpy2 unloaded (no
    module-level import); a client's eval and proof load it; the library verifier still runs."""
    code = (
        "import sys\n"
        "from src.vdf import wesolowski_library as wl\n"
        "import src.dos.vdf_client, src.split_client.client, src.split_client.solvers.vdf_solver\n"
        "print('gmpy2' in sys.modules)\n"
        "n = 1000000016000000063\n"
        "y = wl.evaluate_vdf(n, 3, 100); pi, _ = wl.generate_wesolowski_proof(n, 3, 100, y)\n"
        "assert wl.verify_wesolowski_proof(n, 3, 100, y, pi) is True\n"
        "assert type(y) is int and type(pi) is int\n"
        "print('gmpy2' in sys.modules)\n")
    res = _python(code)
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == ["False", "True"]


# --------------------------------------------------------------------------- the server flag

def test_the_flag_defaults_to_library_and_accepts_gmpy2_only():
    parser = ds.build_arg_parser()
    assert parser.parse_args([]).verifier == "library"
    assert parser.parse_args(["--verifier", "gmpy2"]).verifier == "gmpy2"
    with pytest.raises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
        parser.parse_args(["--verifier", "fast"])


_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")


@pytest.fixture()
def server_factory(tmp_path, monkeypatch):
    """Real in-process servers on a small modulus (max_conn 0: every request is challenged)."""
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    monkeypatch.delenv("VDF_MASTER_KEY", raising=False)
    n = wl.generate_rsa_modulus_for_setup(32)
    params = tmp_path / "params.txt"
    params.write_text(f"{n}\n2\n")
    key = tmp_path / "master.key"
    key.write_bytes(bytes(range(32)))
    built = []

    def build(selector_mode, protocol_mode, verifier):
        logs = tmp_path / f"server{len(built)}"
        kw = {"master_key_file": str(key)} if selector_mode == "stateless" else {}
        with contextlib.redirect_stdout(io.StringIO()):
            server = ds.Server(host="127.0.0.1", port=0, time_window=60, max_conn=0,
                               growth_model="constant", randomness_factor=0.0, hold_time=0,
                               selector_mode=selector_mode, protocol_mode=protocol_mode,
                               params_file=str(params), base_t=100, record_lists="off",
                               metrics_interval=0, logs_dir=str(logs), verifier=verifier, **kw)
        built.append(server)
        return server

    yield build
    for server in built:
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        server._close_verdict_writer()
    for name in _LOGGER_NAMES:
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


class _Socket:
    """Records sends; recv answers with respond(last sent) once, then serves `line` bytes."""

    def __init__(self, respond=None, line=b""):
        self._respond = respond
        self._buf = bytearray(line)
        self.sent = []

    def settimeout(self, _t):
        pass

    def sendall(self, data):
        self.sent.append(bytes(data))

    def recv(self, n):
        if self._respond is not None:
            return self._respond(self.sent[-1])
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    def close(self):
        pass


def _solve_stateless(n_value, token_b64):
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    x = derive_vdf_input_x(ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                           client_binding=token.client_binding, scope_hash=token.scope_hash,
                           params_id=token.params_id, policy_version=token.policy_version, n=n_value)
    y = wl.evaluate_vdf(n_value, x, token.difficulty_t)
    pi, _ = wl.generate_wesolowski_proof(n_value, x, token.difficulty_t, y)
    return y, pi


def _honest_inline(selector_mode):
    def respond(challenge):
        fields = challenge.decode("ascii").split(",")
        if selector_mode == "stateful":
            n_value, x, t = (int(v) for v in fields)
            y = wl.evaluate_vdf(n_value, x, t)
            pi, _ = wl.generate_wesolowski_proof(n_value, x, t, y)
            return f"{n_value},{x},{t},{y},{pi}".encode()
        token_b64, n_str = fields
        y, pi = _solve_stateless(int(n_str), token_b64)
        return f"{token_b64},{y},{pi}".encode()
    return respond


def _one_verification(server, selector_mode, protocol_mode):
    """One honest challenge and proof through the real handler path; returns the verdict bytes."""
    ip = "10.0.0.7"
    with server.active_connection_lock:
        server.active_connection_count += 1
    if protocol_mode == "inline":
        sock = _Socket(respond=_honest_inline(selector_mode))
        with contextlib.redirect_stdout(io.StringIO()):
            ds.ClientHandler(sock, (ip, 40000), server, hold_time=0).handle()
        return sock.sent[-1]
    sock = _Socket(line=b"A\n")
    with contextlib.redirect_stdout(io.StringIO()):
        ds.SplitHandler(sock, (ip, 40001), server, connection_id=1).handle()
    handle, body = sock.sent[-1].decode("ascii").rstrip("\n").split("|", 1)
    fields = body.split(",")
    if selector_mode == "stateful":
        n_value, x, t = (int(v) for v in fields)
        y = wl.evaluate_vdf(n_value, x, t)
        pi, _ = wl.generate_wesolowski_proof(n_value, x, t, y)
        line = f"B{handle}|{n_value},{x},{t},{y},{pi}"
    else:
        y, pi = _solve_stateless(int(fields[1]), fields[0])
        line = f"B{handle}|{handle},{y},{pi}"
    import socket as socket_mod
    a, b = socket_mod.socketpair()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            ds.SplitHandler(a, (ip, 40002), server, connection_id=2)._handle_phase_b(line.encode("ascii"))
        a.shutdown(socket_mod.SHUT_WR)
        return b.recv(4096)
    finally:
        a.close()
        b.close()


_VERIFYING_PATHS = ([("stateful", p, "library") for p in ("inline", "split")]
                    + [("stateless", p, v) for p in ("inline", "split") for v in ("library", "gmpy2")])


@pytest.mark.parametrize("selector_mode,protocol_mode,verifier", _VERIFYING_PATHS)
def test_every_selector_path_uses_the_chosen_verifier(server_factory, selector_mode, protocol_mode, verifier):
    """The six combinations that start; the other two (stateful with gmpy2) refuse the start,
    test_the_stateful_selector_refuses_gmpy2_at_start."""
    server = server_factory(selector_mode, protocol_mode, verifier)
    with mock.patch.object(wl, "verify_wesolowski_proof", wraps=wl.verify_wesolowski_proof) as lib_sf, \
            mock.patch.object(wl, "verify_wesolowski_proof_gmpy2", wraps=wl.verify_wesolowski_proof_gmpy2) as fast_sf, \
            mock.patch.object(sl_mod, "verify_wesolowski_proof", wraps=sl_mod.verify_wesolowski_proof) as lib_sl, \
            mock.patch.object(sl_mod, "verify_wesolowski_proof_gmpy2", wraps=sl_mod.verify_wesolowski_proof_gmpy2) as fast_sl:
        verdict = _one_verification(server, selector_mode, protocol_mode)
    assert verdict in (b"Welcome!\n", ds.VERDICT_WELCOME), verdict
    library_calls = lib_sf.call_count + lib_sl.call_count
    gmpy2_calls = fast_sf.call_count + fast_sl.call_count
    assert (library_calls, gmpy2_calls) == ((1, 0) if verifier == "library" else (0, 1))


def test_the_choice_is_recorded_at_startup(server_factory, tmp_path):
    import gmpy2
    server = server_factory("stateless", "split", "gmpy2")
    log = (tmp_path / "server0" / "dos_detection.log").read_text()
    assert f"VDF verifier: gmpy2 (gmpy2 {gmpy2.version()}, {gmpy2.mp_version()})" in log
    assert server.verifier == "gmpy2"
    library = server_factory("stateful", "inline", "library")
    assert "VDF verifier: library" in (tmp_path / "server1" / "dos_detection.log").read_text()
    assert library.verifier == "library"


def test_an_unknown_verifier_refuses_the_start(server_factory):
    with pytest.raises(SystemExit) as exc:
        server_factory("stateless", "split", "fast")
    assert exc.value.code == 1


@pytest.mark.parametrize("protocol_mode", ["inline", "split"])
def test_the_stateful_selector_refuses_gmpy2_at_start(server_factory, tmp_path, protocol_mode):
    """gmpy2 is installed, but the stateful selector verifies with the library only: asking it
    for gmpy2 exits 1 before any socket exists instead of being ignored."""
    with pytest.raises(SystemExit) as exc:
        server_factory("stateful", protocol_mode, "gmpy2")
    assert exc.value.code == 1
    log = (tmp_path / "server0" / "dos_detection.log").read_text()
    assert "FATAL: Could not initialize services: --verifier gmpy2 needs --selector-mode stateless" in log
    assert "VDF verifier:" not in log


@pytest.mark.parametrize("protocol_mode", ["inline", "split"])
def test_the_gmpy2_verifier_without_gmpy2_refuses_the_start(server_factory, monkeypatch, tmp_path, protocol_mode):
    monkeypatch.setitem(sys.modules, "gmpy2", None)
    with pytest.raises(SystemExit) as exc:
        server_factory("stateless", protocol_mode, "gmpy2")
    assert exc.value.code == 1
    log = (tmp_path / "server0" / "dos_detection.log").read_text()
    assert "--verifier gmpy2 needs gmpy2, which cannot be imported" in log
    assert "VDF verifier:" not in log


def test_the_real_server_refuses_gmpy2_when_it_cannot_be_imported(tmp_path):
    """A subprocess server with gmpy2 shadowed by a module that fails to import: --verifier gmpy2
    exits 1 before listening; --verifier library starts, since the library path never needs it."""
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "gmpy2.py").write_text("raise ImportError('gmpy2 blocked for the test')\n")
    env = {k: v for k, v in os.environ.items() if k not in ("VDF_TRACE_FILE", "VDF_MASTER_KEY")}
    env["PYTHONPATH"] = os.pathsep.join([str(shim), PROJECT_ROOT])
    env["PYTHONUNBUFFERED"] = "1"
    base = [sys.executable, "-m", "src.dos.detection_server", "--host", "127.0.0.1",
            "--selector-mode", "stateless", "--protocol-mode", "split", "--params-file", PARAMS,
            "--metrics-interval", "0", "--record-lists", "off"]
    refused = subprocess.run(base + ["--port", "0", "--verifier", "gmpy2", "--logs-dir", str(tmp_path / "a")],
                             cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=60)
    assert refused.returncode == 1, refused.stdout + refused.stderr
    assert "FATAL" in refused.stdout and "gmpy2" in refused.stdout
    assert "Server listening on" not in refused.stdout
    out_path = tmp_path / "library.out"
    with open(out_path, "w") as out:
        proc = subprocess.Popen(base + ["--port", "0", "--verifier", "library",
                                        "--logs-dir", str(tmp_path / "b")],
                                cwd=str(tmp_path), env=env, stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while ("Server listening on" not in out_path.read_text() and proc.poll() is None
                   and time.monotonic() < deadline):
                time.sleep(0.1)
            assert "Server listening on" in out_path.read_text(), out_path.read_text()[-2000:]
        finally:
            proc.terminate()
            proc.wait(timeout=30)
