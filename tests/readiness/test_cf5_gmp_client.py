"""Campaign fixes, stage 5 (owner 2026-11-07, pre-approved; D-8 revised): the clients' VDF eval and
Wesolowski proof run on gmpy2 integers (mpz in, int out) in src/vdf/wesolowski_library.py, with
the eval loop and the naive proof unchanged. Verified bit for bit against the previous code (kept
here as the reference, Python ints) for many (x, T): y, pi and l identical, every proof verifies
with both verifiers, a tampered proof fails both; the unified client's VDF solver gives the same
(y, pi); the outputs are Python ints."""

import pathlib
import random
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.vdf import wesolowski_library as w  # noqa: E402

gmpy2 = pytest.importorskip("gmpy2")


def reference_evaluate_vdf(N, g, T):
    """evaluate_vdf before stage 5 (541e4d3), verbatim but for the trace calls."""
    y = g
    for _ in range(T):
        y = pow(y, 2, N)
    return y


def reference_proof(N, g, T, y):
    """generate_wesolowski_proof before stage 5 (541e4d3), verbatim but for the trace calls."""
    l = w.hash_for_challenge_l(g, y, T)
    exponent_full = 1 << T
    q = exponent_full // l
    pi = pow(g, q, N)
    return pi, l


def read_modulus():
    """N, the first line of data/vdf_params.txt (N, g, T, one per line)."""
    return int((PROJECT_ROOT / "data" / "vdf_params.txt").read_text().split()[0])


N_REAL = read_modulus()
SMALL = (2 ** 61 - 1) * (2 ** 31 - 1)          # a composite modulus of two Mersenne primes
FIXED_T = (0, 1, 2, 3, 7, 64, 255, 256, 257, 1000, 5000)
RNG = random.Random(20261107)
RANDOM_T = sorted(RNG.randrange(1, 20000) for _ in range(12))


def cases():
    out = []
    for name, n in (("real", N_REAL), ("small", SMALL)):
        xs = [0, 1, 2, n - 1, n + 5] + [RNG.randrange(2, n - 1) for _ in range(6)]
        for t in FIXED_T:
            out += [(name, n, x, t) for x in xs]
        for t in RANDOM_T:
            out.append((name, n, RNG.randrange(2, n - 1), t))
    return out


CASES = cases()


def test_the_modulus_is_the_campaigns():
    assert N_REAL.bit_length() == 2048


@pytest.mark.parametrize("name, n, x, t", CASES,
                         ids=[f"{c[0]}-x{i}-T{c[3]}" for i, c in enumerate(CASES)])
def test_y_pi_and_l_are_bit_identical_and_verify(name, n, x, t):
    y = w.evaluate_vdf(n, x, t)
    assert type(y) is int
    assert y == reference_evaluate_vdf(n, x, t)
    pi, l = w.generate_wesolowski_proof(n, x, t, y)
    assert type(pi) is int and type(l) is int
    assert (pi, l) == reference_proof(n, x, t, y)
    if name == "real" and 1 <= y < n and 1 <= pi < n and x >= 2 and x < n:
        assert w.verify_wesolowski_proof(n, x, t, y, pi)
        assert w.verify_wesolowski_proof_gmpy2(n, x, t, y, pi)
        bad = pi + 1 if pi + 1 < n else pi - 1
        assert not w.verify_wesolowski_proof(n, x, t, y, bad)
        assert not w.verify_wesolowski_proof_gmpy2(n, x, t, y, bad)


def test_many_random_challenges_at_l0():
    """200 seeded random challenges at T = 5000 (L0) on the campaign modulus: identical, valid."""
    rng = random.Random(5000)
    for _ in range(200):
        x = rng.randrange(2, N_REAL - 1)
        y = w.evaluate_vdf(N_REAL, x, 5000)
        assert y == reference_evaluate_vdf(N_REAL, x, 5000)
        pi, l = w.generate_wesolowski_proof(N_REAL, x, 5000, y)
        assert (pi, l) == reference_proof(N_REAL, x, 5000, y)
        assert w.verify_wesolowski_proof_gmpy2(N_REAL, x, 5000, y, pi)


def test_the_unified_clients_solver_gives_the_same_solution():
    """The persistent VDF worker of the unified client (legit and VDF attackers alike) returns
    the reference (y, pi) for the same challenge."""
    import time
    from src.split_client.solvers.vdf_solver import VdfSolver
    rng = random.Random(42)
    solver = VdfSolver(solver_lifecycle="persistent")
    solver.start()
    try:
        for t in (1, 100, 5000):
            x = rng.randrange(2, N_REAL - 1)
            y = reference_evaluate_vdf(N_REAL, x, t)
            pi, _l = reference_proof(N_REAL, x, t, y)
            got = solver.solve(N_REAL, x, t, deadline_monotonic=time.monotonic() + 120)
            assert got.outcome == "solved"
            assert got.solution_payload == f"{y},{pi}".encode("ascii")
    finally:
        solver.close()


def test_the_loop_and_the_naive_proof_are_unchanged_in_shape():
    """The eval is still T modular squarings by pow(y, 2, N); the proof still pow(g, q, N) with
    q = 2^T // l (no reuse of the eval's squarings); gmpy2 is imported inside the functions."""
    import inspect
    ev = inspect.getsource(w.evaluate_vdf)
    assert "for _ in range(T):" in ev and "y = pow(y, 2, N_mpz)" in ev
    pr = inspect.getsource(w.generate_wesolowski_proof)
    assert "q = exponent_full // l" in pr and "exponent_full = 1 << T" in pr
    assert "pow(gmpy2.mpz(g), gmpy2.mpz(q), gmpy2.mpz(N))" in pr
    src = inspect.getsource(w)
    assert "\nimport gmpy2" not in src and "\nfrom gmpy2" not in src
