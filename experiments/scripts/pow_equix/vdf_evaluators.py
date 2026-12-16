#!/usr/bin/env python3
"""The VDF evaluators of the cores-vs-time benchmark (C1, W6; override 8 and the owner's c_ref
decision of 2026-10-27).

Three ways to compute y = x^(2^T) mod N; all three give the same y:

``library``       ``src.vdf.wesolowski_library.evaluate_vdf``, the clients' own loop: one
                  ``pow(y, 2, N)`` per squaring.
``gmpy2-loop``    the same loop with one ``gmpy2.powmod(y, 2, N)`` call per squaring.
``gmpy2-powmod``  one ``gmpy2.powmod(x, 2^T, N)``: GMP's ``mpz_powm`` does the T squarings in one
                  call.

The T levels L1-L3 are defined by the fastest evaluator measured on the campaign host (override
5); the owner takes c_ref from ``gmpy2-powmod`` by default (it was 10x the library's speed on
the laptop, the gmpy2 loop 2.6x: B-522). The clients keep the library's evaluator.

Every evaluator has a prover with the same equation and the same l: the library's
``hash_for_challenge_l`` and pi = x^floor(2^T / l) mod N. A gmpy2 prover's pi is the library's
bit for bit, so the library verifier checks every sample. Nothing here changes the clients'
eval or proof code.

gmpy2 is imported lazily: this module, and the C8 tool that imports it, load without it.
"""

import platform

from src.vdf import wesolowski_library as vdf_lib

EVALUATOR_NAMES = ("library", "gmpy2-loop", "gmpy2-powmod")


def _gmpy2():
    try:
        import gmpy2
    except ImportError as exc:
        raise RuntimeError(f"the gmpy2 evaluators need gmpy2 (requirements.txt pins "
                           f"gmpy2==2.2.1): {exc}") from None
    return gmpy2


def gmpy2_loop(N, x, T):
    """y = x^(2^T) mod N by T calls of gmpy2.powmod(y, 2, N)."""
    gmpy2 = _gmpy2()
    n, y = gmpy2.mpz(N), gmpy2.mpz(x)
    for _ in range(T):
        y = gmpy2.powmod(y, 2, n)
    return int(y)


def gmpy2_powmod(N, x, T):
    """y = x^(2^T) mod N by one gmpy2.powmod with the exponent 2^T."""
    gmpy2 = _gmpy2()
    return int(gmpy2.powmod(gmpy2.mpz(x), gmpy2.mpz(1) << T, gmpy2.mpz(N)))


def gmpy2_proof(N, x, T, y):
    """The Wesolowski proof (pi, l) of y, as generate_wesolowski_proof returns it: l from the
    library, pi = x^floor(2^T / l) mod N by one gmpy2.powmod."""
    gmpy2 = _gmpy2()
    l = vdf_lib.hash_for_challenge_l(x, y, T)
    pi = gmpy2.powmod(gmpy2.mpz(x), (gmpy2.mpz(1) << T) // l, gmpy2.mpz(N))
    return int(pi), l


def library_proof(N, x, T, y):
    return vdf_lib.generate_wesolowski_proof(N, x, T, y)


EVALUATORS = {"library": vdf_lib.evaluate_vdf, "gmpy2-loop": gmpy2_loop,
              "gmpy2-powmod": gmpy2_powmod}
PROVERS = {"library": library_proof, "gmpy2-loop": gmpy2_proof, "gmpy2-powmod": gmpy2_proof}
_DESCRIPTIONS = {
    "library": ("src.vdf.wesolowski_library.evaluate_vdf (pow(y, 2, N) per squaring)",
                "src.vdf.wesolowski_library.generate_wesolowski_proof"),
    "gmpy2-loop": ("gmpy2.powmod(y, 2, N) per squaring",
                   "gmpy2.powmod(x, 2^T // l, N), l from src.vdf.wesolowski_library"),
    "gmpy2-powmod": ("gmpy2.powmod(x, 2^T, N), one call (GMP's mpz_powm)",
                     "gmpy2.powmod(x, 2^T // l, N), l from src.vdf.wesolowski_library"),
}


def identity(name):
    """What the evaluator ``name`` runs, with the versions it depends on (KeyError if unknown)."""
    eval_text, proof_text = _DESCRIPTIONS[name]
    out = {"name": name, "eval": eval_text, "proof": proof_text,
           "python": f"{platform.python_implementation()} {platform.python_version()}"}
    if name != "library":
        gmpy2 = _gmpy2()
        out.update(gmpy2_version=gmpy2.version(), gmp_version=gmpy2.mp_version())
    return out


def label(name):
    """The evaluator's one-line label, as a T-level record names c_ref's and c_client's."""
    info = identity(name)
    if name == "library":
        return f"library ({info['python']})"
    return f"{name} (gmpy2 {info['gmpy2_version']}, {info['gmp_version']})"
