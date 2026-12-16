# src/vdf/wesolowski_library.py: Reusable library for Wesolowski VDF functions.
# Includes parameter generation simulation, evaluation, proof generation,
# and verification logic.

import hashlib
import logging
import math
from typing import Tuple
from Crypto.Util import number  # For robust prime generation

_trace = logging.getLogger("vdf.research_trace")
_trace.propagate = False

# --- Hash-to-Prime Constants ---
_CHALLENGE_L_DOMAIN_TAG = b"WESOLOWSKI_CHALLENGE_L_V1"
_CHALLENGE_L_FALSE_POSITIVE_PROB = 1e-50
_CHALLENGE_L_COUNTER_LIMIT = 2 ** 32


# Use large parameter sizes (e.g., 2048+ bits for modulus) for security.

# --- Parameter Generation Functions (Simulating Trusted Setup) ---

def generate_large_prime(length: int = 1024) -> int:
    """
    Generates a probable prime number of exactly 'length' bits
    using a cryptographically secure method from pycryptodome.

    Args:
        length: The desired exact bit length (e.g., 1024, 2048).

    Returns:
        A probable prime number.
    """
    _trace.debug("Generating %d-bit probable prime using Crypto.Util.number.getPrime...", length)
    p = number.getPrime(length)
    _trace.debug("Generated %d-bit probable prime.", length)
    return p


def generate_rsa_modulus_for_setup(prime_length: int = 512) -> int:
    """
    Generates an RSA modulus N = p * q.

    WARNING: This function is ONLY for demonstrating the setup process.
             In a real VDF deployment, N must be generated via a secure,
             trusted setup ceremony where the prime factors p and q are
             PROVABLY DESTROYED.

    Args:
        prime_length: The bit length for each prime factor (p and q).

    Returns:
        The RSA modulus N. Factors p, q are discarded internally.
    """
    target_bits = prime_length * 2
    while True:
        p = generate_large_prime(prime_length)
        q = p
        while p == q:
            _trace.debug("p and q were the same, regenerating q...")
            q = generate_large_prime(prime_length)
        N = p * q
        if N.bit_length() == target_bits:
            break
        _trace.debug("N was %d-bit, retrying for exactly %d-bit", N.bit_length(), target_bits)
    _trace.debug("Generated RSA modulus N (exactly %d-bit) for setup.", target_bits)
    return N


def generate_vdf_parameters(N: int, time_parameter: int = 10000) -> Tuple[int, int, int]:
    """
    Generates the public parameters (g, T) for a given VDF modulus N.
    Assumes N was generated via a trusted setup. Uses g=2.

    Args:
        N: The RSA modulus obtained from a trusted setup.
        time_parameter: The time parameter T (number of squarings).

    Returns:
        A tuple (N, g, T) containing the public VDF parameters.
    """
    g = 2  # Use standard fixed base element
    _trace.debug("Using fixed base element g: %d", g)
    T = time_parameter
    return N, g, T


# --- Hash-to-Prime Helpers ---

def _validate_nonneg_int(value, name):
    if isinstance(value, bool):
        raise TypeError(f"{name} must be a non-negative integer, got bool")
    if not isinstance(value, int):
        raise TypeError(
            f"{name} must be a non-negative integer, got {type(value).__name__}"
        )
    if value < 0:
        raise ValueError(f"{name} must be non-negative, got {value}")


def _encode_int_for_transcript(value):
    if value == 0:
        val_bytes = b"\x00"
    else:
        val_bytes = value.to_bytes(
            (value.bit_length() + 7) // 8, byteorder='big'
        )
    return len(val_bytes).to_bytes(4, byteorder='big') + val_bytes


# --- VDF Core Functions ---

def hash_for_challenge_l(g: int, y: int, T: int) -> int:
    """Derives a 256-bit probable prime challenge l via hash-to-prime.

    Deterministic candidate derivation with probabilistic probable-prime
    testing.  The transcript is domain-tagged and length-prefixed to
    prevent serialization ambiguity.  Each candidate is tested with
    Crypto.Util.number.isPrime(candidate, false_positive_prob=1e-50),
    which under the currently pinned PyCryptodome 3.22.0 runs 84 rounds
    of Miller-Rabin with random witnesses.

    The conservative single-execution false-positive upper bound over
    the full 2**32 counter space is approximately 2**-136.  The
    conservative upper bound for two independent executions with
    identical inputs returning different l values is approximately
    2**-135.  These are conservative upper bounds, not exact
    probabilities.

    Args:
        g: The base element (non-negative int, bool rejected).
        y: The VDF output (non-negative int, bool rejected).
        T: The time parameter (non-negative int, bool rejected).

    Returns:
        A 256-bit probable prime integer.

    Raises:
        TypeError: If any argument is not an int or is a bool.
        ValueError: If any argument is negative.
        RuntimeError: If no prime candidate is found after exhausting
            all 2**32 counter values (astronomically improbable).
    """
    _validate_nonneg_int(g, "g")
    _validate_nonneg_int(y, "y")
    _validate_nonneg_int(T, "T")

    prefix = (
        _CHALLENGE_L_DOMAIN_TAG
        + _encode_int_for_transcript(g)
        + _encode_int_for_transcript(y)
        + _encode_int_for_transcript(T)
    )

    for counter in range(_CHALLENGE_L_COUNTER_LIMIT):
        transcript = prefix + counter.to_bytes(4, byteorder='big')
        digest = hashlib.sha256(transcript).digest()
        candidate = int.from_bytes(digest, byteorder='big')
        candidate |= (1 << 255)
        candidate |= 1

        if number.isPrime(candidate,
                          false_positive_prob=_CHALLENGE_L_FALSE_POSITIVE_PROB):
            return candidate

    raise RuntimeError(
        "hash_for_challenge_l: failed to find a prime candidate "
        "after exhausting 2^32 counter values"
    )


def evaluate_vdf(N: int, g: int, T: int) -> int:
    """
    Computes the VDF output y = g^(2^T) mod N via repeated squaring.

    Campaign fixes stage 5 (D-8 revised, 2026-11-07): the same loop of T modular squarings, on
    gmpy2 integers (mpz in, int out). gmpy2 is required: without it this raises ImportError.

    Args:
        N: The RSA modulus.
        g: The base element.
        T: The time parameter (number of squarings).

    Returns:
        The VDF output y (a Python int).
    """
    import gmpy2
    _trace.debug("Starting VDF evaluation for T=%d...", T)
    y, N_mpz = gmpy2.mpz(g), gmpy2.mpz(N)
    for _ in range(T):
        y = pow(y, 2, N_mpz)
    _trace.debug("VDF evaluation finished.")
    return int(y)


def generate_wesolowski_proof(N: int, g: int, T: int, y: int) -> Tuple[int, int]:
    """
    Generates the Wesolowski proof 'pi' for the VDF output 'y'.

    Campaign fixes stage 5 (D-8 revised, 2026-11-07): the same naive proof (l by hash-to-prime
    on Python ints, q = 2^T // l, pi = g^q mod N in one modular exponentiation, no reuse of the
    eval's squarings), the exponentiation on gmpy2 integers (mpz in, int out). gmpy2 is
    required: without it this raises ImportError.

    Args:
        N: The RSA modulus.
        g: The base element.
        T: The time parameter.
        y: The VDF output computed by evaluate_vdf.

    Returns:
        A tuple (pi, l) containing the proof and the 256-bit probable-prime challenge 'l'
        (Python ints).
    """
    import gmpy2
    _trace.debug("Generating Wesolowski proof...")
    l = hash_for_challenge_l(g, y, T)
    _trace.debug("  Challenge prime l: %d", l)
    exponent_full = 1 << T
    q = exponent_full // l
    _trace.debug("  Computing proof pi = g^q mod N (q has ~%d bits)...", q.bit_length())
    pi = int(pow(gmpy2.mpz(g), gmpy2.mpz(q), gmpy2.mpz(N)))
    _trace.debug("Proof generation finished.")
    return pi, l


def verify_wesolowski_proof(N: int, g: int, T: int, y: int, pi: int) -> bool:
    """
    Verifies the Wesolowski proof 'pi' for the claimed VDF output 'y'.

    Checks if y = (pi^l * g^r) mod N, where l is the 256-bit probable prime
    derived from (g, y, T) via the versioned counter-based hash-to-prime
    procedure, and r = 2^T mod l. y and pi must lie in [1, N-1]; any other
    value is rejected before hashing.

    Args:
        N: The RSA modulus.
        g: The base element.
        T: The time parameter.
        y: The claimed VDF output.
        pi: The proof corresponding to y.

    Returns:
        True if the proof is valid, False otherwise.
    """
    _trace.debug("Verifying Wesolowski proof...")
    # y = 0 with pi = 0 (mod N) satisfies pi^l * g^r = y for every (N, g, T),
    # and pi +/- k*N is a non-canonical encoding of the same proof.
    if not (1 <= y < N and 1 <= pi < N):
        _trace.debug("Verification FAILED: y or pi outside [1, N-1].")
        return False
    l = hash_for_challenge_l(g, y, T)
    _trace.debug("  Regenerated challenge prime l: %d", l)
    r = pow(2, T, l)
    _trace.debug("  Remainder r: %d", r)
    _trace.debug("  Calculating pi^l mod N...")
    pi_l = pow(pi, l, N)
    _trace.debug("  Calculating g^r mod N...")
    g_r = pow(g, r, N)
    _trace.debug("  Calculating (pi^l * g^r) mod N...")
    check_value = (pi_l * g_r) % N
    _trace.debug("  Calculated Check Value: %d", check_value)
    _trace.debug("  Received VDF Output (y): %d", y)
    is_valid = (y == check_value)
    if is_valid:
        _trace.debug("Verification successful: Proof is valid.")
    else:
        _trace.debug("Verification FAILED: Proof is invalid.")
    return is_valid


# --- Server-side gmpy2 verifier (A25-05) ---
# verify_wesolowski_proof with GMP arithmetic, for the server only (--verifier gmpy2): the same
# range check, the same transcript and candidate order for l, the same primality rule as
# number.isPrime(candidate, false_positive_prob=1e-50) under the pinned PyCryptodome 3.22.0
# (sieve_base trial division, then 84 random-base Miller-Rabin rounds), and the same equation.
# gmpy2 is imported inside functions only (here and in the clients' evaluate_vdf and
# generate_wesolowski_proof), so importing this module never loads it. Campaign fixes stage 5
# (D-8 revised, 2026-11-07): the clients' evaluation and proof above use gmpy2 integers too (the
# same loop and the same naive proof, mpz in, int out), so every client loads gmpy2 when it
# solves; the library verifier (verify_wesolowski_proof) and hash_for_challenge_l stay on Python
# ints.

VERIFIERS = ("library", "gmpy2")  # the server's --verifier choices

_SIEVE_SMALL_COUNT = 100  # a first gcd with the product of the 100 smallest sieve primes
_SIEVE_PRODUCTS_GMPY2 = None
# The Miller-Rabin round count isPrime derives from _CHALLENGE_L_FALSE_POSITIVE_PROB under the
# pinned PyCryptodome 3.22.0: ceil(-ln(1e-50) / ln 4) = 84. A constant, since growth.py alone may
# use exp and log; tests/readiness/test_a3_gmpy2_verifier.py recomputes it from isPrime's rule.
_CHALLENGE_L_MR_ROUNDS = 84


def gmpy2_verifier_versions() -> str:
    """'gmpy2 <version>, GMP <version>' of the gmpy2 the gmpy2 verifier uses. Raises ImportError
    when gmpy2 cannot be imported (the server then refuses --verifier gmpy2)."""
    import gmpy2
    return f"gmpy2 {gmpy2.version()}, {gmpy2.mp_version()}"


def _sieve_products_gmpy2():
    """(product of the first _SIEVE_SMALL_COUNT sieve_base primes, product of all of them)."""
    global _SIEVE_PRODUCTS_GMPY2
    if _SIEVE_PRODUCTS_GMPY2 is None:
        import gmpy2
        _SIEVE_PRODUCTS_GMPY2 = (gmpy2.mpz(math.prod(number.sieve_base[:_SIEVE_SMALL_COUNT])),
                                 gmpy2.mpz(math.prod(number.sieve_base)))
    return _SIEVE_PRODUCTS_GMPY2


def _is_probable_prime_gmpy2(candidate: int) -> bool:
    """number.isPrime(candidate, false_positive_prob=_CHALLENGE_L_FALSE_POSITIVE_PROB) of the
    pinned PyCryptodome 3.22.0, decision for decision, with gmpy2 arithmetic: its sieve_base
    trial division, then its _rabinMillerTest (the same round count, the same distinct random
    bases from number.getRandomRange, the same squarings and early returns)."""
    import gmpy2
    from Crypto.Random import get_random_bytes

    if candidate < 3 or (candidate & 1) == 0:
        return candidate == 2
    if candidate <= number.sieve_base[-1]:
        for p in number.sieve_base:
            if candidate == p:
                return True
            if candidate % p == 0:
                return False
    else:
        # Above every sieve prime, isPrime's loop rejects the candidate iff a sieve prime
        # divides it, i.e. iff it shares a factor with their product.
        small, full = _sieve_products_gmpy2()
        n = gmpy2.mpz(candidate)
        if gmpy2.gcd(n, small) != 1 or gmpy2.gcd(n, full) != 1:
            return False
    n = gmpy2.mpz(candidate)
    n_1 = n - 1
    b = 0
    m = n_1
    while (m & 1) == 0:
        b += 1
        m >>= 1
    tested = []
    for _ in range(min(_CHALLENGE_L_MR_ROUNDS, candidate - 2)):
        a = number.getRandomRange(2, candidate, get_random_bytes)
        while a in tested:
            a = number.getRandomRange(2, candidate, get_random_bytes)
        tested.append(a)
        z = gmpy2.powmod(a, m, n)
        if z == 1 or z == n_1:
            continue
        composite = True
        for _r in range(b):
            z = z * z % n
            if z == 1:
                return False
            if z == n_1:
                composite = False
                break
        if composite:
            return False
    return True


def hash_for_challenge_l_gmpy2(g: int, y: int, T: int) -> int:
    """hash_for_challenge_l with _is_probable_prime_gmpy2 in place of number.isPrime: the same
    validation, transcript and candidate order, so the same l. The prefix and candidate loop
    below are hash_for_challenge_l's, copied so that function stays untouched; only the
    primality call differs."""
    _validate_nonneg_int(g, "g")
    _validate_nonneg_int(y, "y")
    _validate_nonneg_int(T, "T")

    prefix = (
        _CHALLENGE_L_DOMAIN_TAG
        + _encode_int_for_transcript(g)
        + _encode_int_for_transcript(y)
        + _encode_int_for_transcript(T)
    )

    for counter in range(_CHALLENGE_L_COUNTER_LIMIT):
        transcript = prefix + counter.to_bytes(4, byteorder='big')
        digest = hashlib.sha256(transcript).digest()
        candidate = int.from_bytes(digest, byteorder='big')
        candidate |= (1 << 255)
        candidate |= 1

        if _is_probable_prime_gmpy2(candidate):
            return candidate

    raise RuntimeError(
        "hash_for_challenge_l_gmpy2: failed to find a prime candidate "
        "after exhausting 2^32 counter values"
    )


def verify_wesolowski_proof_gmpy2(N: int, g: int, T: int, y: int, pi: int) -> bool:
    """verify_wesolowski_proof with GMP arithmetic (the server's --verifier gmpy2): the same
    range check, l from hash_for_challenge_l_gmpy2 (the same l), r = 2^T mod l, and the same
    check y == (pi^l * g^r) mod N. Verification only."""
    import gmpy2
    _trace.debug("Verifying Wesolowski proof (gmpy2)...")
    if not (1 <= y < N and 1 <= pi < N):
        _trace.debug("Verification FAILED: y or pi outside [1, N-1].")
        return False
    l = hash_for_challenge_l_gmpy2(g, y, T)
    _trace.debug("  Regenerated challenge prime l: %d", l)
    r = pow(2, T, l)
    _trace.debug("  Remainder r: %d", r)
    _trace.debug("  Calculating pi^l mod N...")
    pi_l = gmpy2.powmod(pi, l, N)
    _trace.debug("  Calculating g^r mod N...")
    g_r = gmpy2.powmod(g, r, N)
    _trace.debug("  Calculating (pi^l * g^r) mod N...")
    check_value = int((pi_l * g_r) % N)
    _trace.debug("  Calculated Check Value: %d", check_value)
    _trace.debug("  Received VDF Output (y): %d", y)
    is_valid = (y == check_value)
    if is_valid:
        _trace.debug("Verification successful: Proof is valid.")
    else:
        _trace.debug("Verification FAILED: Proof is invalid.")
    return is_valid
