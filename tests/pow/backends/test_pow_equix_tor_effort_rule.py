"""F-08 / owner decision D2: the Equi-X effort check is Tor's hspow v1 rule (Equi-X + Blake2b).

The reference rule (spec.torproject.org/hspow-spec/v1-equix.html, as given by the owner):
``R = ntohl(blake2b_32(challenge || S))`` with Blake2b's digest length set to 4 in its
parameters (not the first 4 bytes of Blake2b-512); ``S`` is the packed little-endian 16-bit
index array; ``E`` (big-endian) is part of the challenge; a solution is valid iff
``R * E <= UINT32_MAX`` computed in 64 bits, rejected on overflow; the verifier runs the
effort test first, then ``equix_verify``, and both must pass.

These tests pin the three MUST-match items with a fixed vector whose expected value is also
computed here with ``hashlib.blake2b(digest_size=4)``. Tiers P and F: the verifier and
solver run on the fake native adapter; no real library is needed.
"""

import hashlib
import struct

import pytest

from src.pow.backends.base import ChallengeContext
from src.pow.backends.equix import backend as equix_backend
from src.pow.backends.equix import mapping
from src.pow.backends.equix.backend import (
    EQUIX_DOMAIN,
    EquixBackend,
    challenge_prefix,
    effort_value,
    encode_solution,
    native_challenge,
    nonce_to_bytes,
    solution_bytes,
)
from src.pow.backends.equix.mapping import EquixWork
from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake, fake_solutions

UINT32_MAX = 2 ** 32 - 1
UINT64_MAX = 2 ** 64 - 1
HANDLE = "tor-hspow-v1-vector"
CHALLENGE_ID = bytes(range(16))
NONCE = nonce_to_bytes(0x0123456789ABCDEF0011223344556677)
INDICES = (0x0001, 0x0203, 0x0405, 0x0607, 0x8809, 0xAA0B, 0xCC0D, 0xEE0F)
EFFORT = 14
# The fixed vector, computed with hashlib.blake2b(digest_size=4) for this challenge and S.
VECTOR_S_HEX = "010003020504070609880baa0dcc0fee"
VECTOR_DIGEST4_HEX = {14: "b93000ef", 15: "97f14b48"}
VECTOR_R = {14: 3106930927, 15: 2549173064}


def _challenge(effort=EFFORT, nonce=NONCE):
    return native_challenge(HANDLE, CHALLENGE_ID, effort, nonce)


def _tor_r(challenge, s_bytes):
    """The reference R: ntohl of a Blake2b digest whose length parameter is 4."""
    return int.from_bytes(hashlib.blake2b(challenge + s_bytes, digest_size=4).digest(), "big")


# --- item 1: R from a 4-byte-parameter Blake2b, big-endian; R * E <= 2^32 - 1 in 64 bits ---

def test_r_is_the_big_endian_value_of_a_4_byte_parameter_blake2b_digest():
    s = solution_bytes(INDICES)
    for effort in (14, 15):
        c = _challenge(effort)
        digest4 = hashlib.blake2b(c + s, digest_size=4).digest()
        assert digest4.hex() == VECTOR_DIGEST4_HEX[effort]
        assert _tor_r(c, s) == VECTOR_R[effort]
        assert effort_value(c, s) == VECTOR_R[effort]
        # not a truncated longer digest, and not little-endian
        assert effort_value(c, s) != int.from_bytes(hashlib.blake2b(c + s).digest()[:4], "big")
        assert effort_value(c, s) != int.from_bytes(digest4, "little")


@pytest.mark.parametrize("r_value, effort, valid", [
    (0, UINT32_MAX, True),                      # R * E = 0
    (1, UINT32_MAX, True),                      # R * E = UINT32_MAX exactly (<=)
    (2, 2 ** 31, False),                        # 2^32: a 32-bit product would wrap to 0
    (2 ** 16, 2 ** 16, False),                  # 2^32: a 32-bit product would wrap to 0
    (UINT32_MAX, UINT32_MAX, False),            # (2^32-1)^2: a 32-bit product would wrap to 1
    (UINT32_MAX, 1, True),
    (UINT32_MAX // 14, 14, True),               # the largest R that passes E = 14
    (UINT32_MAX // 14 + 1, 14, False),
    (VECTOR_R[14], 1, True),
    (VECTOR_R[14], 2, False),
])
def test_effort_rule_is_r_times_e_at_most_uint32_max_in_64_bits(r_value, effort, valid):
    product = r_value * effort
    assert product <= UINT64_MAX  # the 64-bit product never overflows for 32-bit R and E
    assert mapping.effort_passes(r_value, effort) is valid
    assert mapping.effort_passes(r_value, effort) is (product <= UINT32_MAX)


def test_effort_outside_32_bits_is_refused_before_hashing():
    with pytest.raises(OverflowError):
        challenge_prefix(HANDLE, CHALLENGE_ID, 2 ** 32)
    for bad in (0, 2 ** 32):
        with pytest.raises(ValueError):
            mapping.p_effort(bad)
    # the exact pass probability follows the same rule: (floor(UINT32_MAX / E) + 1) / 2^32
    assert mapping.p_effort(1) == 1
    assert mapping.p_effort(EFFORT) * 2 ** 32 == UINT32_MAX // EFFORT + 1


# --- item 2: E (big-endian) inside the hashed challenge; input = challenge || S, S = u16le x 8 ---

def test_effort_is_part_of_the_hashed_challenge():
    c14, c15 = _challenge(14), _challenge(15)
    at = len(EQUIX_DOMAIN) + 2 + len(HANDLE.encode("ascii")) + len(CHALLENGE_ID)
    assert c14[at:at + 4] == (14).to_bytes(4, "big") and c15[at:at + 4] == (15).to_bytes(4, "big")
    assert c14[:at] == c15[:at] and c14[at + 4:] == c15[at + 4:]  # E is the only difference
    s = solution_bytes(INDICES)
    assert effort_value(c14, s) != effort_value(c15, s)  # a solution is bound to its effort


def test_hash_input_is_the_challenge_then_s_as_packed_u16_little_endian():
    s = solution_bytes(INDICES)
    assert s.hex() == VECTOR_S_HEX
    assert s == struct.pack("<8H", *INDICES) == b"".join(i.to_bytes(2, "little") for i in INDICES)
    c = _challenge()
    assert effort_value(c, s) == _tor_r(c, s)
    assert effort_value(c, s) != _tor_r(s, c)  # order matters: challenge first, then S
    assert effort_value(c, s) != _tor_r(c, struct.pack(">8H", *INDICES))  # not big-endian u16


def test_solver_winner_satisfies_the_reference_rule():
    """The client loop (14.1) accepts the first solution whose reference R passes R * E."""
    adapter = build_fake(FakeNativeConfig())
    effort = 3
    prefix = challenge_prefix(HANDLE, CHALLENGE_ID, effort)
    job = ("job", 1, prefix, effort, 0, 1, None)
    out = equix_backend._run_job(adapter, None, job, 0, lambda: False)
    assert out["winner"] is not None and out["error_class"] is None
    nonce, indices = out["winner"]
    c = prefix + nonce_to_bytes(nonce)
    assert _tor_r(c, struct.pack("<8H", *indices)) * effort <= UINT32_MAX
    examined = 0
    for n in range(nonce + 1):  # every earlier examined solution failed the reference rule
        cn = prefix + nonce_to_bytes(n)
        for idx in sorted(fake_solutions(cn), key=solution_bytes):
            examined += 1
            passed = _tor_r(cn, struct.pack("<8H", *idx)) * effort <= UINT32_MAX
            assert passed is ((n, idx) == (nonce, tuple(indices))), (n, idx)
            if passed:
                break
    assert examined == out["solutions_examined"]


# --- item 3: the verifier runs the effort test before equix_verify; both must pass -----------

def _server(verify_script="honest"):
    adapter = build_fake(FakeNativeConfig(verify_script=verify_script))
    backend = EquixBackend(native=adapter, hashx_mode="compiled", role="server")
    backend.start()
    return backend, adapter


def _ctx():
    return ChallengeContext(handle=HANDLE, challenge_id=CHALLENGE_ID, work_param=5000,
                            challenge_payload=b"")


def _first_solution(effort, *, passing):
    """A fake-native solution (nonce, indices) whose reference rule result is ``passing``."""
    prefix = challenge_prefix(HANDLE, CHALLENGE_ID, effort)
    for n in range(100_000):
        nonce = nonce_to_bytes(n)
        for idx in fake_solutions(prefix + nonce):
            ok = _tor_r(prefix + nonce, solution_bytes(idx)) * effort <= UINT32_MAX
            if ok is passing:
                return nonce, idx
    raise AssertionError("no fake solution found")


@pytest.mark.parametrize("verify_script", ["honest", "result:0"])
def test_effort_failure_never_reaches_equix_verify(verify_script):
    """Even a verifier that would accept everything is never consulted when R * E fails."""
    backend, adapter = _server(verify_script)
    try:
        effort = 2 ** 20
        nonce, idx = _first_solution(effort, passing=False)
        result = backend.verify(_ctx(), EquixWork(effort=effort, intended_expected_solutions=effort),
                                encode_solution(nonce, idx))
        assert (result.valid, result.reason) == (False, "effort_not_met")
        assert adapter.counters()["verify_calls"] == 0
    finally:
        backend.close()


def test_effort_pass_then_equix_verify_and_both_must_pass():
    backend, adapter = _server()
    try:
        effort = 3
        work = EquixWork(effort=effort, intended_expected_solutions=effort)
        nonce, idx = _first_solution(effort, passing=True)
        ok = backend.verify(_ctx(), work, encode_solution(nonce, idx))
        assert (ok.valid, ok.reason) == (True, "ok")
        assert adapter.counters()["verify_calls"] == 1
        # effort passes (E = 1) but equix_verify rejects: invalid, after exactly one native call
        not_native = tuple(sorted((i + 1) % 65536 for i in idx))
        bad = backend.verify(_ctx(), EquixWork(effort=1, intended_expected_solutions=1),
                             encode_solution(nonce, not_native))
        assert bad.valid is False and bad.reason == "partial_sum_invalid"
        assert adapter.counters()["verify_calls"] == 2
    finally:
        backend.close()
