"""Equi-X tier N (real native library) tests (plan sections 21.0, 21.2-21.6, 21.10, 21.11).

Every test here loads the real ``libequix.so`` named by ``POW_EQUIX_LIBRARY``. The
module is skipped with an explicit reason on a non-Linux or non-x86-64 host, or when
the variable is unset or does not name a file (plan 21.11). Tiers P and F live in
``test_pow_equix.py``.
"""

import hashlib
import json
import os
import platform
import random
import subprocess
import sys
import time

import pytest

from src.pow.backends.base import CalibrationError, ChallengeContext
from src.pow.backends.equix import native
from src.pow.backends.equix.backend import (
    EquixBackend,
    effort_value,
    encode_solution,
    native_challenge,
    nonce_to_bytes,
    order_ok,
    solution_bytes,
)
from src.pow.backends.equix.errors import NativeLibraryUnavailableError
from src.pow.backends.equix.mapping import EquixWork, effort_passes

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
LIBRARY = os.environ.get("POW_EQUIX_LIBRARY")
MODES = ("compiled", "interpreted")
REJECT_REASONS = {"effort_not_met", "order_invalid", "partial_sum_invalid",
                  "final_sum_invalid", "challenge_invalid"}

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux" or platform.machine() != "x86_64",
                       reason="tier N runs on Linux x86-64 only (plan 21.11)"),
    pytest.mark.skipif(not LIBRARY or not os.path.isfile(LIBRARY),
                       reason="POW_EQUIX_LIBRARY is not set to an existing libequix.so (plan 21.11)"),
]


def _ctx(handle="native-h", challenge_id=b"\x11" * 16):
    return ChallengeContext(handle=handle, challenge_id=challenge_id, work_param=1,
                            challenge_payload=b"")


def _adapter():
    adapter = native.NativeAdapter()
    adapter.load(LIBRARY)
    return adapter


def _alloc(adapter, flags):
    status, handle = adapter.alloc(flags)
    assert status == native.ALLOC_OK, status
    return handle


@pytest.fixture
def server():
    backends = {}

    def _make(mode):
        b = EquixBackend(hashx_mode=mode, role="server")
        b.start()
        backends.setdefault(mode, []).append(b)
        return b
    yield _make
    for items in backends.values():
        for b in items:
            b.close()


@pytest.fixture
def client():
    made = []

    def _make(mode, **options):
        b = EquixBackend(hashx_mode=mode, **options)
        b.start()
        made.append(b)
        return b
    yield _make
    for b in made:
        b.close()


# --- 21.2 load and identity ----------------------------------------------------------

def test_native_library_identity():
    adapter = _adapter()
    ident = adapter.identity()
    with open(LIBRARY, "rb") as fh:
        assert ident["so_sha256"] == hashlib.sha256(fh.read()).hexdigest()
    assert ident["library_path_kind"] == "file"
    assert ident["library_path"] == os.path.realpath(LIBRARY)
    assert ident["abi_mirror_sizeof_solution"] == 2 * native.EQUIX_NUM_IDX
    assert ident["abi_revision"] == native.ABI_REVISION


@pytest.mark.parametrize("mode", MODES)
def test_native_context_allocates_in_each_mode(mode):
    adapter = _adapter()
    for flags in (native.EQUIX_CTX_VERIFY, native.EQUIX_CTX_SOLVE):
        adapter.free(_alloc(adapter, flags | native.mode_flags(mode)))
    counters = adapter.counters()
    assert counters["allocations"] == counters["frees"] == 2


def test_native_backend_records_environment_source():
    b = EquixBackend(hashx_mode="compiled")
    summary = b.lifecycle_summary()
    assert summary["library_path_source"] == "environment"
    assert summary["library_path_kind"] == "file"
    assert summary["library_path"] == os.path.realpath(LIBRARY)
    b.close()


def test_native_non_library_file_is_unavailable(tmp_path):
    fake = tmp_path / "libequix.so"
    fake.write_bytes(b"not an ELF shared object")
    with pytest.raises(NativeLibraryUnavailableError):
        EquixBackend(hashx_mode="compiled", library_path=str(fake))


def test_native_missing_library_is_unavailable(tmp_path):
    with pytest.raises(NativeLibraryUnavailableError):
        EquixBackend(hashx_mode="compiled", library_path=str(tmp_path / "absent.so"))


# --- 21.4 / 21.5 challenge distinctness and order differential ----------------------

def test_native_outputs_differ_across_pairs():
    adapter = _adapter()
    handle = _alloc(adapter, native.EQUIX_CTX_SOLVE | native.EQUIX_CTX_COMPILE)
    rng = random.Random(20260930)
    outputs = []
    try:
        for _ in range(100):
            c = native_challenge("h", rng.randbytes(16), 1, rng.randbytes(16))
            outputs.append(tuple(adapter.solve(handle, c)))
    finally:
        adapter.free(handle)
    solved = [o for o in outputs if o]  # a zero-solution challenge returns ()
    assert len(solved) >= 50 and len(set(solved)) == len(solved)


def test_native_order_differential():
    adapter = _adapter()
    handle = _alloc(adapter, native.EQUIX_CTX_VERIFY | native.EQUIX_CTX_COMPILE)
    rng = random.Random(31_24)
    challenge = native_challenge("h", b"\x22" * 16, 1, nonce_to_bytes(7))
    mismatches = 0
    try:
        for i in range(100_000):
            if i % 2:
                idx = [rng.randrange(1 << 16) for _ in range(8)]
            else:  # bias half the cases towards ordered arrays so both branches are exercised
                idx = sorted(rng.randrange(1 << 16) for _ in range(8))
                if rng.random() < 0.5:
                    j = rng.randrange(7)
                    idx[j], idx[j + 1] = idx[j + 1], idx[j]
            native_order = adapter.verify(handle, challenge, idx) != native.EQUIX_ORDER
            mismatches += order_ok(tuple(idx)) != native_order
    finally:
        adapter.free(handle)
    assert mismatches == 0


def test_native_dummy_zero_array_is_order_valid():
    adapter = _adapter()
    handle = _alloc(adapter, native.EQUIX_CTX_SOLVE | native.EQUIX_CTX_COMPILE)
    try:
        c = next(c for c in (native_challenge("h", b"\x33" * 16, 1, nonce_to_bytes(n))
                             for n in range(64)) if adapter.solve(handle, c))  # has a solution
        assert adapter.verify(handle, c, [0] * 8) in (native.EQUIX_PARTIAL_SUM,
                                                     native.EQUIX_FINAL_SUM)
    finally:
        adapter.free(handle)


# --- 21.6 solve and verify ----------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("effort", [1, 8])
def test_native_solve_is_accepted(mode, effort, client, server):
    ctx, work = _ctx(), EquixWork(effort=effort, intended_expected_solutions=effort)
    r = client(mode).solve(ctx, work, workers=1, deadline_monotonic=time.monotonic() + 60)
    assert r.outcome == "solved", r.backend_metrics
    v = server(mode).verify(ctx, work, r.solution_payload)
    assert (v.valid, v.reason) == (True, "ok")
    assert v.backend_metrics["native_result"] == "EQUIX_OK"


def test_native_modes_cross_verify(server):
    ctx, work = _ctx(), EquixWork(effort=4, intended_expected_solutions=4)
    results = {}
    for mode in MODES:  # one client at a time: a live pool's queue thread must not see a fork
        b = EquixBackend(hashx_mode=mode)
        b.start()
        results[mode] = b.solve(ctx, work, workers=1, deadline_monotonic=time.monotonic() + 60)
        b.close()
    compiled, interpreted = results["compiled"], results["interpreted"]
    assert compiled.solution_payload == interpreted.solution_payload
    assert server("interpreted").verify(ctx, work, compiled.solution_payload).valid
    assert server("compiled").verify(ctx, work, interpreted.solution_payload).valid


def test_native_single_bit_flips_are_rejected(client, server):
    ctx, work = _ctx(), EquixWork(effort=1, intended_expected_solutions=1)
    payload = client("compiled").solve(ctx, work, workers=1,
                                       deadline_monotonic=time.monotonic() + 60).solution_payload
    verifier = server("compiled")
    reasons = set()
    for bit in range(8 * len(payload)):
        flipped = bytearray(payload)
        flipped[bit // 8] ^= 1 << (bit % 8)
        v = verifier.verify(ctx, work, bytes(flipped))
        assert not v.valid and v.reason in REJECT_REASONS, (bit, v.reason)
        reasons.add(v.reason)
    assert "order_invalid" in reasons or "partial_sum_invalid" in reasons


def test_native_rejects_solution_for_other_challenge(client, server):
    work = EquixWork(effort=1, intended_expected_solutions=1)
    payload = client("compiled").solve(_ctx(), work, workers=1,
                                       deadline_monotonic=time.monotonic() + 60).solution_payload
    verifier = server("compiled")
    for other in (_ctx(handle="other-h"), _ctx(challenge_id=b"\x12" * 16)):
        v = verifier.verify(other, work, payload)
        assert not v.valid and v.reason in REJECT_REASONS
    for bad in (payload[:-1], payload + b"\x00", b""):
        assert verifier.verify(_ctx(), work, bad).reason == "bad_solution_length"


def test_native_effort_is_enforced_before_native_verify(client, server):
    ctx = _ctx()
    low = EquixWork(effort=1, intended_expected_solutions=1)
    payload = client("compiled").solve(ctx, low, workers=1,
                                       deadline_monotonic=time.monotonic() + 60).solution_payload
    nonce, s_bytes = payload[:16], payload[16:]
    high = next(e for e in (2 ** 16, 2 ** 20, 2 ** 24)
                if not effort_passes(effort_value(native_challenge(ctx.handle, ctx.challenge_id,
                                                                   e, nonce), s_bytes), e))
    v = server("compiled").verify(ctx, EquixWork(effort=high, intended_expected_solutions=high),
                                  payload)
    assert v.reason == "effort_not_met" and "native_result" not in v.backend_metrics


@pytest.mark.parametrize("mode", MODES)
def test_native_solver_determinism(mode):
    adapter = _adapter()
    flags = native.EQUIX_CTX_SOLVE | native.mode_flags(mode)
    first, second = _alloc(adapter, flags), _alloc(adapter, flags)
    same_order = True
    try:
        for n in range(20):
            c = native_challenge("det", b"\x44" * 16, 1, nonce_to_bytes(n))
            runs = [adapter.solve(h, c) for h in (first, second, first)]
            assert all(sorted(r) == sorted(runs[0]) for r in runs), n  # content: mandatory
            same_order &= all(r == runs[0] for r in runs)
    finally:
        adapter.free(first)
        adapter.free(second)
    print(f"solver return order identical across contexts/calls ({mode}): {same_order}")


@pytest.mark.parametrize("workers", [2])
def test_native_parallel_winner_is_in_reporting_partition(workers, client, server):
    ctx, work = _ctx(), EquixWork(effort=16, intended_expected_solutions=16)
    b = client("compiled", workers=workers)
    for _ in range(3):
        r = b.solve(ctx, work, workers=workers, deadline_monotonic=time.monotonic() + 60)
        assert r.outcome == "solved", r.backend_metrics
        nonce = int.from_bytes(r.solution_payload[:16], "little")
        assert nonce % workers == r.backend_metrics["winner_worker"]
        assert server("compiled").verify(ctx, work, r.solution_payload).valid


def test_native_repeated_solve_smoke():
    adapter = _adapter()
    handle = _alloc(adapter, native.EQUIX_CTX_SOLVE | native.EQUIX_CTX_COMPILE)
    verify = _alloc(adapter, native.EQUIX_CTX_VERIFY | native.EQUIX_CTX_COMPILE)
    total = 0
    try:
        for n in range(1000):
            c = native_challenge("smoke", b"\x55" * 16, 1, nonce_to_bytes(n))
            sols = adapter.solve(handle, c)
            total += len(sols)
            for s in sols:
                assert adapter.verify(verify, c, s) == native.EQUIX_OK
    finally:
        adapter.free(handle)
        adapter.free(verify)
    assert 1.5 < total / 1000 < 2.5  # upstream: "2 solutions on average" per nonce (S1)


def test_native_encoded_solution_round_trip(client):
    ctx, work = _ctx(), EquixWork(effort=1, intended_expected_solutions=1)
    r = client("compiled").solve(ctx, work, workers=1, deadline_monotonic=time.monotonic() + 60)
    b = EquixBackend(hashx_mode="compiled")
    decoded = b.decode_solution(r.solution_payload)
    assert encode_solution(decoded.nonce, decoded.indices) == r.solution_payload
    assert solution_bytes(decoded.indices) == r.solution_payload[16:]
    b.close()


# --- 7.2 / 8.6 calibration binds the real identity ---------------------------------

def test_native_calibration_binds_real_identity(make_equix_calibration):
    b = EquixBackend(hashx_mode="compiled")
    record = make_equix_calibration(b)
    assert record.backend_obj.library_so_sha256 == b.lifecycle_summary()["library_so_sha256"]
    with pytest.raises(CalibrationError):
        make_equix_calibration(b, mutate=lambda r: r["backend_payload"]["library"].update(
            so_sha256="0" * 64), name="wrong_sha.json")
    with pytest.raises(CalibrationError):
        make_equix_calibration(b, mutate=lambda r: r["backend_payload"]["runtime"].update(
            hashx_mode="interpreted"), name="wrong_mode.json")
    b.close()


# --- 21.10 registry: package and native library available (state 3) ----------------

def test_native_registry_returns_real_backend():
    code = ("import json, sys\n"
            "from src.pow.backends import get_backend\n"
            "b = get_backend('equix', hashx_mode='compiled')\n"
            "print(json.dumps({'wire_id': b.wire_id, 'name': b.name,"
            " 'hashcash': sorted(m for m in sys.modules if m.startswith('src.pow.backends.hashcash'))}))\n"
            "b.close()\n")
    env = dict(os.environ, PYTHONPATH=PROJECT_ROOT)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=PROJECT_ROOT, env=env, timeout=60, check=True)
    result = json.loads(out.stdout.strip().splitlines()[-1])
    assert result == {"wire_id": 2, "name": "equix-hashx", "hashcash": []}


def test_probe_record_round_trips_with_the_real_library(tmp_path):
    """F-07 (tier N): the E6 probe run against the real library writes a record that
    load_calibration accepts (no fallback; real solves verified by the probe), with the
    library provenance recorded without the home directory."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    from src.pow.backends.equix import mapping
    from src.pow.calibration import load_calibration
    vdf = tmp_path / "vdf.json"
    vdf.write_text(json.dumps({"calibration_id": "vdf-synthetic-test",
                               "backend_payload": {"c_vdf_s_per_squaring": "0.0000096"}}))
    out, cid = tmp_path / "run", "equix-native-roundtrip"
    rc = probe.main(["--library", LIBRARY, "--mode", "compiled", "--calibration-id", cid,
                     "--out-dir", str(out), "--vdf-record", str(vdf), "--samples", "2",
                     "--solves-per-sample", "10", "--context-init-count", "1",
                     "--verify-samples", "1", "--verify-calls", "5", "--latency-grid", "1:2",
                     "--skip", "effort,invalid"])
    assert rc == 0
    record = json.loads((out / f"{cid}.json").read_text())
    library = record["backend_payload"]["library"]
    with open(LIBRARY, "rb") as f:
        assert library["so_sha256"] == hashlib.sha256(f.read()).hexdigest()
    assert library["abi_revision"] == record["backend_payload"]["abi"]["revision"] \
        == native.ABI_REVISION
    assert library["library_path"] == probe.recordable_path(os.path.realpath(LIBRARY))
    assert library["library_path_source"] == "backend_option"
    assert os.path.expanduser("~") not in json.dumps(library)
    mapping.validate_payload(record["backend_payload"])
    backend = EquixBackend(hashx_mode="compiled", role="server")
    try:
        loaded = load_calibration(str(out / f"{cid}.json"), backend=backend,
                                  allow_non_experimental=True)
    finally:
        backend.close()
    report = json.loads((out / f"{cid}_probe_report.json").read_text())
    assert loaded.digest.hex() == report["calibration_digest"]
    # two end-to-end solves at E=1, each verified by a server-role backend in the probe
    assert (report["latency"]["1"]["count"], report["latency"]["1"]["solved"]) == (2, 2)
