"""A2 (batch item W2, finding A25-38): the calibration probes time the real solve path.

Hashcash: probe_hash_rate runs the solver's own job loop from nonce 0 upward, as every real solve
does (HashcashBackend nonce_start 0, worker 0 of 1), and stops through a counting stop closure
after attempts / batch_size batches; attempts must be a multiple of the batch size. At 89ac44c it
started at NONCE_MAX - attempts + 1, nonces a real solve never reaches. The calibration tool runs
the probe in a forked worker that inherits the tool's pinning, as a persistent solver worker
inherits its client's, and records PROBE_METHOD "solver-job-loop/v2".

Equi-X: the probe draws a fresh challenge id, secrets.token_bytes(16) as the PoW selector does, for
every r_sol solve and every latency trial (DLOG E8 round 4).
"""
import hashlib
import json
import os
import sys
from types import SimpleNamespace

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from experiments.scripts.pow_calibration import run_hash_rate  # noqa: E402
from experiments.scripts.pow_equix import pow_equix_probe as equix_probe  # noqa: E402
from src.pow.backends.hashcash import backend as hc  # noqa: E402

ENV_CLASS = "local-development"


def _nonce_of(preimage: bytes) -> int:
    return int.from_bytes(preimage[-hc.NONCE_BYTES:], "big")


@pytest.fixture
def restore_affinity():
    saved = os.sched_getaffinity(0)
    yield
    os.sched_setaffinity(0, saved)


# --------------------------------------------------------------------------- Hashcash probe

@pytest.mark.parametrize("attempts,batch_size", [(4096, 4096), (1024, 512), (21, 7), (8192, 4096)])
def test_the_probe_hashes_nonces_0_to_attempts_minus_1_in_solver_order(attempts, batch_size):
    seen = []

    def counting(data):
        seen.append(_nonce_of(data))
        return hashlib.sha256(data)

    assert hc.probe_hash_rate(counting, b"\x01" * 32, attempts, batch_size=batch_size) > 0
    assert seen == list(range(attempts))


def test_the_probe_runs_the_job_loop_as_a_real_solve_starts_it(monkeypatch):
    calls = []
    real = hc._run_job

    def spy(*args):
        calls.append(args)
        return real(*args)

    monkeypatch.setattr(hc, "_run_job", spy)
    seed = b"\x07" * 32
    assert hc.probe_hash_rate(hashlib.sha256, seed, 1024, batch_size=64) > 0
    (call,) = calls
    (_job_id, worker_index, workers, nonce_start, batch_size, job_seed, target,
     _deadline, _should_stop, hash_fn) = call
    assert nonce_start == hc.HashcashBackend()._nonce_start == 0
    assert (worker_index, workers, batch_size, job_seed, target) == (0, 1, 64, seed, 0)
    assert hash_fn is hashlib.sha256


def test_the_stop_closure_reads_the_shared_stop_value_once_per_batch(monkeypatch):
    """Regression guard (true at 89ac44c too): the per-batch stop check reads a lock-protected
    shared integer, as a persistent worker's does, so the probe pays the solver's per-batch cost."""
    reads = []

    class CountingValue:
        @property
        def value(self):
            reads.append(1)
            return 0

    class Context:
        def Value(self, typecode, init, lock=True):
            assert (typecode, init, lock) == ("Q", 0, True)
            return CountingValue()

    monkeypatch.setattr(hc.multiprocessing, "get_context", lambda *a, **k: Context())
    hc.probe_hash_rate(hashlib.sha256, b"\x02" * 32, 4 * 512, batch_size=512)
    assert len(reads) == 4 + 1  # one before each batch, and the one that ends the job


@pytest.mark.parametrize("attempts,batch_size", [(1, 4096), (1000, 4096), (1000, 512), (4097, 4096)])
def test_the_probe_refuses_attempts_that_are_not_a_multiple_of_the_batch(attempts, batch_size):
    with pytest.raises(ValueError, match="multiple"):
        hc.probe_hash_rate(hashlib.sha256, b"\x00" * 32, attempts, batch_size=batch_size)


# --------------------------------------------------------------------------- calibration tool

def test_the_tool_runs_the_probe_in_a_forked_worker_pinned_like_the_solver(tmp_path, monkeypatch):
    record = tmp_path / "probe_calls.jsonl"
    real = hc.probe_hash_rate

    def spy(hash_fn, seed, attempts, *, batch_size):
        with open(record, "a") as fh:
            fh.write(json.dumps({"pid": os.getpid(), "affinity": sorted(os.sched_getaffinity(0)),
                                 "attempts": attempts, "batch_size": batch_size,
                                 "sha256": hash_fn is hashlib.sha256, "seed_len": len(seed)}) + "\n")
        return real(hash_fn, seed, attempts, batch_size=batch_size)

    monkeypatch.setattr(hc, "probe_hash_rate", spy)
    cpuset = frozenset(os.sched_getaffinity(0))
    row = run_hash_rate.take_sample(0, "measured", 8192, cpuset, batch_size=4096)
    (call,) = [json.loads(line) for line in record.read_text().splitlines()]
    assert call["pid"] != os.getpid()
    assert set(call["affinity"]) == cpuset
    assert (call["attempts"], call["batch_size"], call["sha256"], call["seed_len"]) == (8192, 4096, True, 32)
    assert row["attempts"] == 8192 and row["hashes_per_s"] > 0 and row["wall_s"] > 0
    assert row["cpu_s"] > 0 and row["cpu_wall_ratio"] is not None


def _tool_args(root, run_id, **over):
    args = {"--cpuset": str(sorted(os.sched_getaffinity(0))[0]), "--warmup-samples": "0",
            "--measured-samples": "1", "--attempts-per-sample": "8192", "--output-root": str(root),
            "--run-id": run_id, "--environment-class": ENV_CLASS}
    args.update(over)
    return [x for pair in args.items() for x in pair]


def test_a_tool_run_records_the_v2_probe_method(tmp_path, restore_affinity):
    assert run_hash_rate.main(_tool_args(tmp_path, "a2")) == 0
    probe = json.loads((tmp_path / "calibration" / ENV_CLASS / "a2" / "probe_manifest.json").read_text())
    assert probe["probe_method"] == "solver-job-loop/v2"
    assert probe["status"] == "complete"


@pytest.mark.parametrize("attempts,batch", [("500", None), ("4097", None), ("1000", "512")])
def test_the_tool_refuses_attempts_that_are_not_a_multiple_before_creating_anything(
        tmp_path, restore_affinity, attempts, batch):
    over = {"--attempts-per-sample": attempts}
    if batch is not None:
        over["--batch-size"] = batch
    assert run_hash_rate.main(_tool_args(tmp_path, "a2-bad", **over)) == run_hash_rate.EXIT_USAGE
    assert not (tmp_path / "calibration").exists()


# --------------------------------------------------------------------------- Equi-X probe

def _counting_token_bytes(drawn):
    def token_bytes(n):
        assert n == 16
        value = hashlib.sha256(b"a2-id-%d" % len(drawn)).digest()[:16]
        drawn.append(value)
        return value
    return token_bytes


class _Rows:
    def __init__(self):
        self.rows = []

    def writerow(self, row):
        self.rows.append(row)


def test_r_sol_draws_a_fresh_challenge_id_for_every_solve(monkeypatch):
    drawn, solves = [], []
    monkeypatch.setattr(equix_probe.secrets, "token_bytes", _counting_token_bytes(drawn))

    def fake_examine(_adapter, _handle, prefix, nonce, effort):
        solves.append((prefix, nonce, effort))
        return prefix + equix_probe.nonce_to_bytes(nonce), []

    monkeypatch.setattr(equix_probe, "examine", fake_examine)
    equix_probe.measure_r_sol(object(), object(), 2, 3, _Rows(), [], 0)
    assert len(solves) == equix_probe.WARMUP_SOLVES + 2 * 3
    assert len(drawn) == len(solves) and len(set(drawn)) == len(drawn)
    assert [p for p, _n, _e in solves] == [
        equix_probe.challenge_prefix(equix_probe.HANDLE, cid, equix_probe.PROBE_EFFORT) for cid in drawn]
    assert {n for _p, n, _e in solves} == {0}
    assert {e for _p, _n, e in solves} == {equix_probe.PROBE_EFFORT}


def test_latency_trials_draw_a_fresh_challenge_id_each(monkeypatch):
    drawn, contexts = [], []
    monkeypatch.setattr(equix_probe.secrets, "token_bytes", _counting_token_bytes(drawn))

    class FakeBackend:
        def __init__(self, **_kwargs):
            pass

        def start(self):
            pass

        def close(self):
            pass

        def lifecycle_summary(self):
            return {"start_method": "fork"}

        def solve(self, ctx, _work, *, workers, deadline_monotonic):
            contexts.append(ctx)
            return SimpleNamespace(outcome="solved", solve_wall_s=0.001, solve_cpu_s=0.001,
                                   backend_metrics={"solutions_examined": 1},
                                   solution_payload=b"\x00" * 16)

        def verify(self, _ctx, _work, _payload):
            return SimpleNamespace(valid=True, backend_verify_s=0.0001, reason="ok")

    monkeypatch.setattr(equix_probe, "EquixBackend", FakeBackend)
    equix_probe.measure_latency("compiled", "/nonexistent/libequix.so", [(1, 3), (4, 2)], _Rows(), 10.0)
    ids = [ctx.challenge_id for ctx in contexts]
    assert len(ids) == 5 and ids == drawn and len(set(ids)) == 5
