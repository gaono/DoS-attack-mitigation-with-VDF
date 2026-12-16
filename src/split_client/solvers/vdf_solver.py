"""VDF solver for the unified split client.

The ``src/vdf`` functions ``evaluate_vdf`` and ``generate_wesolowski_proof``
block and cannot be interrupted, so this module runs them, unchanged, in a
worker process to provide the deadline, SIGTERM cancellation, in-worker CPU
time (``time.process_time``, the Hashcash accounting method) and the same
``SolveResult`` contract as the PoW backends. Around the solve it parses the
stateless ``token,N`` challenge body with the ``src.vdf_selector`` token
parser and ``derive_vdf_input_x`` (a stateful ``N,g,T`` body is refused), and
encodes the Phase B body ``token,y,pi``. It adds no VDF computation.

Workers are forked, so ``start()`` must run before the process has threads.
"""

import multiprocessing
import time

from src.pow import client as pc
from src.pow.backends.base import BackendLifecycleError, SolveResult
from src.pow.sched_cpu import current_cpu
from src.split_client.solvers import solve_cpu as sc
from src.split_client.solvers.base import _refuse
from src.vdf_selector.crypto_utils import base64url_decode_nopad

NAME = "vdf-wesolowski"
ARM_VDF = "vdf"
ATTEMPT_UNIT = "squaring"
CPU_ACCOUNTING_METHOD = "worker_process_time"
LIFECYCLES = ("persistent", "per-challenge")
_POLL_S = 0.05


def _worker_main(conn):
    from src.vdf import wesolowski_library as vdf_lib
    while True:
        try:
            job = conn.recv()
        except EOFError:
            return
        if job is None:
            return
        n, x, t = job
        cpu_at_start = current_cpu()  # A44: the CPU the solve starts on (before the timers)
        cpu0 = time.process_time()
        e0 = time.perf_counter()
        y = vdf_lib.evaluate_vdf(n, x, t)
        e1 = time.perf_counter()
        pi, _l = vdf_lib.generate_wesolowski_proof(n, x, t, y)
        p1 = time.perf_counter()
        cpu_s = time.process_time() - cpu0
        # A44: the CPU the solve ends on, read after the timers and the CPU time
        conn.send((y, pi, e1 - e0, p1 - e1, cpu_s, cpu_at_start, current_cpu()))


class VdfSolver:
    """One worker process; ``workers`` is always 1 (squaring is sequential)."""

    name = NAME

    def __init__(self, *, solver_lifecycle="persistent"):
        if solver_lifecycle not in LIFECYCLES:
            raise ValueError(f"solver_lifecycle must be one of {LIFECYCLES}")
        self.solver_lifecycle = solver_lifecycle
        self._ctx = multiprocessing.get_context("fork")
        self._proc = None
        self._conn = None
        self._state = "constructed"
        self._worker_pids = []
        self._restarts = 0

    # -- lifecycle ---------------------------------------------------------------

    def _spawn(self):
        parent, child = self._ctx.Pipe()
        proc = self._ctx.Process(target=_worker_main, args=(child,), daemon=True)
        proc.start()
        child.close()
        self._proc, self._conn = proc, parent
        self._worker_pids.append(proc.pid)

    def _kill(self):
        proc, conn = self._proc, self._conn
        self._proc = self._conn = None
        if conn is not None:
            conn.close()
        if proc is not None:
            if proc.is_alive():
                proc.kill()
            proc.join(5)

    def start(self):
        if self._state != "constructed":
            raise BackendLifecycleError(f"start() in state {self._state}")
        if self.solver_lifecycle == "persistent":
            self._spawn()
        self._state = "started"

    def close(self):
        if self._conn is not None:
            try:
                self._conn.send(None)
            except (OSError, ValueError):
                pass
        if self._proc is not None:
            self._proc.join(2)
        self._kill()
        self._state = "closed"

    def lifecycle_summary(self):
        return {"backend": NAME, "state": self._state, "solver_lifecycle": self.solver_lifecycle,
                "workers": 1, "worker_pids": list(self._worker_pids),
                "worker_restarts": self._restarts}

    # -- solve -------------------------------------------------------------------

    def solve(self, n, x, t, *, deadline_monotonic, cancel=None):
        """Returns a SolveResult whose payload is ``b"<y>,<pi>"`` when solved."""
        if self._state != "started":
            raise BackendLifecycleError(f"solve() in state {self._state}")
        if self._proc is None:
            self._spawn()
        w0 = time.perf_counter()
        self._conn.send((n, x, t))
        outcome = None
        while outcome is None:
            if cancel is not None and cancel.is_set():
                outcome = "cancelled"
            elif time.monotonic() >= deadline_monotonic:
                outcome = "deadline"
            elif self._conn.poll(min(_POLL_S, max(0.0, deadline_monotonic - time.monotonic()))):
                try:
                    y, pi, eval_s, proof_s, cpu_s, cpu_start, cpu_end = self._conn.recv()
                except (EOFError, OSError):
                    outcome = "error"
                    break
                wall = time.perf_counter() - w0
                if self.solver_lifecycle == "per-challenge":
                    self.close_worker()
                return SolveResult(
                    solution_payload=f"{y},{pi}".encode("ascii"), outcome="solved",
                    solve_wall_s=wall, solve_cpu_s=cpu_s, workers=1, attempts_total=t,
                    backend_metrics={"attempt_unit": ATTEMPT_UNIT,
                                     "eval_duration_s": eval_s, "proof_duration_s": proof_s,
                                     "cpu_accounting": CPU_ACCOUNTING_METHOD,
                                     # A44: the worker's CPU at the solve's start and end
                                     "sched_cpu_start_per_worker": [cpu_start],
                                     "sched_cpu_end_per_worker": [cpu_end]})
            elif not self._proc.is_alive():
                outcome = "error"
        # Abandoned or failed: the worker is still squaring (or dead); replace it.
        wall = time.perf_counter() - w0
        self._kill()
        self._restarts += 1
        if self.solver_lifecycle == "persistent" and outcome != "cancelled":
            self._spawn()
        metrics = {"attempt_unit": ATTEMPT_UNIT, "cpu_accounting": CPU_ACCOUNTING_METHOD}
        if outcome == "error":
            metrics["error_class"] = "worker_failure"
        return SolveResult(solution_payload=None, outcome=outcome, solve_wall_s=wall,
                           solve_cpu_s=None, workers=1, attempts_total=None,
                           backend_metrics=metrics)

    def close_worker(self):
        if self._conn is not None:
            try:
                self._conn.send(None)
            except (OSError, ValueError):
                pass
        if self._proc is not None:
            self._proc.join(2)
        self._kill()


class VdfArm:
    arm = ARM_VDF

    def __init__(self, solver):
        from src.vdf_selector.crypto_utils import derive_vdf_input_x
        from src.vdf_selector.stateless_token import TokenParser
        self._derive = derive_vdf_input_x
        self._parse = TokenParser.parse_unverified
        self.solver = solver
        self.workers = 1
        self.name = solver.name

    def annotate(self, result):
        result["backend"] = self.solver.name

    def accept(self, handle, body, result):
        parts = body.split(",")
        if len(parts) == 3:
            # a stateful N,g,T challenge: this client drives stateless servers only
            _refuse(result, pc.REASON_CONFIGURATION_ERROR, pc.CENSOR_CONFIGURATION)
        if len(parts) != 2 or parts[0] != handle:
            _refuse(result, pc.REASON_MALFORMED)
        token_b64, n_str = parts
        try:
            token = self._parse(base64url_decode_nopad(token_b64))
            n = int(n_str)
            x = self._derive(ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                             client_binding=token.client_binding,
                             scope_hash=token.scope_hash, params_id=token.params_id,
                             policy_version=token.policy_version, n=n)
        except (ValueError, TypeError):
            _refuse(result, pc.REASON_MALFORMED)
        result["T"] = token.difficulty_t
        result["work_param"] = token.difficulty_t
        result["token_ts_bucket"] = token.ts_bucket
        return token_b64, n, x, token.difficulty_t

    def solve(self, prepared, deadline, cancel):
        _token, n, x, t = prepared
        return self.solver.solve(n, x, t, deadline_monotonic=deadline, cancel=cancel)

    def annotate_solve(self, result, metrics):
        result["eval_duration_s"] = metrics.get("eval_duration_s")
        result["proof_duration_s"] = metrics.get("proof_duration_s")
        sc.annotate_row(result, metrics)

    def phase_b_body(self, prepared, payload):
        return f"{prepared[0]},{payload.decode('ascii')}"

    def start(self):
        self.solver.start()

    def close(self):
        self.solver.close()

    def lifecycle_summary(self):
        return self.solver.lifecycle_summary()


def build(args):
    """Returns (solver, None) or (None, error message)."""
    if args.solver_workers not in (None, 1):
        return None, "--arm vdf solves sequentially: --solver-workers must be 1"
    if args.calibration_file is not None or args.backend_option:
        return None, "--calibration-file and --backend-option apply to PoW arms only"
    return VdfArm(VdfSolver(solver_lifecycle=args.solver_lifecycle or "persistent")), None
