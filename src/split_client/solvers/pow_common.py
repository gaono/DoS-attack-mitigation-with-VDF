"""The PoW adapter shared by ``hashcash_solver.py`` and ``equix_solver.py``.

Around a registered ``src.pow.backends`` backend it adds only what the client
needs: it builds the backend and loads its calibration record, parses the
``token`` Phase A body with ``src.pow.framing`` and ``src.pow.token``, refuses
a token whose backend id or calibration digest differs from the local ones
(the checks of ``src.pow.client``), calls ``backend.work_params`` and
``backend.solve``, and encodes the Phase B body. The backend provides the
worker, deadline and cancellation; nothing here hashes, searches or verifies.
"""

from src.pow import client as pc
from src.pow.backends import get_backend, parse_backend_options
from src.pow.backends.base import (
    BackendOptionError,
    CalibrationError,
    ChallengeContext,
    NO_OPTIONS,
    UnknownBackendError,
    UnsupportedBackendError,
)
from src.pow.calibration import calibration_digest, load_calibration
from src.pow.framing import parse_phase_a_body
from src.pow.token import TokenError, parse_unverified
from src.split_client.solvers import solve_cpu as sc
from src.split_client.solvers.base import PHASE_SOLVE, _Rejected, _refuse
from src.vdf_selector.crypto_utils import base64url_decode_nopad, base64url_encode_nopad


class PowArm:
    arm = "pow"

    def __init__(self, backend, calibration, *, workers, options=NO_OPTIONS):
        self.backend = backend
        self.calibration = calibration
        self.workers = workers
        self.options = options
        self.local_digest = calibration_digest(calibration)
        self.name = backend.name

    def annotate(self, result):
        result["backend"] = self.backend.name
        result["calibration_id"] = self.calibration.calibration_id
        result["calibration_digest"] = self.local_digest.hex()

    def accept(self, handle, body, result):
        token_b64 = parse_phase_a_body(body)
        if token_b64 is None or token_b64 != handle:
            _refuse(result, pc.REASON_MALFORMED)
        try:
            tok = parse_unverified(base64url_decode_nopad(token_b64))
        except (TokenError, ValueError):
            _refuse(result, pc.REASON_MALFORMED)
        result["token_ts_bucket"] = tok.ts_bucket
        if tok.backend_id != self.backend.wire_id:
            _refuse(result, pc.REASON_CONFIGURATION_ERROR, pc.CENSOR_CONFIGURATION)
        if tok.calibration_digest != self.local_digest:
            result["work_param"] = tok.work_param
            _refuse(result, pc.REASON_CALIBRATION_MISMATCH, pc.CENSOR_CONFIGURATION)
        result["work_param"] = tok.work_param
        try:
            work = self.backend.work_params(tok.work_param, self.calibration.backend_obj)
        except Exception as exc:
            result["outcome"], result["phase"] = pc.REASON_ERROR, PHASE_SOLVE
            result["censoring_class"] = pc.CENSOR_WORKER_ERROR
            result["backend_metrics"] = {"error_class": "backend_contract",
                                         "exception": type(exc).__name__}
            raise _Rejected()
        return token_b64, tok, work

    def solve(self, prepared, deadline, cancel):
        token_b64, tok, work = prepared
        ctx = ChallengeContext(handle=token_b64, challenge_id=tok.challenge_id,
                               work_param=tok.work_param,
                               challenge_payload=tok.challenge_payload)
        return self.backend.solve(ctx, work, workers=self.workers,
                                  deadline_monotonic=deadline, cancel=cancel,
                                  options=self.options)

    def annotate_solve(self, result, metrics):
        """PoW rows leave ``eval_duration_s`` and ``proof_duration_s`` null. A44: the row's
        per-solve CPU fields, from the backend's per-worker lists (called again after the
        drained workers' counts are merged, so the lists cover every worker)."""
        sc.annotate_row(result, metrics)

    def phase_b_body(self, prepared, payload):
        return f"{prepared[0]},{base64url_encode_nopad(payload)}"

    def settle(self):
        """F-03 (campaign fixes, stage 7): wait for the background drain of the last solve (the
        persistent pool returns the first valid solution at once and drains the other workers
        behind it). The client calls it before its end-of-run worker records."""
        wait = getattr(self.backend, "wait_drained", None)
        return wait() if callable(wait) else None

    def complete_solve(self, solve):
        """OPEN-7b (owner, 2026-11-08): ``solve`` with the attempts of the workers drained after it
        returned (the backend's complete_counts; unchanged for a backend without one). The
        client calls it after its Phase B."""
        complete = getattr(self.backend, "complete_counts", None)
        return complete(solve) if callable(complete) else solve

    def start(self):
        self.backend.start()

    def close(self):
        self.backend.close()

    def lifecycle_summary(self):
        return self.backend.lifecycle_summary()


def _build_pow_arm(args, backend_name, *, default_options=None):
    """Returns (arm, None) or (None, error message). ``default_options`` are backend options
    the arm uses unless ``--backend-option`` names the same key."""
    if args.calibration_file is None:
        return None, "--calibration-file is required for a PoW arm"
    try:
        options = parse_backend_options(args.backend_option)
    except ValueError as exc:
        return None, str(exc)
    for key, value in (default_options or {}).items():
        options.setdefault(key, value)
    for key, value in (("workers", args.solver_workers),
                       ("solver_lifecycle", args.solver_lifecycle)):
        if value is not None:
            if key in options:
                return None, f"duplicate --backend-option key '{key}'"
            options[key] = str(value)
    if "role" in options:
        return None, "duplicate --backend-option key 'role'"
    options["role"] = "client"
    try:
        backend = get_backend(backend_name, **options)
    except (UnknownBackendError, UnsupportedBackendError, BackendOptionError) as exc:
        return None, f"backend error: {exc}"
    try:
        calibration = load_calibration(args.calibration_file, backend=backend,
                                       allow_non_experimental=args.allow_test_calibration)
    except CalibrationError as exc:
        return None, f"calibration error: {exc}"
    return PowArm(backend, calibration, workers=args.solver_workers or 1,
                  options=options), None
