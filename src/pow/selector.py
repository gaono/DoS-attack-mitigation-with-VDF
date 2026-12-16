"""StatelessPoWSelector: Phase A issuance and Phase B verification.

Backend-neutral. Escalation flows through the canonical growth pipeline to a
work parameter ``W``; the backend maps ``W`` (plus trusted calibration) to its
own work configuration. Backend challenge/solution data is opaque bytes to
this module. The replay cache is reused unchanged.
"""

import logging
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from src.vdf_selector import growth
from src.vdf_selector.constants import (
    MASTER_KEY_SIZE,
    UINT32_MAX,
    UINT64_MAX,
)
from src.dos.constants import (
    CLIENT_BINDING_STRATEGIES,
    DEFAULT_CLIENT_BINDING_STRATEGY,
    DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES,
    DEFAULT_POLICY_VERSION,
    DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH,
    DEFAULT_SCOPE_ID,
)
from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
)
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    base64url_encode_nopad,
    compute_client_binding,
    compute_scope_hash,
    derive_epoch_key,
)
from src.vdf_selector.replay_cache import ReplayCache
from src.dos.pending_store import compute_handle_digest
from src.pow.backends.base import ChallengeContext, ensure_json_safe, validate_backend_attributes
from src.pow.calibration import CalibrationRecord, calibration_digest
from src.pow.framing import (
    MAX_SOLUTION_B64_LEN,
    MAX_SOLUTION_BYTES,
    MAX_TOKEN_B64_LEN,
    MIN_TOKEN_B64_LEN,
)
from src.pow.token import (
    MAX_PAYLOAD_BYTES,
    MAX_TOKEN_BYTES,
    MIN_TOKEN_BYTES,
    TokenError,
    build_token,
    parse_unverified,
    verify_and_parse,
)


@dataclass(frozen=True)
class IssueResult:
    work_param: int
    token_b64: str
    challenge_bytes: bytes
    backend: str
    calibration_id: str


@dataclass(frozen=True)
class VerifyOutcome:
    accepted: bool
    elapsed_s: float
    reason: str
    work_param: Optional[int]
    backend: str
    calibration_id: str
    backend_verify_s: Optional[float]
    backend_metrics: dict = field(default_factory=dict)


_METRIC_KEYS = (
    "solutions_received_total", "solutions_accepted_total",
    "reject_solution_too_large_total", "reject_bad_format_total",
    "reject_bad_token_b64_length_total", "reject_bad_base64_total",
    "reject_bad_token_length_total", "reject_bad_token_magic_or_version_total",
    "reject_stale_epoch_total", "reject_future_epoch_total",
    "reject_bad_hmac_total", "reject_wrong_backend_total",
    "reject_wrong_policy_total", "reject_wrong_calibration_total",
    "reject_bad_work_param_total", "reject_wrong_scope_total",
    "reject_wrong_binding_total", "reject_bad_payload_total",
    "reject_replay_total", "reject_cache_full_total",
    "reject_bad_solution_format_total", "reject_invalid_solution_total",
    "backend_native_failure_total", "backend_verify_exception_total",
    "reject_consumed_race_total", "tokens_issued_total",
    "issue_failures_total",
)


class StatelessPoWSelector:

    def __init__(self, backend, calibration, master_key: bytes,
                 logger: logging.Logger, *,
                 min_work_param: int, max_work_param: int,
                 scope_id: str = DEFAULT_SCOPE_ID,
                 epoch_duration: int = DEFAULT_EPOCH_DURATION_SECONDS,
                 accepted_epoch_count: int = DEFAULT_ACCEPTED_EPOCH_COUNT,
                 policy_version: int = DEFAULT_POLICY_VERSION,
                 time_fn: Callable[[], float] = time.time,
                 replay_cache: Optional[ReplayCache] = None,
                 growth_model: str = growth.DEFAULT_GROWTH_MODEL,
                 randomness_factor: float = 0.0,
                 client_binding_strategy: str = DEFAULT_CLIENT_BINDING_STRATEGY):
        # backend: basic runtime attribute validation (section 7, layer 1).
        # solution_max_bytes is a RAW byte count and is capped by the raw byte
        # cap MAX_SOLUTION_BYTES (1024), never by the encoded length cap.
        validate_backend_attributes(
            backend, max_payload_bytes=MAX_PAYLOAD_BYTES,
            max_solution_bytes=MAX_SOLUTION_BYTES)

        if not isinstance(logger, logging.Logger):
            raise TypeError(f"logger must be logging.Logger, not {type(logger).__name__}")

        if not isinstance(master_key, bytes):
            raise TypeError(f"master_key must be bytes, not {type(master_key).__name__}")
        if len(master_key) != MASTER_KEY_SIZE:
            raise ValueError(f"master_key must be exactly {MASTER_KEY_SIZE} bytes")

        if isinstance(epoch_duration, bool) or not isinstance(epoch_duration, int):
            raise TypeError("epoch_duration must be int")
        if epoch_duration <= 0:
            raise ValueError(f"epoch_duration must be > 0, got {epoch_duration}")

        if isinstance(accepted_epoch_count, bool) or not isinstance(accepted_epoch_count, int):
            raise TypeError("accepted_epoch_count must be int")
        if accepted_epoch_count < 1:
            raise ValueError(f"accepted_epoch_count must be >= 1, got {accepted_epoch_count}")

        for name, value in (("min_work_param", min_work_param), ("max_work_param", max_work_param)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be int")
        if min_work_param < 1:
            raise ValueError(f"min_work_param must be >= 1, got {min_work_param}")
        if min_work_param > max_work_param:
            raise ValueError(f"min_work_param ({min_work_param}) must be <= max_work_param ({max_work_param})")
        if max_work_param > UINT64_MAX:
            raise ValueError(f"max_work_param exceeds uint64, got {max_work_param}")

        if isinstance(policy_version, bool) or not isinstance(policy_version, int):
            raise TypeError("policy_version must be int")
        if not (0 <= policy_version <= UINT32_MAX):
            raise ValueError(f"policy_version must be in [0, {UINT32_MAX}]")

        if isinstance(randomness_factor, bool) or not isinstance(randomness_factor, (int, float)):
            raise TypeError("randomness_factor must be int or float")
        if not (0 <= randomness_factor < 1):
            raise ValueError(f"randomness_factor must be in [0, 1), got {randomness_factor}")

        if not isinstance(client_binding_strategy, str) or client_binding_strategy not in CLIENT_BINDING_STRATEGIES:
            raise ValueError(
                f"client_binding_strategy must be one of {sorted(CLIENT_BINDING_STRATEGIES)}")

        if not isinstance(scope_id, str) or len(scope_id) == 0:
            raise ValueError("scope_id must be a non-empty str")

        if not callable(time_fn):
            raise TypeError("time_fn must be callable")

        if not isinstance(growth_model, str) or growth_model not in growth.SUPPORTED_GROWTH_MODELS:
            raise ValueError(
                f"growth_model must be one of {sorted(growth.SUPPORTED_GROWTH_MODELS)}")

        if not isinstance(calibration, CalibrationRecord):
            raise ValueError("calibration must be a CalibrationRecord")
        if calibration.backend != backend.name:
            raise ValueError(
                f"calibration record is for backend {calibration.backend!r}, "
                f"selector uses {backend.name!r}")
        if calibration.backend_obj is None:
            raise ValueError("calibration.backend_obj must not be None")

        self._backend = backend
        self._calibration = calibration
        self._master_key = master_key
        self._logger = logger
        self._min_work_param = min_work_param
        self._max_work_param = max_work_param
        self._scope_id = scope_id
        self._epoch_duration = epoch_duration
        self._accepted_epoch_count = accepted_epoch_count
        self._policy_version = policy_version
        self._time_fn = time_fn
        self._growth_model = growth_model
        self._randomness_factor = randomness_factor
        self._client_binding_strategy = client_binding_strategy

        self._scope_hash = compute_scope_hash(scope_id)
        self._calibration_digest = calibration_digest(calibration)
        self._backend_wire_id = backend.wire_id
        self._backend_calibration = calibration.backend_obj

        if replay_cache is not None:
            self._replay_cache = replay_cache
        else:
            self._replay_cache = ReplayCache(
                max_entries_per_epoch=DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH,
                accepted_epoch_count=accepted_epoch_count,
                epoch_duration=epoch_duration,
                time_fn=time_fn,
            )

        self._metrics = {k: 0 for k in _METRIC_KEYS}
        self._metrics["cheap_reject_count"] = 0
        self._metrics["cheap_reject_sum_ms"] = 0.0
        self._metrics["backend_verify_count"] = 0
        self._metrics["backend_verify_sum_ms"] = 0.0
        self._metrics_lock = threading.Lock()

    # -- metrics -------------------------------------------------------------

    def _inc(self, key, n=1):
        with self._metrics_lock:
            self._metrics[key] += n

    def _record_cheap_reject(self, key, elapsed_ms):
        with self._metrics_lock:
            self._metrics[key] += 1
            self._metrics["cheap_reject_count"] += 1
            self._metrics["cheap_reject_sum_ms"] += elapsed_ms

    def _record_backend_verify(self, duration_ms):
        with self._metrics_lock:
            self._metrics["backend_verify_count"] += 1
            self._metrics["backend_verify_sum_ms"] += duration_ms

    def get_metrics_snapshot(self):
        """Return a copy of the counters plus replay-cache gauges.

        Consistency (documented, weak): the counter dictionary is copied
        atomically under ``_metrics_lock``; the replay-cache gauges are read
        afterwards under the cache's own lock. The two observations are
        therefore not one atomic snapshot (a redemption may complete between
        them). The approved plan does not require exact pairing, and taking
        both locks together would introduce a lock-ordering hazard with
        ``mark_consumed`` for no analytical benefit; every counter individually
        is always exact and monotone.
        """
        with self._metrics_lock:
            snap = dict(self._metrics)
        snap["replay_cache_entries"] = self._replay_cache.entry_count()
        snap["replay_cache_epoch_count"] = self._replay_cache.epoch_count()
        snap["backend"] = self._backend.name
        snap["calibration_id"] = self._calibration.calibration_id
        return snap

    # -- Phase A -------------------------------------------------------------

    def issue_challenge(self, client_ip: str, escalation: int) -> IssueResult:
        if isinstance(escalation, bool) or not isinstance(escalation, int):
            raise TypeError(f"escalation must be int, not {type(escalation).__name__}")
        if escalation < 0:
            raise ValueError(f"escalation must be >= 0, got {escalation}")
        if escalation > UINT32_MAX:
            raise ValueError(f"escalation must be <= {UINT32_MAX}, got {escalation}")

        ts_bucket = int(self._time_fn()) // self._epoch_duration

        work_param = growth.draw_challenge_t(
            self._growth_model, escalation,
            scale_t=self._min_work_param, step_base_t=self._min_work_param,
            logistic_floor_t=self._min_work_param,
            logistic_ceiling_t=self._max_work_param,
            min_t=self._min_work_param, max_t=self._max_work_param,
            alpha=self._randomness_factor,
        )
        if not (self._min_work_param <= work_param <= self._max_work_param):
            raise RuntimeError(
                f"work_param {work_param} outside [{self._min_work_param}, {self._max_work_param}]")

        try:
            backend_work = self._backend.work_params(work_param, self._backend_calibration)
            challenge_id = secrets.token_bytes(16)
            client_binding = compute_client_binding(client_ip, self._client_binding_strategy)
            challenge_payload = self._backend.build_challenge_payload(challenge_id, backend_work)
            if len(challenge_payload) > self._backend.challenge_payload_max_bytes:
                raise ValueError("backend challenge_payload exceeds its declared max")
        except Exception as exc:
            self._logger.error("PoW issuance failed: %s: %s", type(exc).__name__, exc)
            self._inc("issue_failures_total")
            raise

        k_epoch = derive_epoch_key(self._master_key, ts_bucket)
        token_bytes = build_token(
            self._backend_wire_id, ts_bucket, self._policy_version,
            self._scope_hash, client_binding, challenge_id, work_param,
            self._calibration_digest, challenge_payload, k_epoch,
        )
        token_b64 = base64url_encode_nopad(token_bytes)
        from src.pow.framing import build_pow_challenge_response
        challenge_bytes = build_pow_challenge_response(token_b64)

        self._logger.debug(
            "Challenge issued: ts_bucket=%d work_param=%d backend=%s calibration=%s challenge_prefix=%s",
            ts_bucket, work_param, self._backend.name, self._calibration.calibration_id,
            challenge_id[:4].hex())
        self._inc("tokens_issued_total")
        return IssueResult(work_param, token_b64, challenge_bytes,
                           self._backend.name, self._calibration.calibration_id)

    # -- Phase B -------------------------------------------------------------

    def _outcome(self, accepted, start, reason, work_param=None,
                 backend_verify_s=None, backend_metrics=None):
        return VerifyOutcome(
            accepted=accepted, elapsed_s=time.monotonic() - start, reason=reason,
            work_param=work_param, backend=self._backend.name,
            calibration_id=self._calibration.calibration_id,
            backend_verify_s=backend_verify_s,
            backend_metrics=backend_metrics or {},
        )

    def verify_challenge(self, redemption_payload: bytes, client_ip: str) -> VerifyOutcome:
        if not isinstance(redemption_payload, bytes):
            raise TypeError("redemption_payload must be bytes")
        start = time.monotonic()
        self._inc("solutions_received_total")

        def cheap(key, reason):
            self._record_cheap_reject(key, (time.monotonic() - start) * 1000)
            return self._outcome(False, start, reason)

        # 1. size cap
        if len(redemption_payload) > DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES:
            return cheap("reject_solution_too_large_total", "solution_too_large")
        # 2. exactly two comma fields, ASCII
        try:
            parts = redemption_payload.split(b",")
            if len(parts) != 2:
                return cheap("reject_bad_format_total", "bad_format")
            token_b64 = parts[0].decode("ascii")
            solution_b64 = parts[1].decode("ascii")
        except UnicodeDecodeError:
            return cheap("reject_bad_format_total", "bad_format")
        # 3. token b64 length
        if not (MIN_TOKEN_B64_LEN <= len(token_b64) <= MAX_TOKEN_B64_LEN):
            return cheap("reject_bad_token_b64_length_total", "bad_token_b64_length")
        # 4. base64url decode
        try:
            token_bytes = base64url_decode_nopad(token_b64)
        except (ValueError, TypeError):
            return cheap("reject_bad_base64_total", "bad_base64")
        # 5. decoded length
        if not (MIN_TOKEN_BYTES <= len(token_bytes) <= MAX_TOKEN_BYTES):
            return cheap("reject_bad_token_length_total", "bad_token_length")
        # 6. structural parse (magic/version/backend_id!=0/payload_len)
        try:
            unverified = parse_unverified(token_bytes)
        except TokenError:
            return cheap("reject_bad_token_magic_or_version_total", "bad_token_magic_or_version")

        current_epoch = int(self._time_fn()) // self._epoch_duration
        self._replay_cache.evict_old_epochs(current_epoch)
        # 7. stale
        min_accepted = current_epoch - (self._accepted_epoch_count - 1)
        if unverified.ts_bucket < min_accepted:
            return cheap("reject_stale_epoch_total", "stale_epoch")
        # 8. future
        if unverified.ts_bucket > current_epoch:
            return cheap("reject_future_epoch_total", "future_epoch")
        # 9. HMAC
        k_epoch = derive_epoch_key(self._master_key, unverified.ts_bucket)
        try:
            token = verify_and_parse(token_bytes, k_epoch)
        except TokenError:
            return cheap("reject_bad_hmac_total", "bad_hmac")

        # authenticated below
        # 10. backend wire id
        if token.backend_id != self._backend_wire_id:
            return cheap("reject_wrong_backend_total", "wrong_backend")
        # 11. policy
        if token.policy_version != self._policy_version:
            return cheap("reject_wrong_policy_total", "wrong_policy")
        # 12. calibration digest
        if token.calibration_digest != self._calibration_digest:
            return cheap("reject_wrong_calibration_total", "wrong_calibration")
        # 13. work param range
        if not (self._min_work_param <= token.work_param <= self._max_work_param):
            return cheap("reject_bad_work_param_total", "bad_work_param")
        # 14. scope
        if token.scope_hash != self._scope_hash:
            return cheap("reject_wrong_scope_total", "wrong_scope")
        # 15. client binding
        expected_binding = compute_client_binding(client_ip, self._client_binding_strategy)
        if token.client_binding != expected_binding:
            return cheap("reject_wrong_binding_total", "wrong_binding")
        # 16. payload length
        if len(token.challenge_payload) > self._backend.challenge_payload_max_bytes:
            return cheap("reject_bad_payload_total", "bad_payload")
        # 17. replay (early)
        if self._replay_cache.contains(token.ts_bucket, token.challenge_id,
                                       token.scope_hash, token.calibration_digest,
                                       token.policy_version):
            return cheap("reject_replay_total", "replay")
        # 18. capacity
        if not self._replay_cache.has_capacity(token.ts_bucket):
            return cheap("reject_cache_full_total", "cache_full")
        # 19. solution format
        if not solution_b64 or len(solution_b64) > MAX_SOLUTION_B64_LEN:
            return cheap("reject_bad_solution_format_total", "bad_solution_format")
        try:
            solution_bytes = base64url_decode_nopad(solution_b64)
        except (ValueError, TypeError):
            return cheap("reject_bad_solution_format_total", "bad_solution_format")
        if len(solution_bytes) > self._backend.solution_max_bytes:
            return cheap("reject_bad_solution_format_total", "bad_solution_format")
        # decode_solution is the sole solution-format validator; its contract
        # allows only ValueError. Any other exception is a backend defect and
        # crosses the same boundary as a raising verify (step 20x): counted
        # once, logged, never escaping, challenge never consumed.
        try:
            self._backend.decode_solution(solution_bytes)
        except ValueError:
            return cheap("reject_bad_solution_format_total", "bad_solution_format")
        except Exception as exc:
            self._inc("backend_verify_exception_total")
            self._logger.error(
                "backend decode_solution exception: %s handle_digest=%s",
                type(exc).__name__, compute_handle_digest(token_b64))
            return self._outcome(False, start, "backend_verify_exception",
                                 work_param=token.work_param,
                                 backend_metrics={"error_class": "backend_verify_exception",
                                                  "exception": type(exc).__name__})

        # 20/20n/20x. backend verification (guarded)
        ctx = ChallengeContext(handle=token_b64, challenge_id=token.challenge_id,
                               work_param=token.work_param,
                               challenge_payload=token.challenge_payload)
        bstart = time.monotonic()
        try:
            backend_work = self._backend.work_params(token.work_param, self._backend_calibration)
            result = self._backend.verify(ctx, backend_work, solution_bytes)
            raised = False
        except Exception as exc:
            raised = True
            result = None
            exc_name = type(exc).__name__
        bdur = (time.monotonic() - bstart) * 1000
        self._record_backend_verify(bdur)
        bverify_s = bdur / 1000.0

        if raised or (result is not None and result.reason == "verify_exception"):
            metrics = {"error_class": "backend_verify_exception"}
            if raised:
                metrics["exception"] = exc_name
            else:
                metrics = dict(result.backend_metrics)
                metrics["error_class"] = "backend_verify_exception"
            self._inc("backend_verify_exception_total")
            self._logger.error(
                "backend verify exception: %s handle_digest=%s",
                metrics.get("exception"), compute_handle_digest(token_b64))
            return self._outcome(False, start, "backend_verify_exception",
                                 work_param=token.work_param, backend_verify_s=bverify_s,
                                 backend_metrics=metrics)

        if not result.valid:
            native_class = result.backend_metrics.get("native_failure_class")
            if native_class is not None:
                # 20n
                self._inc("backend_native_failure_total")
                self._logger.error(
                    "backend native failure class=%s handle_digest=%s",
                    native_class, compute_handle_digest(token_b64))
                return self._outcome(False, start, result.reason,
                                     work_param=token.work_param,
                                     backend_verify_s=bverify_s,
                                     backend_metrics=dict(result.backend_metrics))
            # 20
            self._inc("reject_invalid_solution_total")
            return self._outcome(False, start, result.reason,
                                 work_param=token.work_param, backend_verify_s=bverify_s,
                                 backend_metrics=dict(result.backend_metrics))

        # 21. atomic consume
        consumed = self._replay_cache.mark_consumed(
            token.ts_bucket, token.challenge_id, token.scope_hash,
            token.calibration_digest, token.policy_version)
        if not consumed:
            self._inc("reject_consumed_race_total")
            return self._outcome(False, start, "consumed_race",
                                 work_param=token.work_param, backend_verify_s=bverify_s,
                                 backend_metrics=dict(result.backend_metrics))

        # 22. accept
        self._inc("solutions_accepted_total")
        return self._outcome(True, start, "ok", work_param=token.work_param,
                             backend_verify_s=bverify_s,
                             backend_metrics=dict(result.backend_metrics))
