"""Stateless VDF selector: challenge issuance and verification without per-challenge pending state."""

import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from src.vdf_selector import growth

from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
    DEFAULT_PARAMETER_VERSION,
    MASTER_KEY_SIZE,
    NONCE_ID_SIZE,
    TOKEN_V1_B64URL_LENGTH,
    TOKEN_V1_SIZE,
    UINT32_MAX,
    UINT64_MAX,
    VDF_ALGORITHM_ID,
)
from src.dos.constants import (
    CLIENT_BINDING_STRATEGIES,
    DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES,
    DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH,
    DEFAULT_SCOPE_ID,
)
from src.vdf_selector.crypto_utils import (
    compute_params_id,
    compute_scope_hash,
    compute_client_binding,
    derive_epoch_key,
    derive_vdf_input_x,
    base64url_encode_nopad,
    base64url_decode_nopad,
)
from src.vdf.wesolowski_library import (
    VERIFIERS,
    verify_wesolowski_proof,
    verify_wesolowski_proof_gmpy2,
)
from src.vdf_selector.replay_cache import ReplayCache
from src.vdf_selector.stateless_token import TokenBuilder, TokenParser

# Growth-model names are owned by the canonical growth module; T computation
# is delegated to growth.draw_challenge_t (module-object access by design so
# one monkeypatch on the growth module intercepts every caller).


@dataclass(frozen=True)
class StatelessVerifyResult:
    """Request-local outcome of one stateless proof verification.

    ``authenticated_t`` is the token's difficulty T, set only once the token
    HMAC has verified (None for every rejection before that point).
    ``reject_reason`` is a stable machine-readable code (the matching
    ``reject_<code>_total`` metric name without prefix/suffix), None when
    ``accepted`` is True.
    """

    accepted: bool
    elapsed_s: float
    authenticated_t: Optional[int]
    reject_reason: Optional[str]


class StatelessVDFSelector:

    def __init__(
        self,
        n: int,
        g: int,
        master_key: bytes,
        logger: logging.Logger,
        *,
        min_difficulty_t: int,
        max_difficulty_t: int,
        scope_id: str = DEFAULT_SCOPE_ID,
        epoch_duration: int = DEFAULT_EPOCH_DURATION_SECONDS,
        accepted_epoch_count: int = DEFAULT_ACCEPTED_EPOCH_COUNT,
        policy_version: int = 1,
        parameter_version: int = DEFAULT_PARAMETER_VERSION,
        algorithm_id: bytes = VDF_ALGORITHM_ID,
        time_fn: Callable[[], float] = time.time,
        replay_cache: Optional[ReplayCache] = None,
        growth_model: str = growth.DEFAULT_GROWTH_MODEL,
        randomness_factor: float = 0.0,
        client_binding_strategy: str = "ip-prefix",
        verifier: str = "library",
    ):
        # Step 1: n type
        if isinstance(n, bool) or not isinstance(n, int):
            raise TypeError(f"n must be int, not {type(n).__name__}")
        # Step 2: n > 3
        if n <= 3:
            raise ValueError(f"n must be > 3, got {n}")
        # Step 3: n odd
        if n % 2 == 0:
            raise ValueError(f"n must be odd, got {n}")

        # Step 4: g type only
        if isinstance(g, bool) or not isinstance(g, int):
            raise TypeError(f"g must be int, not {type(g).__name__}")

        # Logger validation (additional constructor contract check)
        if not isinstance(logger, logging.Logger):
            raise TypeError(f"logger must be logging.Logger, not {type(logger).__name__}")

        # Step 5: master_key type
        if not isinstance(master_key, bytes):
            raise TypeError(f"master_key must be bytes, not {type(master_key).__name__}")
        # Step 6: master_key length
        if len(master_key) != MASTER_KEY_SIZE:
            raise ValueError(
                f"master_key must be exactly {MASTER_KEY_SIZE} bytes, got {len(master_key)}"
            )

        # Step 7: epoch_duration type
        if isinstance(epoch_duration, bool) or not isinstance(epoch_duration, int):
            raise TypeError(f"epoch_duration must be int, not {type(epoch_duration).__name__}")
        # Step 8: epoch_duration > 0
        if epoch_duration <= 0:
            raise ValueError(f"epoch_duration must be > 0, got {epoch_duration}")

        # Step 9: accepted_epoch_count type
        if isinstance(accepted_epoch_count, bool) or not isinstance(accepted_epoch_count, int):
            raise TypeError(
                f"accepted_epoch_count must be int, not {type(accepted_epoch_count).__name__}"
            )
        # Step 10: accepted_epoch_count >= 1
        if accepted_epoch_count < 1:
            raise ValueError(f"accepted_epoch_count must be >= 1, got {accepted_epoch_count}")

        # Step 11: min_difficulty_t type
        if isinstance(min_difficulty_t, bool) or not isinstance(min_difficulty_t, int):
            raise TypeError(
                f"min_difficulty_t must be int, not {type(min_difficulty_t).__name__}"
            )
        # Step 12: min_difficulty_t >= 1
        if min_difficulty_t < 1:
            raise ValueError(f"min_difficulty_t must be >= 1, got {min_difficulty_t}")

        # Step 13: max_difficulty_t type
        if isinstance(max_difficulty_t, bool) or not isinstance(max_difficulty_t, int):
            raise TypeError(
                f"max_difficulty_t must be int, not {type(max_difficulty_t).__name__}"
            )
        # Step 14: min <= max
        if min_difficulty_t > max_difficulty_t:
            raise ValueError(
                f"min_difficulty_t ({min_difficulty_t}) must be <= max_difficulty_t ({max_difficulty_t})"
            )
        # Step 15: max <= UINT64_MAX
        if max_difficulty_t > UINT64_MAX:
            raise ValueError(
                f"max_difficulty_t exceeds uint64 ({UINT64_MAX}), got {max_difficulty_t}"
            )

        # Step 16: policy_version type
        if isinstance(policy_version, bool) or not isinstance(policy_version, int):
            raise TypeError(
                f"policy_version must be int, not {type(policy_version).__name__}"
            )
        # Step 17: policy_version range
        if not (0 <= policy_version <= UINT32_MAX):
            raise ValueError(
                f"policy_version must be in [0, {UINT32_MAX}], got {policy_version}"
            )

        # Step 18: parameter_version type
        if isinstance(parameter_version, bool) or not isinstance(parameter_version, int):
            raise TypeError(
                f"parameter_version must be int, not {type(parameter_version).__name__}"
            )
        # Step 19: parameter_version range
        if not (0 <= parameter_version <= UINT32_MAX):
            raise ValueError(
                f"parameter_version must be in [0, {UINT32_MAX}], got {parameter_version}"
            )

        # Step 20: randomness_factor bool rejection
        if isinstance(randomness_factor, bool):
            raise TypeError(
                f"randomness_factor must be int or float, not {type(randomness_factor).__name__}"
            )
        # Step 21: randomness_factor type
        if not isinstance(randomness_factor, (int, float)):
            raise TypeError(
                f"randomness_factor must be int or float, not {type(randomness_factor).__name__}"
            )
        # Step 22: randomness_factor range
        if not (0 <= randomness_factor < 1):
            raise ValueError(f"randomness_factor must be in [0, 1), got {randomness_factor}")

        # Step 23: client_binding_strategy
        if (
            not isinstance(client_binding_strategy, str)
            or client_binding_strategy not in CLIENT_BINDING_STRATEGIES
        ):
            raise ValueError(
                f"client_binding_strategy must be one of "
                f"{sorted(CLIENT_BINDING_STRATEGIES)}, got {client_binding_strategy!r}"
            )

        # Step 24: algorithm_id
        if not isinstance(algorithm_id, bytes):
            raise TypeError(
                f"algorithm_id must be bytes, not {type(algorithm_id).__name__}"
            )
        if len(algorithm_id) == 0:
            raise ValueError("algorithm_id must not be empty")

        # Step 25: scope_id
        if not isinstance(scope_id, str):
            raise TypeError(f"scope_id must be str, not {type(scope_id).__name__}")
        if len(scope_id) == 0:
            raise ValueError("scope_id must not be empty")

        # Step 26: time_fn
        if not callable(time_fn):
            raise TypeError("time_fn must be callable")

        # Step 27: replay_cache
        if replay_cache is not None:
            required_methods = [
                "contains", "has_capacity", "mark_consumed",
                "evict_old_epochs", "entry_count", "epoch_entry_count", "epoch_count",
            ]
            for method_name in required_methods:
                if not callable(getattr(replay_cache, method_name, None)):
                    raise TypeError(
                        f"replay_cache missing required method: {method_name}"
                    )
            if isinstance(replay_cache, ReplayCache):
                if replay_cache.epoch_duration != epoch_duration:
                    raise ValueError(
                        f"replay_cache epoch_duration ({replay_cache.epoch_duration}) "
                        f"does not match selector epoch_duration ({epoch_duration})"
                    )
                if replay_cache.accepted_epoch_count != accepted_epoch_count:
                    raise ValueError(
                        f"replay_cache accepted_epoch_count ({replay_cache.accepted_epoch_count}) "
                        f"does not match selector accepted_epoch_count ({accepted_epoch_count})"
                    )

        # Step 28: growth_model
        if not isinstance(growth_model, str) or growth_model not in growth.SUPPORTED_GROWTH_MODELS:
            raise ValueError(
                f"growth_model must be one of {sorted(growth.SUPPORTED_GROWTH_MODELS)}, "
                f"got {growth_model!r}"
            )

        # Step 29: verifier, the library's or the server-only gmpy2 one (A25-05)
        if verifier not in VERIFIERS:
            raise ValueError(f"verifier must be one of {VERIFIERS}, got {verifier!r}")

        # All validation must complete before attribute assignment
        self._n = n
        self._g = g
        self._master_key = master_key
        self._logger = logger
        self._scope_id = scope_id
        self._epoch_duration = epoch_duration
        self._accepted_epoch_count = accepted_epoch_count
        self._min_difficulty_t = min_difficulty_t
        self._max_difficulty_t = max_difficulty_t
        self._policy_version = policy_version
        self._parameter_version = parameter_version
        self._algorithm_id = algorithm_id
        self._time_fn = time_fn
        self._growth_model = growth_model
        self._randomness_factor = randomness_factor
        self._client_binding_strategy = client_binding_strategy
        self._verifier = verifier

        # --- Replay cache ---
        if replay_cache is not None:
            self._replay_cache = replay_cache
        else:
            self._replay_cache = ReplayCache(
                max_entries_per_epoch=DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH,
                accepted_epoch_count=accepted_epoch_count,
                epoch_duration=epoch_duration,
                time_fn=time_fn,
            )

        # --- Precomputation ---
        self._params_id = compute_params_id(n, algorithm_id, parameter_version)
        self._scope_hash = compute_scope_hash(scope_id)
        self._max_group_element_decimal_digits = len(str(n - 1))

        # --- Metrics ---
        self._metrics: dict[str, int | float] = {
            "tokens_issued_total": 0,
            "proofs_received_total": 0,
            "proofs_accepted_total": 0,
            "reject_proof_too_large_total": 0,
            "reject_bad_format_total": 0,
            "reject_bad_token_b64_length_total": 0,
            "reject_bad_base64_total": 0,
            "reject_bad_token_length_total": 0,
            "reject_bad_token_version_total": 0,
            "reject_stale_epoch_total": 0,
            "reject_future_epoch_total": 0,
            "reject_bad_hmac_total": 0,
            "reject_wrong_policy_total": 0,
            "reject_wrong_params_id_total": 0,
            "reject_bad_difficulty_total": 0,
            "reject_wrong_scope_total": 0,
            "reject_wrong_binding_total": 0,
            "reject_replay_total": 0,
            "reject_cache_full_total": 0,
            "reject_bad_y_pi_format_total": 0,
            "reject_y_pi_out_of_range_total": 0,
            "reject_invalid_vdf_total": 0,
            "reject_mark_consumed_failed_total": 0,
            "cheap_reject_count": 0,
            "cheap_reject_sum_ms": 0.0,
            "vdf_verify_count": 0,
            "vdf_verify_sum_ms": 0.0,
        }
        self._metrics_lock = threading.Lock()

    def _inc(self, key: str, n: int = 1) -> None:
        with self._metrics_lock:
            self._metrics[key] += n

    def _record_cheap_reject(self, key: str, elapsed_ms: float) -> None:
        with self._metrics_lock:
            self._metrics[key] += 1
            self._metrics["cheap_reject_count"] += 1
            self._metrics["cheap_reject_sum_ms"] += elapsed_ms

    def _record_vdf_verify(self, duration_ms: float) -> None:
        with self._metrics_lock:
            self._metrics["vdf_verify_count"] += 1
            self._metrics["vdf_verify_sum_ms"] += duration_ms

    def get_metrics_snapshot(self) -> dict[str, int | float]:
        with self._metrics_lock:
            snapshot = dict(self._metrics)
        snapshot["replay_cache_entries"] = self._replay_cache.entry_count()
        snapshot["replay_cache_epoch_count"] = self._replay_cache.epoch_count()
        return snapshot

    def issue_challenge(self, client_ip: str, active_connections: int) -> tuple[int, bytes]:
        if isinstance(active_connections, bool) or not isinstance(active_connections, int):
            raise TypeError(
                f"active_connections must be int, not {type(active_connections).__name__}"
            )
        if active_connections < 0:
            raise ValueError(f"active_connections must be >= 0, got {active_connections}")
        if active_connections > UINT32_MAX:
            raise ValueError(
                f"active_connections must be <= {UINT32_MAX}, got {active_connections}"
            )

        ts_bucket = int(self._time_fn()) // self._epoch_duration

        # Canonical T pipeline (module-object access; see growth.py). The
        # stateless role bindings: every base role is min_difficulty_t and
        # the logistic ceiling is max_difficulty_t. Bit-identical to the
        # pre-refactor inline implementation (golden fixture equivalence).
        difficulty_t = growth.draw_challenge_t(
            self._growth_model,
            active_connections,
            scale_t=self._min_difficulty_t,
            step_base_t=self._min_difficulty_t,
            logistic_floor_t=self._min_difficulty_t,
            logistic_ceiling_t=self._max_difficulty_t,
            min_t=self._min_difficulty_t,
            max_t=self._max_difficulty_t,
            alpha=self._randomness_factor,
        )

        nonce_id = secrets.token_bytes(NONCE_ID_SIZE)

        client_binding = compute_client_binding(
            client_ip,
            self._client_binding_strategy,
        )

        k_epoch = derive_epoch_key(self._master_key, ts_bucket)

        token_bytes = TokenBuilder.build(
            ts_bucket=ts_bucket,
            nonce_id=nonce_id,
            client_binding=client_binding,
            scope_hash=self._scope_hash,
            params_id=self._params_id,
            difficulty_t=difficulty_t,
            policy_version=self._policy_version,
            epoch_key=k_epoch,
        )

        token_b64 = base64url_encode_nopad(token_bytes)
        challenge_bytes = (token_b64 + "," + str(self._n)).encode("ascii")

        self._logger.debug(
            "Challenge issued: ts_bucket=%d difficulty_t=%d nonce_prefix=%s",
            ts_bucket,
            difficulty_t,
            nonce_id[:4].hex(),
        )

        self._inc("tokens_issued_total")
        return (difficulty_t, challenge_bytes)

    def verify_challenge(self, proof_response: bytes, client_ip: str) -> tuple[bool, float]:
        """Compatibility wrapper: ``(accepted, elapsed_s)`` of verify_challenge_result."""
        result = self.verify_challenge_result(proof_response, client_ip)
        return (result.accepted, result.elapsed_s)

    @staticmethod
    def _reject(
        elapsed: float, authenticated_t: Optional[int], reason: str
    ) -> StatelessVerifyResult:
        return StatelessVerifyResult(
            accepted=False,
            elapsed_s=elapsed,
            authenticated_t=authenticated_t,
            reject_reason=reason,
        )

    def verify_challenge_result(
        self, proof_response: bytes, client_ip: str
    ) -> StatelessVerifyResult:
        if not isinstance(proof_response, bytes):
            raise TypeError("proof_response must be bytes")

        start = time.monotonic()
        # Request-local: set only after the token HMAC authenticates T.
        authenticated_t: Optional[int] = None

        self._inc("proofs_received_total")

        if len(proof_response) > DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_proof_too_large_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "proof_too_large")

        try:
            parts = proof_response.split(b",")
            if len(parts) != 3:
                elapsed = time.monotonic() - start
                self._record_cheap_reject("reject_bad_format_total", elapsed * 1000)
                return self._reject(elapsed, authenticated_t, "bad_format")
            token_b64url = parts[0].decode("ascii")
            _y_str = parts[1].decode("ascii")
            _pi_str = parts[2].decode("ascii")
        except UnicodeDecodeError:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_format_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_format")

        if len(token_b64url) != TOKEN_V1_B64URL_LENGTH:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_token_b64_length_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_token_b64_length")

        try:
            token_bytes = base64url_decode_nopad(token_b64url)
        except (ValueError, TypeError):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_base64_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_base64")

        if len(token_bytes) != TOKEN_V1_SIZE:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_token_length_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_token_length")

        try:
            unverified_token = TokenParser.parse_unverified(token_bytes)
        except ValueError:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_token_version_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_token_version")

        current_epoch = int(self._time_fn()) // self._epoch_duration

        self._replay_cache.evict_old_epochs(current_epoch)

        min_accepted_epoch = current_epoch - (self._accepted_epoch_count - 1)
        if unverified_token.ts_bucket < min_accepted_epoch:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_stale_epoch_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "stale_epoch")
        if unverified_token.ts_bucket > current_epoch:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_future_epoch_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "future_epoch")

        k_epoch = derive_epoch_key(self._master_key, unverified_token.ts_bucket)

        try:
            token = TokenParser.verify_and_parse(token_bytes, k_epoch)
        except ValueError:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_hmac_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_hmac")

        # token fields are authenticated beyond this point
        authenticated_t = token.difficulty_t

        if token.policy_version != self._policy_version:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_wrong_policy_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "wrong_policy")

        if token.params_id != self._params_id:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_wrong_params_id_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "wrong_params_id")

        if not (self._min_difficulty_t <= token.difficulty_t <= self._max_difficulty_t):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_difficulty_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_difficulty")

        if token.scope_hash != self._scope_hash:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_wrong_scope_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "wrong_scope")

        expected_binding = compute_client_binding(client_ip, self._client_binding_strategy)
        if token.client_binding != expected_binding:
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_wrong_binding_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "wrong_binding")

        if self._replay_cache.contains(
            token.ts_bucket, token.nonce_id, token.scope_hash,
            token.params_id, token.policy_version,
        ):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_replay_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "replay")

        if not self._replay_cache.has_capacity(token.ts_bucket):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_cache_full_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "cache_full")

        if (
            len(_y_str) == 0
            or len(_y_str) > self._max_group_element_decimal_digits
            or not _y_str.isdigit()
        ):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_y_pi_format_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_y_pi_format")

        if (
            len(_pi_str) == 0
            or len(_pi_str) > self._max_group_element_decimal_digits
            or not _pi_str.isdigit()
        ):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_bad_y_pi_format_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "bad_y_pi_format")

        y = int(_y_str)
        pi_val = int(_pi_str)

        if not (1 <= y < self._n):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_y_pi_out_of_range_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "y_pi_out_of_range")
        if not (1 <= pi_val < self._n):
            elapsed = time.monotonic() - start
            self._record_cheap_reject("reject_y_pi_out_of_range_total", elapsed * 1000)
            return self._reject(elapsed, authenticated_t, "y_pi_out_of_range")

        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket,
            nonce_id=token.nonce_id,
            client_binding=token.client_binding,
            scope_hash=token.scope_hash,
            params_id=token.params_id,
            policy_version=token.policy_version,
            n=self._n,
        )

        vdf_start = time.monotonic()
        try:
            # the module-level names are looked up here, at call time
            if self._verifier == "gmpy2":
                vdf_valid = verify_wesolowski_proof_gmpy2(self._n, x, token.difficulty_t, y, pi_val)
            else:
                vdf_valid = verify_wesolowski_proof(self._n, x, token.difficulty_t, y, pi_val)
        except Exception as e:
            self._logger.debug("VDF verify exception: %s", type(e).__name__)
            vdf_valid = False
        vdf_duration = time.monotonic() - vdf_start
        self._record_vdf_verify(vdf_duration * 1000)

        if not vdf_valid:
            self._inc("reject_invalid_vdf_total")
            return self._reject(time.monotonic() - start, authenticated_t, "invalid_vdf")

        consumed = self._replay_cache.mark_consumed(
            token.ts_bucket, token.nonce_id, token.scope_hash,
            token.params_id, token.policy_version,
        )

        if not consumed:
            self._logger.warning(
                "Stateless proof rejected after valid VDF verification: "
                "mark_consumed failed; ts_bucket=%d nonce_prefix=%s "
                "difficulty_t=%d policy_version=%d",
                token.ts_bucket,
                token.nonce_id[:4].hex(),
                token.difficulty_t,
                token.policy_version,
            )
            self._inc("reject_mark_consumed_failed_total")
            return self._reject(time.monotonic() - start, authenticated_t, "mark_consumed_failed")

        self._inc("proofs_accepted_total")
        return StatelessVerifyResult(
            accepted=True,
            elapsed_s=time.monotonic() - start,
            authenticated_t=authenticated_t,
            reject_reason=None,
        )
