# src/vdf_selector/stateful_vdf_selector.py: VDF Service that manages all VDF calculations,
# including configurable growth models and a randomness factor for the time parameter.

import logging
import sys
import os
import threading
from typing import Optional, Tuple, Dict

from src.vdf_selector import growth
from src.vdf_selector.crypto_utils import (
    compute_params_id,
    compute_scope_hash,
    derive_vdf_input_x,
)

# --- VDF Library Import ---
# This complex import logic handles running the script from different locations
# (e.g., as a module or as a standalone script).
try:
    from src.vdf import wesolowski_library as vdf_lib
except ImportError:
    PACKAGE_PARENT = '..'
    SCRIPT_DIR = os.path.dirname(os.path.realpath(os.path.join(os.getcwd(), os.path.expanduser(__file__))))
    sys.path.append(os.path.normpath(os.path.join(SCRIPT_DIR, PACKAGE_PARENT)))
    try:
        from vdf import wesolowski_library as vdf_lib
    except ImportError as e:
        # If the VDF library cannot be imported, it's a fatal error.
        sys.stderr.write(f"FATAL: Could not import wesolowski_library. Error: {e}\n")
        sys.exit(1)

# --- Constants ---
# Shared difficulty envelope: authoritative in the growth module (R15);
# re-exported here (and via the compatibility shim) for existing importers.
from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T, MAX_TIME_PARAMETER

# Stateful adaptive-base policy (mode policy, deliberately NOT shared
# growth mathematics -- the stateless selector has no adaptive base).
MAX_BASE_T_MULTIPLIER = 8
LOAD_THRESHOLD_HIGH = 10  # Num flagged IPs to trigger difficulty increase
LOAD_THRESHOLD_LOW = 3  # Num flagged IPs to trigger difficulty decrease

# Per-challenge VDF input (decision log N-01). The server derives
# each challenge's input from a fresh nonce and the client binding with the
# stateless protocol's hash-to-Z_N* mapping; this scope label, with ts_bucket 0
# and policy version 0, keeps those inputs apart from every stateless token's.
STATEFUL_CHALLENGE_SCOPE_ID = "stateful-challenge/v1"

# Per-challenge VDF input on the inline path (A25-01, the part of N-01 that 4ef8eb8
# deferred). The same mapping under its own scope label, so an inline input never equals a
# split one; the challenge's T takes the mapping's 8-byte integer slot (ts_bucket), since an
# inline challenge has no time bucket.
STATEFUL_INLINE_CHALLENGE_SCOPE_ID = "stateful-inline-challenge/v1"


class StatefulVDFSelector:
    """
    Manages all VDF operations, including dynamic challenge difficulty
    with selectable growth models and a randomness factor. This class is thread-safe.

    Attributes:
        _n (int): The VDF modulus.
        _g (int): The VDF generator.
        _logger (logging.Logger): Logger instance.
        _initial_base_t (int): The starting base difficulty.
        _current_base_t (int): The globally adjusted base difficulty, changes based on load.
        _ip_tracker (Dict): Tracks the last-issued difficulty and offense count per IP.
        _lock (threading.Lock): Ensures thread-safety for all state modifications.
        randomness_factor (float): α value (0.0 <= α < 1.0) for randomizing T.
        growth_model (str): The selected growth model name (formulas live in
            the canonical growth module).
    """

    def __init__(self, n: int, g: int, logger: logging.Logger,
                 growth_model: str = growth.DEFAULT_GROWTH_MODEL,
                 randomness_factor: float = 0.0,
                 base_t: int = DEFAULT_INITIAL_BASE_T):
        # --- n validation ---
        if isinstance(n, bool) or not isinstance(n, int):
            raise TypeError(f"n must be int, not {type(n).__name__}")
        if n <= 3:
            raise ValueError(f"n must be > 3, got {n}")
        if n % 2 == 0:
            raise ValueError(f"n must be odd, got {n}")

        # --- g validation ---
        if isinstance(g, bool) or not isinstance(g, int):
            raise TypeError(f"g must be int, not {type(g).__name__}")

        self._n = n
        self._g = g
        self._logger = logger
        self._initial_base_t = base_t
        self._current_base_t = base_t
        self._ip_tracker: Dict[str, Tuple[int, int]] = {}
        self._lock = threading.Lock()

        # --- Randomness Factor (α) ---
        if isinstance(randomness_factor, bool):
            raise TypeError(f"randomness_factor must be int or float, not {type(randomness_factor).__name__}")
        if not isinstance(randomness_factor, (int, float)):
            raise TypeError(f"randomness_factor must be int or float, not {type(randomness_factor).__name__}")
        if not (0 <= randomness_factor < 1):
            raise ValueError(f"randomness_factor must be in [0, 1), got {randomness_factor}")
        self.randomness_factor = randomness_factor
        if self.randomness_factor > 0.0:
            self._logger.info(f"StatefulVDFSelector initialized with randomness factor a = {self.randomness_factor}")

        # --- Growth Model ---
        # The growth formulas live in the canonical growth module; this
        # selector only validates the name and passes it to
        # growth.draw_challenge_t together with its role bindings.
        if not isinstance(growth_model, str):
            raise TypeError(f"growth_model must be str, not {type(growth_model).__name__}")
        if growth_model not in growth.SUPPORTED_GROWTH_MODELS:
            raise ValueError(
                f"growth_model must be one of {sorted(growth.SUPPORTED_GROWTH_MODELS)}, "
                f"got {growth_model!r}"
            )
        self.growth_model = growth_model
        self._max_group_element_decimal_digits = len(str(n - 1))
        self._challenge_scope_hash = compute_scope_hash(STATEFUL_CHALLENGE_SCOPE_ID)
        self._inline_challenge_scope_hash = compute_scope_hash(STATEFUL_INLINE_CHALLENGE_SCOPE_ID)
        self._challenge_params_id = compute_params_id(n)
        self._logger.info(f"StatefulVDFSelector initialized with '{self.growth_model}' growth model.")

    def generate_challenge(self, ip_address: str, active_connections: int) -> Tuple[int, Optional[bytes]]:
        """
        Calculates T based on the growth model, applies randomness, and generates the challenge.
        This is a thread-safe operation.

        Pipeline: validation -> zero policy or model dispatch -> pre-clamp
        -> canonical randomness -> post-clamp -> tracker write and challenge
        packaging. For an invalid escalation input, execution stops at
        validation (D6, approved): no dispatch, no clamps, no RNG, no
        tracker mutation, no selector-state change, no challenge, no log.
        """
        # D6 (approved) canonical validation -- before the lock and before
        # every other pipeline operation, so invalid inputs suppress all
        # downstream side effects. (draw_challenge_t validates again
        # internally; this explicit call preserves the before-the-lock
        # ordering.)
        growth._validate_escalation(active_connections)

        with self._lock:
            self._logger.debug(f"Generating challenge for {active_connections} active connections for IP: {ip_address}")

            # 1. Canonical T pipeline via module-object access -- the single
            #    shared entry point for both selectors. Stateful role
            #    bindings: the linear/exponential/logarithmic scale and the
            #    lower clamp are the initial base; the step base and the
            #    logistic floor are the adaptive current base (D2: mode
            #    policy expressed as explicit inputs); the logistic ceiling
            #    and the upper clamp are MAX_TIME_PARAMETER.
            final_challenge_t = growth.draw_challenge_t(
                self.growth_model,
                active_connections,
                scale_t=self._initial_base_t,
                step_base_t=self._current_base_t,
                logistic_floor_t=self._current_base_t,
                logistic_ceiling_t=MAX_TIME_PARAMETER,
                min_t=self._initial_base_t,
                max_t=MAX_TIME_PARAMETER,
                alpha=self.randomness_factor,
            )

            # 2. Inert tracker bookkeeping: store the same deterministic
            #    pre-clamp base value as before the migration (zero policy or
            #    raw model value -- growth._select_base_t is exactly that
            #    stage and consumes no RNG).
            next_t = growth._select_base_t(
                self.growth_model,
                active_connections,
                scale_t=self._initial_base_t,
                step_base_t=self._current_base_t,
                logistic_floor_t=self._current_base_t,
                logistic_ceiling_t=MAX_TIME_PARAMETER,
                min_t=self._initial_base_t,
            )
            self._ip_tracker[ip_address] = (next_t, active_connections)

            # 3. Format the challenge string for the client.
            try:
                vdf_data_string = f"{self._n},{self._g},{final_challenge_t}"
                self._logger.debug(f"Generated VDF challenge for {ip_address}: T={final_challenge_t}")
                return final_challenge_t, vdf_data_string.encode('utf-8')
            except Exception as e:
                self._logger.error(f"Error generating VDF challenge for T={final_challenge_t}: {e}")
                return final_challenge_t, None

    @classmethod
    def from_file(cls, filename: str, logger: logging.Logger, growth_model: str,
                  randomness_factor: float,
                  base_t: int = DEFAULT_INITIAL_BASE_T) -> 'StatefulVDFSelector':
        """
        Factory method to create a StatefulVDFSelector instance by loading N and g
        from a specified parameter file.
        """
        logger.info(f"Loading VDF parameters N and g from {filename}...")
        try:
            with open(filename, "r") as f:
                n = int(f.readline().strip())
                g = int(f.readline().strip())
            logger.info(f"Loaded VDF parameters from {filename}")
            return cls(n=n, g=g, logger=logger,
                       growth_model=growth_model, randomness_factor=randomness_factor,
                       base_t=base_t)
        except FileNotFoundError:
            logger.error(f"Parameter file '{filename}' not found.")
            raise FileNotFoundError(f"Parameter file '{filename}' not found.")
        except (ValueError, IndexError, TypeError) as e:
            logger.error(f"Error parsing parameter file '{filename}': {e}")
            raise ValueError(f"Error parsing parameter file '{filename}': {e}")

    # (The growth-model implementations and the legacy randomness helper
    # were extracted verbatim into src/vdf_selector/growth.py and are now
    # invoked exclusively through growth.draw_challenge_t above.)

    # --- State Management Methods ---
    #
    # NOTE: `_ip_tracker` and the two methods below are INERT with respect to the
    # difficulty actually issued. `generate_challenge` derives T solely from the
    # `active_connections` argument it is passed and then *writes* the tracker;
    # every other reference to `_ip_tracker` is a membership test guarding a
    # write. Per-source escalation is owned by `ConnectionState`, which supplies
    # that argument as a decayed escalation index. These methods are retained for
    # the selector's own logging and for the stateful/stateless mode-guard tests;
    # removing them is a separate cleanup.

    def update_on_success(self, ip_address: str) -> None:
        """
        Called when an IP successfully solves a VDF.
        Resets their difficulty to the current global base T for their *next* challenge.

        Inert with respect to issued difficulty -- see the note above.
        """
        with self._lock:
            if ip_address in self._ip_tracker:
                next_t = self._current_base_t
                # Reset offense count to 0 and set next T to the global current base.
                self._ip_tracker[ip_address] = (next_t, 0)
                self._logger.info(f"Reduced VDF difficulty for {ip_address} to T={next_t} for next challenge.")

    def reset_ip_difficulty(self, ip_address: str, reason: str) -> None:
        """
        Forgets an IP's offense history. Their next connection will be treated as new.
        The 'reason' argument is appended to the debug log line for traceability.

        Inert with respect to issued difficulty -- see the note above.
        """
        with self._lock:
            if ip_address in self._ip_tracker:
                del self._ip_tracker[ip_address]
                self._logger.debug(f"Reset VDF difficulty for IP: {ip_address} " + reason)

    def adjust_base_difficulty(self, num_flagged_ips: int) -> None:
        """
        Adjusts the *global* base difficulty (self._current_base_t) based on
        the total number of currently flagged IPs (system load).
        Uses high/low thresholds to prevent rapid changes (hysteresis).
        """
        with self._lock:
            max_base_t = self._initial_base_t * MAX_BASE_T_MULTIPLIER
            current_base = self._current_base_t
            new_base_t = current_base
            log_msg = None

            # High load: Increase base difficulty (up to a max)
            if num_flagged_ips > LOAD_THRESHOLD_HIGH:
                new_base_t = min(max_base_t, current_base * 2)
                if new_base_t > current_base:
                    log_msg = f"High load detected ({num_flagged_ips} flagged IPs). Increasing base T from {current_base} to {new_base_t}"

            # Low load: Decrease base difficulty (down to the initial)
            elif num_flagged_ips < LOAD_THRESHOLD_LOW:
                new_base_t = max(self._initial_base_t, current_base // 2)
                if new_base_t < current_base:
                    log_msg = f"Low load detected ({num_flagged_ips} flagged IPs). Decreasing base T from {current_base} to {new_base_t}"

            # Log only if a change occurred
            # (Removed redundant print, keeping only the log)
            if log_msg:
                self._logger.info(log_msg)

            self._current_base_t = new_base_t

    # --- Per-challenge input (N-01) ---

    def challenge_input(self, nonce: bytes, source_key: bytes) -> int:
        """The VDF input x of one challenge.

        Derived from a fresh 16-byte server nonce (the split protocol's handle
        bytes) and the 16-byte client
        binding with crypto_utils.derive_vdf_input_x, the stateless protocol's
        hash-to-Z_N* mapping, so a proof computed for one challenge is worthless
        for any other. Sending the fixed generator g instead let one proof per T
        redeem every challenge with that T (decision log N-01).
        """
        return derive_vdf_input_x(
            ts_bucket=0,
            nonce_id=nonce,
            client_binding=source_key,
            scope_hash=self._challenge_scope_hash,
            params_id=self._challenge_params_id,
            policy_version=0,
            n=self._n,
        )

    def inline_challenge_input(self, nonce: bytes, client_binding: bytes, challenge_t: int) -> int:
        """The VDF input x of one inline challenge (A25-01).

        challenge_input's mapping under the inline scope label, with the challenge's T in
        the 8-byte integer slot where a stateless token carries its time bucket (a split
        challenge puts 0 there). The fresh 16-byte nonce gives every challenge its own
        input, so neither another challenge's proof nor one proof of the fixed g redeems it.
        """
        return derive_vdf_input_x(
            ts_bucket=challenge_t,
            nonce_id=nonce,
            client_binding=client_binding,
            scope_hash=self._inline_challenge_scope_hash,
            params_id=self._challenge_params_id,
            policy_version=0,
            n=self._n,
        )

    def challenge_string(self, challenge_t: int, challenge_input: int) -> bytes:
        """The inline challenge `N,x,T` of a challenge whose input is x; it replaces the
        `N,g,T` with the fixed g that generate_challenge formats."""
        return f"{self._n},{challenge_input},{challenge_t}".encode('utf-8')

    # --- Proof Verification ---

    def parse_proof(self, proof_bytes: bytes) -> Optional[Tuple[int, int, int, int, int]]:
        """
        Parses the client's proof string (bytes) into a tuple of integers.
        Expected format: "n,g,t,y,pi"
        """
        try:
            proof_str = proof_bytes.decode('utf-8').strip()
            parts = proof_str.split(',')
            if len(parts) != 5:
                self._logger.warning(
                    "Failed to parse proof: incorrect number of parts. "
                    "Got %d, expected 5.", len(parts))
                return None

            n_str, g_str, t_str, y_str, pi_str = parts

            max_digits = self._max_group_element_decimal_digits

            if len(y_str) == 0 or len(y_str) > max_digits or not y_str.isdigit():
                self._logger.warning(
                    "Failed to parse proof: y value has invalid format "
                    "or exceeds maximum decimal digit length.")
                return None

            if len(pi_str) == 0 or len(pi_str) > max_digits or not pi_str.isdigit():
                self._logger.warning(
                    "Failed to parse proof: pi value has invalid format "
                    "or exceeds maximum decimal digit length.")
                return None

            n_val = int(n_str)
            g_val = int(g_str)
            t_val = int(t_str)
            y_val = int(y_str)
            pi_val = int(pi_str)

            if not (1 <= y_val < self._n):
                self._logger.warning(
                    "Failed to parse proof: y value out of valid range [1, n).")
                return None

            if not (1 <= pi_val < self._n):
                self._logger.warning(
                    "Failed to parse proof: pi value out of valid range [1, n).")
                return None

            return (n_val, g_val, t_val, y_val, pi_val)

        except (ValueError, UnicodeDecodeError) as e:
            self._logger.warning("Failed to parse proof: %s.", e)

        return None

    def verify_proof(
        self,
        challenge_t: int,
        proof_params: Optional[Tuple[int, int, int, int, int]],
        *,
        challenge_input: Optional[int] = None,
    ) -> bool:
        """
        Verifies the parsed proof parameters against the server's state
        and calls the underlying VDF library to perform the cryptographic check.

        proof_params may be None (parse_proof returns None on malformed input),
        in which case verification fails cleanly and returns False.

        challenge_input is the VDF input the server sent for this challenge
        (challenge_input() on the split path, inline_challenge_input() inline), taken
        from server-side state. Without it verification fails closed: a fallback to the
        fixed generator g would let one proof per T redeem every challenge (A25-01).
        """
        # Defensive guard: parse_proof returns None on malformed input. Reject
        # cleanly instead of raising TypeError on tuple unpacking.
        if proof_params is None:
            self._logger.warning("Proof verification failed: proof_params is None.")
            return False

        if challenge_input is None:
            self._logger.warning("Proof verification failed: no challenge input (fail closed).")
            return False

        n_client, g_client, t_client, y_client, pi_client = proof_params
        expected_input = challenge_input

        # 1. Sanity check: Do the proof parameters (N, input, T) match
        #    what the server *sent* for this challenge?
        #    (Consolidated the check into a tuple comparison, it's more readable)
        if (n_client, g_client, t_client) != (self._n, expected_input, challenge_t):
            self._logger.warning(f"Proof verification failed: Mismatched parameters. "
                                 f"Expected (N,G,T) = ({self._n}, {expected_input}, {challenge_t}), "
                                 f"Got ({n_client}, {g_client}, {t_client})")
            return False

        # 2. Cryptographic check: Call the VDF library to verify the proof (y, pi).
        try:
            return vdf_lib.verify_wesolowski_proof(self._n, expected_input, t_client, y_client, pi_client)
        except Exception as e:
            # Catch any potential errors from the VDF library
            self._logger.error(f"Exception during VDF proof verification: {e}")
            return False