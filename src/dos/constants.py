# Server, runtime, and network defaults for the detection server.
# Token v1 protocol constants live in src/vdf_selector/constants.py.

# --- Selector mode ---
SELECTOR_MODE_STATEFUL = "stateful"
SELECTOR_MODE_STATELESS = "stateless"
DEFAULT_SELECTOR_MODE = SELECTOR_MODE_STATEFUL

# --- Scope ---
DEFAULT_SCOPE_ID = "default"

# --- Client binding strategy ---
CLIENT_BINDING_STRATEGY_IP_PREFIX = "ip-prefix"
CLIENT_BINDING_STRATEGY_FULL_IP = "full-ip"
CLIENT_BINDING_STRATEGY_NONE = "none"

CLIENT_BINDING_STRATEGIES = {
    CLIENT_BINDING_STRATEGY_IP_PREFIX,
    CLIENT_BINDING_STRATEGY_FULL_IP,
    CLIENT_BINDING_STRATEGY_NONE,
}

DEFAULT_CLIENT_BINDING_STRATEGY = CLIENT_BINDING_STRATEGY_IP_PREFIX

# --- Master key environment variable ---
VDF_MASTER_KEY_ENV_VAR = "VDF_MASTER_KEY"

# --- Replay cache defaults ---
# (The accepted-epoch count lives in src/vdf_selector/constants.py as
# DEFAULT_ACCEPTED_EPOCH_COUNT -- the only authoritative definition; a
# duplicate alias here was removed in R16.)
DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH = 100_000

# --- Network / proof size defaults ---
# Derivation: DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES must cover
# TOKEN_V1_B64URL_LENGTH + 2 commas + two decimal group elements
# (each up to len(str(N-1)) digits) plus a safety margin of 128 bytes; the
# symbolic-bound proof (including the margin value) lives in
# tests/vdf_selector/stateless/test_stateless_constants.py.
DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES = 4096

# --- Receive buffer ---
DEFAULT_RECV_BUFFER_BYTES = 4096

# --- Server runtime defaults (relocated from detection_server.py, R15) ---
DEFAULT_HOST = '127.0.0.1'
DEFAULT_PORT = 65432
DEFAULT_TIME_WINDOW = 60          # seconds, rate-limit window
DEFAULT_MAX_CONN_PER_IP = 5
DEFAULT_CLIENT_TIMEOUT = 43200    # 12 hours; socket timeout for client VDF response
DEFAULT_HOLD_TIME = 30            # seconds a granted connection is held open
LOAD_ADJUST_INTERVAL = 30         # seconds between adaptive-base load reports
DEFAULT_DRAIN_TIMEOUT = 300

# --- Escalation-state lifetime defaults ---
# Deliberately decoupled from DEFAULT_TIME_WINDOW: the rate window is a
# *policy* parameter, these are *mechanism* parameters (how long a source's
# escalation state is remembered).
DEFAULT_DECAY_INTERVAL = 30       # seconds between per-source escalation halvings
DEFAULT_ESCALATION_TTL = 300      # seconds a fully-decayed source is kept before GC
DEFAULT_MAX_TRACKED_SOURCES = 10000  # hard bound on tracked sources

# --- Stateless protocol version defaults ---
DEFAULT_POLICY_VERSION = 1
