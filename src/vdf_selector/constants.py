# Token v1 protocol, ABI, and cryptographic-domain constants.

# --- Token v1 sizes ---
TOKEN_VERSION = 1

TOKEN_V1_SIZE = 117
TOKEN_V1_PAYLOAD_SIZE = 85
TOKEN_V1_TAG_OFFSET = 85
TOKEN_V1_TAG_SIZE = 32
TOKEN_V1_B64URL_LENGTH = 156
EPOCH_KEY_SIZE = 32  # Size of derived per-epoch HMAC keys (K_epoch).
MASTER_KEY_SIZE = 32  # Size of the master key used for HKDF (K_master).

# --- Field offsets and sizes ---
VERSION_OFFSET = 0
VERSION_SIZE = 1

TS_BUCKET_OFFSET = 1
TS_BUCKET_SIZE = 8

NONCE_ID_OFFSET = 9
NONCE_ID_SIZE = 16

CLIENT_BINDING_OFFSET = 25
CLIENT_BINDING_SIZE = 16

SCOPE_HASH_OFFSET = 41
SCOPE_HASH_SIZE = 16

PARAMS_ID_OFFSET = 57
PARAMS_ID_SIZE = 16

DIFFICULTY_T_OFFSET = 73
DIFFICULTY_T_SIZE = 8

POLICY_VERSION_OFFSET = 81
POLICY_VERSION_SIZE = 4

# (TAG_OFFSET / TAG_SIZE were duplicate aliases of TOKEN_V1_TAG_OFFSET /
# TOKEN_V1_TAG_SIZE and were removed in R16; the canonical names above are
# the only tag-layout constants.)

# --- Integer bounds ---
UINT32_MAX = 2 ** 32 - 1
UINT64_MAX = 2 ** 64 - 1

# --- Integer bit widths ---
UINT32_BITS = 32
UINT64_BITS = 64

# --- Domain separation and algorithm constants ---
HKDF_SALT = b"VDF-Selector/v1/hkdf-salt"
HKDF_INFO_PREFIX = b"VDF-Selector/v1/epoch-key"

VDF_CHALLENGE_DOMAIN = b"VDF-CHALLENGE"
PARAMS_ID_DOMAIN = b"VDF-PARAMS"
SCOPE_DOMAIN = b"VDF-SCOPE/v1"

FULL_IP_BINDING_DOMAIN = b"full-ip/"
IPV4_PREFIX_BINDING_DOMAIN = b"v4/"
IPV6_PREFIX_BINDING_DOMAIN = b"v6/"
IPV4_PREFIX_SUFFIX = b"/24"
IPV6_PREFIX_SUFFIX = b"/56"
IPV4_PREFIX_BYTES = 3  # IPv4 /24 prefix: first 3 octets
IPV6_PREFIX_BYTES = 7  # IPv6 /56 prefix: first 7 bytes

VDF_ALGORITHM_ID = b"wesolowski-rsa-v1"
DEFAULT_PARAMETER_VERSION = 1

# --- Default protocol timing ---
DEFAULT_EPOCH_DURATION_SECONDS = 1200  # 20 min
DEFAULT_ACCEPTED_EPOCH_COUNT = 3

# --- Strict base64url alphabet (RFC 4648 §5, no padding) ---
BASE64URL_NOPAD_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


# --- Layout consistency validation ---
def _validate_layout():
    # Tag / payload boundary (canonical TOKEN_V1_TAG_* names; the removed
    # TAG_OFFSET/TAG_SIZE aliases carried no independent information)
    assert TOKEN_V1_TAG_OFFSET == TOKEN_V1_PAYLOAD_SIZE
    assert TOKEN_V1_TAG_OFFSET + TOKEN_V1_TAG_SIZE == TOKEN_V1_SIZE
    assert POLICY_VERSION_OFFSET + POLICY_VERSION_SIZE == TOKEN_V1_TAG_OFFSET

    # Contiguous field layout
    assert VERSION_OFFSET + VERSION_SIZE == TS_BUCKET_OFFSET
    assert TS_BUCKET_OFFSET + TS_BUCKET_SIZE == NONCE_ID_OFFSET
    assert NONCE_ID_OFFSET + NONCE_ID_SIZE == CLIENT_BINDING_OFFSET
    assert CLIENT_BINDING_OFFSET + CLIENT_BINDING_SIZE == SCOPE_HASH_OFFSET
    assert SCOPE_HASH_OFFSET + SCOPE_HASH_SIZE == PARAMS_ID_OFFSET
    assert PARAMS_ID_OFFSET + PARAMS_ID_SIZE == DIFFICULTY_T_OFFSET
    assert DIFFICULTY_T_OFFSET + DIFFICULTY_T_SIZE == POLICY_VERSION_OFFSET
    assert POLICY_VERSION_OFFSET + POLICY_VERSION_SIZE == TOKEN_V1_TAG_OFFSET
    assert TOKEN_V1_TAG_OFFSET + TOKEN_V1_TAG_SIZE == TOKEN_V1_SIZE


_validate_layout()
