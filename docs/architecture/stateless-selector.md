# Stateless VDF-Selector

## Overview

The stateless VDF-Selector mode issues self-contained, HMAC-authenticated challenge tokens that encode all parameters needed for proof verification. The selector eliminates per-challenge pending state. It retains only bounded, epoch-scoped replay state after successful verification.

Key properties:

- **No per-challenge pending records.** Issuing a challenge writes no per-challenge pending record and does not add an entry to the replay cache. A flood of unanswered challenges consumes no per-challenge pending storage.
- **Replay prevention via bounded cache.** A `ReplayCache` records successfully verified tokens so they cannot be reused. Entries are written *only* after a client submits a valid VDF proof — challenge flooding alone does not grow the cache.
- **Self-contained tokens.** Each challenge token carries the difficulty, epoch, scope, client binding, and an HMAC-SHA256 tag. The server re-derives all verification inputs from the token itself.

> **Important:** This mode does *not* claim "fully stateless," "no state," or "zero server state." The replay cache is bounded server-side state that exists to prevent proof reuse.

---

## Quick Start

### 1. VDF parameters

The tracked `data/vdf_params.txt` is used as is. Never run `src/vdf/gen.py` on it: that would
overwrite N and its pinned sha256 (`tests/pow/test_pow_regression_guards.py::test_vdf_params_hash_frozen`).

### 2. Create a master key

```bash
python -c "import secrets; open('master.key','wb').write(secrets.token_bytes(32))"
chmod 600 master.key
```

### 3. Run the server in stateless mode

```bash
python src/dos/detection_server.py \
    --selector-mode stateless \
    --master-key-file master.key
```

### 4. Run the attack simulator

```bash
python src/dos/attack_simulator.py -t 127.0.0.1 -p 65432 -n 10 -d 100
```

The simulator auto-detects whether the server issues stateful or stateless challenges and responds accordingly.

---

## Master Key Provisioning

The master key is a 32-byte secret used to derive per-epoch HMAC keys.

### Option 1: File (`--master-key-file`)

```bash
python -c "import secrets; open('master.key','wb').write(secrets.token_bytes(32))"
python src/dos/detection_server.py --selector-mode stateless --master-key-file master.key
```

The file must contain exactly 32 raw bytes.

### Option 2: Environment variable (`VDF_MASTER_KEY`)

```bash
export VDF_MASTER_KEY=$(python -c "import secrets; print(secrets.token_bytes(32).hex())")
python src/dos/detection_server.py --selector-mode stateless
```

The environment variable must be exactly 64 hexadecimal characters (encoding 32 bytes).

### Option 3: Ephemeral (auto-generated)

If neither `--master-key-file` nor `VDF_MASTER_KEY` is set, the server generates an ephemeral in-memory key and logs a warning:

> No VDF master key configured; using ephemeral in-memory key (development/testing only — do not use in production). Stateless challenges will not survive server restart.

**Production warning:** Ephemeral keys are for development and testing only. Any server restart invalidates all outstanding challenge tokens. Use a persistent key file or environment variable in production.

### Key rotation

There is no built-in online key rotation mechanism. To rotate the master key:

1. Generate a new 32-byte master key.
2. Increment the `--policy-version` flag.
3. Restart the server with the new key and incremented policy version.

Outstanding tokens issued under the old key will be rejected — their `policy_version` will not match and their HMAC will fail re-derivation under the new key. The `accepted_epoch_count` window provides a brief grace period for in-flight challenges, but only within a single server lifetime with the same key. Multi-key grace rotation (accepting both old and new keys during a transition window) is future work.

---

## CLI Flags

All stateless-related CLI flags are defined in `src/dos/detection_server.py`:

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--selector-mode` | `{stateful, stateless}` | `stateful` | VDF selector mode |
| `--master-key-file` | path | `None` | Path to a raw 32-byte master key file |
| `--epoch-duration` | int | `1200` (seconds) | Epoch duration for token rotation (the SEED campaign pins 5) |
| `--scope-id` | string | `"default"` | Scope identifier for challenge isolation |
| `--policy-version` | int | `1` | Policy version embedded in tokens |
| `--parameter-version` | int | `1` | Parameter version for params_id computation |
| `--client-binding-strategy` | `{ip-prefix, full-ip, none}` | `ip-prefix` | Client binding strategy |

Shared flags that apply to both modes:

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--host` | string | `127.0.0.1` | Host IP to bind to |
| `--port` | int | `65432` | Port to listen on |
| `--window` | int | `60` (seconds) | Sliding window for rate limiting |
| `--max-conn` | int | `5` | Max connections per IP before challenge |
| `--growth-model` | `{constant, linear, exponential, step, logarithmic, logistic}` | `logistic` | Growth model for difficulty scaling |
| `--randomness` | float | `0.0` | Randomness factor α for T (0.0–1.0) |
| `--hold-time` | int | `30` (seconds) | Hold time after successful verification |

---

## Wire Protocol

### Stateful mode (original)

| Direction | Format | Example |
|-----------|--------|---------|
| Challenge (server → client) | `N,x,T` | `8587837...3,6120...,100000` |
| Proof (client → server) | `N,x,T,y,pi` | `8587837...3,6120...,100000,4829...,7261...` |

`x` is the challenge's own input, derived from a fresh nonce and the client binding, so a proof never
redeems another challenge.

### Stateless mode

| Direction | Format | Example |
|-----------|--------|---------|
| Challenge (server → client) | `<token_b64url>,<N>` | `AQAAAAAAAPo...Rk,15` |
| Proof (client → server) | `<token_b64url>,<y>,<pi>` | `AQAAAAAAAPo...Rk,12,7` |

- `token_b64url` is a Token v1 encoded as strict base64url without padding (RFC 4648 §5).
- Token v1 encoded length: **156 characters** (`TOKEN_V1_B64URL_LENGTH`).
- Token v1 binary length: **117 bytes** (`TOKEN_V1_SIZE`).

The client receives the challenge, decodes the token to extract `difficulty_t` and other fields, derives the VDF input `x` from the token fields, computes `y = x^(2^T) mod N` and proof `π`, then sends back the proof response.

The client does not verify the token HMAC because it does not know the master key. The server authenticates the token during proof verification before trusting the token fields.

---

## Token v1 Layout

The token is a 117-byte binary structure:

| Field | Offset | Size | Encoding | Description |
|-------|--------|------|----------|-------------|
| `version` | 0 | 1 byte | uint8 | Token version (always `1`) |
| `ts_bucket` | 1 | 8 bytes | uint64 BE | Epoch bucket identifier |
| `nonce_id` | 9 | 16 bytes | raw | Random nonce (challenge uniqueness) |
| `client_binding` | 25 | 16 bytes | raw | Client identity binding (IP hash) |
| `scope_hash` | 41 | 16 bytes | raw | Scope identifier hash |
| `params_id` | 57 | 16 bytes | raw | VDF parameter fingerprint |
| `difficulty_t` | 73 | 8 bytes | uint64 BE | VDF difficulty (number of squarings) |
| `policy_version` | 81 | 4 bytes | uint32 BE | Policy version |
| **HMAC-SHA256 tag** | 85 | 32 bytes | raw | Authentication tag over bytes [0:85] |

- **Payload:** 85 bytes (bytes 0–84)
- **Tag:** 32 bytes (bytes 85–116)
- **Total:** 117 bytes
- **Base64url (no padding):** 156 characters

The HMAC-SHA256 tag covers the entire payload (bytes `[0:85]`) and is keyed with the epoch-derived key.

---

## Epoch Behavior

Time is divided into fixed-duration epochs:

```
ts_bucket = int(current_time / epoch_duration)
```

- **`epoch_duration`** (default: 1200 seconds; the SEED campaign pins 5): the length of each epoch.
- **`accepted_epoch_count`** (default: 3): number of epoch buckets accepted during verification. The server accepts token epochs in the window:

  `{current_epoch, current_epoch - 1, ..., current_epoch - accepted_epoch_count + 1}`

  With the default `accepted_epoch_count = 3`, the server accepts tokens from the current epoch, the previous epoch, and one grace epoch. A token issued in epoch `E` remains acceptable until the server advances beyond `E + accepted_epoch_count - 1`. Tokens with a future `ts_bucket` beyond `current_epoch` are rejected.

The server derives a per-epoch key from the master key:

```
epoch_key = HKDF-SHA256(master_key, salt="VDF-Selector/v1/hkdf-salt", info="VDF-Selector/v1/epoch-key" + ts_bucket_bytes)
```

---

## Replay Cache Behavior

The `ReplayCache` is a bounded, epoch-scoped data structure that prevents proof replay:

- **Write-after-verify:** Entries are added only after a proof passes full VDF verification. Challenge flooding without proof submission does not add entries.
- **Epoch-scoped buckets:** Each epoch bucket is an independent set of consumed `(nonce_id, scope_hash, params_id, policy_version)` tuples.
- **Bounded per-epoch capacity:** Each epoch bucket has a maximum entry count (`max_entries_per_epoch`, default: 100,000). When a bucket is full, new proofs for that epoch are rejected.
- **Eviction:** `evict_old_epochs(current_epoch)` removes all buckets older than `current_epoch - accepted_epoch_count + 1`.
- **`mark_consumed()`:** Atomically checks for duplicates and records the token. Returns `False` if the token was already consumed or the bucket is full.

---

## Why "Stateless" Despite Replay State

The term "stateless" describes challenge issuance, not the entire verification pipeline. This claim concerns VDF challenge-verification pending state. The surrounding DoS server may still maintain ordinary per-IP rate-limiting and connection-window state.

| Aspect | Stateful mode | Stateless mode |
|--------|---------------|----------------|
| VDF challenge parameters | Stored server-side until proof or timeout | Embedded in the HMAC-protected token |
| Pending challenge storage | Server remembers `(IP, T)` until proof or timeout | No pending state |
| Replay prevention | Implicit (challenge is forgotten after use) | Explicit `ReplayCache` (bounded, epoch-scoped) |
| State growth from unanswered challenges | Grows with pending challenges | No per-challenge pending growth |
| State growth from answered challenges | Per-IP tracker update | One replay cache entry |

The key distinction:

- **Pending challenge state** grows at challenge issuance time. In stateful mode, every issued challenge creates a server-side record. An attacker flooding challenges forces unbounded state growth.
- **Replay state** grows only after successful proof verification. An attacker cannot force replay cache growth without completing the VDF computation.

Stateless mode eliminates pending challenge records. It does not claim zero state.

---

## Client Binding Strategies

The `--client-binding-strategy` flag controls how the client's identity is embedded in the token:

| Strategy | Description | Domain prefix |
|----------|-------------|---------------|
| `ip-prefix` (default) | IPv4: first 3 octets (`/24`). IPv6: first 7 bytes (`/56`). | `v4/` or `v6/` |
| `full-ip` | Full IP address hash. | `full-ip/` |
| `none` | 16 zero bytes. No client binding. | — |

- **`ip-prefix`** allows clients behind the same NAT or subnet to share a challenge, while preventing cross-subnet transfer.
- **`full-ip`** binds the token to the exact IP address. Strictest binding.

**Note:** `full-ip` provides the strongest token-transfer resistance but may cause false positives when the client's apparent IP address changes between challenge issuance and proof submission — for example, under NAT, mobile network handoffs, proxies, or load balancers. The `ip-prefix` strategy is the default because it tolerates these scenarios while still providing cross-subnet transfer resistance.

- **`none`** disables transfer resistance. Any client can submit a proof for any token. Useful for testing or when clients are behind unpredictable proxies.

`X-Forwarded-For` headers are not inspected or trusted. The binding uses the TCP peer address.

---

## Scope ID Guidance

The `--scope-id` flag (default: `"default"`) is hashed into each token's `scope_hash` field. It isolates challenges across protection contexts.

- **Production:** Use a meaningful scope identifier (e.g., `"api-gateway"`, `"login-endpoint"`) to prevent tokens issued for one service from being used against another.
- **Single-service deployments:** The default `"default"` is acceptable.

A token issued with scope `"A"` will be rejected by a server configured with scope `"B"` because the authenticated `scope_hash` in the token will not match the server's local scope hash. The HMAC may still verify if the same master key and epoch are used, but the post-HMAC scope check rejects the token.

---

## Difficulty and Epoch-Window Calibration

A token is valid for approximately:

```
validity_window ≈ epoch_duration × accepted_epoch_count
```

With the SEED campaign's epoch (5s × 3 = 15s), a client has roughly 15 seconds to solve the VDF and return the proof (with the default 1200 s epoch, about an hour). A token issued at a random time lives between 10 and 15 s; the campaign's T levels are measured against the guaranteed 10 s.

**Calibration guidance:**

- Set `max_difficulty_t` so that legitimate clients on typical hardware can solve the VDF within the validity window.
- If the VDF difficulty is too high relative to the epoch window, legitimate clients will time out before submitting their proof.
- The `--randomness` factor (α) adds ±α variation to the difficulty. For example, `--randomness 0.2` varies T by ±20%.

---

## Proof Response Size

The maximum accepted proof response size is `DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES = 4096` bytes (defined in `src/dos/constants.py`). Responses exceeding this limit are rejected before any parsing.

The minimum safe bound for this limit is:

```
TOKEN_V1_B64URL_LENGTH + 2 + 2 * len(str(N - 1)) + safety_margin
```

Where:
- `TOKEN_V1_B64URL_LENGTH = 156` — base64url-encoded token length
- `2` — two comma separators in `<token>,<y>,<pi>`
- `len(str(N - 1))` — maximum decimal digit length of one group element
- `safety_margin` — `DEFAULT_STATELESS_PROOF_RESPONSE_SAFETY_MARGIN = 128`

The default `4096` is sufficient for 2048-bit RSA moduli (minimum safe bound ~1520 bytes). This is verified by symbolic bound tests in `tests/vdf_selector/stateless/test_stateless_constants.py`.

The current wire format uses comma-separated ASCII fields (`<token_b64url>,<y>,<pi>`). This is a v1/prototype framing suitable for testing and development. Production deployments with very large RSA moduli may require a length-prefixed binary framing; this is future work.

---

## Logging Safety

The stateless selector logs operational data at DEBUG level. The following values are safe to appear in logs:

- Rejection reason (e.g., "bad HMAC", "expired epoch")
- `ts_bucket` (epoch bucket number)
- `difficulty_t` (VDF difficulty)
- Short nonce prefix (`nonce_id[:4].hex()`, 8 hex characters)
- Exception type names (e.g., `"ValueError"`)
- IP addresses
- `challenge_t` values

The following values must **never** appear in logs:

- Master key (raw, hex, or repr)
- Epoch key (raw, hex, or repr)
- Full token (base64url or binary)
- Full nonce_id (hex or repr)
- Full proof values (y, pi as decimal strings)
- Derived VDF input x (decimal or hex)
- gcd(candidate, N) or gcd(x, N) values

These constraints are verified by `tests/vdf_selector/stateless/test_logging_safety.py`.

---

## Testing

```bash
# Stateful regression tests
python -m pytest tests/vdf_selector/stateful/test_stateful_regression.py -v

# Logging safety tests
python -m pytest tests/vdf_selector/stateless/test_logging_safety.py -v

# All tests excluding benchmarks
python -m pytest tests/ -v -m "not benchmark"

# All tests
python -m pytest tests/ -v
```

---

## Benchmarks

Benchmark smoke tests are implemented in `tests/vdf_selector/stateless/test_benchmarks.py`. They are not performance SLAs — they guard against catastrophic regressions only.

Covered operations:
- Token issuance throughput
- Pre-VDF rejection paths (bad base64, bad HMAC, replay, cache-full)
- Valid proof verification
- Invalid proof verification
- Full issue -> solve -> verify end-to-end flow

Output format per benchmark:

```
operation,count,avg_ms,p50_ms,p95_ms,p99_ms
```

To run benchmarks:

```bash
python -m pytest tests/vdf_selector/stateless/test_benchmarks.py -v -s
```

---

## Limitations

- **Single-server replay cache.** The `ReplayCache` is in-memory and not shared across server instances. Multi-server deployments require sticky routing or a shared replay store (future work).
- **Prototype wire framing.** The comma-separated ASCII format is suitable for testing. Production deployments may need length-prefixed binary framing (future work).
- **No distributed key rotation.** Master key rotation requires a server restart. There is no online key rotation protocol.
- **Ephemeral keys are dev/test only.** Without a persistent master key, all outstanding tokens are invalidated on restart.
- **Single scope per server.** Each server instance uses one `scope_id`. Multi-scope routing requires multiple instances or a front-end dispatcher.
- **Duplicate concurrent verification work.** Atomic `mark_consumed()` prevents duplicate *acceptance* on a single server, but concurrent submissions of the same proof may both perform VDF verification before one wins the atomic insert. Avoiding duplicate verification work (e.g., via a reservation system) is future work.

---

## Related Files

| File | Description |
|------|-------------|
| `src/vdf_selector/stateless_vdf_selector.py` | Stateless selector: challenge issuance and verification |
| `src/vdf_selector/stateless_token.py` | Token v1 binary packing, parsing, HMAC verification |
| `src/vdf_selector/crypto_utils.py` | HKDF epoch keys, params_id, scope_hash, client binding, VDF input derivation |
| `src/vdf_selector/replay_cache.py` | Bounded, epoch-scoped replay cache |
| `src/vdf_selector/constants.py` | Token v1 protocol and cryptographic-domain constants |
| `src/dos/detection_server.py` | TCP server with stateful/stateless mode routing |
| `src/dos/constants.py` | Server runtime constants (selector modes, env var name, buffer sizes) |
| `src/dos/attack_simulator.py` | Client stress tester with auto-detection of challenge mode |
| `tests/vdf_selector/stateless/test_logging_safety.py` | Logging safety tests for sensitive value absence |
| `tests/vdf_selector/stateful/test_stateful_regression.py` | Stateful behavior regression tests |
