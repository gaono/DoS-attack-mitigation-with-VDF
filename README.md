# DoS Attack Mitigation using Verifiable Delay Functions (VDFs)

[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/release/python-3100/)


---

## Table of Contents
1. [Overview](#overview)  
2. [Background & Key Concepts](#background--key-concepts)  
3. [Features](#features)  
4. [Architecture](#architecture)  
5. [Repository Structure](#repository-structure)  
6. [Technology Stack & Dependencies](#technology-stack--dependencies)  
7. [Getting Started](#getting-started)  
8. [Configuration](#configuration)  
9. [Stateless Mode](#stateless-mode)  
10. [Representative Results](#representative-results)  
11. [Documentation](#documentation)  
12. [License](#license)  
13. [Authors & Acknowledgements](#authors--acknowledgements)  

---

## Overview
**Problem:** Denial-of-Service (DoS) and Distributed-DoS attacks overload a service with illegitimate traffic, starving real users.  
**Solution:** This project inserts a *computational speed bump* in front of suspicious clients: the server issues a Wesolowski-style VDF puzzle; only clients that spend the required sequential work and return a valid proof are allowed to proceed. Legitimate users who do not exceed normal rate limits never see the puzzle. (The SEED campaign's default legit cohort exceeds the threshold on purpose, to measure what a challenged legitimate client pays; its quiet cohort stays below it and is never challenged.)  
**Use-cases:** Front-end reverse proxies, API gateways, IoT message brokers, or any TCP service that needs a lightweight, cryptographically verifiable rate-limiting shield. 

---

## Background & Key Concepts
* **Verifiable Delay Function (VDF).** A function that (1) *must* be evaluated sequentially for *T* squarings and (2) has a succinct proof that can be verified quickly.  
* **Wesolowski scheme.** Relies on repeated squaring in an RSA group of unknown order. The prover outputs `(y, π)` such that `y = x^(2^T) mod N` and a proof `π` satisfying `y ≡ π^l · x^r (mod N)`, where `l` is a prime derived by hashing and `r = 2^T mod l`.
* **Mitigation flow.**  
  1. Server passively counts connections per IP.  
  2. When a threshold is exceeded, it sends **N, x, T** to the client; `x` is fresh for every challenge.  
  3. Client computes VDF and proof and returns them.  
  4. Server verifies in *O(log T)* time; on success the connection is accepted, otherwise dropped.  

---

## Features
| Area | Capability |
|------|------------|
| **VDF Library** | Parameter generation (trusted setup simulation), evaluation, proof generation & verification. Clients evaluate and prove on `gmpy2` integers; the server verifies in Python by default, or with `gmpy2` (`--verifier gmpy2`, stateless mode).  |
| **Adaptive DoS Server** | Multithreaded TCP server with sliding-window rate limiting, dynamic difficulty scaling, and detailed logging.  |
| **Attack Simulator** | Stress-test tool that spawns many parallel connections and solves challenges automatically. |
| **Experiment Runners** | Four `scripts/split/run_split_*.sh` wrappers over the split-protocol Python runner. See [`scripts/README.md`](scripts/README.md). |
| **PoW Comparison Arm** | `src/pow/`: a stateless proof-of-work server, client and selector with Hashcash and Equi-X backends, mirroring the split protocol for comparison. See [`docs/POW/`](docs/POW/README.md). |
| **Automated Tests** | Pytest suites for both the VDF core and the detection server.  |

---

## Architecture
```text
          ┌───────────────┐            exceeds limit           ┌─────────────────┐
Client ───► DetectionSrv  │───────────────────────────────────►│Issue VDF (N,x,T)│
          │ (TCP socket)  │<────────── normal traffic ─────────┤  (dynamic T)    │
          └─────▲─────────┘                                    └────────┬────────┘
                │ proof (y,π)                                           │ quick
                └──────────────── verify Wesolowski π ──────────────────┘ check
```


---

## Repository Structure
```text
.
├── src/
│   ├── vdf/                 # Wesolowski VDF implementation
│   ├── vdf_selector/        # Stateful & stateless challenge selectors, T-growth policy, token layer
│   ├── dos/                 # Detection server, split protocol, attack simulator, VDF client
│   ├── pow/                 # PoW comparison arm (server, client, selector, Hashcash/Equi-X backends)
│   └── split_client/        # Unified split-protocol client for the VDF and PoW arms
├── scripts/                 # Host-side experiment runners (see scripts/README.md)
│   └── split/               # Split-protocol runner, validator, wrappers
├── experiments/             # Experiment code (see experiments/README.md)
│   ├── seed/                # SEED Emulator topologies and run scripts
│   └── scripts/             # vdf/ drivers, pow_calibration/, pow_pilot/, pow_equix/ probes
├── docs/                    # Documentation, results and calibration records (see docs/README.md)
│   ├── architecture/        # Technical reference (stateless selector)
│   ├── asr-fpr/             # Representative results (Experiment 2): summary, table, figures
│   └── POW/                 # PoW arm index and calibration records (equix/, hashcash/)
├── tests/                   # Pytest suites
│   ├── dos/ pow/ vdf/ vdf_selector/  # Mirror src/ (golden T-growth fixture in vdf_selector/growth/)
│   └── scripts/             # Tests for the scripts/ tooling
├── data/                    # Public VDF parameters (see data/README.md); everything else generated
├── output/                  # seedemu build tree, generated (git-ignored)
├── requirements.txt         # Python deps
└── LICENSE                  # PolyForm Noncommercial License 1.0.0
``` 

---

## Technology Stack & Dependencies
| Layer | Technology |
|-------|------------|
| Language | Python 3.10+ |
| Crypto Math | **PyCryptodome 3.22** for prime generation; **gmpy2 2.2** for client evaluation and proofs, and the optional server verifier. |
| Networking | Python `socket`, `threading` only — no external web framework. |
| Testing | `pytest` (installed separately). |
| Logging | Python `logging` module; three log files (`dos_detection.log`, `connections_start.log`, `connections_end.log`), truncated at every server start, in `logs/` or the directory given by `--logs-dir`. |

> **Note** – `requirements.txt` pins `pycryptodome` and `gmpy2`; everything else comes from the standard library. Install `pytest` if you intend to run the test suites.

---

## Getting Started

### Install

```bash
git clone https://github.com/gaono/DoS-attack-mitigation-with-VDF.git
cd DoS-attack-mitigation-with-VDF
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt pytest
```

### Run

Run everything from the repository root. Start the server in one terminal:

```bash
python -m src.dos.detection_server
```

Send it 10 connections from a second terminal. The first 5 are accepted directly; the rest exceed the threshold and have to solve a puzzle:

```bash
python -m src.dos.attack_simulator -t 127.0.0.1 -p 65432 -n 10 -d 100
```

Add `--help` to either command to list its options. The public VDF parameters in `data/vdf_params.txt` are part of the repository and contain no secret (see [`data/README.md`](data/README.md)); do not regenerate them, because tests and records pin their hash.

### Test

```bash
python -m pytest tests/                        # full suite (slow: it starts real servers)
python -m pytest tests/vdf tests/vdf_selector  # VDF library and selectors only
```

The full suite targets Linux. On Windows, set `PYTHONUTF8=1` first; tests that rely on POSIX features (signals, `/proc`, CPU affinity, bash, symlinks) fail or are skipped there. Some tests need the native Equi-X library at `~/.local/opt/equix/lib/libequix.so` and fail or are skipped without it. Tests that compare against the development history that precedes this release are skipped.

---

## Configuration

Most knobs live in `src/dos/detection_server.py`:

| Parameter                | CLI flag          | Default                                  | Purpose                          |
|--------------------------|-------------------|------------------------------------------|----------------------------------|
| `DEFAULT_TIME_WINDOW`    | `--window`        | 60 s                                     | Sliding window for rate counting |
| `DEFAULT_MAX_CONN_PER_IP`| `--max-conn`      | 5                                        | Threshold before challenge       |
| `DEFAULT_INITIAL_BASE_T` | `--base-t` (both servers); `--fixed-t` (split runner) | 5000 | Starting VDF difficulty (squarings); the approved value |
| `MAX_TIME_PARAMETER`     | *(derived)*       | `DEFAULT_INITIAL_BASE_T * 1_000` = 5 000 000 | Upper bound for T          |
| `DEFAULT_GROWTH_MODEL`   | `--growth-model`  | `logistic` (both selector constructors and the CLI; explicit values override) | T growth curve |

The canonical selectors are `StatefulVDFSelector`
(`src/vdf_selector/stateful_vdf_selector.py`) and `StatelessVDFSelector`
(`src/vdf_selector/stateless_vdf_selector.py`); the shared T mathematics lives in
`src/vdf_selector/growth.py`. The old import
`src.vdf_selector.vdf_selector.VDFSelector` and its compatibility-only shim were removed on
2026-10-28 (PF-X7): import `StatefulVDFSelector` from `src.vdf_selector.stateful_vdf_selector`.


> Environment variables are *not* required; everything is passed by CLI or edited in-file.

---

## Stateless Mode

The server supports a **stateless** VDF-Selector mode (`--selector-mode stateless`) that issues self-contained, HMAC-authenticated challenge tokens. The selector eliminates per-challenge pending state. It retains only bounded, epoch-scoped replay state after successful verification.

### Quick start

```bash
# 1. Create a 32-byte master key
python -c "import secrets; open('master.key','wb').write(secrets.token_bytes(32))"

# 2. Run the server in stateless mode
python -m src.dos.detection_server --selector-mode stateless --master-key-file master.key

# 3. Run the simulator (auto-detects challenge mode)
python -m src.dos.attack_simulator -t 127.0.0.1 -p 65432 -n 10 -d 100
```

The master key can also be provided via the `VDF_MASTER_KEY` environment variable (64 hex characters). If neither is set, an ephemeral key is generated (dev/test only).

### Wire format comparison

| | Challenge (server → client) | Proof (client → server) |
|-|----------------------------|------------------------|
| **Stateful** | `N,x,T` (3 fields) | `N,x,T,y,pi` (5 fields) |
| **Stateless** | `<token_b64url>,<N>` (2 fields) | `<token_b64url>,<y>,<pi>` (3 fields) |

For full details on token layout, epoch behavior, replay cache, CLI flags, and client binding strategies, see [Stateless VDF-Selector documentation](docs/architecture/stateless-selector.md).

---
## Representative Results

These are the headline results of one experiment. The repository also holds the code for Experiments 1 and 3 and for the comparison of VDFs with Proof-of-Work (Hashcash and Equi-X); their measurement data is not included (see [`experiments/README.md`](experiments/README.md)).

Experiment 2 ran an attacker against the server on an emulated network (SEED Emulator), for four difficulty growth models and both selector modes, with five repetitions each:

![Attack success rate by growth model and selector mode](docs/asr-fpr/figures/fig2_asr.png)

| Growth model | Attack success rate, stateful | Attack success rate, stateless |
|---|---|---|
| Logistic (default) | 54.67 % ± 4.47 | 48.33 % ± 8.74 |
| Exponential | 61.00 % ± 2.53 | 57.33 % ± 3.03 |
| Linear | 100 % | 100 % |
| Logarithmic | 100 % | 100 % |

No legitimate request was blocked in any configuration (51 to 100 requests each). Under the linear and logarithmic models every attack request eventually succeeds, but only at about 0.6 requests per second; under the logistic model the attacker gets about 0.03 through. The full summary is in [`docs/asr-fpr/`](docs/asr-fpr/exp2_asr_fpr_2026-08-27_044817_summary.txt).

---
## Documentation

| Topic | Where |
|---|---|
| Documentation index | [`docs/README.md`](docs/README.md) |
| Stateless VDF-Selector reference | [`docs/architecture/stateless-selector.md`](docs/architecture/stateless-selector.md) |
| Experiment tracks | [`experiments/README.md`](experiments/README.md) |
| SEED Emulator procedure | [`experiments/seed/README.md`](experiments/seed/README.md) |
| Host-side experiment runners | [`scripts/README.md`](scripts/README.md) |
| PoW comparison arm | [`docs/POW/README.md`](docs/POW/README.md) |

---
## License

[**PolyForm Noncommercial License 1.0.0**](LICENSE). Any noncommercial use is permitted, including research, teaching and personal study. Commercial use is **not** permitted without separate consent.

---
## Authors & Acknowledgements

- **Orya Gaon** – initial design and implementation.
- The project draws inspiration from the original Wesolowski VDF paper (2019).

Have questions? Open an Issue and tag [@gaono](https://github.com/gaono).
