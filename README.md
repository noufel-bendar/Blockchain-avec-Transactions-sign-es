# M1 SSI Cryptography Project — Dual-Signature Blockchain

A from-scratch Python 3 implementation of a small proof-of-work blockchain whose transactions can be signed and verified with either **ECDSA (`secp256k1`, RFC 6979)** or **EdDSA (`Ed25519`, RFC 8032)**. Built incrementally for the M1 SSI cryptography module, it includes modular arithmetic, elliptic curve arithmetic, both signature schemes validated against official RFC test vectors, an account-based blockchain with Merkle trees and replay protection, security-analysis attack scripts, and a reproducible benchmark suite.

## Repository Layout

```text
.
├── crypto/
│   ├── modular.py          # Extended Euclidean mod_inverse, Euler QR test, mod_sqrt (p≡3 mod 4 + Tonelli-Shanks)
│   ├── curve_params.py     # Exact secp256k1 (SEC 2), Ed25519 (RFC 8032), and NIST P-256 constants
│   ├── weierstrass.py      # Generic short Weierstrass Point class (affine, double-and-add)
│   ├── edwards.py          # Ed25519 extended twisted Edwards coordinates, unified add, 32-byte encode/decode
│   ├── ecdsa.py            # ECDSA keygen, sign (RFC 6979 default / random), verify, opt-in low_s()
│   └── eddsa.py            # Ed25519 (PureEdDSA) key derivation with clamping, sign, verify
├── blockchain/
│   ├── transaction.py      # Canonical JSON serialization, Transaction, scheme-dispatched verify_transaction()
│   ├── merkle.py           # SHA-256 Merkle tree (Bitcoin-style odd-leaf duplication)
│   ├── block.py            # Block header, leading-zero-bits PoW check, mine_block()
│   ├── state.py            # Account-based WorldState (balance, next_nonce)
│   ├── chain.py            # Blockchain, mempool, genesis balance commitment, validate_chain(), serialize()
│   └── demo.py             # Runnable mixed-scheme (ECDSA + EdDSA) mining demo
├── attacks/
│   ├── nonce_reuse.py      # ECDSA private-key recovery from two signatures sharing nonce k
│   ├── biased_nonce.py     # Optional bonus: HNP/LLL key recovery from leading-zero-bit biased nonces
│   ├── malleability.py     # ECDSA (r, n-s) malleability demo + enforce_low_s mitigation inside the chain
│   ├── replay.py           # Replay attack demo (check_nonce=False vs. check_nonce=True)
│   └── eddsa_discussion.md # Why EdDSA deterministic nonces prevent RNG nonce reuse + side-channel notes
├── benchmarks/
│   ├── benchmark_crypto.py     # Keygen/sign/verify timings (scratch vs. python-ecdsa, cryptography, PyNaCl)
│   ├── benchmark_sizes.py      # Measured private key, public key, and signature byte sizes
│   ├── benchmark_throughput.py # validate_chain() TPS for N = 10, 50, 200, 1000
│   ├── plot_results.py         # Generates matplotlib PNG charts under benchmarks/plots/
│   ├── results_*.csv           # Recorded benchmark outputs
│   ├── plots/*.png             # Generated benchmark charts
│   └── README.md               # Recorded hardware/OS/Python environment & notes
├── tests/
│   ├── test_setup.py       # Setup smoke test
│   ├── test_modular.py     # Property tests for mod_inverse, mod_sqrt, curve constants
│   ├── test_weierstrass.py # secp256k1 axioms, 2*G vector, cross-check vs. python-ecdsa
│   ├── test_edwards.py     # Ed25519 axioms, unified add, encode/decode, cross-check vs. PyNaCl
│   ├── test_ecdsa.py       # Interop (python-ecdsa, cryptography), RFC 6979 P-256 & secp256k1 checks
│   ├── test_eddsa.py       # All 5 official RFC 8032 §7.1 vectors, byte-identical PyNaCl cross-check
│   ├── test_blockchain.py  # Merkle roots, PoW, mixed chain, negative tests, tamper-anywhere byte flip
│   └── test_attacks.py     # Automated assertions for all attacks and mitigations
├── report/                 # Written report sources (separate from code deliverables)
├── pyproject.toml          # Dependencies and pytest configuration
└── .gitignore              # Git ignore rules for Python and LaTeX artifacts
```

## Quick Start (Interactive Launcher)

The easiest way to run tests, demos, attacks, and benchmarks is via [run_menu.py](run_menu.py). It works from anywhere and automatically locates `.venv` (no need to activate it first):

```bash
python run_menu.py
```

## Setup

Requires Python 3.10+ (tested on Python 3.13.0).

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running the Test Suite

Run all **82 unit, vector, blockchain, and attack tests** from the repository root with one command:

```bash
pytest
```

Targeted runs:
```bash
pytest tests/test_ecdsa.py -v       # ECDSA + RFC 6979 P-256 vectors + secp256k1 deterministic cross-check
pytest tests/test_eddsa.py -v       # EdDSA + all 5 RFC 8032 §7.1 vectors + PyNaCl byte-identical check
pytest tests/test_blockchain.py -v  # Merkle tree, PoW, mixed-scheme chain, negative & tamper-anywhere tests
pytest tests/test_attacks.py -v     # Nonce reuse, malleability, replay, and optional biased-nonce HNP/LLL
```

## Running Demos, Attacks, and Benchmarks

```bash
# Mixed-scheme (ECDSA + EdDSA) blockchain mining demo
python -m blockchain.demo

# Security-analysis attack demos
python -m attacks.nonce_reuse
python -m attacks.malleability
python -m attacks.replay
python -m attacks.biased_nonce      # optional bonus (pure-Python exact LLL)

# Benchmarks and charts
python -m benchmarks.benchmark_crypto
python -m benchmarks.benchmark_sizes
python -m benchmarks.benchmark_throughput
python -m benchmarks.plot_results
```

## Scope & Known Limitations

- **Not constant-time:** Both curves use plain double-and-add loops and Python's big-integer arithmetic, which is not constant-time. This repository is strictly for educational/M1 study purposes, not production cryptography.
- **Coordinate choices:** `crypto/weierstrass.py` intentionally uses affine coordinates (1 inversion per add/double) for readability, while `crypto/edwards.py` uses extended twisted Edwards coordinates (0 inversions during scalar multiplication).
- **No P2P networking:** Consensus, mempool, and chain validation run locally in a single process.
- **Verification choice for Ed25519:** `crypto/eddsa.py` uses the plain (non-cofactored) RFC 8032 §5.1.7 equation `S * B == R + k * A`, documented directly in `verify()`.
