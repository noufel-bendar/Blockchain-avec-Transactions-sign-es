# Benchmarks — Environment & Reproduction Notes

## Machine & Software Environment

The committed CSVs and plots in this directory were recorded on:

- **Date:** 2026-12-20
- **OS:** Windows 11 (`Windows-11-10.0.26200-SP0`)
- **CPU:** `Intel64 Family 6 Model 140 Stepping 1, GenuineIntel` (8 logical cores)
- **Python:** `3.13.0` (`64-bit AMD64`, MSC v.1941)
- **Libraries:** `ecdsa 0.19.2`, `pynacl 1.6.2`, `cryptography 51.0.1`, `matplotlib 3.11.2`, `numpy 2.5.5`

## Scripts & Outputs

| Script | Output | What it measures |
| :--- | :--- | :--- |
| `benchmark_crypto.py` | `results_crypto.csv` | Mean & std dev (200 iterations, 5 warm-ups, `time.perf_counter()`, seed `2026`) for keygen, sign, and verify across from-scratch and reference implementations. |
| `benchmark_sizes.py` | `results_sizes.csv` | Actual private key, public key, and signature byte sizes (project raw encodings, SEC 1 compressed/uncompressed, DER, and Ed25519). |
| `benchmark_throughput.py` | `results_throughput.csv` | `Blockchain.validate_chain()` throughput (`tx/s`, `blocks/s`) for `N = 10, 50, 200, 1000` transactions (`all_ecdsa`, `all_eddsa`, `mix_50_50`, `difficulty = 4`). |
| `plot_results.py` | `plots/*.png` | Generates `crypto_timings.png`, `key_sig_sizes.png`, and `validation_throughput.png`. |

## How to Reproduce

From the repository root with `.venv` active:

```powershell
python -m benchmarks.benchmark_crypto
python -m benchmarks.benchmark_sizes
python -m benchmarks.benchmark_throughput
python -m benchmarks.plot_results
```

## Key Observations

- **Coordinate representation matters:** Our from-scratch `Ed25519` uses extended twisted Edwards coordinates (zero modular inversions in scalar multiplication) and verifies **~7× faster** than our affine `secp256k1` implementation (`8.17 ms` vs `57.53 ms`).
- **Pure Python vs. C:** OpenSSL-backed `cryptography` (`0.39 ms` verify) and libsodium-backed `PyNaCl` (`0.11 ms` verify) remain 1–2+ orders of magnitude faster than pure Python due to native field arithmetic and optimized scalar multiplication.
- **Harmonic-mean effect in mixed blocks:** Validation throughput stays flat across `N = 10..1000` at ~`18 tx/s` (all-ECDSA), ~`128 tx/s` (all-EdDSA), and ~`31 tx/s` (50/50 mix — dominated by the slower affine ECDSA verifications: `2 / (1/18 + 1/128) ≈ 31.6 tx/s`).
