"""Generate matplotlib charts from the CSV outputs in ``benchmarks/``.

Creates three PNG plots under ``benchmarks/plots/``:
  - ``crypto_timings.png``        — sign / verify / keygen mean ± std (log scale)
  - ``key_sig_sizes.png``         — private key, public key, and signature byte sizes
  - ``validation_throughput.png`` — validation TPS vs. block transaction count N

Run from the repository root (after running the three benchmark scripts):
    python -m benchmarks.plot_results
"""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BENCH_DIR = Path(__file__).parent
PLOTS_DIR = BENCH_DIR / "plots"


def plot_crypto_timings() -> Path:
    path = BENCH_DIR / "results_crypto.csv"
    with path.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    labels = [
        ("ecdsa", "scratch", "ECDSA\n(scratch)"),
        ("ecdsa", "python-ecdsa", "ECDSA\n(py-ecdsa)"),
        ("ecdsa", "cryptography", "ECDSA\n(OpenSSL)"),
        ("eddsa", "scratch", "EdDSA\n(scratch)"),
        ("eddsa", "cryptography", "EdDSA\n(OpenSSL)"),
        ("eddsa", "pynacl", "EdDSA\n(PyNaCl)"),
    ]
    ops = ["keygen", "sign", "verify"]
    lookup = {(r["scheme"], r["implementation"], r["operation"]): r for r in rows}

    x = np.arange(len(labels))
    width = 0.25
    colors = {"keygen": "#4C72B0", "sign": "#DD8452", "verify": "#55A868"}

    fig, ax = plt.subplots(figsize=(11, 5.5))
    for i, op in enumerate(ops):
        means = [float(lookup[(s, impl, op)]["mean_ms"]) for s, impl, _ in labels]
        stdevs = [float(lookup[(s, impl, op)]["stdev_ms"]) for s, impl, _ in labels]
        ax.bar(
            x + (i - 1) * width,
            means,
            width,
            yerr=stdevs,
            capsize=3,
            label=op.capitalize(),
            color=colors[op],
        )

    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, _, lbl in labels])
    ax.set_ylabel("Time per operation (ms, log scale)")
    ax.set_title("ECDSA (secp256k1) vs. EdDSA (Ed25519): Operation Timing")
    ax.grid(axis="y", which="both", linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()

    out = PLOTS_DIR / "crypto_timings.png"
    fig.savefig(out, dpi=200)
    plt.close(fig)
    return out


def plot_sizes() -> Path:
    path = BENCH_DIR / "results_sizes.csv"
    with path.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    short_labels = [
        "ECDSA\n(project raw)",
        "ECDSA\n(SEC1 uncomp.\n+ DER)",
        "ECDSA\n(SEC1 comp.\n+ raw)",
        "EdDSA\n(Ed25519)",
    ]
    x = np.arange(len(rows))
    width = 0.25

    priv = [int(r["private_key_bytes"]) for r in rows]
    pub = [int(r["public_key_bytes"]) for r in rows]
    sig = [int(r["signature_bytes"]) for r in rows]

    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    bars_priv = ax.bar(x - width, priv, width, label="Private key", color="#4C72B0")
    bars_pub = ax.bar(x, pub, width, label="Public key", color="#55A868")
    bars_sig = ax.bar(x + width, sig, width, label="Signature", color="#C44E52")

    for bars in (bars_priv, bars_pub, bars_sig):
        ax.bar_label(bars, padding=2, fontsize=8)

    ax.set_xticks(x)
    ax.set_xticklabels(short_labels)
    ax.set_ylabel("Size (bytes)")
    ax.set_ylim(0, max(priv + pub + sig) + 15)
    ax.set_title("Key and Signature Sizes: ECDSA (secp256k1) vs. EdDSA (Ed25519)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()

    out = PLOTS_DIR / "key_sig_sizes.png"
    fig.savefig(out, dpi=200)
    plt.close(fig)
    return out


def plot_throughput() -> Path:
    path = BENCH_DIR / "results_throughput.csv"
    with path.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    series_meta = [
        ("all_ecdsa", "All ECDSA (secp256k1)", "o", "#C44E52"),
        ("mix_50_50", "50/50 Mix", "s", "#DD8452"),
        ("all_eddsa", "All EdDSA (Ed25519)", "^", "#4C72B0"),
    ]

    fig, ax = plt.subplots(figsize=(9, 5))
    for key, label, marker, color in series_meta:
        subset = sorted(
            (r for r in rows if r["workload"] == key),
            key=lambda r: int(r["tx_count"]),
        )
        xs = [int(r["tx_count"]) for r in subset]
        ys = [float(r["tx_per_sec"]) for r in subset]
        ax.plot(xs, ys, marker=marker, linewidth=2, color=color, label=label)

    ax.set_xlabel("Transactions per block (N)")
    ax.set_ylabel("Validation throughput (transactions / sec)")
    ax.set_title("Block Validation Throughput vs. Block Size (Part 5 validate_chain)")
    ax.set_xticks([10, 50, 200, 1000])
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()

    out = PLOTS_DIR / "validation_throughput.png"
    fig.savefig(out, dpi=200)
    plt.close(fig)
    return out


def main() -> None:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    outputs = [plot_crypto_timings(), plot_sizes(), plot_throughput()]
    for out in outputs:
        print(f"Saved plot: {out}")


if __name__ == "__main__":
    main()
