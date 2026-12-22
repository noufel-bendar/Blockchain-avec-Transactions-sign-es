"""Block validation throughput benchmark using Part 5 ``validate_chain()``.

Measures validation time, transactions per second (TPS), and blocks per second
for blocks containing ``N = 10, 50, 200, 1000`` transactions across three mixes:
  - ``all_ecdsa``
  - ``all_eddsa``
  - ``mix_50_50``

Saves results to ``benchmarks/results_throughput.csv``.

Run from the repository root:
    python -m benchmarks.benchmark_throughput
"""

from __future__ import annotations

import csv
import time
from pathlib import Path

from blockchain.block import Block, compute_transactions_merkle_root, mine_block
from blockchain.chain import Blockchain
from blockchain.transaction import Transaction, encode_ecdsa_pubkey, sign_transaction
from crypto import ecdsa, eddsa

TX_COUNTS = (10, 50, 200, 1000)
DIFFICULTY = 4
CSV_PATH = Path(__file__).with_name("results_throughput.csv")


def _build_chain_for_workload(n_txs: int, workload: str) -> Blockchain:
    """Pre-build and mine a valid 2-block chain (genesis + N-tx block)."""
    ec_priv, ec_pub_pt = ecdsa.generate_keypair()
    ec_pub = encode_ecdsa_pubkey(ec_pub_pt)
    ed_seed, ed_pub_bytes = eddsa.generate_keypair()
    ed_pub = ed_pub_bytes.hex()

    recipient_pub = ec_pub

    initial_balances = {
        ec_pub: n_txs * 10 + 100,
        ed_pub: n_txs * 10 + 100,
    }
    chain = Blockchain(
        difficulty=DIFFICULTY,
        initial_balances=initial_balances,
        genesis_timestamp=1_700_000_000,
    )

    ec_nonce = 0
    ed_nonce = 0
    txs: list[Transaction] = []
    for i in range(n_txs):
        if workload == "all_ecdsa":
            use_ecdsa = True
        elif workload == "all_eddsa":
            use_ecdsa = False
        elif workload == "mix_50_50":
            use_ecdsa = (i % 2 == 0)
        else:
            raise ValueError(f"Unknown workload: {workload!r}")

        if use_ecdsa:
            tx = sign_transaction(
                Transaction(ec_pub, recipient_pub, 1, ec_nonce, 1_700_000_100 + i, "ecdsa"),
                ec_priv,
            )
            ec_nonce += 1
        else:
            tx = sign_transaction(
                Transaction(ed_pub, recipient_pub, 1, ed_nonce, 1_700_000_100 + i, "eddsa"),
                ed_seed,
            )
            ed_nonce += 1
        txs.append(tx)

    block = Block(
        index=1,
        prev_hash=chain.blocks[0].block_hash_hex(),
        merkle_root=compute_transactions_merkle_root(txs),
        timestamp=1_700_001_000,
        difficulty=DIFFICULTY,
        pow_nonce=0,
        transactions=txs,
    )
    mine_block(block, DIFFICULTY)
    chain.blocks.append(block)
    return chain


def run_benchmarks() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    workloads = ("all_ecdsa", "all_eddsa", "mix_50_50")

    for workload in workloads:
        for n_txs in TX_COUNTS:
            chain = _build_chain_for_workload(n_txs, workload)
            # Warm up once for small blocks
            if n_txs <= 50:
                assert chain.validate_chain()

            t0 = time.perf_counter()
            valid = chain.validate_chain()
            elapsed = time.perf_counter() - t0
            assert valid, f"Chain unexpectedly invalid for {workload} N={n_txs}"

            tx_per_sec = n_txs / elapsed
            blocks_per_sec = 1.0 / elapsed  # validation rate for the N-tx block
            rows.append(
                {
                    "workload": workload,
                    "tx_count": n_txs,
                    "difficulty": DIFFICULTY,
                    "validation_time_s": elapsed,
                    "tx_per_sec": tx_per_sec,
                    "blocks_per_sec": blocks_per_sec,
                }
            )
            print(
                f"{workload:<10} N={n_txs:>4}  time={elapsed:>7.3f}s  "
                f"tx/s={tx_per_sec:>8.2f}  blocks/s={blocks_per_sec:>7.3f}"
            )

    return rows


def save_csv(rows: list[dict[str, object]], path: Path = CSV_PATH) -> None:
    fieldnames = [
        "workload",
        "tx_count",
        "difficulty",
        "validation_time_s",
        "tx_per_sec",
        "blocks_per_sec",
    ]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    **row,
                    "validation_time_s": f"{row['validation_time_s']:.6f}",
                    "tx_per_sec": f"{row['tx_per_sec']:.4f}",
                    "blocks_per_sec": f"{row['blocks_per_sec']:.6f}",
                }
            )


def main() -> None:
    print(f"Running block validation throughput benchmarks (difficulty={DIFFICULTY} bits)...\n")
    rows = run_benchmarks()
    save_csv(rows)
    print(f"\nSaved results to {CSV_PATH}")


if __name__ == "__main__":
    main()
