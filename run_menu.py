"""Interactive menu launcher for the M1 SSI dual-signature blockchain project.

Run from anywhere (works whether or not ``.venv`` is activated):

    python run_menu.py

The launcher automatically resolves the project's virtual environment
interpreter (``.venv\\Scripts\\python.exe`` on Windows, ``.venv/bin/python`` on
Linux/macOS) relative to this file's location, falling back to ``sys.executable``
with a warning if no ``.venv`` directory is present.

Uses only the Python standard library.
"""

from __future__ import annotations

import platform
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent

ATTACK_MODULES: list[tuple[str, str]] = [
    ("ECDSA nonce reuse (private-key recovery)", "attacks.nonce_reuse"),
    ("ECDSA malleability & enforce_low_s mitigation", "attacks.malleability"),
    ("Replay attack & account-nonce protection", "attacks.replay"),
    ("Biased-nonce HNP/LLL attack (optional bonus, ~25 s)", "attacks.biased_nonce"),
]

BENCHMARK_MODULES: list[tuple[str, str]] = [
    ("Crypto micro-benchmarks (~30 s)", "benchmarks.benchmark_crypto"),
    ("Key & signature byte sizes", "benchmarks.benchmark_sizes"),
    ("Block validation throughput (~3 min)", "benchmarks.benchmark_throughput"),
    ("Generate PNG charts from CSVs", "benchmarks.plot_results"),
]


def resolve_python() -> tuple[str, bool]:
    """Return ``(python_path, using_venv)`` relative to ``REPO_ROOT``."""
    system = platform.system()
    if system == "Windows":
        candidate = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
    else:
        candidate = REPO_ROOT / ".venv" / "bin" / "python"

    if candidate.is_file():
        return str(candidate), True
    return sys.executable, False


def _print_header(title: str, command_display: str) -> None:
    line = "=" * 72
    print(f"\n{line}")
    print(f"  {title}")
    print(f"  Command: {command_display}")
    print(f"{line}\n", flush=True)


def run_command(title: str, args: list[str]) -> bool:
    """Execute ``args`` live inside ``REPO_ROOT`` and report PASS/FAIL + time."""
    display = " ".join(args)
    _print_header(title, display)
    t0 = time.perf_counter()
    try:
        completed = subprocess.run(args, cwd=REPO_ROOT, check=False)
        elapsed = time.perf_counter() - t0
        ok = completed.returncode == 0
        status = "PASS" if ok else f"FAIL (exit code {completed.returncode})"
    except OSError as exc:
        elapsed = time.perf_counter() - t0
        ok = False
        status = f"FAIL ({exc})"

    print(f"\n--- {title}: {status} in {elapsed:.2f}s ---", flush=True)
    return ok


def run_module(python_exe: str, title: str, module: str) -> bool:
    """Run ``<python_exe> -m <module>`` live."""
    return run_command(title, [python_exe, "-m", module])


def run_all_attacks(python_exe: str) -> bool:
    """Run all security-analysis attack demos in order."""
    all_ok = True
    for title, module in ATTACK_MODULES:
        if not run_module(python_exe, title, module):
            all_ok = False
    return all_ok


def run_all_benchmarks(python_exe: str) -> bool:
    """Run all benchmark scripts and regenerate PNG charts in order."""
    for title, module in BENCHMARK_MODULES:
        if not run_module(python_exe, title, module):
            return False
    return True


def run_all_in_order(python_exe: str) -> None:
    """Run the test suite, demos, attacks, and benchmarks in order; stop if pytest fails."""
    t_total = time.perf_counter()
    steps: list[tuple[str, list[str]]] = [
        ("Full test suite (pytest)", [python_exe, "-m", "pytest"]),
        ("Blockchain mixed-scheme demo", [python_exe, "-m", "blockchain.demo"]),
        *[(title, [python_exe, "-m", mod]) for title, mod in ATTACK_MODULES],
        *[(title, [python_exe, "-m", mod]) for title, mod in BENCHMARK_MODULES],
    ]

    for index, (title, cmd) in enumerate(steps, start=1):
        ok = run_command(f"[{index}/{len(steps)}] {title}", cmd)
        if not ok:
            total = time.perf_counter() - t_total
            print(f"\n*** Run STOPPED at step {index} ({title}) after {total:.2f}s ***")
            return

    total = time.perf_counter() - t_total
    print(f"\n*** All {len(steps)} steps PASSED in {total:.2f}s ***")


def submenu_attacks(python_exe: str) -> None:
    while True:
        print("\n--- Security-Analysis Attack Demos ---")
        for i, (title, module) in enumerate(ATTACK_MODULES, start=1):
            print(f"  {i}. {title}  (python -m {module})")
        print("  5. All attack demos in order")
        print("  0. Back to main menu")
        choice = input("Select option: ").strip()

        if choice == "0":
            return
        if choice == "5":
            run_all_attacks(python_exe)
        elif choice in {"1", "2", "3", "4"}:
            title, module = ATTACK_MODULES[int(choice) - 1]
            run_module(python_exe, title, module)
        else:
            print("Invalid choice. Enter 0-5.")


def submenu_benchmarks(python_exe: str) -> None:
    while True:
        print("\n--- Benchmarks & Charts ---")
        for i, (title, module) in enumerate(BENCHMARK_MODULES, start=1):
            print(f"  {i}. {title}  (python -m {module})")
        print("  5. All benchmarks + generate plots in order")
        print("  0. Back to main menu")
        choice = input("Select option: ").strip()

        if choice == "0":
            return
        if choice == "5":
            run_all_benchmarks(python_exe)
        elif choice in {"1", "2", "3", "4"}:
            title, module = BENCHMARK_MODULES[int(choice) - 1]
            run_module(python_exe, title, module)
        else:
            print("Invalid choice. Enter 0-5.")


def main() -> None:
    python_exe, using_venv = resolve_python()
    print(f"Repository : {REPO_ROOT}")
    print(f"Interpreter: {python_exe}" + ("" if using_venv else "  [WARNING: .venv not found]"))
    if not using_venv:
        print("Warning: .venv was not found; falling back to the current Python interpreter.")

    while True:
        print("\n=== M1 SSI Blockchain / ECDSA / EdDSA Launcher ===")
        print("  1. Run full test suite (pytest)")
        print("  2. Run blockchain demo (blockchain.demo)")
        print("  3. Run security-analysis attack demos...")
        print("  4. Run benchmarks / regenerate charts...")
        print("  5. Run everything in order (stops if pytest fails)")
        print("  0. Exit")
        try:
            choice = input("Select option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return

        if choice == "0":
            print("Exiting.")
            return
        if choice == "1":
            run_command("Full test suite", [python_exe, "-m", "pytest"])
        elif choice == "2":
            run_module(python_exe, "Blockchain mixed-scheme demo", "blockchain.demo")
        elif choice == "3":
            submenu_attacks(python_exe)
        elif choice == "4":
            submenu_benchmarks(python_exe)
        elif choice == "5":
            run_all_in_order(python_exe)
        else:
            print("Invalid choice. Enter 0-5.")


if __name__ == "__main__":
    main()
