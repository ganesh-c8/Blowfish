"""
main.py  –  Command-Line Interface for Blowfish Encryption Tool
===============================================================
Author  : [Your Name] | Roll No: [Your Roll No]
Course  : Information Security (3rd Year CSE, Sem 2)
College : Vardhaman College of Engineering, Hyderabad

Usage:
    # Launch the GUI (recommended):
    python main.py --gui

    # Encrypt from command line:
    python main.py encrypt secret.txt --password MyP@ss123

    # Decrypt from command line:
    python main.py decrypt secret.txt.bfish --password MyP@ss123

    # Run tests:
    python main.py test

    # Performance benchmark:
    python main.py benchmark
"""

import os
import sys
import time
import argparse
import getpass

# Add src/ to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
from blowfish import Blowfish, encrypt_file, decrypt_file, derive_key


# ─────────────────────────────────────────────────────────────────────────────
# PROGRESS BAR (CLI version – no tkinter needed)
# ─────────────────────────────────────────────────────────────────────────────

def cli_progress(done: int, total: int):
    """Draw a simple ASCII progress bar in the terminal."""
    if total == 0:
        return
    pct   = done / total
    bars  = int(pct * 40)
    print(f"\r  [{'█' * bars}{'░' * (40 - bars)}] {pct*100:.0f}%", end="", flush=True)
    if done >= total:
        print()   # newline when done


# ─────────────────────────────────────────────────────────────────────────────
# BENCHMARK
# ─────────────────────────────────────────────────────────────────────────────

def run_benchmark():
    """Measure encryption/decryption speed for several file sizes."""
    print("\n" + "=" * 60)
    print("  BLOWFISH PERFORMANCE BENCHMARK")
    print("=" * 60)
    print(f"  {'Size':<10} {'Encrypt':>12} {'Decrypt':>12} {'Throughput':>14}")
    print("-" * 60)

    sizes = [
        (1 * 1024,         "1 KB"),
        (10 * 1024,        "10 KB"),
        (100 * 1024,       "100 KB"),
        (1024 * 1024,      "1 MB"),
        (5 * 1024 * 1024,  "5 MB"),
    ]

    key = b"BenchmarkKey!2024"
    bf  = Blowfish(key)

    for size_bytes, label in sizes:
        data = os.urandom(size_bytes)

        t0 = time.perf_counter()
        ct = bf.encrypt_cbc(data)
        enc_t = time.perf_counter() - t0

        t0 = time.perf_counter()
        bf.decrypt_cbc(ct)
        dec_t = time.perf_counter() - t0

        mbps = (size_bytes / 1024 / 1024) / enc_t if enc_t > 0 else 0
        print(f"  {label:<10} {enc_t*1000:>8.1f} ms  {dec_t*1000:>8.1f} ms  {mbps:>8.2f} MB/s")

    print("=" * 60)
    print("  (Pure-Python; C/Rust implementations are ~100× faster)\n")


# ─────────────────────────────────────────────────────────────────────────────
# AVALANCHE DEMO
# ─────────────────────────────────────────────────────────────────────────────

def demo_avalanche():
    """Show the avalanche effect visually in the terminal."""
    import struct

    print("\n  AVALANCHE EFFECT DEMONSTRATION")
    print("  " + "=" * 50)

    key = b"DemoKey!12345678"
    bf  = Blowfish(key)
    pt  = b"\x00\x11\x22\x33\x44\x55\x66\x77"

    xl, xr = struct.unpack(">II", pt)
    el, er = bf._encrypt_block(xl, xr)
    ct_orig = struct.pack(">II", el, er)

    print(f"  Original plaintext : {pt.hex().upper()}")
    print(f"  Original ciphertext: {ct_orig.hex().upper()}")
    print()

    total_diff = 0
    flips = 0

    for byte_idx in range(8):
        for bit_idx in range(8):
            flipped = bytearray(pt)
            flipped[byte_idx] ^= (1 << bit_idx)

            xl2, xr2 = struct.unpack(">II", bytes(flipped))
            el2, er2 = bf._encrypt_block(xl2, xr2)
            ct_flip = struct.pack(">II", el2, er2)

            diff = sum(bin(a ^ b).count("1") for a, b in zip(ct_orig, ct_flip))
            total_diff += diff
            flips += 1

    avg = total_diff / flips
    print(f"  Average bits changed per 1-bit flip: {avg:.1f} / 64 ({avg/64*100:.1f}%)")
    print(f"  Ideal (perfect diffusion): 32 / 64 (50%)")
    print()


# ─────────────────────────────────────────────────────────────────────────────
# CLI PARSER
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="Blowfish Tool",
        description="Blowfish File Encryption – Information Security Project"
    )
    subparsers = parser.add_subparsers(dest="command")

    # GUI command
    subparsers.add_parser("gui", help="Launch the Tkinter GUI")

    # Encrypt command
    enc_p = subparsers.add_parser("encrypt", help="Encrypt a file")
    enc_p.add_argument("file",     help="Input file path")
    enc_p.add_argument("--password", "-p", help="Password (will prompt if not given)")
    enc_p.add_argument("--mode",   "-m", choices=["CBC", "ECB"], default="CBC")
    enc_p.add_argument("--output", "-o", help="Output file path (default: <file>.bfish)")

    # Decrypt command
    dec_p = subparsers.add_parser("decrypt", help="Decrypt a .bfish file")
    dec_p.add_argument("file",     help="Encrypted .bfish file path")
    dec_p.add_argument("--password", "-p", help="Password (will prompt if not given)")
    dec_p.add_argument("--output", "-o", help="Output file path")

    # Test command
    subparsers.add_parser("test", help="Run unit tests")

    # Benchmark command
    subparsers.add_parser("benchmark", help="Run performance benchmark")

    # Avalanche demo
    subparsers.add_parser("avalanche", help="Demonstrate avalanche effect")

    args = parser.parse_args()

    # ── No command → print help ────────────────────────────────────────────
    if not args.command:
        print("""
  ╔══════════════════════════════════════════════════╗
  ║    BLOWFISH FILE ENCRYPTION TOOL                 ║
  ║    Information Security Project                  ║
  ║    Vardhaman College of Engineering, Hyderabad   ║
  ╚══════════════════════════════════════════════════╝

  Commands:
    python main.py gui              → Launch GUI
    python main.py encrypt <file>   → Encrypt a file
    python main.py decrypt <file>   → Decrypt a file
    python main.py benchmark        → Performance test
    python main.py avalanche        → Avalanche effect demo
    python main.py test             → Run unit tests
        """)
        return

    # ── GUI ────────────────────────────────────────────────────────────────
    if args.command == "gui":
        from gui import BlowfishApp
        app = BlowfishApp()
        app.mainloop()

    # ── ENCRYPT ────────────────────────────────────────────────────────────
    elif args.command == "encrypt":
        password = args.password or getpass.getpass("  Enter password: ")
        confirm  = getpass.getpass("  Confirm password: ")
        if password != confirm:
            print("  ❌  Passwords do not match.")
            sys.exit(1)

        output = args.output or (args.file + ".bfish")
        print(f"  Encrypting: {args.file}")
        print(f"  Mode      : {args.mode}")
        print(f"  Output    : {output}")
        try:
            encrypt_file(args.file, output, password, args.mode, cli_progress)
            print(f"  ✅  Done → {output}")
        except Exception as e:
            print(f"  ❌  Error: {e}")
            sys.exit(1)

    # ── DECRYPT ────────────────────────────────────────────────────────────
    elif args.command == "decrypt":
        password = args.password or getpass.getpass("  Enter password: ")

        if args.output:
            output = args.output
        elif args.file.endswith(".bfish"):
            output = args.file[:-6]
        else:
            output = "decrypted_" + os.path.basename(args.file)

        print(f"  Decrypting: {args.file}")
        print(f"  Output    : {output}")
        try:
            decrypt_file(args.file, output, password, cli_progress)
            print(f"  ✅  Done → {output}")
        except ValueError as e:
            print(f"  ❌  {e}")
            sys.exit(1)

    # ── TEST ───────────────────────────────────────────────────────────────
    elif args.command == "test":
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "tests/", "-v", "-s"],
            cwd=os.path.dirname(os.path.abspath(__file__))
        )
        sys.exit(result.returncode)

    # ── BENCHMARK ──────────────────────────────────────────────────────────
    elif args.command == "benchmark":
        run_benchmark()

    # ── AVALANCHE ──────────────────────────────────────────────────────────
    elif args.command == "avalanche":
        demo_avalanche()


if __name__ == "__main__":
    main()
