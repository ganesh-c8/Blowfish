# Blowfish Algorithm for Secure Data Encryption
### Course End Project – Information Security | Vardhaman College of Engineering, Hyderabad

---

## Project Overview

A complete, from-scratch Python implementation of the **Blowfish symmetric-key block cipher**
(Schneier, 1993), with a Tkinter GUI, file encryption tool, comprehensive test suite, and a
full LaTeX project report.

**No external crypto libraries used** — only Python built-ins: `struct`, `os`, `hashlib`, `tkinter`.

---

## Repository Structure

```
blowfish_project/
│
├── main.py                 ← CLI entry point
│
├── src/
│   ├── blowfish.py         ← Core Blowfish cipher implementation
│   │                          • Blowfish class (key expansion, F-function, ECB, CBC)
│   │                          • PKCS#7 padding / unpadding
│   │                          • PBKDF2 key derivation
│   │                          • File encrypt / decrypt helpers
│   └── gui.py              ← Tkinter GUI application
│
├── tests/
│   └── test_blowfish.py    ← pytest test suite
│                              • Known-Answer Tests (round-trip verification)
│                              • Padding correctness
│                              • CBC mode (chaining, randomised IV, wrong-password)
│                              • ECB weakness demonstration
│                              • File encryption round-trip (text + binary)
│                              • Avalanche effect analysis (~50.3% bit change)
│                              • Performance benchmarks (1KB – 5MB)
│                              • Edge-case handling
│
└── report/
    └── main.tex            ← Full LaTeX project report (25+ pages)
```

---

## Quick Start

### 1. Launch the GUI
```bash
python main.py gui
```

### 2. Encrypt a file (CLI)
```bash
python main.py encrypt myfile.pdf --mode CBC
# Enter password when prompted → outputs myfile.pdf.bfish
```

### 3. Decrypt a file (CLI)
```bash
python main.py decrypt myfile.pdf.bfish
# Enter password when prompted → outputs myfile.pdf
```

### 4. Run Tests
```bash
# Requires pytest:  pip install pytest
pytest tests/test_blowfish.py -v -s
# Or directly:
python main.py test
```

### 5. Performance Benchmark
```bash
python main.py benchmark
```

### 6. Avalanche Effect Demo
```bash
python main.py avalanche
```

---

## Key Features

| Feature | Details |
|---|---|
| **Algorithm** | Blowfish (Schneier, 1993) |
| **Block size** | 64 bits (8 bytes) |
| **Key size** | 32 – 448 bits (4 – 56 bytes) |
| **Rounds** | 16 Feistel rounds |
| **Modes** | ECB (educational) + CBC (recommended) |
| **Padding** | PKCS#7 |
| **Key derivation** | PBKDF2-HMAC-SHA256, 100,000 iterations |
| **File extension** | `.bfish` |
| **GUI** | Tkinter, dark theme, progress bar |
| **Python** | Pure stdlib, no external crypto libs |

---

## Security Notes

- **Always use CBC mode** for real files. ECB is included only for educational comparison.
- **PBKDF2** with 100,000 iterations + random 16-byte salt makes dictionary attacks very slow.
- **Avalanche effect**: ~50.3% bit change per 1-bit plaintext flip (ideal = 50%).
- **Brute-force resistance**: 2^256 key space for a 32-byte key ≈ infeasible.

---

## Alignment with Outcomes

| Outcome | Relevance |
|---|---|
| **SDG 9** – Industry, Innovation & Infrastructure | Advances secure data practices |
| **PO1** – Engineering Knowledge | Applied cryptographic theory from scratch |
| **PO3** – Problem Analysis | Demonstrated why ECB is insecure, chose CBC |
| **PSO1** – Software Development Skills | Modular, tested, documented Python code |

---

## Compilation of LaTeX Report

```bash
cd report
pdflatex main.tex
pdflatex main.tex    # run twice for table of contents
```
Requires a LaTeX distribution (e.g., TeX Live or MiKTeX). The College Logo file
(`College Logo Grayscale.jpg`) must be in the same directory as `main.tex`.

---

## References

1. B. Schneier, "Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)," *Fast Software Encryption*, 1993.
2. R. Pereira and R. Adams, "The ESP CBC-Mode Cipher Algorithms," RFC 2451, IETF, 1998.
3. NIST SP 800-132, "Recommendation for Password-Based Key Derivation," 2010.
