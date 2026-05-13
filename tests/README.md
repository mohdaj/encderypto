# Encderypto — Cross-Language Compatibility Tests

Verifies that RSA and EC operations produce interoperable output across JavaScript, Python, and Java.

## Prerequisites

The following must be available in your `PATH`:

- **Node.js** (`node` v16+)
- **Python** (`python` 3.9+) with `cryptography` package installed (`pip install cryptography`)
- **Java** (`javac` + `java` 17+)
- **OpenSSL** (`openssl`) for key generation

## Running

```powershell
.\tests\Run-CrossLangTests.ps1
```

## What It Tests

**54 total test cases** across 5 categories:

### 1. RSA Encrypt/Decrypt (9 tests)
Every (source, target) pair: JS, Python, Java — source encrypts with RSA-OAEP-SHA256, target decrypts.

### 2. EC Encrypt/Decrypt (9 tests)
Same matrix using ECIES-like hybrid encryption (ECDH + HKDF-SHA256 + AES-256-GCM).

### 3. RSA Sign/Verify (9 tests)
Source signs with RSA-PSS-SHA256, target verifies.

### 4. EC Sign/Verify (9 tests)
Source signs with ECDSA-SHA256, target verifies.

### 5. Negative / Tamper Tests (18 tests)
Verifies that signatures produced by each language are correctly rejected by all languages when the data has been tampered with (both RSA and EC).

## Test Architecture

```
tests/
├── Run-CrossLangTests.ps1          # PowerShell orchestrator
├── helpers/
│   ├── js-helper.js                # Node.js crypto operations
│   ├── py_helper.py                # Python crypto operations
│   └── JavaHelper.java             # Java crypto operations
└── README.md
```

Each helper supports the same CLI interface:
- `<helper> rsa-encrypt <pubkey-file> <plaintext-file> <output-file>`
- `<helper> rsa-decrypt <privkey-file> <ciphertext-file> <output-file>`
- `<helper> ec-encrypt <pubkey-file> <plaintext-file> <output-file>`
- `<helper> ec-decrypt <privkey-file> <payload-file> <output-file>`
- `<helper> rsa-sign <privkey-file> <data-file> <output-file>`
- `<helper> rsa-verify <pubkey-file> <data-file> <signature-file>` → prints `true`/`false`
- `<helper> ec-sign <privkey-file> <data-file> <output-file>`
- `<helper> ec-verify <pubkey-file> <data-file> <signature-file>` → prints `true`/`false`

The orchestrator generates fresh keys via OpenSSL, then runs every language pair combination and compares results.
