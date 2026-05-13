# Encderypto

Asymmetric encryption/decryption libraries and key generators for **TypeScript**, **Python**, and **Java**, with shell-based key generation via OpenSSL.

All implementations are **cross-language compatible** — data encrypted or signed by one language can be decrypted or verified by any other.

## Concept

Each language provides two project variants:

- **`Encderypto-full`** — Encrypt, decrypt, sign, and verify. Requires access to the **private key**.
- **`Encderypto-encrypt`** — Encrypt and verify only. Requires only the **public key**.

Plus **key generators** for each language and native shell scripts (bash + PowerShell).

## Algorithms

- **RSA** — 2048/4096-bit keys, OAEP padding (SHA-256) for encryption, PSS (SHA-256, salt=32) for signing
- **Elliptic Curve** — P-256 / P-384 / P-521 curves
  - Encryption: ECIES-like hybrid scheme (ECDH + HKDF-SHA256 + AES-256-GCM)
  - Signing: ECDSA with SHA-256

## Project Structure

```
Encderypto/
├── keygen/
│   ├── bash/                     # OpenSSL shell scripts (bash + PowerShell)
│   ├── typescript/               # Node.js CLI keygen
│   ├── python/                   # Python CLI keygen
│   └── java/                     # Java CLI keygen (Maven)
├── typescript/
│   ├── Encderypto-full/           # Full library (private key)
│   └── Encderypto-encrypt/        # Encrypt-only (public key)
├── python/
│   ├── Encderypto-full/           # Full library (private key)
│   └── Encderypto-encrypt/        # Encrypt-only (public key)
├── java/
│   ├── Encderypto-full/           # Full library (private key, Maven)
│   └── Encderypto-encrypt/        # Encrypt-only (public key, Maven)
└── tests/
    ├── Run-CrossLangTests.ps1    # Cross-language test orchestrator
    └── helpers/                  # Per-language test helpers (JS, Python, Java)
```

## Quick Start

### 1. Generate Keys

**PowerShell (Windows):**

```powershell
.\keygen\bash\Generate-RSA-Keys.ps1 -KeySize 2048 -OutDir .\keys
.\keygen\bash\Generate-EC-Keys.ps1 -Curve P-256 -OutDir .\keys
```

**Bash (Linux/macOS):**

```bash
./keygen/bash/generate-rsa-keys.sh --key-size 2048 --out ./keys
./keygen/bash/generate-ec-keys.sh --curve P-256 --out ./keys
```

**Language CLI keygen (same interface for all):**

```bash
# TypeScript
npx ts-node keygen/typescript/src/cli.ts --algorithm RSA --out ./keys

# Python
python -m Encderypto_keygen.cli --algorithm EC --curve P-256 --out ./keys

# Java
java -jar keygen/java/target/Encderypto-keygen.jar --algorithm RSA --out ./keys
```

### 2. Use in Your Project

**TypeScript:**

```typescript
// Full project (has private key)
import { rsaEncrypt, rsaDecrypt, rsaSign, rsaVerify, loadKeyFromFile } from "@Encderypto/full";

const privateKey = loadKeyFromFile("./keys/rsa_private_key.pem");
const publicKey = loadKeyFromFile("./keys/rsa_public_key.pem");

const encrypted = rsaEncrypt(publicKey, "Hello, World!");
const decrypted = rsaDecrypt(privateKey, encrypted);
const signature = rsaSign(privateKey, "data to sign");
const isValid = rsaVerify(publicKey, "data to sign", signature);

// EC operations
import { ecEncrypt, ecDecrypt, ecSign, ecVerify } from "@Encderypto/full";
const ecCiphertext = ecEncrypt(ecPublicKey, "secret message");
const ecPlaintext = ecDecrypt(ecPrivateKey, ecCiphertext);

// Encrypt-only project (has public key only — no decrypt or sign)
import { rsaEncrypt, rsaVerify, ecEncrypt, ecVerify } from "@Encderypto/encrypt";
```

**Python:**

```python
# Full project
from Encderypto_full import (
    rsa_encrypt, rsa_decrypt, rsa_sign, rsa_verify,
    ec_encrypt, ec_decrypt, ec_sign, ec_verify,
    load_key_from_file,
)

private_key = load_key_from_file("./keys/rsa_private_key.pem")
public_key = load_key_from_file("./keys/rsa_public_key.pem")

encrypted = rsa_encrypt(public_key, "Hello, World!")
decrypted = rsa_decrypt(private_key, encrypted)
signature = rsa_sign(private_key, "data to sign")
is_valid = rsa_verify(public_key, "data to sign", signature)

# Encrypt-only project (public key only)
from Encderypto_encrypt import rsa_encrypt, rsa_verify, ec_encrypt, ec_verify
```

**Java:**

```java
import com.Encderypto.full.RsaOps;
import com.Encderypto.full.EcOps;
import com.Encderypto.full.KeyUtils;

// Load keys
PrivateKey privateKey = KeyUtils.importPrivateKey(
    KeyUtils.loadKeyFromFile("./keys/rsa_private_key.pem"), "RSA");
PublicKey publicKey = KeyUtils.importPublicKey(
    KeyUtils.loadKeyFromFile("./keys/rsa_public_key.pem"), "RSA");

// RSA
String encrypted = RsaOps.encrypt(publicKey, "Hello, World!");
String decrypted = RsaOps.decrypt(privateKey, encrypted);
String signature = RsaOps.sign(privateKey, "data to sign");
boolean isValid = RsaOps.verify(publicKey, "data to sign", signature);

// EC
String ecCiphertext = EcOps.encrypt(ecPublicKey, "secret message");
String ecPlaintext = EcOps.decrypt(ecPrivateKey, ecCiphertext);

// Encrypt-only project
import com.Encderypto.encrypt.RsaOps;  // only encrypt() and verify()
import com.Encderypto.encrypt.EcOps;   // only encrypt() and verify()
```

## API Reference

### Encderypto-full (private key holder)

| Operation | TypeScript | Python | Java |
|---|---|---|---|
| RSA Encrypt | `rsaEncrypt(pubPem, text)` | `rsa_encrypt(pub_pem, text)` | `RsaOps.encrypt(pubKey, text)` |
| RSA Decrypt | `rsaDecrypt(privPem, ct)` | `rsa_decrypt(priv_pem, ct)` | `RsaOps.decrypt(privKey, ct)` |
| RSA Sign | `rsaSign(privPem, data)` | `rsa_sign(priv_pem, data)` | `RsaOps.sign(privKey, data)` |
| RSA Verify | `rsaVerify(pubPem, data, sig)` | `rsa_verify(pub_pem, data, sig)` | `RsaOps.verify(pubKey, data, sig)` |
| EC Encrypt | `ecEncrypt(pubPem, text)` | `ec_encrypt(pub_pem, text)` | `EcOps.encrypt(pubKey, text)` |
| EC Decrypt | `ecDecrypt(privPem, payload)` | `ec_decrypt(priv_pem, payload)` | `EcOps.decrypt(privKey, payload)` |
| EC Sign | `ecSign(privPem, data)` | `ec_sign(priv_pem, data)` | `EcOps.sign(privKey, data)` |
| EC Verify | `ecVerify(pubPem, data, sig)` | `ec_verify(pub_pem, data, sig)` | `EcOps.verify(pubKey, data, sig)` |

### Encderypto-encrypt (public key only)

Same as above but **without** decrypt and sign operations.

## Setup

### TypeScript

```bash
cd typescript/Encderypto-full && npm install && npm run build
cd typescript/Encderypto-encrypt && npm install && npm run build
```

### Python

```bash
pip install ./python/Encderypto-full
pip install ./python/Encderypto-encrypt
```

### Java

```bash
cd java/Encderypto-full && mvn package
cd java/Encderypto-encrypt && mvn package
```

## Cross-Language Compatibility

All three language implementations use identical cryptographic parameters:

- **Key format**: PEM (PKCS#8 private, SPKI public)
- **RSA encryption**: OAEP with SHA-256 and MGF1-SHA-256
- **RSA signing**: PSS with SHA-256, MGF1-SHA-256, salt length = 32 bytes
- **EC encryption**: ECIES-like — ECDH shared secret → HKDF-SHA256 (info=`encreypto-ec`) → AES-256-GCM (ciphertext includes appended 16-byte auth tag)
- **EC signing**: ECDSA with SHA-256 (DER-encoded signature)

This means ciphertext from TypeScript's `ecEncrypt` can be decrypted by Python's `ec_decrypt` or Java's `EcOps.decrypt`, and vice versa.

## Testing

The test suite verifies cross-language compatibility across all 3×3 language pairs:

```powershell
.\tests\Run-CrossLangTests.ps1
```

**54 tests** covering:
- RSA encrypt/decrypt (9 pairs)
- EC encrypt/decrypt (9 pairs)
- RSA sign/verify (9 pairs)
- EC sign/verify (9 pairs)
- Negative tamper detection (18 tests)

**Prerequisites**: `node`, `python` (with `cryptography` package), `javac`/`java`, `openssl`

## License

MIT
