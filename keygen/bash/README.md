# Encderypto — Shell Key Generator

Generate RSA and Elliptic Curve key pairs using OpenSSL from bash or PowerShell.

## Prerequisites

- [OpenSSL](https://www.openssl.org/) must be installed and available in `PATH`.

## Usage

### Bash (Linux / macOS)

```bash
# RSA (default 2048-bit)
./generate-rsa-keys.sh --key-size 2048 --out ./keys

# Elliptic Curve (default P-256)
./generate-ec-keys.sh --curve P-256 --out ./keys
```

### PowerShell (Windows)

```powershell
# RSA (default 2048-bit)
.\Generate-RSA-Keys.ps1 -KeySize 2048 -OutDir .\keys

# Elliptic Curve (default P-256)
.\Generate-EC-Keys.ps1 -Curve P-256 -OutDir .\keys
```

## Output

Each script generates two PEM files in the output directory:

- `rsa_private_key.pem` / `ec_private_key.pem` — Private key (keep secret)
- `rsa_public_key.pem` / `ec_public_key.pem` — Public key (share freely)
