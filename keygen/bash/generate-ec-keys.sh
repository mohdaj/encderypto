#!/usr/bin/env bash
# generate-ec-keys.sh — Generate Elliptic Curve key pair using OpenSSL
set -euo pipefail

CURVE="P-256"
OUT_DIR="./keys"

usage() {
    echo "Usage: $0 [--curve P-256|P-384|P-521] [--out <directory>]"
    echo ""
    echo "Options:"
    echo "  --curve   EC curve name (default: P-256)"
    echo "  --out     Output directory (default: ./keys)"
    exit 1
}

# Map friendly curve names to OpenSSL names
map_curve() {
    case "$1" in
        P-256) echo "prime256v1" ;;
        P-384) echo "secp384r1" ;;
        P-521) echo "secp521r1" ;;
        *)
            echo "Error: unsupported curve '$1'. Use P-256, P-384, or P-521."
            exit 1
            ;;
    esac
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --curve)
            CURVE="$2"
            shift 2
            ;;
        --out)
            OUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown option: $1"
            usage
            ;;
    esac
done

OPENSSL_CURVE=$(map_curve "$CURVE")
mkdir -p "$OUT_DIR"

echo "Generating EC (${CURVE} / ${OPENSSL_CURVE}) private key..."
openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:${OPENSSL_CURVE}" -out "${OUT_DIR}/ec_private_key.pem" 2>/dev/null

echo "Extracting public key..."
openssl pkey -in "${OUT_DIR}/ec_private_key.pem" -pubout -out "${OUT_DIR}/ec_public_key.pem" 2>/dev/null

echo "Done."
echo "  Private key: ${OUT_DIR}/ec_private_key.pem"
echo "  Public key:  ${OUT_DIR}/ec_public_key.pem"
