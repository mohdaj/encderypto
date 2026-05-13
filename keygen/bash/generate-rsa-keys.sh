#!/usr/bin/env bash
# generate-rsa-keys.sh — Generate RSA key pair using OpenSSL
set -euo pipefail

KEY_SIZE=2048
OUT_DIR="./keys"

usage() {
    echo "Usage: $0 [--key-size 2048|4096] [--out <directory>]"
    echo ""
    echo "Options:"
    echo "  --key-size   RSA key size in bits (default: 2048)"
    echo "  --out        Output directory (default: ./keys)"
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --key-size)
            KEY_SIZE="$2"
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

if [[ "$KEY_SIZE" != "2048" && "$KEY_SIZE" != "4096" ]]; then
    echo "Error: key-size must be 2048 or 4096"
    exit 1
fi

mkdir -p "$OUT_DIR"

echo "Generating RSA-${KEY_SIZE} private key..."
openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${KEY_SIZE}" -out "${OUT_DIR}/rsa_private_key.pem" 2>/dev/null

echo "Extracting public key..."
openssl pkey -in "${OUT_DIR}/rsa_private_key.pem" -pubout -out "${OUT_DIR}/rsa_public_key.pem" 2>/dev/null

echo "Done."
echo "  Private key: ${OUT_DIR}/rsa_private_key.pem"
echo "  Public key:  ${OUT_DIR}/rsa_public_key.pem"
