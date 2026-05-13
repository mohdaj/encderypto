"""CLI entry point for key generation."""

import argparse

from .keygen import generate_ec_key_pair, generate_rsa_key_pair, save_keys


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate RSA or EC key pairs")
    parser.add_argument(
        "--algorithm", required=True, choices=["RSA", "EC"], help="Algorithm: RSA or EC"
    )
    parser.add_argument(
        "--key-size", type=int, default=2048, choices=[2048, 4096],
        help="RSA key size (default: 2048)"
    )
    parser.add_argument(
        "--curve", default="P-256", choices=["P-256", "P-384", "P-521"],
        help="EC curve (default: P-256)"
    )
    parser.add_argument("--out", default="./keys", help="Output directory (default: ./keys)")

    args = parser.parse_args()

    if args.algorithm == "RSA":
        print(f"Generating RSA-{args.key_size} key pair...")
        key_pair = generate_rsa_key_pair(args.key_size)
        save_keys(args.out, key_pair, "rsa")
    else:
        print(f"Generating EC ({args.curve}) key pair...")
        key_pair = generate_ec_key_pair(args.curve)
        save_keys(args.out, key_pair, "ec")

    print(f"Done. Keys saved to {args.out}/")


if __name__ == "__main__":
    main()
