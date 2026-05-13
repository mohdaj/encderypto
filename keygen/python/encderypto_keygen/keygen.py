"""Key pair generation for RSA and Elliptic Curve."""

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

EC_CURVE_MAP: dict[str, type[ec.EllipticCurve]] = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1,
}


@dataclass
class KeyPair:
    public_key_pem: str
    private_key_pem: str


def generate_rsa_key_pair(key_size: int = 2048) -> KeyPair:
    """Generate an RSA key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )

    private_pem = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    ).decode("utf-8")

    public_pem = private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    return KeyPair(public_key_pem=public_pem, private_key_pem=private_pem)


def generate_ec_key_pair(curve: str = "P-256") -> KeyPair:
    """Generate an Elliptic Curve key pair."""
    curve_cls = EC_CURVE_MAP.get(curve)
    if curve_cls is None:
        raise ValueError(f"Unsupported curve: {curve}. Use: {list(EC_CURVE_MAP.keys())}")

    private_key = ec.generate_private_key(curve_cls())

    private_pem = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    ).decode("utf-8")

    public_pem = private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    return KeyPair(public_key_pem=public_pem, private_key_pem=private_pem)


def save_keys(directory: str, key_pair: KeyPair, prefix: str = "key") -> None:
    """Save key pair to PEM files."""
    os.makedirs(directory, exist_ok=True)

    with open(os.path.join(directory, f"{prefix}_private_key.pem"), "w") as f:
        f.write(key_pair.private_key_pem)

    with open(os.path.join(directory, f"{prefix}_public_key.pem"), "w") as f:
        f.write(key_pair.public_key_pem)
