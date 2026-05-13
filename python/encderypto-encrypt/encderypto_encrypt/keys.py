"""Public key import and file loading utilities."""

from cryptography.hazmat.primitives import serialization


def import_public_key(pem: str) -> str:
    """Validate and return a public key PEM string."""
    serialization.load_pem_public_key(pem.encode("utf-8"))
    return pem


def load_key_from_file(file_path: str) -> str:
    """Read a PEM key from a file."""
    with open(file_path, "r") as f:
        return f.read()
