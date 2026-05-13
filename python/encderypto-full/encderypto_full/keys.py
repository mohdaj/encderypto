"""Key import, export, and file loading utilities."""

from cryptography.hazmat.primitives import serialization


def export_public_key(private_key_pem: str) -> str:
    """Extract the public key PEM from a private key PEM."""
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"), password=None
    )
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def import_private_key(pem: str) -> str:
    """Validate and return a private key PEM string."""
    serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    return pem


def import_public_key(pem: str) -> str:
    """Validate and return a public key PEM string."""
    serialization.load_pem_public_key(pem.encode("utf-8"))
    return pem


def load_key_from_file(file_path: str) -> str:
    """Read a PEM key from a file."""
    with open(file_path, "r") as f:
        return f.read()
