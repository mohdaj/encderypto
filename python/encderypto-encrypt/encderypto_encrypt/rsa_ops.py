"""RSA encryption and signature verification (public key only)."""

import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _load_public_key(pem: str) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem.encode("utf-8"))
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("Not an RSA public key")
    return key


def rsa_encrypt(public_key_pem: str, plaintext: str) -> str:
    """Encrypt plaintext with an RSA public key (OAEP + SHA-256)."""
    public_key = _load_public_key(public_key_pem)
    ciphertext = public_key.encrypt(
        plaintext.encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(ciphertext).decode("utf-8")


def rsa_verify(public_key_pem: str, data: str, signature_b64: str) -> bool:
    """Verify an RSA signature (PSS + SHA-256)."""
    public_key = _load_public_key(public_key_pem)
    try:
        public_key.verify(
            base64.b64decode(signature_b64),
            data.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.DIGEST_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False
