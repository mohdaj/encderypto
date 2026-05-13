"""Elliptic Curve encryption (ECIES-like) and signature verification (public key only)."""

import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_CURVE_MAP: dict[str, type[ec.EllipticCurve]] = {
    "secp256r1": ec.SECP256R1,
    "secp384r1": ec.SECP384R1,
    "secp521r1": ec.SECP521R1,
}


def _load_ec_public_key(pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem.encode("utf-8"))
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise TypeError("Not an EC public key")
    return key


def _derive_aes_key(shared_secret: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"encreypto-ec",
    ).derive(shared_secret)


def ec_encrypt(recipient_public_key_pem: str, plaintext: str) -> str:
    """
    Encrypt plaintext using ECIES-like hybrid encryption (public key only).
    Returns a JSON string payload.
    """
    recipient_pub = _load_ec_public_key(recipient_public_key_pem)
    curve_name = recipient_pub.curve.name
    curve_cls = _CURVE_MAP.get(curve_name)
    if curve_cls is None:
        raise ValueError(f"Unsupported curve: {curve_name}")

    ephemeral_private = ec.generate_private_key(curve_cls())
    ephemeral_public_pem = ephemeral_private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    shared_secret = ephemeral_private.exchange(ec.ECDH(), recipient_pub)
    aes_key = _derive_aes_key(shared_secret)

    iv = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(iv, plaintext.encode("utf-8"), None)

    payload = {
        "ephemeralPublicKey": ephemeral_public_pem,
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }
    return json.dumps(payload)


def ec_verify(public_key_pem: str, data: str, signature_b64: str) -> bool:
    """Verify an ECDSA signature."""
    public_key = _load_ec_public_key(public_key_pem)
    try:
        public_key.verify(
            base64.b64decode(signature_b64),
            data.encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except Exception:
        return False
