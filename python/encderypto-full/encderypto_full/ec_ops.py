"""Elliptic Curve encryption (ECIES-like), decryption, signing, and verification."""

import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# Map curve names for re-generating ephemeral keys on the same curve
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


def _load_ec_private_key(pem: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise TypeError("Not an EC private key")
    return key


def _derive_aes_key(shared_secret: bytes) -> bytes:
    """Derive a 256-bit AES key from an ECDH shared secret via HKDF."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"encreypto-ec",
    ).derive(shared_secret)


def ec_encrypt(recipient_public_key_pem: str, plaintext: str) -> str:
    """
    Encrypt plaintext using ECIES-like hybrid encryption:
      1. Generate ephemeral EC key pair on the same curve
      2. ECDH shared secret
      3. HKDF → AES-256 key
      4. AES-256-GCM encrypt
    Returns a JSON string payload.
    """
    recipient_pub = _load_ec_public_key(recipient_public_key_pem)
    curve_name = recipient_pub.curve.name  # e.g. "secp256r1"
    curve_cls = _CURVE_MAP.get(curve_name)
    if curve_cls is None:
        raise ValueError(f"Unsupported curve: {curve_name}")

    # Ephemeral key pair
    ephemeral_private = ec.generate_private_key(curve_cls())
    ephemeral_public_pem = ephemeral_private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    # ECDH
    shared_secret = ephemeral_private.exchange(ec.ECDH(), recipient_pub)
    aes_key = _derive_aes_key(shared_secret)

    # AES-256-GCM
    iv = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(iv, plaintext.encode("utf-8"), None)

    payload = {
        "ephemeralPublicKey": ephemeral_public_pem,
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }
    return json.dumps(payload)


def ec_decrypt(recipient_private_key_pem: str, payload_json: str) -> str:
    """Decrypt an ECIES-like payload using the recipient's private key."""
    payload = json.loads(payload_json)
    recipient_priv = _load_ec_private_key(recipient_private_key_pem)
    ephemeral_pub = _load_ec_public_key(payload["ephemeralPublicKey"])

    # ECDH
    shared_secret = recipient_priv.exchange(ec.ECDH(), ephemeral_pub)
    aes_key = _derive_aes_key(shared_secret)

    # AES-256-GCM decrypt
    iv = base64.b64decode(payload["iv"])
    ciphertext = base64.b64decode(payload["ciphertext"])
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(iv, ciphertext, None)

    return plaintext.decode("utf-8")


def ec_sign(private_key_pem: str, data: str) -> str:
    """Sign data with an EC private key (ECDSA + SHA-256)."""
    private_key = _load_ec_private_key(private_key_pem)
    signature = private_key.sign(data.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode("utf-8")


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
