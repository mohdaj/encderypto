#!/usr/bin/env python3
"""
Cross-language test helper for Python.

Usage:
    python py_helper.py <command> <args...>

Commands:
    rsa-encrypt  <pubkey-file> <plaintext-file> <output-file>
    rsa-decrypt  <privkey-file> <ciphertext-file> <output-file>
    ec-encrypt   <pubkey-file> <plaintext-file> <output-file>
    ec-decrypt   <privkey-file> <payload-file> <output-file>
    rsa-sign     <privkey-file> <data-file> <output-file>
    rsa-verify   <pubkey-file> <data-file> <signature-file>      -> prints true/false
    ec-sign      <privkey-file> <data-file> <output-file>
    ec-verify    <pubkey-file> <data-file> <signature-file>       -> prints true/false
"""
import base64
import json
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# -- RSA ----------------------------------------------------------------------

def rsa_encrypt(pub_pem: str, plaintext: str) -> str:
    key = serialization.load_pem_public_key(pub_pem.encode())
    ct = key.encrypt(
        plaintext.encode(),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return base64.b64encode(ct).decode()


def rsa_decrypt(priv_pem: str, ct_b64: str) -> str:
    key = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    pt = key.decrypt(
        base64.b64decode(ct_b64),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return pt.decode()


def rsa_sign(priv_pem: str, data: str) -> str:
    key = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    sig = key.sign(
        data.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
        hashes.SHA256(),
    )
    return base64.b64encode(sig).decode()


def rsa_verify(pub_pem: str, data: str, sig_b64: str) -> bool:
    key = serialization.load_pem_public_key(pub_pem.encode())
    try:
        key.verify(
            base64.b64decode(sig_b64),
            data.encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


# -- EC (ECIES-like) ----------------------------------------------------------

_CURVE_MAP = {"secp256r1": ec.SECP256R1, "secp384r1": ec.SECP384R1, "secp521r1": ec.SECP521R1}


def _derive_aes_key(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"encreypto-ec").derive(shared)


def ec_encrypt(pub_pem: str, plaintext: str) -> str:
    pub = serialization.load_pem_public_key(pub_pem.encode())
    curve_cls = _CURVE_MAP.get(pub.curve.name)
    if not curve_cls:
        raise ValueError(f"Unsupported curve: {pub.curve.name}")

    eph_priv = ec.generate_private_key(curve_cls())
    eph_pub_pem = eph_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    shared = eph_priv.exchange(ec.ECDH(), pub)
    aes_key = _derive_aes_key(shared)

    iv = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(iv, plaintext.encode(), None)

    return json.dumps({
        "ephemeralPublicKey": eph_pub_pem,
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ct).decode(),
    })


def ec_decrypt(priv_pem: str, payload_json: str) -> str:
    p = json.loads(payload_json)
    priv = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    eph_pub = serialization.load_pem_public_key(p["ephemeralPublicKey"].encode())

    shared = priv.exchange(ec.ECDH(), eph_pub)
    aes_key = _derive_aes_key(shared)

    iv = base64.b64decode(p["iv"])
    ct = base64.b64decode(p["ciphertext"])
    pt = AESGCM(aes_key).decrypt(iv, ct, None)
    return pt.decode()


def ec_sign(priv_pem: str, data: str) -> str:
    key = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    sig = key.sign(data.encode(), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode()


def ec_verify(pub_pem: str, data: str, sig_b64: str) -> bool:
    key = serialization.load_pem_public_key(pub_pem.encode())
    try:
        key.verify(base64.b64decode(sig_b64), data.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


# -- CLI dispatch --------------------------------------------------------------

def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def write(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

def main():
    cmd = sys.argv[1]
    try:
        if cmd == "rsa-encrypt":
            write(sys.argv[4], rsa_encrypt(read(sys.argv[2]), read(sys.argv[3])))
        elif cmd == "rsa-decrypt":
            write(sys.argv[4], rsa_decrypt(read(sys.argv[2]), read(sys.argv[3])))
        elif cmd == "ec-encrypt":
            write(sys.argv[4], ec_encrypt(read(sys.argv[2]), read(sys.argv[3])))
        elif cmd == "ec-decrypt":
            write(sys.argv[4], ec_decrypt(read(sys.argv[2]), read(sys.argv[3])))
        elif cmd == "rsa-sign":
            write(sys.argv[4], rsa_sign(read(sys.argv[2]), read(sys.argv[3])))
        elif cmd == "rsa-verify":
            print("true" if rsa_verify(read(sys.argv[2]), read(sys.argv[3]), read(sys.argv[4])) else "false")
        elif cmd == "ec-sign":
            write(sys.argv[4], ec_sign(read(sys.argv[2]), read(sys.argv[3])))
        elif cmd == "ec-verify":
            print("true" if ec_verify(read(sys.argv[2]), read(sys.argv[3]), read(sys.argv[4])) else "false")
        else:
            print(f"Unknown command: {cmd}", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
