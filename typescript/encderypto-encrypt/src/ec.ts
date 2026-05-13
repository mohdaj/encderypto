import crypto from "crypto";

/**
 * ECIES-like hybrid encryption payload.
 */
export interface ECEncryptedPayload {
  ephemeralPublicKey: string;
  iv: string;
  ciphertext: string;
}

/**
 * Encrypt plaintext using ECIES-like hybrid encryption (public key only):
 *  1. Generate ephemeral EC key pair
 *  2. ECDH shared secret with recipient's public key
 *  3. Derive AES-256 key via HKDF
 *  4. AES-256-GCM encrypt
 */
export function ecEncrypt(
  recipientPublicKeyPem: string,
  plaintext: string
): string {
  const recipientKey = crypto.createPublicKey(recipientPublicKeyPem);
  const recipientJwk = recipientKey.export({ format: "jwk" });
  const curveName = jwkCurveToNodeCurve(recipientJwk.crv!);

  const ephemeral = crypto.generateKeyPairSync("ec", {
    namedCurve: curveName,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  const ecdh = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(ephemeral.privateKey),
    publicKey: recipientKey,
  });

  const aesKey = crypto.hkdfSync("sha256", ecdh, "", "encreypto-ec", 32);

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    Buffer.from(aesKey),
    iv
  );
  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf-8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  // Combine ciphertext + auth tag (matches Python/Java AES-GCM output)
  const combined = Buffer.concat([encrypted, tag]);

  const payload: ECEncryptedPayload = {
    ephemeralPublicKey: ephemeral.publicKey,
    iv: iv.toString("base64"),
    ciphertext: combined.toString("base64"),
  };

  return JSON.stringify(payload);
}

/**
 * Verify an ECDSA signature.
 */
export function ecVerify(
  publicKeyPem: string,
  data: string,
  signatureBase64: string
): boolean {
  const verify = crypto.createVerify("SHA256");
  verify.update(data);
  verify.end();
  return verify.verify(publicKeyPem, signatureBase64, "base64");
}

function jwkCurveToNodeCurve(crv: string): string {
  switch (crv) {
    case "P-256":
      return "prime256v1";
    case "P-384":
      return "secp384r1";
    case "P-521":
      return "secp521r1";
    default:
      throw new Error(`Unsupported JWK curve: ${crv}`);
  }
}
