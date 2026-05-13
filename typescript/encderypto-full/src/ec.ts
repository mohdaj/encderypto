import crypto from "crypto";

/**
 * ECIES-like hybrid encryption payload.
 * ephemeralPublicKey: PEM of the one-time EC key
 * iv: base64-encoded AES-GCM IV
 * ciphertext: base64-encoded AES-GCM ciphertext (with auth tag appended)
 */
export interface ECEncryptedPayload {
  ephemeralPublicKey: string;
  iv: string;
  ciphertext: string;
}

/**
 * Encrypt plaintext using ECIES-like hybrid encryption:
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
  // Determine curve from the recipient key
  const recipientJwk = recipientKey.export({ format: "jwk" });
  const curveName = jwkCurveToNodeCurve(recipientJwk.crv!);

  // Generate ephemeral key pair on the same curve
  const ephemeral = crypto.generateKeyPairSync("ec", {
    namedCurve: curveName,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  // ECDH: derive shared secret
  const ecdh = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(ephemeral.privateKey),
    publicKey: recipientKey,
  });

  // HKDF to derive 256-bit AES key
  const aesKey = crypto.hkdfSync("sha256", ecdh, "", "encreypto-ec", 32);

  // AES-256-GCM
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
 * Decrypt an ECIES-like payload using the recipient's private key.
 */
export function ecDecrypt(
  recipientPrivateKeyPem: string,
  payloadJson: string
): string {
  const payload: ECEncryptedPayload = JSON.parse(payloadJson);

  const recipientPrivate = crypto.createPrivateKey(recipientPrivateKeyPem);
  const ephemeralPublic = crypto.createPublicKey(payload.ephemeralPublicKey);

  // ECDH: derive shared secret
  const ecdh = crypto.diffieHellman({
    privateKey: recipientPrivate,
    publicKey: ephemeralPublic,
  });

  // HKDF
  const aesKey = crypto.hkdfSync("sha256", ecdh, "", "encreypto-ec", 32);

  // AES-256-GCM decrypt — split combined ciphertext + auth tag
  const combined = Buffer.from(payload.ciphertext, "base64");
  const ciphertextBuf = combined.subarray(0, combined.length - 16);
  const tagBuf = combined.subarray(combined.length - 16);

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    Buffer.from(aesKey),
    Buffer.from(payload.iv, "base64")
  );
  decipher.setAuthTag(tagBuf);

  const decrypted = Buffer.concat([
    decipher.update(ciphertextBuf),
    decipher.final(),
  ]);

  return decrypted.toString("utf-8");
}

/**
 * Sign data with an EC private key (ECDSA + SHA-256).
 */
export function ecSign(privateKeyPem: string, data: string): string {
  const sign = crypto.createSign("SHA256");
  sign.update(data);
  sign.end();
  return sign.sign(privateKeyPem, "base64");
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
