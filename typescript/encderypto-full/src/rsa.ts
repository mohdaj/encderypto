import crypto from "crypto";

/**
 * Encrypt plaintext with an RSA public key (OAEP + SHA-256).
 */
export function rsaEncrypt(publicKeyPem: string, plaintext: string): string {
  const encrypted = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(plaintext, "utf-8")
  );
  return encrypted.toString("base64");
}

/**
 * Decrypt ciphertext with an RSA private key (OAEP + SHA-256).
 */
export function rsaDecrypt(
  privateKeyPem: string,
  ciphertextBase64: string
): string {
  const decrypted = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(ciphertextBase64, "base64")
  );
  return decrypted.toString("utf-8");
}

/**
 * Sign data with an RSA private key (PSS + SHA-256).
 */
export function rsaSign(privateKeyPem: string, data: string): string {
  const sign = crypto.createSign("SHA256");
  sign.update(data);
  sign.end();

  const signature = sign.sign(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
    },
    "base64"
  );
  return signature;
}

/**
 * Verify an RSA signature (PSS + SHA-256).
 */
export function rsaVerify(
  publicKeyPem: string,
  data: string,
  signatureBase64: string
): boolean {
  const verify = crypto.createVerify("SHA256");
  verify.update(data);
  verify.end();

  return verify.verify(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
    },
    signatureBase64,
    "base64"
  );
}
