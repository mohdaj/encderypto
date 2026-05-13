import crypto from "crypto";
import fs from "fs";

/**
 * Export the public key from a private key PEM as a PEM string.
 */
export function exportPublicKey(privateKeyPem: string): string {
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const publicKey = crypto.createPublicKey(privateKey);
  return publicKey.export({ type: "spki", format: "pem" }) as string;
}

/**
 * Import a private key from a PEM string (validates it).
 */
export function importPrivateKey(pem: string): string {
  // Validate by creating a KeyObject — throws if invalid
  crypto.createPrivateKey(pem);
  return pem;
}

/**
 * Import a public key from a PEM string (validates it).
 */
export function importPublicKey(pem: string): string {
  crypto.createPublicKey(pem);
  return pem;
}

/**
 * Load a PEM key from a file.
 */
export function loadKeyFromFile(filePath: string): string {
  return fs.readFileSync(filePath, "utf-8");
}
