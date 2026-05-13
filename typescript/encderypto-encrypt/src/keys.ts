import crypto from "crypto";
import fs from "fs";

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
