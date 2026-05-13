import crypto from "crypto";
import fs from "fs";
import path from "path";

export interface KeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface RSAOptions {
  keySize?: 2048 | 4096;
}

export interface ECOptions {
  curve?: "P-256" | "P-384" | "P-521";
}

const EC_CURVE_MAP: Record<string, string> = {
  "P-256": "prime256v1",
  "P-384": "secp384r1",
  "P-521": "secp521r1",
};

/**
 * Generate an RSA key pair.
 */
export function generateRSAKeyPair(options?: RSAOptions): KeyPair {
  const keySize = options?.keySize ?? 2048;

  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: keySize,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

/**
 * Generate an Elliptic Curve key pair.
 */
export function generateECKeyPair(options?: ECOptions): KeyPair {
  const curve = options?.curve ?? "P-256";
  const namedCurve = EC_CURVE_MAP[curve];
  if (!namedCurve) {
    throw new Error(`Unsupported curve: ${curve}`);
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

/**
 * Save a key pair to PEM files in the given directory.
 */
export function saveKeys(
  directory: string,
  keyPair: KeyPair,
  prefix: string = "key"
): void {
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(
    path.join(directory, `${prefix}_private_key.pem`),
    keyPair.privateKeyPem,
    "utf-8"
  );
  fs.writeFileSync(
    path.join(directory, `${prefix}_public_key.pem`),
    keyPair.publicKeyPem,
    "utf-8"
  );
}
