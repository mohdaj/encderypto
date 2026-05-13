#!/usr/bin/env node
/**
 * Cross-language test helper for Node.js.
 *
 * Usage:
 *   node js-helper.js <command> <args...>
 *
 * Commands:
 *   rsa-encrypt  <pubkey-file> <plaintext-file> <output-file>
 *   rsa-decrypt  <privkey-file> <ciphertext-file> <output-file>
 *   ec-encrypt   <pubkey-file> <plaintext-file> <output-file>
 *   ec-decrypt   <privkey-file> <payload-file> <output-file>
 *   rsa-sign     <privkey-file> <data-file> <output-file>
 *   rsa-verify   <pubkey-file> <data-file> <signature-file>      -> prints true/false
 *   ec-sign      <privkey-file> <data-file> <output-file>
 *   ec-verify    <pubkey-file> <data-file> <signature-file>       -> prints true/false
 */
const crypto = require("crypto");
const fs = require("fs");

// -- RSA ----------------------------------------------------------------------

function rsaEncrypt(publicKeyPem, plaintext) {
  const encrypted = crypto.publicEncrypt(
    { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    Buffer.from(plaintext, "utf-8")
  );
  return encrypted.toString("base64");
}

function rsaDecrypt(privateKeyPem, ciphertextBase64) {
  const decrypted = crypto.privateDecrypt(
    { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    Buffer.from(ciphertextBase64, "base64")
  );
  return decrypted.toString("utf-8");
}

function rsaSign(privateKeyPem, data) {
  const sign = crypto.createSign("SHA256");
  sign.update(data);
  sign.end();
  return sign.sign(
    { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST },
    "base64"
  );
}

function rsaVerify(publicKeyPem, data, signatureBase64) {
  const verify = crypto.createVerify("SHA256");
  verify.update(data);
  verify.end();
  return verify.verify(
    { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST },
    signatureBase64, "base64"
  );
}

// -- EC (ECIES-like) ----------------------------------------------------------

function jwkCurveToNode(crv) {
  const map = { "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1" };
  if (!map[crv]) throw new Error("Unsupported curve: " + crv);
  return map[crv];
}

function ecEncrypt(recipientPublicKeyPem, plaintext) {
  const recipientKey = crypto.createPublicKey(recipientPublicKeyPem);
  const jwk = recipientKey.export({ format: "jwk" });
  const curveName = jwkCurveToNode(jwk.crv);

  const eph = crypto.generateKeyPairSync("ec", {
    namedCurve: curveName,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  const shared = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(eph.privateKey),
    publicKey: recipientKey,
  });
  const aesKey = crypto.hkdfSync("sha256", shared, "", "encreypto-ec", 32);

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(aesKey), iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf-8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([enc, tag]);

  return JSON.stringify({
    ephemeralPublicKey: eph.publicKey,
    iv: iv.toString("base64"),
    ciphertext: combined.toString("base64"),
  });
}

function ecDecrypt(recipientPrivateKeyPem, payloadJson) {
  const p = JSON.parse(payloadJson);
  const privKey = crypto.createPrivateKey(recipientPrivateKeyPem);
  const ephPub = crypto.createPublicKey(p.ephemeralPublicKey);

  const shared = crypto.diffieHellman({ privateKey: privKey, publicKey: ephPub });
  const aesKey = crypto.hkdfSync("sha256", shared, "", "encreypto-ec", 32);

  const combined = Buffer.from(p.ciphertext, "base64");
  const ct = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);

  const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(aesKey), Buffer.from(p.iv, "base64"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf-8");
}

function ecSign(privateKeyPem, data) {
  const sign = crypto.createSign("SHA256");
  sign.update(data); sign.end();
  return sign.sign(privateKeyPem, "base64");
}

function ecVerify(publicKeyPem, data, signatureBase64) {
  const verify = crypto.createVerify("SHA256");
  verify.update(data); verify.end();
  return verify.verify(publicKeyPem, signatureBase64, "base64");
}

// -- CLI dispatch -------------------------------------------------------------

const args = process.argv.slice(2);
const cmd = args[0];

try {
  switch (cmd) {
    case "rsa-encrypt":
      fs.writeFileSync(args[3], rsaEncrypt(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8")));
      break;
    case "rsa-decrypt":
      fs.writeFileSync(args[3], rsaDecrypt(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8")));
      break;
    case "ec-encrypt":
      fs.writeFileSync(args[3], ecEncrypt(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8")));
      break;
    case "ec-decrypt":
      fs.writeFileSync(args[3], ecDecrypt(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8")));
      break;
    case "rsa-sign":
      fs.writeFileSync(args[3], rsaSign(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8")));
      break;
    case "rsa-verify":
      console.log(rsaVerify(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8"), fs.readFileSync(args[3], "utf-8")) ? "true" : "false");
      break;
    case "ec-sign":
      fs.writeFileSync(args[3], ecSign(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8")));
      break;
    case "ec-verify":
      console.log(ecVerify(fs.readFileSync(args[1], "utf-8"), fs.readFileSync(args[2], "utf-8"), fs.readFileSync(args[3], "utf-8")) ? "true" : "false");
      break;
    default:
      console.error("Unknown command: " + cmd);
      process.exit(1);
  }
} catch (err) {
  console.error("ERROR: " + err.message);
  process.exit(1);
}
