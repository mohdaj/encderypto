package com.Encderypto.full;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.StringReader;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.util.Base64;

/**
 * Elliptic Curve operations:
 * - ECIES-like hybrid encryption (ECDH + HKDF + AES-256-GCM)
 * - ECDSA signing and verification
 */
public class EcOps {

    private static final int GCM_TAG_LENGTH = 128;
    private static final int IV_LENGTH = 12;

    /**
     * Encrypt plaintext using ECIES-like hybrid encryption.
     * Returns a JSON string with ephemeralPublicKey, iv, and ciphertext.
     */
    public static String encrypt(PublicKey recipientPublicKey, String plaintext) throws Exception {
        ECPublicKey ecPub = (ECPublicKey) recipientPublicKey;
        ECParameterSpec params = ecPub.getParams();

        // Generate ephemeral key pair on the same curve
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(params);
        KeyPair ephemeral = kpg.generateKeyPair();

        // ECDH shared secret
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(ephemeral.getPrivate());
        ka.doPhase(recipientPublicKey, true);
        byte[] sharedSecret = ka.generateSecret();

        // HKDF → AES-256 key
        byte[] aesKey = hkdfSha256(sharedSecret, "encreypto-ec".getBytes("UTF-8"), 32);

        // AES-256-GCM
        byte[] iv = new byte[IV_LENGTH];
        SecureRandom.getInstanceStrong().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes("UTF-8"));

        String ephPem = KeyUtils.encodePublicKeyPem(ephemeral.getPublic());

        return "{" +
                "\"ephemeralPublicKey\":\"" + escapeJson(ephPem) + "\"," +
                "\"iv\":\"" + Base64.getEncoder().encodeToString(iv) + "\"," +
                "\"ciphertext\":\"" + Base64.getEncoder().encodeToString(ciphertext) + "\"" +
                "}";
    }

    /**
     * Decrypt an ECIES-like payload using the recipient's private key.
     */
    public static String decrypt(PrivateKey recipientPrivateKey, String payloadJson) throws Exception {
        // Simple JSON parsing
        String ephPem = extractJsonString(payloadJson, "ephemeralPublicKey");
        String ivB64 = extractJsonString(payloadJson, "iv");
        String ctB64 = extractJsonString(payloadJson, "ciphertext");

        PublicKey ephemeralPub = KeyUtils.decodePublicKeyPem(ephPem);

        // ECDH
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(recipientPrivateKey);
        ka.doPhase(ephemeralPub, true);
        byte[] sharedSecret = ka.generateSecret();

        byte[] aesKey = hkdfSha256(sharedSecret, "encreypto-ec".getBytes("UTF-8"), 32);

        // AES-256-GCM decrypt
        byte[] iv = Base64.getDecoder().decode(ivB64);
        byte[] ciphertext = Base64.getDecoder().decode(ctB64);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        byte[] plaintext = cipher.doFinal(ciphertext);

        return new String(plaintext, "UTF-8");
    }

    /**
     * Sign data with an EC private key (ECDSA + SHA-256).
     */
    public static String sign(PrivateKey privateKey, String data) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(privateKey);
        sig.update(data.getBytes("UTF-8"));
        return Base64.getEncoder().encodeToString(sig.sign());
    }

    /**
     * Verify an ECDSA signature.
     */
    public static boolean verify(PublicKey publicKey, String data, String signatureBase64)
            throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initVerify(publicKey);
        sig.update(data.getBytes("UTF-8"));
        return sig.verify(Base64.getDecoder().decode(signatureBase64));
    }

    // --- Helpers ---

    /**
     * Simplified HKDF-SHA256 (extract + expand, no salt).
     */
    private static byte[] hkdfSha256(byte[] ikm, byte[] info, int length) throws Exception {
        // Extract
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);

        // Expand
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] t = new byte[0];
        byte[] okm = new byte[length];
        int offset = 0;
        byte counter = 1;
        while (offset < length) {
            mac.update(t);
            mac.update(info);
            mac.update(counter);
            t = mac.doFinal();
            int toCopy = Math.min(t.length, length - offset);
            System.arraycopy(t, 0, okm, offset, toCopy);
            offset += toCopy;
            counter++;
        }
        return okm;
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String extractJsonString(String json, String key) {
        String search = "\"" + key + "\":\"";
        int start = json.indexOf(search);
        if (start < 0) throw new IllegalArgumentException("Key not found: " + key);
        start += search.length();

        StringBuilder sb = new StringBuilder();
        boolean escaped = false;
        for (int i = start; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escaped) {
                switch (c) {
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case '\\' -> sb.append('\\');
                    case '"' -> sb.append('"');
                    default -> { sb.append('\\'); sb.append(c); }
                }
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                break;
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
