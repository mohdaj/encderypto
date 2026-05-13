package com.Encderypto.encrypt;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECParameterSpec;
import java.util.Base64;

/**
 * EC encryption (ECIES-like) and signature verification (public key only).
 */
public class EcOps {

    private static final int GCM_TAG_LENGTH = 128;
    private static final int IV_LENGTH = 12;

    /**
     * Encrypt plaintext using ECIES-like hybrid encryption (public key only).
     */
    public static String encrypt(PublicKey recipientPublicKey, String plaintext) throws Exception {
        ECPublicKey ecPub = (ECPublicKey) recipientPublicKey;
        ECParameterSpec params = ecPub.getParams();

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(params);
        KeyPair ephemeral = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(ephemeral.getPrivate());
        ka.doPhase(recipientPublicKey, true);
        byte[] sharedSecret = ka.generateSecret();

        byte[] aesKey = hkdfSha256(sharedSecret, "encreypto-ec".getBytes("UTF-8"), 32);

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

    private static byte[] hkdfSha256(byte[] ikm, byte[] info, int length) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);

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
}
