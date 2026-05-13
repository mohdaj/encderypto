package com.Encderypto.full;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Utilities for loading, importing, and exporting PEM-encoded keys.
 */
public class KeyUtils {

    /**
     * Export a public key from a private key.
     */
    public static PublicKey exportPublicKey(PrivateKey privateKey, String algorithm)
            throws Exception {
        KeyFactory kf = KeyFactory.getInstance(algorithm);
        // Re-generate public key from the private key's encoded form is not directly
        // possible in all cases; instead we rely on the KeyPair stored at generation.
        // For imported keys, the caller should store the public key separately.
        throw new UnsupportedOperationException(
                "Use the public key PEM directly. Java does not support deriving public from private for all key types.");
    }

    /**
     * Import a private key from a PEM string.
     */
    public static PrivateKey importPrivateKey(String pem, String algorithm) throws Exception {
        String base64 = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(base64);
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(decoded);
        KeyFactory kf = KeyFactory.getInstance(algorithm);
        return kf.generatePrivate(spec);
    }

    /**
     * Import a public key from a PEM string.
     */
    public static PublicKey importPublicKey(String pem, String algorithm) throws Exception {
        String base64 = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(base64);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(decoded);
        KeyFactory kf = KeyFactory.getInstance(algorithm);
        return kf.generatePublic(spec);
    }

    /**
     * Load a PEM key string from a file.
     */
    public static String loadKeyFromFile(String filePath) throws IOException {
        return Files.readString(Path.of(filePath));
    }

    /**
     * Encode a PublicKey to PEM format.
     */
    public static String encodePublicKeyPem(PublicKey key) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(key.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + base64 + "\n-----END PUBLIC KEY-----\n";
    }

    /**
     * Decode a PublicKey from PEM format. Tries EC first, then RSA.
     */
    public static PublicKey decodePublicKeyPem(String pem) throws Exception {
        String base64 = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(base64);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(decoded);

        try {
            return KeyFactory.getInstance("EC").generatePublic(spec);
        } catch (Exception e) {
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        }
    }
}
