package com.Encderypto.encrypt;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Public key import and file loading utilities.
 */
public class KeyUtils {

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
