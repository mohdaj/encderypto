package com.Encderypto.keygen;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Map;

/**
 * Generates RSA and EC key pairs in PEM format.
 */
public class KeyGenerator {

    private static final Map<String, String> EC_CURVE_MAP = Map.of(
            "P-256", "secp256r1",
            "P-384", "secp384r1",
            "P-521", "secp521r1"
    );

    /**
     * Generate an RSA key pair.
     */
    public static KeyPairPem generateRSAKeyPair(int keySize) throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(keySize);
        KeyPair keyPair = generator.generateKeyPair();
        return new KeyPairPem(
                encodePem("PUBLIC KEY", keyPair.getPublic().getEncoded()),
                encodePem("PRIVATE KEY", keyPair.getPrivate().getEncoded())
        );
    }

    /**
     * Generate an Elliptic Curve key pair.
     */
    public static KeyPairPem generateECKeyPair(String curve)
            throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
        String openSslCurve = EC_CURVE_MAP.get(curve);
        if (openSslCurve == null) {
            throw new IllegalArgumentException("Unsupported curve: " + curve +
                    ". Supported: " + EC_CURVE_MAP.keySet());
        }

        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(openSslCurve));
        KeyPair keyPair = generator.generateKeyPair();
        return new KeyPairPem(
                encodePem("PUBLIC KEY", keyPair.getPublic().getEncoded()),
                encodePem("PRIVATE KEY", keyPair.getPrivate().getEncoded())
        );
    }

    /**
     * Save key pair PEM files to a directory.
     */
    public static void saveKeys(String directory, KeyPairPem keyPair, String prefix)
            throws IOException {
        Path dir = Path.of(directory);
        Files.createDirectories(dir);
        Files.writeString(dir.resolve(prefix + "_private_key.pem"), keyPair.privateKeyPem());
        Files.writeString(dir.resolve(prefix + "_public_key.pem"), keyPair.publicKeyPem());
    }

    private static String encodePem(String type, byte[] encoded) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded);
        return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----\n";
    }

    /**
     * Record holding a key pair as PEM strings.
     */
    public record KeyPairPem(String publicKeyPem, String privateKeyPem) {
    }
}
