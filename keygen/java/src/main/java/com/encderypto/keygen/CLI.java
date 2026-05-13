package com.Encderypto.keygen;

/**
 * CLI entry point for key generation.
 * Usage: java -jar Encderypto-keygen.jar --algorithm RSA|EC [--key-size 2048|4096] [--curve P-256|P-384|P-521] [--out ./keys]
 */
public class CLI {

    public static void main(String[] args) {
        String algorithm = null;
        int keySize = 2048;
        String curve = "P-256";
        String outDir = "./keys";

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--algorithm" -> algorithm = args[++i].toUpperCase();
                case "--key-size" -> keySize = Integer.parseInt(args[++i]);
                case "--curve" -> curve = args[++i];
                case "--out" -> outDir = args[++i];
                default -> {
                    System.err.println("Unknown option: " + args[i]);
                    printUsage();
                    System.exit(1);
                }
            }
        }

        if (algorithm == null) {
            System.err.println("Error: --algorithm is required");
            printUsage();
            System.exit(1);
        }

        try {
            switch (algorithm) {
                case "RSA" -> {
                    System.out.println("Generating RSA-" + keySize + " key pair...");
                    var keyPair = KeyGenerator.generateRSAKeyPair(keySize);
                    KeyGenerator.saveKeys(outDir, keyPair, "rsa");
                }
                case "EC" -> {
                    System.out.println("Generating EC (" + curve + ") key pair...");
                    var keyPair = KeyGenerator.generateECKeyPair(curve);
                    KeyGenerator.saveKeys(outDir, keyPair, "ec");
                }
                default -> {
                    System.err.println("Unknown algorithm: " + algorithm + ". Use RSA or EC.");
                    System.exit(1);
                }
            }
            System.out.println("Done. Keys saved to " + outDir + "/");
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void printUsage() {
        System.err.println("Usage: Encderypto-keygen --algorithm RSA|EC [--key-size 2048|4096] [--curve P-256|P-384|P-521] [--out ./keys]");
    }
}
