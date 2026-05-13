import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.*;
import java.util.Base64;

public class JavaHelper {

    static String rsaEncrypt(PublicKey pub, String plaintext) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, pub,
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        return Base64.getEncoder().encodeToString(c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8)));
    }

    static String rsaDecrypt(PrivateKey priv, String ctB64) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.DECRYPT_MODE, priv,
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        return new String(c.doFinal(Base64.getDecoder().decode(ctB64)), StandardCharsets.UTF_8);
    }

    static Signature getRsaPssSignature() throws Exception {
        // Try RSASSA-PSS (JDK 11+), fall back to SHA256withRSA/PSS or SHA256withRSAandMGF1
        String[] algos = {"RSASSA-PSS", "SHA256withRSA/PSS", "SHA256withRSAandMGF1"};
        for (String algo : algos) {
            try { return Signature.getInstance(algo); }
            catch (NoSuchAlgorithmException e) { /* try next */ }
        }
        throw new NoSuchAlgorithmException("No RSA-PSS algorithm available");
    }

    static String rsaSign(PrivateKey priv, String data) throws Exception {
        Signature s = getRsaPssSignature();
        s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        s.initSign(priv);
        s.update(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(s.sign());
    }

    static boolean rsaVerify(PublicKey pub, String data, String sigB64) throws Exception {
        Signature s = getRsaPssSignature();
        s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        s.initVerify(pub);
        s.update(data.getBytes(StandardCharsets.UTF_8));
        return s.verify(Base64.getDecoder().decode(sigB64));
    }

    static String ecEncrypt(PublicKey recipientPub, String plaintext) throws Exception {
        ECPublicKey ecPub = (ECPublicKey) recipientPub;
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(ecPub.getParams());
        KeyPair eph = kpg.generateKeyPair();
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(eph.getPrivate());
        ka.doPhase(recipientPub, true);
        byte[] shared = ka.generateSecret();
        byte[] aesKey = hkdfSha256(shared, "encreypto-ec".getBytes(StandardCharsets.UTF_8), 32);
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(128, iv));
        byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        String ephPem = encodePublicKeyPem(eph.getPublic());
        return "{\"ephemeralPublicKey\":\"" + jsonEscape(ephPem) + "\","
             + "\"iv\":\"" + Base64.getEncoder().encodeToString(iv) + "\","
             + "\"ciphertext\":\"" + Base64.getEncoder().encodeToString(ct) + "\"}";
    }

    static String ecDecrypt(PrivateKey recipientPriv, String payloadJson) throws Exception {
        String ephPem = jsonExtract(payloadJson, "ephemeralPublicKey");
        String ivB64 = jsonExtract(payloadJson, "iv");
        String ctB64 = jsonExtract(payloadJson, "ciphertext");
        PublicKey ephPub = decodePublicKeyPem(ephPem);
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(recipientPriv);
        ka.doPhase(ephPub, true);
        byte[] shared = ka.generateSecret();
        byte[] aesKey = hkdfSha256(shared, "encreypto-ec".getBytes(StandardCharsets.UTF_8), 32);
        byte[] iv = Base64.getDecoder().decode(ivB64);
        byte[] ct = Base64.getDecoder().decode(ctB64);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(128, iv));
        return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
    }

    static String ecSign(PrivateKey priv, String data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(priv);
        s.update(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(s.sign());
    }

    static boolean ecVerify(PublicKey pub, String data, String sigB64) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initVerify(pub);
        s.update(data.getBytes(StandardCharsets.UTF_8));
        return s.verify(Base64.getDecoder().decode(sigB64));
    }

    static PublicKey loadPublicKey(String pem, String algo) throws Exception {
        String b64 = pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replaceAll("\\s+", "");
        return KeyFactory.getInstance(algo).generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
    }

    static PrivateKey loadPrivateKey(String pem, String algo) throws Exception {
        String b64 = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replaceAll("\\s+", "");
        return KeyFactory.getInstance(algo).generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(b64)));
    }

    static String encodePublicKeyPem(PublicKey key) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(key.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
    }

    static PublicKey decodePublicKeyPem(String pem) throws Exception {
        String b64 = pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replaceAll("\\s+", "");
        X509EncodedKeySpec spec = new X509EncodedKeySpec(Base64.getDecoder().decode(b64));
        try { return KeyFactory.getInstance("EC").generatePublic(spec); }
        catch (Exception e) { return KeyFactory.getInstance("RSA").generatePublic(spec); }
    }

    static byte[] hkdfSha256(byte[] ikm, byte[] info, int length) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] t = new byte[0];
        byte[] okm = new byte[length];
        int off = 0;
        byte ctr = 1;
        while (off < length) {
            mac.update(t); mac.update(info); mac.update(ctr);
            t = mac.doFinal();
            int n = Math.min(t.length, length - off);
            System.arraycopy(t, 0, okm, off, n);
            off += n; ctr++;
        }
        return okm;
    }

    static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }

    static String jsonExtract(String json, String key) {
        // Try compact ("key":"val") and spaced ("key": "val") JSON formats
        String search = "\"" + key + "\": \"";
        int start = json.indexOf(search);
        if (start < 0) {
            search = "\"" + key + "\":\"";
            start = json.indexOf(search);
        }
        if (start < 0) throw new IllegalArgumentException("Key not found: " + key);
        start += search.length();
        StringBuilder sb = new StringBuilder();
        boolean esc = false;
        for (int i = start; i < json.length(); i++) {
            char c = json.charAt(i);
            if (esc) {
                if (c == 'n') sb.append('\n');
                else if (c == 'r') sb.append('\r');
                else if (c == '\\') sb.append('\\');
                else if (c == '"') sb.append('"');
                else { sb.append('\\'); sb.append(c); }
                esc = false;
            } else if (c == '\\') { esc = true; }
            else if (c == '"') { break; }
            else { sb.append(c); }
        }
        return sb.toString();
    }

    static String readFile(String path) throws IOException {
        return new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8);
    }

    static void writeFile(String path, String content) throws IOException {
        Files.write(Paths.get(path), content.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        String cmd = args[0];
        if (cmd.equals("rsa-encrypt")) {
            PublicKey pub = loadPublicKey(readFile(args[1]), "RSA");
            writeFile(args[3], rsaEncrypt(pub, readFile(args[2])));
        } else if (cmd.equals("rsa-decrypt")) {
            PrivateKey priv = loadPrivateKey(readFile(args[1]), "RSA");
            writeFile(args[3], rsaDecrypt(priv, readFile(args[2])));
        } else if (cmd.equals("ec-encrypt")) {
            PublicKey pub = loadPublicKey(readFile(args[1]), "EC");
            writeFile(args[3], ecEncrypt(pub, readFile(args[2])));
        } else if (cmd.equals("ec-decrypt")) {
            PrivateKey priv = loadPrivateKey(readFile(args[1]), "EC");
            writeFile(args[3], ecDecrypt(priv, readFile(args[2])));
        } else if (cmd.equals("rsa-sign")) {
            PrivateKey priv = loadPrivateKey(readFile(args[1]), "RSA");
            writeFile(args[3], rsaSign(priv, readFile(args[2])));
        } else if (cmd.equals("rsa-verify")) {
            PublicKey pub = loadPublicKey(readFile(args[1]), "RSA");
            System.out.println(rsaVerify(pub, readFile(args[2]), readFile(args[3])) ? "true" : "false");
        } else if (cmd.equals("ec-sign")) {
            PrivateKey priv = loadPrivateKey(readFile(args[1]), "EC");
            writeFile(args[3], ecSign(priv, readFile(args[2])));
        } else if (cmd.equals("ec-verify")) {
            PublicKey pub = loadPublicKey(readFile(args[1]), "EC");
            System.out.println(ecVerify(pub, readFile(args[2]), readFile(args[3])) ? "true" : "false");
        } else {
            System.err.println("Unknown command: " + cmd);
            System.exit(1);
        }
    }
}
