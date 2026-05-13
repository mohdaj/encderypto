package com.Encderypto.encrypt;

import javax.crypto.Cipher;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.util.Base64;

/**
 * RSA encryption and signature verification (public key only).
 */
public class RsaOps {

    private static final String OAEP_TRANSFORM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private static final OAEPParameterSpec OAEP_PARAMS = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT
    );

    private static final PSSParameterSpec PSS_PARAMS = new PSSParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1
    );

    /**
     * Encrypt plaintext with an RSA public key (OAEP + SHA-256).
     */
    public static String encrypt(PublicKey publicKey, String plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance(OAEP_TRANSFORM);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_PARAMS);
        byte[] encrypted = cipher.doFinal(plaintext.getBytes("UTF-8"));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    /**
     * Verify an RSA signature (PSS + SHA-256).
     */
    public static boolean verify(PublicKey publicKey, String data, String signatureBase64)
            throws Exception {
        Signature sig = Signature.getInstance("RSASSA-PSS");
        sig.setParameter(PSS_PARAMS);
        sig.initVerify(publicKey);
        sig.update(data.getBytes("UTF-8"));
        return sig.verify(Base64.getDecoder().decode(signatureBase64));
    }
}
