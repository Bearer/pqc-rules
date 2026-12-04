import javax.crypto.Cipher;

class RsaEncryptionCases {
    byte[] wrap(java.security.PublicKey recipient, javax.crypto.SecretKey contentKey) throws Exception {
        // bearer:expected java_pqc_rsa_encryption
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.WRAP_MODE, recipient);
        return cipher.wrap(contentKey);
    }

    void variants() throws Exception {
        // bearer:expected java_pqc_rsa_encryption
        Cipher.getInstance("RSA");
        // bearer:expected java_pqc_rsa_encryption
        Cipher.getInstance("RSA/ECB/PKCS1Padding", "BC");
        // bearer:expected java_pqc_rsa_encryption
        javax.crypto.Cipher.getInstance("RSA/NONE/OAEPPadding");
        // bearer:expected java_pqc_rsa_encryption
        Cipher.getInstance("ECIES");
        // bearer:expected java_pqc_rsa_encryption
        Cipher.getInstance("ECIESwithAES-CBC");
    }

    void notReported(String configured) throws Exception {
        Cipher.getInstance("AES/GCM/NoPadding");
        Cipher.getInstance("ChaCha20-Poly1305");
        Cipher.getInstance(configured);
    }
}
