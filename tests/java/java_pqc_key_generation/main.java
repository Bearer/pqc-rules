import java.security.KeyFactory;
import java.security.KeyPairGenerator;

class KeyGenerationCases {
    java.security.KeyPair rsa() throws Exception {
        // bearer:expected java_pqc_key_generation
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    void variants() throws Exception {
        // bearer:expected java_pqc_key_generation
        KeyPairGenerator.getInstance("EC");
        // bearer:expected java_pqc_key_generation
        KeyPairGenerator.getInstance("Ed25519");
        // bearer:expected java_pqc_key_generation
        KeyPairGenerator.getInstance("X25519");
        // bearer:expected java_pqc_key_generation
        KeyPairGenerator.getInstance("DH", "BC");
        // bearer:expected java_pqc_key_generation
        java.security.KeyPairGenerator.getInstance("DSA");
        // bearer:expected java_pqc_key_generation
        KeyFactory.getInstance("RSA");
        // bearer:expected java_pqc_key_generation
        java.security.KeyFactory.getInstance("EC");
        // bearer:expected java_pqc_key_generation
        Object bc = new RSAKeyPairGenerator();
        // bearer:expected java_pqc_key_generation
        Object ed = new Ed25519KeyPairGenerator();
    }

    void notReported(String configured) throws Exception {
        KeyPairGenerator.getInstance("ML-KEM-768");
        KeyPairGenerator.getInstance("ML-DSA-65");
        KeyFactory.getInstance("ML-KEM");
        KeyPairGenerator.getInstance(configured);
        javax.crypto.KeyGenerator.getInstance("AES");
        Object other = new ReportKeyPairGenerator();
    }
}
