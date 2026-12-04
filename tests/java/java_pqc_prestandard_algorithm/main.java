import java.security.KeyPairGenerator;
import java.security.Signature;

class PrestandardCases {
    void jca() throws Exception {
        // bearer:expected java_pqc_prestandard_algorithm
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Kyber", "BCPQC");
        // bearer:expected java_pqc_prestandard_algorithm
        generator.initialize(KyberParameterSpec.kyber768);
        // bearer:expected java_pqc_prestandard_algorithm
        KeyPairGenerator.getInstance("Kyber768");
        // bearer:expected java_pqc_prestandard_algorithm
        Signature.getInstance("Dilithium3");
        // bearer:expected java_pqc_prestandard_algorithm
        Signature.getInstance("SPHINCS+");
        // bearer:expected java_pqc_prestandard_algorithm
        Signature.getInstance("Falcon-512", "BCPQC");
        // bearer:expected java_pqc_prestandard_algorithm
        javax.crypto.KeyGenerator.getInstance("Frodo", "BCPQC");
        // bearer:expected java_pqc_prestandard_algorithm
        KeyPairGenerator.getInstance("HQC");
    }

    void lightweight(java.security.SecureRandom random) {
        // bearer:expected java_pqc_prestandard_algorithm
        Object generator = new KyberKeyPairGenerator();
        // bearer:expected java_pqc_prestandard_algorithm
        Object signer = new DilithiumSigner();
        // bearer:expected java_pqc_prestandard_algorithm
        Object params = new KyberKeyGenerationParameters(random, KyberParameters.kyber1024);
        // bearer:expected java_pqc_prestandard_algorithm
        Object sike = new SIKEKEMGenerator(random);
    }

    void notReported(java.security.SecureRandom random, String configured) throws Exception {
        KeyPairGenerator.getInstance("ML-KEM-768");
        Signature.getInstance("ML-DSA-65");
        Signature.getInstance("SLH-DSA-SHA2-128s");
        // bearer:expected java_pqc_key_generation
        KeyPairGenerator.getInstance("RSA");
        KeyPairGenerator.getInstance(configured);
        Object generator = new MLKEMKeyPairGenerator();
        Object params = new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768);
        Object table = new RainbowTable();
    }
}
