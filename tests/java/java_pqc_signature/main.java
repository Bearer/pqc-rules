import java.security.Signature;

class SignatureCases {
    byte[] sign(java.security.PrivateKey privateKey, byte[] message) throws Exception {
        // bearer:expected java_pqc_signature
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(privateKey);
        signer.update(message);
        return signer.sign();
    }

    void variants() throws Exception {
        // bearer:expected java_pqc_signature
        Signature.getInstance("SHA256withRSA");
        // bearer:expected java_pqc_signature
        Signature.getInstance("SHA512withRSA/PSS", "BC");
        // bearer:expected java_pqc_signature
        Signature.getInstance("RSASSA-PSS");
        // bearer:expected java_pqc_signature
        Signature.getInstance("Ed25519");
        // bearer:expected java_pqc_signature
        Signature.getInstance("EdDSA");
        // bearer:expected java_pqc_signature
        Signature.getInstance("SHA256withDSA");
        // bearer:expected java_pqc_signature
        Signature.getInstance("SHA384withECDSAinP1363Format");
        // bearer:expected java_pqc_signature
        java.security.Signature.getInstance("SHA1withRSA");
        // bearer:expected java_pqc_signature
        Object bc = new Ed25519Signer();
        // bearer:expected java_pqc_signature
        Object pss = new PSSSigner(engine, digest, 32);
    }

    void notReported(String configured) throws Exception {
        Signature.getInstance("ML-DSA");
        Signature.getInstance("ML-DSA-65");
        Signature.getInstance("SLH-DSA-SHA2-128s");
        Signature.getInstance(configured);
        javax.crypto.Mac.getInstance("HmacSHA256");
        Object other = new RequestSigner();
    }
}
