import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

class CertificateCases {
    ContentSigner rsa(java.security.PrivateKey caPrivateKey) throws Exception {
        // bearer:expected java_pqc_certificate_signing
        return new JcaContentSignerBuilder("SHA256withRSA").build(caPrivateKey);
    }

    ContentSigner ecdsa(java.security.PrivateKey caPrivateKey) throws Exception {
        // bearer:expected java_pqc_certificate_signing
        return new JcaContentSignerBuilder("SHA384withECDSA").setProvider("BC").build(caPrivateKey);
    }

    void lightweight(Object signatureAlgorithm, Object digestAlgorithm, Object legacyGenerator) {
        // bearer:expected java_pqc_certificate_signing
        Object builder = new BcRSAContentSignerBuilder(signatureAlgorithm, digestAlgorithm);
        // bearer:expected java_pqc_certificate_signing
        legacyGenerator.setSignatureAlgorithm("SHA256WithRSAEncryption");
    }

    void notReported(java.security.PrivateKey caPrivateKey, String configured) throws Exception {
        new JcaContentSignerBuilder("ML-DSA-65").build(caPrivateKey);
        new JcaContentSignerBuilder("SLH-DSA-SHA2-128s").build(caPrivateKey);
        new JcaContentSignerBuilder(configured).build(caPrivateKey);
        Object other = new ReportContentBuilder();
    }
}
