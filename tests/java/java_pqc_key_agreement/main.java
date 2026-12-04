import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;

class KeyAgreementCases {
    byte[] ecdh(java.security.PrivateKey privateKey, java.security.PublicKey peer) throws Exception {
        // bearer:expected java_pqc_key_agreement
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(privateKey);
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    void variants() throws Exception {
        // bearer:expected java_pqc_key_agreement
        KeyAgreement.getInstance("X25519");
        // bearer:expected java_pqc_key_agreement
        KeyAgreement.getInstance("DiffieHellman");
        // bearer:expected java_pqc_key_agreement
        KeyAgreement.getInstance("ECDH", "BC");
        // bearer:expected java_pqc_key_agreement
        javax.crypto.KeyAgreement.getInstance("XDH");
        // bearer:expected java_pqc_key_agreement
        KeyAgreement.getInstance("ECDHwithSHA256KDF");
        // bearer:expected java_pqc_key_agreement
        Object bc = new ECDHBasicAgreement();
        // bearer:expected java_pqc_key_agreement
        Object x = new X25519Agreement();
    }

    void notReported(java.security.PublicKey recipient, String configured) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated enc = kem.newEncapsulator(recipient).encapsulate();
        KeyGenerator.getInstance("AES");
        KeyAgreement.getInstance(configured);
        Object other = new ServiceAgreement();
    }
}
