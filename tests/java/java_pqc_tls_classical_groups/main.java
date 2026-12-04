import javax.net.ssl.SSLParameters;

class TlsGroupCases {
    void classicalOnly(SSLParameters params) {
        // bearer:expected java_pqc_tls_classical_groups
        System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1,secp384r1");
        // bearer:expected java_pqc_tls_classical_groups
        System.setProperty("jdk.tls.namedGroups", "secp384r1");
        // bearer:expected java_pqc_tls_classical_groups
        params.setNamedGroups(new String[] {"x25519", "secp256r1"});
    }

    void notReported(SSLParameters params, String[] configured) {
        System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519,secp256r1");
        System.setProperty("jdk.tls.client.protocols", "TLSv1.3");
        params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});
        params.setNamedGroups(configured);
    }
}
