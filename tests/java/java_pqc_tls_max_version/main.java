import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

class TlsVersionCases {
    void capped(SSLSocket socket, SSLParameters params) throws Exception {
        // bearer:expected java_pqc_tls_max_version
        SSLContext.getInstance("TLSv1.2");
        // bearer:expected java_pqc_tls_max_version
        SSLContext.getInstance("TLSv1.1", "SunJSSE");
        // bearer:expected java_pqc_tls_max_version
        javax.net.ssl.SSLContext.getInstance("SSLv3");
        // bearer:expected java_pqc_tls_max_version
        System.setProperty("jdk.tls.client.protocols", "TLSv1.2");
        // bearer:expected java_pqc_tls_max_version
        System.setProperty("https.protocols", "TLSv1.1,TLSv1.2");
        // bearer:expected java_pqc_tls_max_version
        socket.setEnabledProtocols(new String[] {"TLSv1.2"});
        // bearer:expected java_pqc_tls_max_version
        params.setProtocols(new String[] {"TLSv1.1", "TLSv1.2"});
    }

    void okhttp() {
        // bearer:expected java_pqc_tls_max_version
        new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2).build();
    }

    void notReported(SSLSocket socket, SSLParameters params, String[] configured) throws Exception {
        SSLContext.getInstance("TLS");
        SSLContext.getInstance("SSL");
        SSLContext.getInstance("TLSv1.3");
        SSLContext.getDefault();
        System.setProperty("jdk.tls.client.protocols", "TLSv1.3,TLSv1.2");
        System.setProperty("app.name", "TLSv1.2 gateway");
        socket.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        params.setProtocols(configured);
        new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3).build();
    }
}
