import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

class SshCases {
    Session legacy(JSch jsch, String user, String host) throws Exception {
        Session session = jsch.getSession(user, host, 22);
        // bearer:expected java_pqc_ssh_classical_kex
        session.setConfig("kex", "ecdh-sha2-nistp256,diffie-hellman-group14-sha256");
        return session;
    }

    void properties(java.util.Properties config) {
        // bearer:expected java_pqc_ssh_classical_kex
        config.put("kex", "curve25519-sha256");
        // bearer:expected java_pqc_ssh_classical_kex
        JSch.setConfig("kex", "diffie-hellman-group-exchange-sha256");
    }

    void notReported(Session session, java.util.Properties config, String configured) {
        session.setConfig("kex", "mlkem768x25519-sha256,curve25519-sha256");
        session.setConfig("kex", configured);
        session.setConfig("StrictHostKeyChecking", "yes");
        config.put("cipher.c2s", "aes256-gcm@openssh.com");
    }
}
