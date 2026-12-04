const { Client } = require('ssh2');

function legacyConnection(host, username, privateKey) {
  const connection = new Client();
  connection.connect({
    host,
    username,
    privateKey,
    // bearer:expected javascript_pqc_ssh_classical_kex
    algorithms: { kex: ['ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'] },
  });
  return connection;
}

// bearer:expected javascript_pqc_ssh_classical_kex
const pinned = { kex: ['curve25519-sha256'], cipher: ['aes256-gcm@openssh.com'] };

function notReported(host, username, privateKey, configured) {
  const connection = new Client();
  connection.connect({ host, username, privateKey });
  const hybrid = { kex: ['mlkem768x25519-sha256', 'curve25519-sha256'] };
  const fromConfig = { kex: configured };
  const onlyCiphers = { cipher: ['aes256-gcm@openssh.com'] };
  return [connection, hybrid, fromConfig, onlyCiphers];
}
