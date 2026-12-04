const forge = require('node-forge');
const selfsigned = require('selfsigned');
const x509 = require('@peculiar/x509');

function selfSignedWithForge(keys, attrs) {
  // bearer:expected javascript_pqc_certificate_signing
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  // bearer:expected javascript_pqc_certificate_signing
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificateToPem(cert);
}

function request(keys) {
  // bearer:expected javascript_pqc_certificate_signing
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  return csr;
}

function devCertificate(attrs) {
  // bearer:expected javascript_pqc_certificate_signing
  return selfsigned.generate(attrs, { days: 365 });
}

async function withPeculiar(keys) {
  // bearer:expected javascript_pqc_certificate_signing
  return x509.X509CertificateGenerator.createSelfSigned({
    name: 'CN=internal',
    keys,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
  });
}

function notReported(pem, request, payload, key) {
  const parsed = forge.pki.certificateFromPem(pem);
  const loaded = new x509.X509Certificate(pem);
  const signed = request.sign(payload, key);
  return [parsed, loaded, signed];
}
