const crypto = require('node:crypto');
const { createVerify } = require('node:crypto');
const nacl = require('tweetnacl');
const { ed25519 } = require('@noble/curves/ed25519');
const { secp256k1 } = require('@noble/curves/secp256k1');

function signPayload(privateKey, payload) {
  // bearer:expected javascript_pqc_signature
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(payload);
  return signer.sign(privateKey);
}

function variants(privateKey, publicKey, payload, signature) {
  // bearer:expected javascript_pqc_signature
  const verifier = createVerify('SHA256');
  // bearer:expected javascript_pqc_signature
  const oneShot = crypto.sign('sha256', payload, privateKey);
  // bearer:expected javascript_pqc_signature
  const ok = crypto.verify('sha384', payload, publicKey, signature);
  // bearer:expected javascript_pqc_signature
  return crypto.privateEncrypt(privateKey, payload);
}

async function webCrypto(privateKey, publicKey, data, signature) {
  // bearer:expected javascript_pqc_signature
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, data);
  // bearer:expected javascript_pqc_signature
  const pss = await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, privateKey, data);
  const subtle = window.crypto.subtle;
  // bearer:expected javascript_pqc_signature
  return subtle.verify('Ed25519', publicKey, signature, data);
}

function libraries(message, secretKey, publicKey, hash, signature) {
  // bearer:expected javascript_pqc_signature
  const detached = nacl.sign.detached(message, secretKey);
  // bearer:expected javascript_pqc_signature
  const valid = nacl.sign.detached.verify(message, detached, publicKey);
  // bearer:expected javascript_pqc_signature
  const noble = ed25519.sign(message, secretKey);
  // bearer:expected javascript_pqc_signature
  return secp256k1.verify(signature, hash, publicKey);
}

async function notReported(mlDsaPrivateKey, mlDsaPublicKey, hmacKey, payload, signature, fake) {
  const sig = crypto.sign(null, payload, mlDsaPrivateKey);
  const ok = crypto.verify(null, payload, mlDsaPublicKey, sig);
  const mac = crypto.createHmac('sha256', hmacKey).update(payload).digest();
  await crypto.subtle.sign({ name: 'HMAC' }, hmacKey, payload);
  await crypto.subtle.sign({ name: 'ML-DSA-65' }, mlDsaPrivateKey, payload);
  await fake.subtle.sign({ name: 'ECDSA' }, hmacKey, payload);
  const pq = ml_dsa65.sign(payload, mlDsaPrivateKey);
  return request.sign(payload);
}
