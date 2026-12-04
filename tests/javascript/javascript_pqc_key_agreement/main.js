const crypto = require('node:crypto');
const { createECDH, diffieHellman } = require('node:crypto');
const nacl = require('tweetnacl');
const { x25519 } = require('@noble/curves/ed25519');

function nodeAgreement(peerPublicKey) {
  // bearer:expected javascript_pqc_key_agreement
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

function variants(privateKey, publicKey, prime) {
  // bearer:expected javascript_pqc_key_agreement
  const dh = crypto.createDiffieHellman(prime);
  // bearer:expected javascript_pqc_key_agreement
  const group = crypto.getDiffieHellman('modp14');
  // bearer:expected javascript_pqc_key_agreement
  const secret = crypto.diffieHellman({ privateKey, publicKey });
  // bearer:expected javascript_pqc_key_agreement
  const local = createECDH('secp384r1');
  // bearer:expected javascript_pqc_key_agreement
  return diffieHellman({ privateKey, publicKey });
}

async function webCrypto(privateKey, publicKey) {
  // bearer:expected javascript_pqc_key_agreement
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const subtle = globalThis.crypto.subtle;
  // bearer:expected javascript_pqc_key_agreement
  return subtle.deriveKey({ name: 'X25519', public: publicKey }, privateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
}

function libraries(message, nonce, theirPublicKey, mySecretKey) {
  // bearer:expected javascript_pqc_key_agreement
  const boxed = nacl.box(message, nonce, theirPublicKey, mySecretKey);
  // bearer:expected javascript_pqc_key_agreement
  const shared = nacl.box.before(theirPublicKey, mySecretKey);
  // bearer:expected javascript_pqc_key_agreement
  return x25519.getSharedSecret(mySecretKey, theirPublicKey);
}

async function notReported(recipientPublicKey, recipientPrivateKey, keyMaterial, fake) {
  const { sharedKey, ciphertext } = crypto.encapsulate(recipientPublicKey);
  const same = crypto.decapsulate(recipientPrivateKey, ciphertext);
  await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  await fake.subtle.deriveBits({ name: 'ECDH' }, keyMaterial, 256);
  const sealed = nacl.secretbox(message, nonce, sharedKey);
  return session.getSharedSecret();
}
