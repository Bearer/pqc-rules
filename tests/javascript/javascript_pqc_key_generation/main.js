const crypto = require('node:crypto');
const { generateKeyPair, generateKeyPairSync } = require('node:crypto');
const jose = require('jose');
const forge = require('node-forge');
const nacl = require('tweetnacl');
const NodeRSA = require('node-rsa');
const EC = require('elliptic').ec;

function node() {
  // bearer:expected javascript_pqc_key_generation
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  // bearer:expected javascript_pqc_key_generation
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  // bearer:expected javascript_pqc_key_generation
  crypto.generateKeyPair('ed25519', {}, (err, publicKey, privateKey) => {});
  // bearer:expected javascript_pqc_key_generation
  generateKeyPair('x25519', {}, () => {});
}

async function webCrypto() {
  // bearer:expected javascript_pqc_key_generation
  const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  // bearer:expected javascript_pqc_key_generation
  const wrapping = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['wrapKey', 'unwrapKey'],
  );
  const subtle = self.crypto.subtle;
  // bearer:expected javascript_pqc_key_generation
  return subtle.generateKey('Ed25519', true, ['sign', 'verify']);
}

async function libraries() {
  // bearer:expected javascript_pqc_key_generation
  const jwtKeys = await jose.generateKeyPair('RS256');
  // bearer:expected javascript_pqc_key_generation
  const forgeKeys = forge.pki.rsa.generateKeyPair({ bits: 2048 });
  // bearer:expected javascript_pqc_key_generation
  const boxKeys = nacl.box.keyPair();
  // bearer:expected javascript_pqc_key_generation
  const signKeys = nacl.sign.keyPair();
  // bearer:expected javascript_pqc_key_generation
  const rsa = new NodeRSA({ b: 2048 });
  const curve = new EC('secp256k1');
  // bearer:expected javascript_pqc_key_generation
  return curve.genKeyPair();
}

async function notReported(configured, fake) {
  const kem = crypto.generateKeyPairSync('ml-kem-768');
  const dsa = generateKeyPairSync('ml-dsa-65');
  const aes = crypto.generateKeySync('aes', { length: 256 });
  const fromConfig = crypto.generateKeyPairSync(configured, {});
  await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  await crypto.subtle.generateKey({ name: 'ML-KEM-768' }, true, ['encapsulateBits']);
  await fake.subtle.generateKey({ name: 'ECDSA' }, true, ['sign']);
  const pq = await jose.generateKeyPair('ML-DSA-65');
  return generateKeyPair(configured);
}
