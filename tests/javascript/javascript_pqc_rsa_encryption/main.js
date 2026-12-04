const crypto = require('node:crypto');
const { privateDecrypt } = require('node:crypto');

function wrap(recipientPublicKey, contentKey) {
  // bearer:expected javascript_pqc_rsa_encryption
  const wrapped = crypto.publicEncrypt(
    { key: recipientPublicKey, oaepHash: 'sha256' },
    contentKey,
  );
  return wrapped;
}

function unwrap(privateKey, wrapped) {
  // bearer:expected javascript_pqc_rsa_encryption
  const a = crypto.privateDecrypt(privateKey, wrapped);
  // bearer:expected javascript_pqc_rsa_encryption
  return privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, wrapped);
}

async function webCrypto(publicKey, privateKey, data, aesKey) {
  // bearer:expected javascript_pqc_rsa_encryption
  const encrypted = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, data);
  // bearer:expected javascript_pqc_rsa_encryption
  const decrypted = await window.crypto.subtle.decrypt('RSA-OAEP', privateKey, encrypted);
  // bearer:expected javascript_pqc_rsa_encryption
  const wrappedKey = await crypto.subtle.wrapKey('raw', aesKey, publicKey, { name: 'RSA-OAEP' });
  // bearer:expected javascript_pqc_rsa_encryption
  return crypto.subtle.unwrapKey('raw', wrappedKey, privateKey, { name: 'RSA-OAEP' }, { name: 'AES-GCM' }, false, ['decrypt']);
}

function browserLibrary(publicPem, text) {
  // bearer:expected javascript_pqc_rsa_encryption
  const encryptor = new JSEncrypt();
  encryptor.setPublicKey(publicPem);
  return encryptor.encrypt(text);
}

async function notReported(aesKey, iv, data, wrappingKey, fake) {
  await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, data);
  await crypto.subtle.wrapKey('raw', aesKey, wrappingKey, { name: 'AES-KW' });
  await fake.subtle.encrypt({ name: 'RSA-OAEP' }, aesKey, data);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  const { sharedKey, ciphertext } = crypto.encapsulate(wrappingKey);
  return vault.publicEncryptLabel(data);
}
