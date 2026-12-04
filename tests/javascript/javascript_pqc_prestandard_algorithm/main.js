// bearer:expected javascript_pqc_prestandard_algorithm
const kyber = require('crystals-kyber');
// bearer:expected javascript_pqc_prestandard_algorithm
const dilithium = require('dilithium-crystals');
const oqs = require('liboqs-node');
const { ml_kem768 } = require('@noble/post-quantum/ml-kem.js');

function legacyKyber() {
  // bearer:expected javascript_pqc_prestandard_algorithm
  const [publicKey, secretKey] = kyber.KeyGen768();
  // bearer:expected javascript_pqc_prestandard_algorithm
  const [ciphertext, shared] = kyber.Encrypt768(publicKey);
  return shared;
}

function liboqs() {
  // bearer:expected javascript_pqc_prestandard_algorithm
  const kem = new oqs.KeyEncapsulation('Kyber768');
  // bearer:expected javascript_pqc_prestandard_algorithm
  const signer = new oqs.Signature('Dilithium3');
  // bearer:expected javascript_pqc_prestandard_algorithm
  return new oqs.Signature('Falcon-512');
}

function notReported() {
  const keys = ml_kem768.keygen();
  const kem = new oqs.KeyEncapsulation('ML-KEM-768');
  const signer = new oqs.Signature('ML-DSA-65');
  const yaml = require('js-yaml');
  return report.Encrypt(keys);
}
