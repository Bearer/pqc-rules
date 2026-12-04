const { KMSClient, CreateKeyCommand, SignCommand, EncryptCommand } = require('@aws-sdk/client-kms');
const { KeyManagementServiceClient } = require('@google-cloud/kms');
const { KeyClient, CryptographyClient } = require('@azure/keyvault-keys');

async function aws(kms, keyId, message, config) {
  // bearer:expected javascript_pqc_kms_algorithm
  await kms.send(new CreateKeyCommand({ KeySpec: 'RSA_2048', KeyUsage: 'SIGN_VERIFY' }));
  // bearer:expected javascript_pqc_kms_algorithm
  await kms.send(new SignCommand({ KeyId: keyId, Message: message, SigningAlgorithm: 'ECDSA_SHA_256' }));
  // bearer:expected javascript_pqc_kms_algorithm
  await kms.send(new EncryptCommand({ KeyId: keyId, Plaintext: message, EncryptionAlgorithm: 'RSAES_OAEP_SHA_256' }));
  await kms.send(new CreateKeyCommand({ KeySpec: 'SYMMETRIC_DEFAULT' }));
  await kms.send(new CreateKeyCommand({ KeySpec: 'ML_DSA_65', KeyUsage: 'SIGN_VERIFY' }));
  await kms.send(new CreateKeyCommand({ KeySpec: config.kms.keySpec, KeyUsage: 'SIGN_VERIFY' }));
  await kms.send(new EncryptCommand({ KeyId: keyId, Plaintext: message, EncryptionAlgorithm: 'SYMMETRIC_DEFAULT' }));
}

async function google(client, parent) {
  // bearer:expected javascript_pqc_kms_algorithm
  const versionTemplate = { algorithm: 'RSA_SIGN_PSS_2048_SHA256' };
  await client.createCryptoKey({ parent, cryptoKeyId: 'signing', cryptoKey: { purpose: 'ASYMMETRIC_SIGN', versionTemplate } });
  const symmetric = { algorithm: 'GOOGLE_SYMMETRIC_ENCRYPTION' };
  return symmetric;
}

async function azure(keyClient, cryptoClient, digest, contentKey) {
  // bearer:expected javascript_pqc_kms_algorithm
  const key = await keyClient.createRsaKey('signing-key', { keySize: 3072 });
  // bearer:expected javascript_pqc_kms_algorithm
  const curve = await keyClient.createEcKey('agreement-key', { curve: 'P-256' });
  // bearer:expected javascript_pqc_kms_algorithm
  const signature = await cryptoClient.sign('RS256', digest);
  // bearer:expected javascript_pqc_kms_algorithm
  const wrapped = await cryptoClient.wrapKey('RSA-OAEP', contentKey);
  const symmetric = await keyClient.createOctKey('data-key');
  return [key, curve, signature, wrapped, symmetric];
}
