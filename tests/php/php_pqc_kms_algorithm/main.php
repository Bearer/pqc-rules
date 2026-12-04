<?php

use Aws\Kms\KmsClient;
use Google\Cloud\Kms\V1\CryptoKey;
use Google\Cloud\Kms\V1\CryptoKeyVersion\CryptoKeyVersionAlgorithm;
use Google\Cloud\Kms\V1\CryptoKeyVersionTemplate;

function createSigningKey(KmsClient $kms)
{
    // bearer:expected php_pqc_kms_algorithm
    $result = $kms->createKey(['KeySpec' => 'RSA_2048', 'KeyUsage' => 'SIGN_VERIFY']);
    return $result['KeyMetadata']['KeyId'];
}

function awsOperations(KmsClient $kms, string $keyId, string $digest, string $plaintext, string $peerKey): void
{
    // bearer:expected php_pqc_kms_algorithm
    $signature = $kms->sign([
        'KeyId' => $keyId,
        'Message' => $digest,
        'MessageType' => 'DIGEST',
        'SigningAlgorithm' => 'ECDSA_SHA_256',
    ]);
    // bearer:expected php_pqc_kms_algorithm
    $encrypted = $kms->encrypt(['KeyId' => $keyId, 'Plaintext' => $plaintext, 'EncryptionAlgorithm' => 'RSAES_OAEP_SHA_256']);
    // bearer:expected php_pqc_kms_algorithm
    $pair = $kms->generateDataKeyPair(['KeyId' => $keyId, 'KeyPairSpec' => 'ECC_NIST_P256']);
    // bearer:expected php_pqc_kms_algorithm
    $shared = $kms->deriveSharedSecret(['KeyId' => $keyId, 'PublicKey' => $peerKey, 'KeyAgreementAlgorithm' => 'ECDH']);
    store($signature, $encrypted, $pair, $shared);
}

function googleKeys(): CryptoKey
{
    $template = new CryptoKeyVersionTemplate();
    // bearer:expected php_pqc_kms_algorithm
    $template->setAlgorithm(CryptoKeyVersionAlgorithm::RSA_SIGN_PSS_2048_SHA256);
    // bearer:expected php_pqc_kms_algorithm
    $ec = CryptoKeyVersionAlgorithm::EC_SIGN_P256_SHA256;
    // bearer:expected php_pqc_kms_algorithm
    $decrypt = new CryptoKeyVersionTemplate(['algorithm' => 'RSA_DECRYPT_OAEP_3072_SHA256']);
    store($ec, $decrypt);
    return (new CryptoKey())->setVersionTemplate($template);
}

function notReported(KmsClient $kms, string $keyId, string $plaintext, array $config): void
{
    // Symmetric keys.
    $symmetric = $kms->createKey(['KeySpec' => 'SYMMETRIC_DEFAULT']);
    $mac = $kms->createKey(['KeySpec' => 'HMAC_256', 'KeyUsage' => 'GENERATE_VERIFY_MAC']);
    $encrypted = $kms->encrypt(['KeyId' => $keyId, 'Plaintext' => $plaintext, 'EncryptionAlgorithm' => 'SYMMETRIC_DEFAULT']);
    $googleSymmetric = CryptoKeyVersionAlgorithm::GOOGLE_SYMMETRIC_ENCRYPTION;

    // Post-quantum values.
    $pq = $kms->createKey(['KeySpec' => 'ML_DSA_65', 'KeyUsage' => 'SIGN_VERIFY']);
    $googlePq = CryptoKeyVersionAlgorithm::PQ_SIGN_ML_DSA_65;
    $googleKem = new CryptoKeyVersionTemplate(['algorithm' => 'ML_KEM_768']);

    // The key type comes from configuration.
    $configured = $kms->createKey(['KeySpec' => $config['kms']['key_spec'], 'KeyUsage' => 'SIGN_VERIFY']);

    // Unrelated arrays and constants.
    $report = ['KeySpec' => 'large', 'algorithm' => 'quicksort'];
    $mode = Layout::RSA_SIGNATURE;
    store($symmetric, $mac, $encrypted, $googleSymmetric, $pq, $googlePq, $googleKem, $configured, $report, $mode);
}
