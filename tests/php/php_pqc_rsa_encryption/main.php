<?php

use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;

function wrapContentKey(string $contentKey, $recipientPublicKey): string
{
    // bearer:expected php_pqc_rsa_encryption
    openssl_public_encrypt($contentKey, $wrappedKey, $recipientPublicKey, OPENSSL_PKCS1_OAEP_PADDING);
    return $wrappedKey;
}

function unwrapContentKey(string $wrappedKey, $privateKey): string
{
    // bearer:expected php_pqc_rsa_encryption
    \openssl_private_decrypt($wrappedKey, $contentKey, $privateKey, OPENSSL_PKCS1_OAEP_PADDING);
    return $contentKey;
}

function envelope(string $data, array $publicKeys, $privateKey, string $iv, string $certificate): void
{
    // bearer:expected php_pqc_rsa_encryption
    openssl_seal($data, $sealed, $encryptedKeys, $publicKeys, 'aes-256-cbc', $iv);
    // bearer:expected php_pqc_rsa_encryption
    openssl_open($sealed, $opened, $encryptedKeys[0], $privateKey, 'aes-256-cbc', $iv);
    // bearer:expected php_pqc_rsa_encryption
    openssl_cms_encrypt('report.txt', 'report.p7m', $certificate, [], OPENSSL_CMS_BINARY);
    store($opened);
}

function phpseclibEncryption(string $pem, string $data): void
{
    $publicKey = PublicKeyLoader::load($pem);
    // bearer:expected php_pqc_rsa_encryption
    $ciphertext = $publicKey->encrypt($data);

    $privateKey = RSA::loadPrivateKey($pem);
    // bearer:expected php_pqc_rsa_encryption
    $oaep = $privateKey->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha256');
    // bearer:expected php_pqc_rsa_encryption
    $plaintext = $oaep->decrypt($ciphertext);
    store($plaintext);
}

function phpseclib2Encryption(string $pem, string $data): string
{
    $rsa = new \phpseclib\Crypt\RSA();
    $rsa->loadKey($pem);
    // bearer:expected php_pqc_rsa_encryption
    $rsa->setEncryptionMode(RSA::ENCRYPTION_PKCS1);
    // bearer:expected php_pqc_rsa_encryption
    return $rsa->encrypt($data);
}

function notReported(string $publicKey, string $ciphertext, string $secretKey, string $data, string $key, string $iv, $mailer, $cache): void
{
    // Post-quantum key transport.
    $encapsulated = sodium_crypto_kem_mlkem768_enc($publicKey);
    $contentKey = sodium_crypto_kem_mlkem768_dec($ciphertext, $secretKey);

    // Symmetric encryption.
    $encrypted = openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    $decrypted = openssl_decrypt($encrypted, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);

    // Unrelated functions with similar names.
    $body = $mailer->encrypt($data);
    $value = $cache->decrypt($data);
    $mode = Cipher::ENCRYPTION_OAEP;
    store($encapsulated, $contentKey, $decrypted, $body, $value, $mode);
}
