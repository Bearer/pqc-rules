<?php

use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;

function signDocument(string $document, $privateKey, $publicKey): bool
{
    // bearer:expected php_pqc_signature
    openssl_sign($document, $signature, $privateKey, OPENSSL_ALGO_SHA256);
    // bearer:expected php_pqc_signature
    $valid = openssl_verify($document, $signature, $publicKey, OPENSSL_ALGO_SHA256);
    return $valid === 1;
}

function rawRsa(string $digest, $privateKey, $publicKey): void
{
    // bearer:expected php_pqc_signature
    openssl_private_encrypt($digest, $signature, $privateKey);
    // bearer:expected php_pqc_signature
    \openssl_public_decrypt($signature, $recovered, $publicKey);
    store($recovered);
}

function certificates($certificate, $caKey): void
{
    // bearer:expected php_pqc_signature
    $trusted = openssl_x509_verify($certificate, $caKey);
    // bearer:expected php_pqc_signature
    openssl_pkcs7_sign('invoice.txt', 'invoice.p7s', $certificate, $caKey, []);
    store($trusted);
}

function sodiumSignatures(string $message, string $secretKey, string $publicKey): void
{
    // bearer:expected php_pqc_signature
    $signed = sodium_crypto_sign($message, $secretKey);
    // bearer:expected php_pqc_signature
    $opened = sodium_crypto_sign_open($signed, $publicKey);
    // bearer:expected php_pqc_signature
    $signature = sodium_crypto_sign_detached($message, $secretKey);
    // bearer:expected php_pqc_signature
    $valid = sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
    store($opened, $valid);
}

function phpseclibSignatures(string $pem, string $message): void
{
    $privateKey = PublicKeyLoader::loadPrivateKey($pem);
    // bearer:expected php_pqc_signature
    $signature = $privateKey->sign($message);

    $publicKey = $privateKey->getPublicKey();
    // bearer:expected php_pqc_signature
    $valid = $publicKey->verify($message, $signature);

    // bearer:expected php_pqc_signature
    $pss = RSA::loadPrivateKey($pem)->withPadding(RSA::SIGNATURE_PSS)->sign($message);

    $ecKey = EC::loadPrivateKey($pem);
    // bearer:expected php_pqc_signature
    $ecSignature = $ecKey->sign($message);
    store($valid, $pss, $ecSignature);
}

function phpseclib2Signatures(string $pem, string $message): string
{
    $rsa = new \phpseclib\Crypt\RSA();
    $rsa->loadKey($pem);
    // bearer:expected php_pqc_signature
    $rsa->setSignatureMode(RSA::SIGNATURE_PKCS1);
    // bearer:expected php_pqc_signature
    return $rsa->sign($message);
}

function notReported(string $message, string $key, string $expected, string $keypair, array $config, $documentSigner, $contract, $form): void
{
    // Symmetric authentication.
    $mac = hash_hmac('sha256', $message, $key);
    $tag = sodium_crypto_auth($message, $key);
    $ok = hash_equals($mac, $expected);

    // Key handling, not a signature.
    $signPublic = sodium_crypto_sign_publickey($keypair);
    $curveKey = sodium_crypto_sign_ed25519_pk_to_curve25519($signPublic);

    // The algorithm is configured and signing is delegated.
    $signature = $documentSigner->sign($message, $config['signature_algorithm']);

    // Unrelated functions with similar names.
    $contract->sign($message);
    $passed = $form->verify($message, $key);
    $mode = Layout::SIGNATURE_PSS;
    store($tag, $ok, $curveKey, $signature, $passed, $mode);
}
