<?php

use phpseclib3\Crypt\DH;
use phpseclib3\Crypt\DSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\RSA;

function createOpensslKeys(): void
{
    // bearer:expected php_pqc_key_generation
    $privateKey = openssl_pkey_new([
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
        'private_key_bits' => 3072,
    ]);
    // bearer:expected php_pqc_key_generation
    $ecKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    // bearer:expected php_pqc_key_generation
    $default = \openssl_pkey_new();
    store($privateKey, $ecKey, $default);
}

function createSodiumKeys(string $seed): void
{
    // bearer:expected php_pqc_key_generation
    $boxKeypair = sodium_crypto_box_keypair();
    // bearer:expected php_pqc_key_generation
    $signKeypair = sodium_crypto_sign_keypair();
    // bearer:expected php_pqc_key_generation
    $kxKeypair = sodium_crypto_kx_keypair();
    // bearer:expected php_pqc_key_generation
    $seededBox = sodium_crypto_box_seed_keypair($seed);
    // bearer:expected php_pqc_key_generation
    $seededSign = sodium_crypto_sign_seed_keypair($seed);
    store($boxKeypair, $signKeypair, $kxKeypair, $seededBox, $seededSign);
}

function createPhpseclibKeys(): void
{
    // bearer:expected php_pqc_key_generation
    $rsa = RSA::createKey(3072);
    // bearer:expected php_pqc_key_generation
    $ec = EC::createKey('Ed25519');
    // bearer:expected php_pqc_key_generation
    $dsa = DSA::createKey(2048, 256);
    $params = DH::createParameters('diffie-hellman-group14-sha256');
    // bearer:expected php_pqc_key_generation
    $dh = DH::createKey($params);
    // bearer:expected php_pqc_key_generation
    $qualified = \phpseclib3\Crypt\RSA::createKey(4096);
    store($rsa, $ec, $dsa, $dh, $qualified);
}

function createPhpseclib2Keys(): void
{
    $rsa = new \phpseclib\Crypt\RSA();
    // bearer:expected php_pqc_key_generation
    $pair = $rsa->createKey(2048);
    store($pair);
}

function notReported($apiKeys, $factory, string $existingKeypair, int $userId): void
{
    // Post-quantum key pair.
    $kemKeypair = sodium_crypto_kem_mlkem768_keypair();
    $publicKey = sodium_crypto_kem_mlkem768_publickey($kemKeypair);

    // Symmetric keys.
    $aeadKey = sodium_crypto_aead_xchacha20poly1305_ietf_keygen();
    $secretboxKey = sodium_crypto_secretbox_keygen();
    $random = random_bytes(32);

    // Reading keys from an existing pair.
    $boxPublic = sodium_crypto_box_publickey($existingKeypair);

    // Unrelated functions with similar names.
    $token = $apiKeys->createKey('billing');
    $cacheKey = CacheKey::createKey($userId);
    $made = $factory->createKey();
    store($publicKey, $aeadKey, $secretboxKey, $random, $boxPublic, $token, $cacheKey, $made);
}
