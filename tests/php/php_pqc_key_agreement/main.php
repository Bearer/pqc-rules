<?php

use phpseclib3\Crypt\DH;

function opensslAgreement($peerPublicKey, $privateKey, string $peerDhPublic, $dhKey): void
{
    // bearer:expected php_pqc_key_agreement
    $sharedSecret = openssl_pkey_derive($peerPublicKey, $privateKey);
    // bearer:expected php_pqc_key_agreement
    $withLength = openssl_pkey_derive($peerPublicKey, $privateKey, 32);
    // bearer:expected php_pqc_key_agreement
    $dhSecret = openssl_dh_compute_key($peerDhPublic, $dhKey);
    store($sharedSecret, $withLength, $dhSecret);
}

function sodiumAgreement(string $secretKey, string $peerPublicKey, string $clientKeypair, string $serverKeypair, string $serverPublicKey): void
{
    // bearer:expected php_pqc_key_agreement
    $shared = sodium_crypto_scalarmult($secretKey, $peerPublicKey);
    // bearer:expected php_pqc_key_agreement
    $publicKey = sodium_crypto_scalarmult_base($secretKey);
    // bearer:expected php_pqc_key_agreement
    $sessionKeys = sodium_crypto_kx_client_session_keys($clientKeypair, $serverPublicKey);
    // bearer:expected php_pqc_key_agreement
    [$rx, $tx] = sodium_crypto_kx_server_session_keys($serverKeypair, $peerPublicKey);
    store($shared, $publicKey, $sessionKeys, $rx, $tx);
}

function sodiumBox(string $message, string $nonce, string $keypair, string $recipientPublicKey): void
{
    // bearer:expected php_pqc_key_agreement
    $ciphertext = sodium_crypto_box($message, $nonce, $keypair);
    // bearer:expected php_pqc_key_agreement
    $plaintext = sodium_crypto_box_open($ciphertext, $nonce, $keypair);
    // bearer:expected php_pqc_key_agreement
    $sealed = sodium_crypto_box_seal($message, $recipientPublicKey);
    // bearer:expected php_pqc_key_agreement
    $opened = \sodium_crypto_box_seal_open($sealed, $keypair);
    store($plaintext, $opened);
}

function phpseclibAgreement($ourPrivate, $theirPublic): string
{
    // bearer:expected php_pqc_key_agreement
    return DH::computeSecret($ourPrivate, $theirPublic);
}

function notReported(string $publicKey, string $ciphertext, string $secretKey, string $message, string $nonce, string $key, string $keypair, $ledger): void
{
    // Post-quantum key encapsulation.
    $encapsulated = sodium_crypto_kem_mlkem768_enc($publicKey);
    $sharedSecret = sodium_crypto_kem_mlkem768_dec($ciphertext, $secretKey);

    // Symmetric encryption.
    $box = sodium_crypto_secretbox($message, $nonce, $key);
    $aead = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($message, '', $nonce, $key);

    // Helpers that do not derive a secret.
    $boxPublic = sodium_crypto_box_publickey($keypair);
    $combined = sodium_crypto_box_keypair_from_secretkey_and_publickey($secretKey, $publicKey);

    // Unrelated functions with similar names.
    $total = $ledger->computeSecret($message, $key);
    $other = Vault::computeSecret($message, $key);
    store($encapsulated, $sharedSecret, $box, $aead, $boxPublic, $combined, $total, $other);
}
