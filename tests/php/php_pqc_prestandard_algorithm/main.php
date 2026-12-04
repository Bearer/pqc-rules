<?php

use OQS\KEM;
use OQS\Signature;
use Oqs\OqsKem;
use Oqs\OqsSig;

function extensionBinding(string $message): void
{
    // bearer:expected php_pqc_prestandard_algorithm
    $keys = KEM::keypair(KEM::ALG_KYBER768);
    // bearer:expected php_pqc_prestandard_algorithm
    $algorithm = Signature::ALG_DILITHIUM_3;
    $signingKeys = Signature::keypair($algorithm);
    // bearer:expected php_pqc_prestandard_algorithm
    $encapsulated = KEM::encapsulate('Kyber768', $keys['publicKey']);
    // bearer:expected php_pqc_prestandard_algorithm
    $signature = \OQS\Signature::sign('Dilithium3', $message, $signingKeys['secretKey']);
    store($encapsulated, $signature);
}

function ffiBinding(string $message): void
{
    // bearer:expected php_pqc_prestandard_algorithm
    $kem = new OqsKem('Kyber768');
    $kemKeys = $kem->generateKeypair();
    // bearer:expected php_pqc_prestandard_algorithm
    $signer = new OqsSig('Falcon-512');
    $keys = $signer->generateKeypair();
    // bearer:expected php_pqc_prestandard_algorithm
    $bike = new \Oqs\OqsKem('BIKE-L1');
    store($kemKeys, $signer->sign($message, $keys['secret_key']), $bike);
}

function notReported(string $name, string $message): void
{
    // Final standards.
    $keypair = sodium_crypto_kem_mlkem768_keypair();
    $kem = new OqsKem('ML-KEM-768');
    $signer = new OqsSig('ML-DSA-65');
    $default = new OqsKem();
    $standard = KEM::keypair(KEM::ALG_ML_KEM_768);
    $byName = Signature::keypair('ML-DSA-65');
    $signature = Signature::sign('ML-DSA-65', $message, $byName['secretKey']);

    // The name comes from configuration.
    $configured = new OqsKem($name);
    $supported = KEM::algorithms();

    // Unrelated names.
    $sort = Sorter::ALG_QUICKSORT;
    $crystal = new Crystal('Kyber768');
    store($keypair, $kem, $signer, $default, $standard, $byName, $signature, $configured, $supported, $sort, $crystal);
}
