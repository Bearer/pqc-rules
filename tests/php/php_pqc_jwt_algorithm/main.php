<?php

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A256KW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHESA256KW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\Algorithm\RS256;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer;

function issueToken(array $payload, string $privateKey, string $publicKey): object
{
    // bearer:expected php_pqc_jwt_algorithm
    $token = JWT::encode($payload, $privateKey, 'RS256');
    // bearer:expected php_pqc_jwt_algorithm
    $claims = JWT::decode($token, new Key($publicKey, 'RS256'));
    return $claims;
}

function firebaseVariants(array $payload, string $ecKey, string $token, array $jwks): void
{
    // bearer:expected php_pqc_jwt_algorithm
    $signed = JWT::encode($payload, $ecKey, 'ES384', 'key-2024');
    // bearer:expected php_pqc_jwt_algorithm
    $key = new Key($ecKey, 'EdDSA');
    // bearer:expected php_pqc_jwt_algorithm
    $legacy = JWT::decode($token, $ecKey, ['RS256', 'RS512']);
    // bearer:expected php_pqc_jwt_algorithm
    $keys = JWK::parseKeySet($jwks, 'RS256');
    store($signed, $key, $legacy, $keys);
}

function headers(): void
{
    // bearer:expected php_pqc_jwt_algorithm
    $header = ['alg' => 'PS256', 'typ' => 'JWT'];
    // bearer:expected php_pqc_jwt_algorithm
    $settings = [
        'ttl' => 3600,
        'algo' => 'RS256',
    ];
    store($header, $settings);
}

function encryptedTokenHeaders(): void
{
    // bearer:expected php_pqc_jwt_algorithm
    $rsaHeader = ['alg' => 'RSA-OAEP-256', 'enc' => 'A256GCM'];
    // bearer:expected php_pqc_jwt_algorithm
    $ecdhHeader = ['alg' => 'ECDH-ES+A256KW', 'enc' => 'A256GCM'];
    // bearer:expected php_pqc_jwt_algorithm
    $legacyHeader = ['alg' => 'RSA1_5', 'enc' => 'A128CBC-HS256'];

    // Symmetric key management is not reported.
    $direct = ['alg' => 'dir', 'enc' => 'A256GCM'];
    $aesWrap = ['alg' => 'A256KW', 'enc' => 'A256GCM'];
    $password = ['alg' => 'PBES2-HS256+A128KW', 'enc' => 'A256GCM'];
    store($rsaHeader, $ecdhHeader, $legacyHeader, $direct, $aesWrap, $password);
}

function lcobucci(Signer\Key $signingKey, Signer\Key $verificationKey): void
{
    // bearer:expected php_pqc_jwt_algorithm
    $rsa = Configuration::forAsymmetricSigner(new Signer\Rsa\Sha256(), $signingKey, $verificationKey);
    // bearer:expected php_pqc_jwt_algorithm
    $ecdsa = new \Lcobucci\JWT\Signer\Ecdsa\Sha384();
    // bearer:expected php_pqc_jwt_algorithm
    $legacyEcdsa = Signer\Ecdsa\Sha256::create();
    // bearer:expected php_pqc_jwt_algorithm
    $eddsa = new Signer\Eddsa();
    store($rsa, $ecdsa, $legacyEcdsa, $eddsa);
}

function webToken(): void
{
    // bearer:expected php_pqc_jwt_algorithm
    $signatureAlgorithms = new AlgorithmManager([new RS256(), new ES256()]);
    // bearer:expected php_pqc_jwt_algorithm
    $rsaWrap = new RSAOAEP256();
    // bearer:expected php_pqc_jwt_algorithm
    $ecdhWrap = new ECDHESA256KW();
    store($signatureAlgorithms, $rsaWrap, $ecdhWrap);
}

function notReported(array $payload, string $secret, string $token, array $config, Signer\Key $key): void
{
    // HMAC is not quantum-vulnerable.
    $signed = JWT::encode($payload, $secret, 'HS256');
    $claims = JWT::decode($token, new Key($secret, 'HS512'));
    $header = ['alg' => 'HS256', 'typ' => 'JWT'];
    $hmac = Configuration::forSymmetricSigner(new Signer\Hmac\Sha256(), $key);
    $manager = new AlgorithmManager([new HS256()]);
    $wrap = new A256KW();

    // The algorithm comes from configuration.
    $algorithm = $config['jwt']['algorithm'];
    $configured = JWT::encode($payload, $secret, $algorithm);
    $verified = JWT::decode($token, new Key($secret, $algorithm));

    // Unrelated names.
    $hash = ['algo' => 'sha256'];
    $digest = new Hash\Sha256();
    $paper = ['size' => 'RS256'];
    store($signed, $claims, $header, $hmac, $manager, $wrap, $configured, $verified, $hash, $digest, $paper);
}
