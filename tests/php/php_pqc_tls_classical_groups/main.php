<?php

use GuzzleHttp\Client;

function pinnedCurves($ch, string $url): void
{
    // bearer:expected php_pqc_tls_classical_groups
    curl_setopt($ch, CURLOPT_SSL_EC_CURVES, 'X25519:P-256');
    // bearer:expected php_pqc_tls_classical_groups
    curl_setopt($ch, CURLOPT_SSL_EC_CURVES, "prime256v1");

    // bearer:expected php_pqc_tls_classical_groups
    curl_setopt_array($ch, [
        CURLOPT_URL => $url,
        CURLOPT_SSL_EC_CURVES => 'secp384r1:secp521r1',
    ]);

    $options = [];
    // bearer:expected php_pqc_tls_classical_groups
    $options[CURLOPT_SSL_EC_CURVES] = 'X25519';
    curl_setopt_array($ch, $options);
}

function guzzlePinned(): Client
{
    return new Client([
        'base_uri' => 'https://api.example.com',
        // bearer:expected php_pqc_tls_classical_groups
        'curl' => [
            CURLOPT_SSL_EC_CURVES => 'X25519:P-256:P-384',
        ],
    ]);
}

function notReported($ch, array $config, string $url): void
{
    // A hybrid group is listed.
    curl_setopt($ch, CURLOPT_SSL_EC_CURVES, 'X25519MLKEM768:X25519');
    curl_setopt_array($ch, [
        CURLOPT_URL => $url,
        CURLOPT_SSL_EC_CURVES => 'SecP384r1MLKEM1024:secp384r1',
    ]);

    // The list comes from configuration.
    curl_setopt($ch, CURLOPT_SSL_EC_CURVES, $config['tls_groups']);

    // Other TLS options.
    curl_setopt($ch, CURLOPT_SSL_CIPHER_LIST, 'ECDHE-RSA-AES256-GCM-SHA384');
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    $labels = ['curve' => 'prime256v1'];
    store($labels);
}
