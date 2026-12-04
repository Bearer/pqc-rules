<?php

use GuzzleHttp\Client;

function curlCapped($ch, string $url): void
{
    // bearer:expected php_pqc_tls_max_version
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
    // bearer:expected php_pqc_tls_max_version
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_1);

    // bearer:expected php_pqc_tls_max_version
    curl_setopt_array($ch, [
        CURLOPT_URL => $url,
        CURLOPT_SSLVERSION => CURL_SSLVERSION_MAX_TLSv1_2,
    ]);

    $options = [];
    // bearer:expected php_pqc_tls_max_version
    $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_MAX_TLSv1_0;
    curl_setopt_array($ch, $options);
}

function guzzleCapped(): Client
{
    return new Client([
        'base_uri' => 'https://api.example.com',
        // bearer:expected php_pqc_tls_max_version
        'curl' => [
            CURLOPT_SSLVERSION => CURL_SSLVERSION_MAX_TLSv1_2,
        ],
    ]);
}

function streamPinned(string $host)
{
    // bearer:expected php_pqc_tls_max_version
    $context = stream_context_create([
        'ssl' => [
            'verify_peer' => true,
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
        ],
    ]);

    // bearer:expected php_pqc_tls_max_version
    $older = stream_context_create(array('ssl' => array('crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT)));

    // bearer:expected php_pqc_tls_max_version
    stream_context_set_option($context, 'ssl', 'crypto_method', STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);

    $options = ['ssl' => []];
    // bearer:expected php_pqc_tls_max_version
    $options['ssl']['crypto_method'] = STREAM_CRYPTO_METHOD_TLSv1_2_SERVER;

    // bearer:expected php_pqc_tls_max_version
    $capped = stream_context_create(['ssl' => ['max_proto_version' => STREAM_CRYPTO_PROTO_TLSv1_2]]);

    $socket = stream_socket_client("tcp://{$host}:443");
    // bearer:expected php_pqc_tls_max_version
    stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);
    return $socket;
}

function legacyNegotiation($socket): bool
{
    // SSLv23_CLIENT stands for TLS 1.0 to 1.2 and leaves out TLS 1.3.
    // bearer:expected php_pqc_tls_max_version
    return stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_SSLv23_CLIENT);
}

function notReported($ch, $socket, array $config, Client $client, string $url): void
{
    // A minimum of TLS 1.2 leaves TLS 1.3 available.
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_3);
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_DEFAULT);
    curl_setopt_array($ch, [CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_3]);
    curl_setopt($ch, CURLOPT_SSLVERSION, $config['ssl_version']);

    // TLS 1.3 stays in the list.
    $context = stream_context_create([
        'ssl' => [
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
        ],
    ]);
    $any = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLS_CLIENT]]);
    $minimum = stream_context_create(['ssl' => ['min_proto_version' => STREAM_CRYPTO_PROTO_TLSv1_2]]);
    stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
    stream_socket_enable_crypto($socket, true, $config['crypto_method']);

    // Guzzle treats this request option as a minimum version.
    $client->request('GET', $url, ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]);
}
