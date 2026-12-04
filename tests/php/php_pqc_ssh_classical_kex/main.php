<?php

use phpseclib3\Net\SSH2;

function connect(string $host, string $user, $key): SSH2
{
    $ssh = new SSH2($host);
    // bearer:expected php_pqc_ssh_classical_kex
    $ssh->setPreferredAlgorithms(['kex' => ['curve25519-sha256', 'diffie-hellman-group14-sha256']]);
    $ssh->login($user, $key);
    return $ssh;
}

function fullPreferences(SSH2 $ssh): void
{
    // bearer:expected php_pqc_ssh_classical_kex
    $ssh->setPreferredAlgorithms([
        'kex' => ['ecdh-sha2-nistp256', 'ecdh-sha2-nistp384'],
        'hostkey' => ['rsa-sha2-512', 'ssh-ed25519'],
        'client_to_server' => ['crypt' => ['aes256-gcm@openssh.com']],
    ]);
}

function ssh2Extension(string $host)
{
    // bearer:expected php_pqc_ssh_classical_kex
    $methods = ['kex' => 'diffie-hellman-group14-sha256,ecdh-sha2-nistp256'];
    return ssh2_connect($host, 22, $methods);
}

function notReported(SSH2 $ssh, array $config, string $host, string $user, $key): void
{
    // A hybrid algorithm is listed.
    $ssh->setPreferredAlgorithms(['kex' => ['mlkem768x25519-sha256', 'curve25519-sha256']]);
    $ssh->setPreferredAlgorithms(['kex' => ['sntrup761x25519-sha512@openssh.com', 'curve25519-sha256']]);

    // The list comes from configuration.
    $ssh->setPreferredAlgorithms(['kex' => $config['ssh_kex']]);

    // Other preferences only.
    $ssh->setPreferredAlgorithms(['hostkey' => ['ssh-ed25519']]);

    // Library defaults.
    $defaults = new SSH2($host);
    $defaults->login($user, $key);

    // Unrelated array.
    $labels = ['kex' => 'enabled'];
    store($labels);
}
