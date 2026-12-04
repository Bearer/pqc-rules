<?php

use phpseclib3\File\X509;

function issueWithOpenssl(array $subject, $privateKey, $caCertificate, $caKey): string
{
    // bearer:expected php_pqc_certificate_signing
    $csr = openssl_csr_new($subject, $privateKey, ['digest_alg' => 'sha256']);
    // bearer:expected php_pqc_certificate_signing
    $certificate = openssl_csr_sign($csr, $caCertificate, $caKey, 3650, ['digest_alg' => 'sha256']);
    openssl_x509_export($certificate, $pem);
    return $pem;
}

function selfSigned(array $subject, $privateKey)
{
    // bearer:expected php_pqc_certificate_signing
    $csr = \openssl_csr_new($subject, $privateKey);
    // bearer:expected php_pqc_certificate_signing
    return \openssl_csr_sign($csr, null, $privateKey, 365);
}

function issueWithPhpseclib($caKey, $subjectPublicKey): string
{
    $issuer = new X509();
    $issuer->setPrivateKey($caKey);
    $issuer->setDN('CN=Internal CA');

    $subject = new X509();
    $subject->setPublicKey($subjectPublicKey);
    $subject->setDN('CN=service.internal');

    $x509 = new X509();
    $x509->setEndDate('+10 years');
    // bearer:expected php_pqc_certificate_signing
    $result = $x509->sign($issuer, $subject);
    return $x509->saveX509($result);
}

function requestsAndRevocation($privateKey, X509 $issuer): void
{
    $request = new \phpseclib3\File\X509();
    $request->setPrivateKey($privateKey);
    $request->setDN('CN=service.internal');
    // bearer:expected php_pqc_certificate_signing
    $csr = $request->signCSR();

    $crl = new X509();
    // bearer:expected php_pqc_certificate_signing
    $signedCrl = $crl->signCRL($issuer, $crl);
    store($csr, $signedCrl);
}

function notReported(string $pem, $request, $contract, $petition): void
{
    // Reading and checking certificates.
    $certificate = openssl_x509_read($pem);
    $details = openssl_x509_parse($certificate);
    $subject = openssl_csr_get_subject($pem);
    $reader = new X509();
    $loaded = $reader->loadX509($pem);
    $valid = $reader->validateDate();

    // A short lifetime on its own is not reported.
    $reader->setStartDate('-1 day');
    $reader->setEndDate('+90 days');

    // Unrelated functions with similar names.
    $contract->sign($petition, $request);
    $petition->signCSR();
    store($details, $subject, $loaded, $valid);
}
