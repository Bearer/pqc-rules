from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from OpenSSL import crypto


def issue(subject, issuer, public_key, ca_private_key, now):
    certificate = (
        # bearer:expected python_pqc_certificate_signing
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .sign(ca_private_key, hashes.SHA256())
    )
    return certificate


def request(subject, private_key):
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    # bearer:expected python_pqc_certificate_signing
    return builder.sign(private_key, hashes.SHA384())


def with_pyopenssl(pkey):
    certificate = crypto.X509()
    certificate.set_pubkey(pkey)
    # bearer:expected python_pqc_certificate_signing
    certificate.sign(pkey, "sha256")
    return certificate


def not_reported(subject, issuer, public_key, mldsa_key, now, pem, request, payload, key):
    post_quantum = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .sign(mldsa_key, None)
    )
    loaded = x509.load_pem_x509_certificate(pem)
    signed = request.sign(payload, key)
    return post_quantum, loaded, signed
