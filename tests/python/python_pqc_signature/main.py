import rsa
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from Crypto.Signature import DSS, pkcs1_15, pss
from ecdsa import SigningKey
from nacl.signing import VerifyKey


def sign_pss(private_key, payload):
    # bearer:expected python_pqc_signature
    signature = private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return signature


def variants(private_key, public_key, payload, signature):
    # bearer:expected python_pqc_signature
    first = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    # bearer:expected python_pqc_signature
    second = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    # bearer:expected python_pqc_signature
    public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
    # bearer:expected python_pqc_signature
    public_key.verify(signature, payload, ec.ECDSA(hashes.SHA384()))
    return first, second


def edwards(payload, raw_public, signature):
    # bearer:expected python_pqc_key_generation
    key = Ed25519PrivateKey.generate()
    # bearer:expected python_pqc_signature
    made = key.sign(payload)
    public = Ed25519PublicKey.from_public_bytes(raw_public)
    # bearer:expected python_pqc_signature
    public.verify(signature, payload)
    return made


def legacy_dsa(payload):
    # bearer:expected python_pqc_key_generation
    key = dsa.generate_private_key(key_size=2048)
    # bearer:expected python_pqc_signature
    return key.sign(payload, hashes.SHA256())


def libraries(rsa_key, ecc_key, digest, message, private_key, pem, raw):
    # bearer:expected python_pqc_signature
    first = pkcs1_15.new(rsa_key).sign(digest)
    # bearer:expected python_pqc_signature
    second = pss.new(rsa_key).sign(digest)
    # bearer:expected python_pqc_signature
    third = DSS.new(ecc_key, "fips-186-3").sign(digest)
    # bearer:expected python_pqc_signature
    fourth = rsa.sign(message, private_key, "SHA-256")
    # bearer:expected python_pqc_signature
    fifth = SigningKey.from_pem(pem)
    # bearer:expected python_pqc_signature
    sixth = VerifyKey(raw)
    return first, second, third, fourth, fifth, sixth


def not_reported(payload, secret, request, signature):
    pq_key = MLDSA65PrivateKey.generate()
    pq_signature = pq_key.sign(payload)
    pq_key.public_key().verify(pq_signature, payload)
    mac = hmac.HMAC(secret, hashes.SHA256())
    mac.verify(signature)
    signed = request.sign(payload)
    return pq_signature, signed
