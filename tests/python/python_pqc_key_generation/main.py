import paramiko
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from Crypto.PublicKey import ECC, RSA
from nacl.public import PrivateKey
from nacl.signing import SigningKey
from OpenSSL import crypto


def pyca():
    # bearer:expected python_pqc_key_generation
    first = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    # bearer:expected python_pqc_key_generation
    second = ec.generate_private_key(ec.SECP256R1())
    # bearer:expected python_pqc_key_generation
    third = ed25519.Ed25519PrivateKey.generate()
    # bearer:expected python_pqc_key_generation
    fourth = Ed448PrivateKey.generate()
    # bearer:expected python_pqc_key_generation
    parameters = dh.generate_parameters(generator=2, key_size=2048)
    return first, second, third, fourth, parameters


def aliases():
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_module
    from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key, SECP384R1
    # bearer:expected python_pqc_key_generation
    first = rsa_module.generate_private_key(public_exponent=65537, key_size=2048)
    # bearer:expected python_pqc_key_generation
    second = generate_private_key(SECP384R1())
    return first, second


def libraries():
    # bearer:expected python_pqc_key_generation
    first = RSA.generate(2048)
    # bearer:expected python_pqc_key_generation
    second = ECC.generate(curve="P-256")
    # bearer:expected python_pqc_key_generation
    third = PrivateKey.generate()
    # bearer:expected python_pqc_key_generation
    fourth = SigningKey.generate()
    # bearer:expected python_pqc_key_generation
    fifth = paramiko.RSAKey.generate(4096)
    pkey = crypto.PKey()
    # bearer:expected python_pqc_key_generation
    pkey.generate_key(crypto.TYPE_RSA, 2048)
    return first, second, third, fourth, fifth, pkey


def not_reported(report, factory):
    kem_key = MLKEM768PrivateKey.generate()
    signing_key = MLDSA65PrivateKey.generate()
    data_key = AESGCM.generate_key(bit_length=256)
    document = report.generate()
    token = factory.generate_key(32)
    return kem_key, signing_key, data_key, document, token
