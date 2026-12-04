import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5, AES


def wrap(recipient_public_key, content_key):
    # bearer:expected python_pqc_rsa_encryption
    wrapped = recipient_public_key.encrypt(
        content_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return wrapped


def unwrap(private_key, wrapped):
    # bearer:expected python_pqc_rsa_encryption
    first = private_key.decrypt(wrapped, padding.PKCS1v15())
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return first, oaep


def pycryptodome(rsa_key, data):
    # bearer:expected python_pqc_rsa_encryption
    cipher = PKCS1_OAEP.new(rsa_key)
    # bearer:expected python_pqc_rsa_encryption
    legacy = PKCS1_v1_5.new(rsa_key)
    return cipher.encrypt(data), legacy


def rsa_package(message, public_key, private_key):
    # bearer:expected python_pqc_rsa_encryption
    crypto = rsa.encrypt(message, public_key)
    # bearer:expected python_pqc_rsa_encryption
    return rsa.decrypt(crypto, private_key)


def not_reported(key, nonce, data, fernet, recipient_public_key):
    sealed = AESGCM(key).encrypt(nonce, data, None)
    token = fernet.encrypt(data)
    cipher = AES.new(key, AES.MODE_GCM)
    shared, ciphertext = recipient_public_key.encapsulate()
    return sealed, token, cipher, shared
