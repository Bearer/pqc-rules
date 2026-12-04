import boto3
from azure.keyvault.keys import KeyClient
from azure.keyvault.keys.crypto import KeyWrapAlgorithm, SignatureAlgorithm
from google.cloud import kms as gcp_kms


def aws(key_id, message, settings):
    kms = boto3.client("kms")
    # bearer:expected python_pqc_kms_algorithm
    created = kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
    # bearer:expected python_pqc_kms_algorithm
    signed = kms.sign(KeyId=key_id, Message=message, SigningAlgorithm="ECDSA_SHA_256")
    # bearer:expected python_pqc_kms_algorithm
    pair = kms.generate_data_key_pair(KeyId=key_id, KeyPairSpec="ECC_NIST_P256")
    # bearer:expected python_pqc_kms_algorithm
    params = {"KeyId": key_id, "Plaintext": message, "EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}
    symmetric = kms.create_key(KeySpec="SYMMETRIC_DEFAULT")
    post_quantum = kms.create_key(KeySpec="ML_DSA_65", KeyUsage="SIGN_VERIFY")
    configured = kms.create_key(KeySpec=settings.KMS_KEY_SPEC, KeyUsage="SIGN_VERIFY")
    return created, signed, pair, params, symmetric, post_quantum, configured


def google():
    # bearer:expected python_pqc_kms_algorithm
    algorithm = gcp_kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.RSA_SIGN_PSS_2048_SHA256
    symmetric = gcp_kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.GOOGLE_SYMMETRIC_ENCRYPTION
    return algorithm, symmetric


def azure(key_client, crypto_client, digest, content_key):
    # bearer:expected python_pqc_kms_algorithm
    key = key_client.create_rsa_key("signing-key", size=3072)
    # bearer:expected python_pqc_kms_algorithm
    curve = key_client.create_ec_key("agreement-key", curve="P-256")
    # bearer:expected python_pqc_kms_algorithm
    signature = crypto_client.sign(SignatureAlgorithm.rs256, digest)
    # bearer:expected python_pqc_kms_algorithm
    wrapped = crypto_client.wrap_key(KeyWrapAlgorithm.rsa_oaep, content_key)
    symmetric = key_client.create_oct_key("data-key")
    aes = crypto_client.wrap_key(KeyWrapAlgorithm.aes_256, content_key)
    return key, curve, signature, wrapped, symmetric, aes
