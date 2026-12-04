import oqs
from kyber_py.kyber import Kyber768
from kyber_py.ml_kem import ML_KEM_768


def legacy_kem():
    # bearer:expected python_pqc_prestandard_algorithm
    with oqs.KeyEncapsulation("Kyber768") as kem:
        public_key = kem.generate_keypair()
    return public_key


def legacy_signatures(message):
    # bearer:expected python_pqc_prestandard_algorithm
    signer = oqs.Signature("Dilithium3")
    # bearer:expected python_pqc_prestandard_algorithm
    other = oqs.Signature("Falcon-512")
    # bearer:expected python_pqc_prestandard_algorithm
    hash_based = oqs.Signature("SPHINCS+-SHA2-128f-simple")
    return signer, other, hash_based


def pure_python():
    # bearer:expected python_pqc_prestandard_algorithm
    public_key, secret_key = Kyber768.keygen()
    # bearer:expected python_pqc_prestandard_algorithm
    key, ciphertext = Kyber768.encaps(public_key)
    return key, ciphertext


def not_reported(configured):
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    signer = oqs.Signature("ML-DSA-65")
    chosen = oqs.KeyEncapsulation(configured)
    public_key, secret_key = ML_KEM_768.keygen()
    return kem, signer, chosen, public_key
