from cryptography.hazmat.primitives.asymmetric import dh, ec, x25519
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from Crypto.Protocol import DH
from nacl import public
from nacl.public import SealedBox


def ecdh(private_key, peer_public_key):
    # bearer:expected python_pqc_key_agreement
    return private_key.exchange(ec.ECDH(), peer_public_key)


def ecdh_aliased(private_key, peer_public_key):
    from cryptography.hazmat.primitives.asymmetric import ec as asym_ec
    # bearer:expected python_pqc_key_agreement
    return private_key.exchange(asym_ec.ECDH(), peer_public_key)


def x25519_exchange(peer_public_key):
    # bearer:expected python_pqc_key_generation
    private_key = X25519PrivateKey.generate()
    # bearer:expected python_pqc_key_agreement
    return private_key.exchange(peer_public_key)


def variants(raw, peer_public_key, parameters):
    loaded = x25519.X25519PrivateKey.from_private_bytes(raw)
    # bearer:expected python_pqc_key_agreement
    first = loaded.exchange(peer_public_key)
    # bearer:expected python_pqc_key_generation
    # bearer:expected python_pqc_key_agreement
    second = X448PrivateKey.generate().exchange(peer_public_key)
    # bearer:expected python_pqc_key_generation
    dh_key = parameters.generate_private_key()
    # bearer:expected python_pqc_key_agreement
    third = dh_key.exchange(peer_public_key)
    return first, second, third


def libraries(static_priv, static_pub, kdf, my_secret, their_public):
    # bearer:expected python_pqc_key_agreement
    session_key = DH.key_agreement(static_priv=static_priv, static_pub=static_pub, kdf=kdf)
    # bearer:expected python_pqc_key_agreement
    box = public.Box(my_secret, their_public)
    # bearer:expected python_pqc_key_agreement
    sealed = SealedBox(their_public)
    return session_key, box, sealed


def not_reported(oauth, code, peer_public_key, recipient_public_key):
    tokens = oauth.exchange(code)
    kem_key = MLKEM768PrivateKey.generate()
    shared, ciphertext = recipient_public_key.encapsulate()
    assert kem_key.decapsulate(ciphertext)
    space = Box(low=0, high=1, shape=(3,))
    return tokens, shared, space
