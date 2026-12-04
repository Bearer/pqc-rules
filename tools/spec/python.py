LANG = {"language": "python", "name": "Python", "ext": "py"}

PYCA_NOTE = (
    "ML-KEM and ML-DSA are in `cryptography` 48.0 and later (the PyPI wheels include the OpenSSL they need). "
    "`liboqs-python` is a third-party alternative."
)

Q = r"(?:\x22|\x27)"
JWS = r"(?:(?:RS|PS|ES)(?:256|384|512)K?|EdDSA|Ed25519|RSA-OAEP(?:-(?:256|384|512))?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)"
PRESTANDARD = (
    r"(?i)\A(?:CRYSTALS-)?(?:Kyber|Dilithium|SPHINCS|Falcon|HQC|NTRU|sntrup|Frodo|BIKE|Saber|Classic-McEliece|McEliece|Picnic|Rainbow|SIKE|SIDH)"
    r"[A-Za-z0-9_+-]*\z"
)
ASYMMETRIC_PADDING = r"\A(?:[A-Za-z_]+\.)?(?:OAEP|PKCS1v15)\("
SIGNATURE_ARGUMENT = r"\A(?:(?:[A-Za-z_]+\.)?(?:PSS|PKCS1v15)|(?:[A-Za-z_][A-Za-z0-9_]*\.)?ECDSA)\("

RULES = {
    "key_agreement": {
        "detects": "`cryptography` key exchange with `ec.ECDH()`, X25519, X448 and finite-field DH keys, PyCryptodome `key_agreement`, and PyNaCl `nacl.public.Box` and `SealedBox`",
        "rule": r"""
patterns:
  - pattern: $<_>.exchange($<ALGORITHM>$<...>)
    filters:
      - variable: ALGORITHM
        regex: \A(?:[A-Za-z_][A-Za-z0-9_]*\.)?ECDH\(\)\z
  - pattern: $<KEY>.exchange($<_>)
    filters:
      - variable: KEY
        detection: __ID___agreement_key
        scope: cursor
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:(?:DH\.)?key_agreement|(?:nacl\.public|public)\.(?:Box|SealedBox)|SealedBox)\z
auxiliary:
  - id: __ID___agreement_key
    patterns:
      - pattern: $<FACTORY>($<...>)
        filters:
          - variable: FACTORY
            regex: \A(?:[a-z0-9_]+\.)?X(?:25519|448)PrivateKey\.(?:generate|from_private_bytes)\z
      - pattern: $<_>.generate_private_key()
""",
        "bad": """
private_key = X25519PrivateKey.generate()
shared = private_key.exchange(peer_public_key)
""",
        "good": """
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

recipient_key = MLKEM768PrivateKey.generate()
# Sender: encapsulate against the recipient's public key.
shared, ciphertext = recipient_key.public_key().encapsulate()
# Recipient: recover the same secret from the ciphertext.
assert recipient_key.decapsulate(ciphertext) == shared
""",
        "note": PYCA_NOTE,
    },
    "rsa_encryption": {
        "detects": "`cryptography` `encrypt` and `decrypt` with OAEP or PKCS1v15 padding, PyCryptodome `PKCS1_OAEP` and `PKCS1_v1_5` ciphers, and the `rsa` package `encrypt` and `decrypt`",
        "rule": rf"""
patterns:
  - pattern: $<_>.$<METHOD>($<_>, $<PADDING>$<...>)
    filters:
      - variable: METHOD
        values:
          - encrypt
          - decrypt
      - variable: PADDING
        regex: {ASYMMETRIC_PADDING}
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:PKCS1_OAEP\.new|PKCS1_v1_5\.new|rsa\.encrypt|rsa\.decrypt)\z
""",
        "bad": """
wrapped = recipient_public_key.encrypt(
    content_key,
    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)
""",
        "good": """
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# The 32 byte shared secret keys AES-256-GCM. Send kem_ciphertext next to the message.
shared, kem_ciphertext = recipient_public_key.encapsulate()
sealed = AESGCM(shared).encrypt(nonce, plaintext, None)
""",
        "note": PYCA_NOTE,
    },
    "tls_max_version": {
        "detects": "`ssl.PROTOCOL_TLSv1_2` and older protocol constants, `maximum_version` set to TLS 1.2 or lower, `ssl.OP_NO_TLSv1_3`, urllib3 `ssl_maximum_version`, and the pyOpenSSL fixed-version methods",
        "rule": r"""
patterns:
  - pattern: ssl.$<CONSTANT>
    filters:
      - variable: CONSTANT
        regex: \A(?:PROTOCOL_SSLv2|PROTOCOL_SSLv3|PROTOCOL_TLSv1|PROTOCOL_TLSv1_1|PROTOCOL_TLSv1_2|OP_NO_TLSv1_3)\z
  - pattern: SSL.$<METHOD>
    filters:
      - variable: METHOD
        regex: \A(?:SSLv3|TLSv1|TLSv1_1|TLSv1_2)_METHOD\z
  - pattern: $<_>.maximum_version = $<VERSION>
    filters:
      - variable: VERSION
        regex: \A(?:ssl\.)?TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1|TLSv1_2)\z
  - pattern: $<_>($<...>ssl_maximum_version=$<VERSION>$<...>)
    filters:
      - variable: VERSION
        regex: \A(?:ssl\.)?TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1|TLSv1_2)\z
""",
        "bad": """
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.maximum_version = ssl.TLSVersion.TLSv1_2
""",
        "good": """
context = ssl.create_default_context()
context.minimum_version = ssl.TLSVersion.TLSv1_2
""",
        "note": "Python uses the OpenSSL it is built against. With OpenSSL 3.5 or later the default TLS 1.3 groups already prefer X25519MLKEM768.",
    },
    "tls_classical_groups": {
        "detects": "`SSLContext.set_ecdh_curve` with a named curve and `SSLContext.set_groups` with a list that has no MLKEM group",
        "rule": r"""
patterns:
  - pattern: $<_>.$<METHOD>($<GROUPS>)
    filters:
      - variable: METHOD
        values:
          - set_ecdh_curve
          - set_groups
      - variable: GROUPS
        string_regex: \S
      - not:
          variable: GROUPS
          string_regex: (?i)mlkem
""",
        "bad": """
context = ssl.create_default_context()
context.set_ecdh_curve("prime256v1")
""",
        "good": """
context = ssl.create_default_context()
context.set_groups("X25519MLKEM768:X25519")
""",
        "note": "`SSLContext.set_groups` is new in Python 3.15. The `X25519MLKEM768` group needs OpenSSL 3.5 or later. On older versions remove the `set_ecdh_curve` call and rely on the OpenSSL defaults.",
    },
    "signature": {
        "detects": "`cryptography` `sign` and `verify` with PSS, PKCS1v15 or `ec.ECDSA`, Ed25519, Ed448 and DSA keys, PyCryptodome `pkcs1_15`, `pss`, `DSS` and `eddsa`, the `ecdsa` and PyNaCl signing key classes, and the `rsa` package `sign` and `verify`",
        "rule": rf"""
patterns:
  - pattern: $<_>.sign($<_>, $<SCHEME>$<...>)
    filters:
      - variable: SCHEME
        regex: {SIGNATURE_ARGUMENT}
  - pattern: $<_>.verify($<_>, $<_>, $<SCHEME>$<...>)
    filters:
      - variable: SCHEME
        regex: {SIGNATURE_ARGUMENT}
  - pattern: $<KEY>.sign($<...>)
    filters:
      - variable: KEY
        detection: __ID___signing_key
        scope: cursor
  - pattern: $<KEY>.verify($<...>)
    filters:
      - variable: KEY
        detection: __ID___verifying_key
        scope: cursor
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:(?:pkcs1_15|pss|DSS|eddsa)\.new|rsa\.(?:sign|sign_hash|verify)|(?:nacl\.signing\.|signing\.)?VerifyKey|(?:ecdsa\.)?(?:SigningKey|VerifyingKey)\.from_(?:string|pem|der|secret_exponent|public_point))\z
auxiliary:
  - id: __ID___signing_key
    patterns:
      - pattern: $<FACTORY>($<...>)
        filters:
          - variable: FACTORY
            regex: \A(?:(?:[a-z0-9_]+\.)?Ed(?:25519|448)PrivateKey\.(?:generate|from_private_bytes)|dsa\.generate_private_key)\z
  - id: __ID___verifying_key
    patterns:
      - pattern: $<FACTORY>($<...>)
        filters:
          - variable: FACTORY
            regex: \A(?:[a-z0-9_]+\.)?Ed(?:25519|448)PublicKey\.from_public_bytes\z
""",
        "bad": """
signature = private_key.sign(
    payload,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256(),
)
""",
        "good": """
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

signing_key = MLDSA65PrivateKey.generate()
signature = signing_key.sign(payload)
signing_key.public_key().verify(signature, payload)   # raises InvalidSignature on failure
""",
        "note": PYCA_NOTE,
    },
    "jwt_algorithm": {
        "detects": "`algorithm=` and `algorithms=` arguments that name an RS, PS, ES or EdDSA signing algorithm or an RSA-OAEP or ECDH-ES encryption algorithm (PyJWT, python-jose, Authlib), `alg` headers, the `JWT_ALGORITHM` and `ALGORITHM` settings of Flask-JWT-Extended and Simple JWT, and `PyJWKClient`, which always verifies with a public key",
        "rule": rf"""
patterns:
  - pattern: $<_>($<...>algorithm=$<ALGORITHM>$<...>)
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: $<_>($<...>algorithms=$<ALGORITHMS>$<...>)
    filters:
      - variable: ALGORITHMS
        regex: {Q}{JWS}{Q}
  - pattern: |
      {{$<...>$<KEY>: $<ALGORITHM>$<...>}}
    filters:
      - variable: KEY
        string_regex: \A(?:alg|ALGORITHM|JWT_ALGORITHM)\z
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: $<_>[$<KEY>] = $<ALGORITHM>
    filters:
      - variable: KEY
        string_regex: \A(?:alg|ALGORITHM|JWT_ALGORITHM)\z
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:jwt\.)?PyJWKClient\z
""",
        "bad": """
token = jwt.encode(claims, private_key, algorithm="RS256")
""",
        "good": """
# Both values come from settings, so a post-quantum algorithm can be added to the
# verifiers first and switched on at the issuer afterwards.
token = jwt.encode(claims, signing_key, algorithm=settings.JWT_SIGNING_ALGORITHM)
claims = jwt.decode(token, verification_key, algorithms=settings.JWT_ACCEPTED_ALGORITHMS)
""",
        "note": "PyJWT, joserfc and Authlib did not support the RFC 9964 ML-DSA algorithms when this rule was written. Keep the algorithm configurable and check the release notes of your JWT library and identity provider.",
    },
    "key_generation": {
        "detects": "`cryptography` key generation for RSA, EC, DSA, DH, X25519, X448, Ed25519 and Ed448, PyCryptodome `RSA.generate`, `ECC.generate`, `DSA.generate` and `ElGamal.generate`, PyNaCl and `ecdsa` key classes, paramiko key classes, `rsa.newkeys`, and pyOpenSSL `generate_key`",
        "rule": r"""
patterns:
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:(?:[A-Za-z_][A-Za-z0-9_]*\.)?generate_private_key|dh\.generate_parameters|(?:[a-z0-9_]+\.)?(?:X25519|X448|Ed25519|Ed448)PrivateKey\.generate|(?:RSA|ECC|DSA|ElGamal)\.generate|(?:nacl\.public\.|nacl\.signing\.|public\.|signing\.|ecdsa\.)?(?:PrivateKey|SigningKey)\.generate|(?:paramiko\.)?(?:RSAKey|ECDSAKey|DSSKey|Ed25519Key)\.generate|rsa\.newkeys)\z
  - pattern: $<_>.generate_key($<TYPE>$<...>)
    filters:
      - variable: TYPE
        regex: \A(?:crypto\.)?TYPE_(?:RSA|DSA|EC|DH)\z
""",
        "bad": """
private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
""",
        "good": """
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

kem_key = MLKEM768PrivateKey.generate()       # key establishment
signing_key = MLDSA65PrivateKey.generate()    # signatures
""",
        "note": PYCA_NOTE,
    },
    "prestandard_algorithm": {
        "detects": "liboqs-python `KeyEncapsulation` and `Signature` objects created with a pre-standard name, and the `Kyber512`, `Kyber768`, `Kyber1024`, `Dilithium2`, `Dilithium3` and `Dilithium5` objects of `kyber-py` and `dilithium-py`",
        "rule": rf"""
patterns:
  - pattern: $<FUNCTION>($<ALGORITHM>$<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:oqs\.)?(?:KeyEncapsulation|Signature)\z
      - variable: ALGORITHM
        string_regex: {PRESTANDARD}
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:Kyber(?:512|768|1024)|Dilithium[235])\.(?:keygen|encaps|decaps|sign|verify)\z
""",
        "bad": """
with oqs.KeyEncapsulation("Kyber768") as kem:
    public_key = kem.generate_keypair()
""",
        "good": """
with oqs.KeyEncapsulation("ML-KEM-768") as kem:
    public_key = kem.generate_keypair()
""",
        "note": PYCA_NOTE,
    },
}

CLASSICAL_KEX = r"(?i)(?:diffie-hellman|ecdh-sha2|curve25519|curve448)"
POST_QUANTUM_KEX = r"(?i)(?:mlkem|sntrup)"
AWS_KMS_VALUES = (
    r"\A(?:RSA_(?:2048|3072|4096)|ECC_[A-Z0-9_]+|SM2|RSASSA_[A-Z0-9_]+|ECDSA_SHA_(?:256|384|512)|ED25519_[A-Z0-9_]+"
    r"|SM2DSA|RSAES_OAEP_SHA_(?:1|256)|SM2PKE|ECDH)\z"
)
AWS_KMS_ARGUMENTS = ["KeySpec", "CustomerMasterKeySpec", "KeyPairSpec", "SigningAlgorithm", "EncryptionAlgorithm", "KeyAgreementAlgorithm"]

RULES["ssh_classical_kex"] = {
    "detects": "paramiko `kex` security options and asyncssh `kex_algs` when the list names classical algorithms and no `mlkem` or `sntrup` algorithm",
    "rule": rf"""
patterns:
  - pattern: $<_>.$<ATTRIBUTE> = $<KEX>
    filters:
      - variable: ATTRIBUTE
        values:
          - kex
          - _preferred_kex
      - variable: KEX
        regex: {CLASSICAL_KEX}
      - not:
          variable: KEX
          regex: {POST_QUANTUM_KEX}
  - pattern: $<_>($<...>kex_algs=$<KEX>$<...>)
    filters:
      - variable: KEX
        regex: {CLASSICAL_KEX}
      - not:
          variable: KEX
          regex: {POST_QUANTUM_KEX}
""",
    "bad": """
connection = await asyncssh.connect(host, kex_algs=["ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"])
""",
    "good": """
# No kex_algs argument: the library and the server pick the best algorithm both support.
connection = await asyncssh.connect(host)
""",
    "note": "asyncssh supports `mlkem768x25519-sha256` from version 2.18 and paramiko from version 5.1.",
}

RULES["certificate_signing"] = {
    "detects": "`cryptography` certificate, certificate request and revocation list builders signed with a SHA hash (which means an RSA, DSA or ECDSA key), and pyOpenSSL `sign` with a digest name",
    "rule": r"""
patterns:
  - pattern: $<BUILDER>.sign($<_>, $<HASH>$<...>)
    filters:
      - variable: BUILDER
        detection: __ID___builder
      - variable: HASH
        regex: \A(?:hashes\.)?SHA(?:1|224|256|384|512)\(\)\z
  - pattern: $<_>.sign($<_>, $<DIGEST>)
    filters:
      - variable: DIGEST
        string_regex: (?i)\A(?:sha|md)[0-9]+\z
auxiliary:
  - id: __ID___builder
    patterns:
      - pattern: $<FUNCTION>()
        filters:
          - variable: FUNCTION
            regex: \A(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:CertificateBuilder|CertificateSigningRequestBuilder|CertificateRevocationListBuilder)\z
""",
    "bad": """
certificate = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(public_key)
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + timedelta(days=3650))
    .sign(ca_private_key, hashes.SHA256())
)
""",
    "good": """
# An ML-DSA key signs the certificate. The hash argument must be None.
certificate = builder.not_valid_after(now + timedelta(days=90)).sign(mldsa_ca_key, None)
""",
    "note": "`cryptography` signs certificates, requests and revocation lists with ML-DSA keys from version 49.0.",
}

RULES["kms_algorithm"] = {
    "detects": "boto3 KMS `KeySpec`, `KeyPairSpec`, `SigningAlgorithm`, `EncryptionAlgorithm` and `KeyAgreementAlgorithm` values for RSA and elliptic-curve keys, Google Cloud KMS RSA and EC algorithm names, and Azure Key Vault `create_rsa_key`, `create_ec_key` and the RSA and EC members of its algorithm enums",
    "rule": "\npatterns:\n" + "".join(
        rf"""  - pattern: $<_>($<...>{name}=$<VALUE>$<...>)
    filters:
      - variable: VALUE
        string_regex: {AWS_KMS_VALUES}
""" for name in AWS_KMS_ARGUMENTS) + rf"""  - pattern: |
      {{$<...>$<KEY>: $<VALUE>$<...>}}
    filters:
      - variable: KEY
        string_regex: \A(?:{"|".join(AWS_KMS_ARGUMENTS)})\z
      - variable: VALUE
        string_regex: {AWS_KMS_VALUES}
  - pattern: $<_>.$<ALGORITHM>
    filters:
      - variable: ALGORITHM
        regex: \A(?:RSA_SIGN_|RSA_DECRYPT_|EC_SIGN_)[A-Z0-9_]+\z
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \.(?:begin_)?create_(?:rsa|ec)_key\z
  - pattern: SignatureAlgorithm.$<MEMBER>
    filters:
      - variable: MEMBER
        regex: \A(?:rs|ps|es)[0-9]+k?\z
  - pattern: $<ENUM>.$<MEMBER>
    filters:
      - variable: ENUM
        values:
          - KeyWrapAlgorithm
          - EncryptionAlgorithm
      - variable: MEMBER
        regex: \Arsa
""",
    "bad": """
response = kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
""",
    "good": """
# Key type and algorithm come from settings, so a post-quantum key spec can
# replace the classical one without a code change.
response = kms.create_key(KeySpec=settings.KMS_KEY_SPEC, KeyUsage="SIGN_VERIFY")
""",
}
