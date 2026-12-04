LANG = {"language": "ruby", "name": "Ruby", "ext": "rb"}

OPENSSL_NOTE = (
    "The `openssl` gem 4.0 with OpenSSL 3.5 can generate ML-KEM and ML-DSA keys and sign with ML-DSA. "
    "`encapsulate` and `decapsulate` had not reached a released gem when this rule was written, so for key "
    "establishment in Ruby the practical route today is TLS 1.3 with a hybrid group."
)

Q = r"(?:\x22|\x27)"
JWS = r"(?:(?:RS|PS|ES)(?:256|384|512)K?|EdDSA|ED25519|RSA-OAEP(?:-(?:256|384|512))?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)"
JWS_NODE = r"\A:?" + Q + "?" + JWS + Q + r"?\z"
DIGEST = r"\A(?:(?:::)?OpenSSL::Digest|" + Q + r"(?:SHA|sha|MD|md|RIPEMD|ripemd))"
OLD_TLS = r"\A(?:(?:::)?OpenSSL::SSL::(?:SSL3|TLS1|TLS1_1|TLS1_2)_VERSION|:(?:SSL3|TLS1|TLS1_1|TLS1_2))\z"
OLD_TLS_NAME = r"\A:?" + Q + r"?(?:SSLv2|SSLv3|TLSv1|TLSv1_1|TLSv1_2)(?:_client|_server)?" + Q + r"?\z"
GROUP_LIST = r"(?i)\A(?:(?:x25519|x448|p-?(?:256|384|521)|prime256v1|secp(?:256|384|521)r1|secp256k1|brainpoolP[0-9a-z]+|ffdhe[0-9]+)(?::|\z))+\z"
PRESTANDARD = r"(?i)\A(?:[a-z0-9]+_)?(?:kyber|dilithium|falcon|sphincs|frodo|bike|hqc|ntru|sntrup|mceliece)[a-z0-9_+-]*\z"

RULES = {
    "key_agreement": {
        "detects": "OpenSSL `dh_compute_key`, `compute_key` and `derive` on DH, EC and X25519 keys, RbNaCl `Box` and `SimpleBox`, and `diffie_hellman` from the x25519 gem",
        "rule": r"""
patterns:
  - pattern: $<_>.$<METHOD>($<...>)
    filters:
      - variable: METHOD
        values:
          - dh_compute_key
          - compute_key
          - diffie_hellman
  - pattern: $<KEY>.derive($<_>)
    filters:
      - variable: KEY
        detection: __ID___agreement_key
        scope: cursor
  - pattern: $<CLASS>.$<METHOD>($<...>)
    filters:
      - variable: CLASS
        regex: \A(?:::)?RbNaCl::(?:Box|SimpleBox|Boxes::Sealed)\z
      - variable: METHOD
        values:
          - new
          - from_keypair
          - from_public_key
          - from_private_key
auxiliary:
  - id: __ID___agreement_key
    patterns:
      - pattern: $<CLASS>.$<METHOD>($<...>)
        filters:
          - variable: CLASS
            regex: \A(?:::)?OpenSSL::PKey::(?:EC|DH)\z
          - variable: METHOD
            values:
              - new
              - generate
      - pattern: $<CLASS>.$<METHOD>($<ALGORITHM>$<...>)
        filters:
          - variable: CLASS
            regex: \A(?:::)?OpenSSL::PKey\z
          - variable: METHOD
            values:
              - generate_key
              - new_raw_private_key
          - variable: ALGORITHM
            string_regex: (?i)\A(?:X25519|X448|EC|DH)\z
""",
        "bad": """
ec = OpenSSL::PKey::EC.generate('prime256v1')
shared = ec.dh_compute_key(peer_public_point)
""",
        "good": """
# Let TLS 1.3 do the key exchange and offer the hybrid group first.
context = OpenSSL::SSL::SSLContext.new
context.min_version = OpenSSL::SSL::TLS1_3_VERSION
context.groups = 'X25519MLKEM768:X25519'
""",
        "note": OPENSSL_NOTE,
    },
    "rsa_encryption": {
        "detects": "OpenSSL `public_encrypt` and `private_decrypt` on RSA keys",
        "rule": r"""
patterns:
  - pattern: $<_>.$<METHOD>($<...>)
    filters:
      - variable: METHOD
        values:
          - public_encrypt
          - private_decrypt
""",
        "bad": """
wrapped = recipient_key.public_encrypt(content_key, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
""",
        "good": """
# Generating the recipient key already works. Encapsulation needs an openssl gem
# release that includes PKey#encapsulate and PKey#decapsulate.
recipient_key = OpenSSL::PKey.generate_key('ML-KEM-768')
""",
        "note": OPENSSL_NOTE,
    },
    "tls_max_version": {
        "detects": "`max_version` set to TLS 1.2 or lower and `ssl_version` pinned to a single old version, as an assignment (`SSLContext`, `Net::HTTP`), a hash entry or a keyword argument",
        "rule": rf"""
patterns:
  - pattern: $<_>.max_version = $<VERSION>
    filters:
      - variable: VERSION
        regex: {OLD_TLS}
  - pattern: $<_>.ssl_version = $<VERSION>
    filters:
      - variable: VERSION
        regex: {OLD_TLS_NAME}
  - pattern: |
      {{ max_version: $<VERSION> }}
    filters:
      - variable: VERSION
        regex: {OLD_TLS}
  - pattern: |
      {{ ssl_version: $<VERSION> }}
    filters:
      - variable: VERSION
        regex: {OLD_TLS_NAME}
  - pattern: |
      $<_>.$<_>($<...>max_version: $<VERSION>$<...>)
    filters:
      - variable: VERSION
        regex: {OLD_TLS}
  - pattern: |
      $<_>.$<_>($<...>ssl_version: $<VERSION>$<...>)
    filters:
      - variable: VERSION
        regex: {OLD_TLS_NAME}
""",
        "bad": """
http = Net::HTTP.new(uri.host, uri.port)
http.use_ssl = true
http.max_version = OpenSSL::SSL::TLS1_2_VERSION
""",
        "good": """
http = Net::HTTP.new(uri.host, uri.port)
http.use_ssl = true
http.min_version = OpenSSL::SSL::TLS1_2_VERSION
""",
        "note": "Ruby uses the OpenSSL it is built against. With OpenSSL 3.5 or later the default TLS 1.3 groups already prefer X25519MLKEM768.",
    },
    "tls_classical_groups": {
        "detects": "`SSLContext#ecdh_curves=` and `SSLContext#groups=` with a list of classical curves and no MLKEM group",
        "rule": rf"""
patterns:
  - pattern: $<_>.$<SETTER> = $<GROUPS>
    filters:
      - variable: SETTER
        values:
          - ecdh_curves
          - groups
      - variable: GROUPS
        string_regex: {GROUP_LIST}
""",
        "bad": """
context = OpenSSL::SSL::SSLContext.new
context.ecdh_curves = 'prime256v1:secp384r1'
""",
        "good": """
context = OpenSSL::SSL::SSLContext.new
context.groups = 'X25519MLKEM768:X25519:prime256v1'
""",
        "note": "`SSLContext#groups=` exists from the `openssl` gem 4.0 and is an alias of `ecdh_curves=`. The hybrid group needs OpenSSL 3.5 or later. Removing the line takes the OpenSSL defaults, which already prefer the hybrid group.",
    },
    "signature": {
        "detects": "OpenSSL `sign` and `verify` with a digest, `sign_pss`, `verify_pss`, `dsa_sign_asn1`, `dsa_verify_asn1`, `private_encrypt` and `public_decrypt`, and signing with keys from the ed25519 and RbNaCl gems",
        "rule": rf"""
patterns:
  - pattern: $<_>.$<METHOD>($<...>)
    filters:
      - variable: METHOD
        values:
          - sign_pss
          - verify_pss
          - dsa_sign_asn1
          - dsa_verify_asn1
          - private_encrypt
          - public_decrypt
          - syssign
          - sysverify
  - pattern: $<_>.sign($<DIGEST>, $<_>$<...>)
    filters:
      - variable: DIGEST
        regex: {DIGEST}
  - pattern: $<_>.verify($<DIGEST>, $<_>, $<_>$<...>)
    filters:
      - variable: DIGEST
        regex: {DIGEST}
  - pattern: $<KEY>.$<METHOD>($<...>)
    filters:
      - variable: METHOD
        values:
          - sign
          - verify
      - variable: KEY
        detection: __ID___edwards_key
        scope: cursor
auxiliary:
  - id: __ID___edwards_key
    patterns:
      - pattern: $<CLASS>.$<METHOD>($<...>)
        filters:
          - variable: CLASS
            regex: \A(?:::)?(?:Ed25519::(?:SigningKey|VerifyKey)|RbNaCl::(?:SigningKey|VerifyKey|Signatures::Ed25519::(?:SigningKey|VerifyKey)))\z
          - variable: METHOD
            values:
              - new
              - generate
      - pattern: $<CLASS>.generate
        filters:
          - variable: CLASS
            regex: \A(?:::)?(?:Ed25519::SigningKey|RbNaCl::(?:SigningKey|Signatures::Ed25519::SigningKey))\z
      - pattern: $<CLASS>.$<METHOD>($<ALGORITHM>$<...>)
        filters:
          - variable: CLASS
            regex: \A(?:::)?OpenSSL::PKey\z
          - variable: METHOD
            values:
              - generate_key
              - new_raw_private_key
              - new_raw_public_key
          - variable: ALGORITHM
            string_regex: (?i)\A(?:ED25519|ED448)\z
""",
        "bad": """
signature = private_key.sign(OpenSSL::Digest.new('SHA256'), payload)
""",
        "good": """
key = OpenSSL::PKey.generate_key('ML-DSA-65')
signature = key.sign(nil, payload)
valid = key.verify(nil, signature, payload)
""",
        "note": "ML-DSA signing needs the `openssl` gem 4.0 and OpenSSL 3.5 or later. The digest argument must be `nil`.",
    },
    "jwt_algorithm": {
        "detects": "ruby-jwt `JWT.encode` with an RS, PS, ES or EdDSA algorithm, `algorithm:`, `algorithms:` and `alg:` options in hashes and keyword arguments that name such an algorithm or an RSA-OAEP or ECDH-ES encryption algorithm (jwe gem), `algorithm =` settings such as devise-jwt, and json-jwt `sign` with such an algorithm",
        "rule": rf"""
patterns:
  - pattern: JWT.encode($<_>, $<_>, $<ALGORITHM>$<...>)
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: |
      {{ algorithm: $<ALGORITHM> }}
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: |
      {{ algorithms: $<ALGORITHMS> }}
    filters:
      - variable: ALGORITHMS
        regex: {Q}{JWS}{Q}
  - pattern: |
      $<_>.$<_>($<...>algorithm: $<ALGORITHM>$<...>)
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: |
      $<_>.$<_>($<...>algorithms: $<ALGORITHMS>$<...>)
    filters:
      - variable: ALGORITHMS
        regex: {Q}{JWS}{Q}
  - pattern: |
      $<_>($<...>algorithm: $<ALGORITHM>$<...>)
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: |
      $<_>($<...>algorithms: $<ALGORITHMS>$<...>)
    filters:
      - variable: ALGORITHMS
        regex: {Q}{JWS}{Q}
  - pattern: $<_>.algorithm = $<ALGORITHM>
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: |
      {{ alg: $<ALGORITHM> }}
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: |
      $<_>.$<_>($<...>alg: $<ALGORITHM>$<...>)
    filters:
      - variable: ALGORITHM
        string_regex: \A{JWS}\z
  - pattern: $<_>.sign($<_>, $<ALGORITHM>)
    filters:
      - variable: ALGORITHM
        regex: {JWS_NODE}
""",
        "bad": """
token = JWT.encode(payload, private_key, 'RS256')
""",
        "good": """
# Both values come from configuration, so a post-quantum algorithm can be added
# to the verifiers first and switched on at the issuer afterwards.
token = JWT.encode(payload, signing_key, Rails.configuration.x.jwt.signing_algorithm)
claims, = JWT.decode(token, verification_key, true, algorithms: Rails.configuration.x.jwt.accepted_algorithms)
""",
        "note": "Check whether your JWT gem and identity provider support the RFC 9964 ML-DSA algorithms before planning the switch. Support was not confirmed for ruby-jwt when this rule was written.",
    },
    "key_generation": {
        "detects": "OpenSSL `RSA`, `DSA`, `DH` and `EC` key generation, `OpenSSL::PKey.generate_key` with a classical algorithm name, and key generation in the ed25519, x25519 and RbNaCl gems. Loading an existing key from PEM is not reported",
        "rule": r"""
patterns:
  - pattern: $<CLASS>.generate($<...>)
    filters:
      - variable: CLASS
        regex: \A(?:::)?(?:OpenSSL::PKey::(?:RSA|DSA|DH|EC)|Ed25519::SigningKey|X25519::Scalar|RbNaCl::(?:PrivateKey|SigningKey|Signatures::Ed25519::SigningKey))\z
  - pattern: $<CLASS>.generate
    filters:
      - variable: CLASS
        regex: \A(?:::)?(?:Ed25519::SigningKey|X25519::Scalar|RbNaCl::(?:PrivateKey|SigningKey|Signatures::Ed25519::SigningKey))\z
  - pattern: $<CLASS>.new($<SIZE>$<...>)
    filters:
      - variable: CLASS
        regex: \A(?:::)?OpenSSL::PKey::(?:RSA|DSA|DH)\z
      - variable: SIZE
        regex: \A[0-9_]+\z
  - pattern: $<CLASS>.new($<CURVE>$<...>)
    filters:
      - variable: CLASS
        regex: \A(?:::)?OpenSSL::PKey::EC\z
      - variable: CURVE
        string_regex: (?i)\A(?:prime|secp|sect|brainpool|sm2)[0-9a-z]+\z
  - pattern: $<CLASS>.generate_key($<ALGORITHM>$<...>)
    filters:
      - variable: CLASS
        regex: \A(?:::)?OpenSSL::PKey\z
      - variable: ALGORITHM
        string_regex: (?i)\A(?:RSA|RSA-PSS|RSASSA-PSS|EC|DSA|DH|ED25519|ED448|X25519|X448)\z
""",
        "bad": """
key = OpenSSL::PKey::RSA.new(3072)
""",
        "good": """
kem_key = OpenSSL::PKey.generate_key('ML-KEM-768')      # key establishment
signing_key = OpenSSL::PKey.generate_key('ML-DSA-65')   # signatures
""",
        "note": OPENSSL_NOTE,
    },
    "prestandard_algorithm": {
        "detects": "`OpenSSL::PKey.generate_key` with a pre-standard provider name such as `kyber768`, `dilithium3`, `falcon512` or `p256_kyber768`, as registered by oqs-provider",
        "rule": rf"""
patterns:
  - pattern: $<CLASS>.generate_key($<ALGORITHM>$<...>)
    filters:
      - variable: CLASS
        regex: \A(?:::)?OpenSSL::PKey\z
      - variable: ALGORITHM
        string_regex: {PRESTANDARD}
""",
        "bad": """
key = OpenSSL::PKey.generate_key('kyber768')
""",
        "good": """
key = OpenSSL::PKey.generate_key('ML-KEM-768')
""",
        "note": "OpenSSL 3.5 and later implement the final ML-KEM, ML-DSA and SLH-DSA names without an extra provider.",
    },
}

CLASSICAL_KEX = r"(?i)(?:diffie-hellman|ecdh-sha2|curve25519|curve448)"
POST_QUANTUM_KEX = r"(?i)(?:mlkem|sntrup)"
AWS_KMS_VALUES = (
    r"\A(?:RSA_(?:2048|3072|4096)|ECC_[A-Z0-9_]+|SM2|RSASSA_[A-Z0-9_]+|ECDSA_SHA_(?:256|384|512)|ED25519_[A-Z0-9_]+"
    r"|SM2DSA|RSAES_OAEP_SHA_(?:1|256)|SM2PKE|ECDH)\z"
)
AWS_KMS_OPTIONS = ["key_spec", "customer_master_key_spec", "key_pair_spec", "signing_algorithm", "encryption_algorithm", "key_agreement_algorithm"]
GCP_KMS_NODE = r"\A:?" + Q + r"?(?:RSA_SIGN_|RSA_DECRYPT_|EC_SIGN_)[A-Z0-9_]+" + Q + r"?\z"

RULES["ssh_classical_kex"] = {
    "detects": "the net-ssh `kex:` option, as a keyword argument or a hash entry, when the list names classical algorithms and no `mlkem` or `sntrup` algorithm",
    "rule": rf"""
patterns:
  - pattern: |
      $<_>.$<_>($<...>kex: $<KEX>$<...>)
    filters:
      - variable: KEX
        regex: {CLASSICAL_KEX}
      - not:
          variable: KEX
          regex: {POST_QUANTUM_KEX}
  - pattern: |
      {{ kex: $<KEX> }}
    filters:
      - variable: KEX
        regex: {CLASSICAL_KEX}
      - not:
          variable: KEX
          regex: {POST_QUANTUM_KEX}
""",
    "bad": """
Net::SSH.start(host, user, kex: ['ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'])
""",
    "good": """
# No kex option: the library and the server pick the best algorithm both support.
Net::SSH.start(host, user)
""",
    "note": "net-ssh had no hybrid key exchange when this rule was written. Removing the fixed list means your code picks one up as soon as the library adds it.",
}

RULES["certificate_signing"] = {
    "detects": "OpenSSL `sign(key, digest)` on X.509 certificates, certificate requests and revocation lists, which signs with the RSA, DSA or EC key that is passed",
    "rule": rf"""
patterns:
  - pattern: $<_>.sign($<_>, $<DIGEST>)
    filters:
      - variable: DIGEST
        regex: {DIGEST}
""",
    "bad": """
certificate = OpenSSL::X509::Certificate.new
certificate.public_key = key.public_key
certificate.not_after = Time.now + (10 * 365 * 24 * 60 * 60)
certificate.sign(ca_key, OpenSSL::Digest.new('SHA256'))
""",
    "good": """
# Keep the lifetime short so the next renewal can move to a new algorithm.
certificate.not_after = Time.now + (90 * 24 * 60 * 60)
""",
}

RULES["kms_algorithm"] = {
    "detects": "aws-sdk-kms `key_spec`, `key_pair_spec`, `signing_algorithm`, `encryption_algorithm` and `key_agreement_algorithm` options for RSA and elliptic-curve keys, and Google Cloud KMS RSA and EC algorithm names",
    "rule": "\npatterns:\n" + "".join(
        rf"""  - pattern: |
      $<_>.$<_>($<...>{name}: $<VALUE>$<...>)
    filters:
      - variable: VALUE
        string_regex: {AWS_KMS_VALUES}
  - pattern: |
      {{ {name}: $<VALUE> }}
    filters:
      - variable: VALUE
        string_regex: {AWS_KMS_VALUES}
""" for name in AWS_KMS_OPTIONS) + rf"""  - pattern: |
      {{ algorithm: $<VALUE> }}
    filters:
      - variable: VALUE
        regex: {GCP_KMS_NODE}
""",
    "bad": """
kms.create_key(key_spec: 'RSA_2048', key_usage: 'SIGN_VERIFY')
""",
    "good": """
# Key type and algorithm come from configuration, so a post-quantum key spec
# can replace the classical one without a code change.
kms.create_key(key_spec: Rails.configuration.x.kms.key_spec, key_usage: 'SIGN_VERIFY')
""",
}
