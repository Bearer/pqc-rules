LANG = {"language": "php", "name": "PHP", "ext": "php"}

SODIUM_VERSION = "The ML-KEM-768 functions need PHP 8.6 built against libsodium 1.0.22 or later"
SODIUM_NOTE = (
    SODIUM_VERSION + ", which also has the X-Wing hybrid KEM as `sodium_crypto_kem_keypair`, "
    "`sodium_crypto_kem_enc` and `sodium_crypto_kem_dec`. ext-openssl has no ML-KEM support."
)
NO_MLDSA_NOTE = (
    "PHP has no native ML-DSA or SLH-DSA implementation: neither ext-openssl nor ext-sodium provides one. "
)

JWS = r"(?:(?:RS|PS|ES)(?:256|384|512)K?|EdDSA)"
JWE = r"(?:RSA-OAEP(?:-256|-384|-512)?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)"
# phpseclib key objects. The second pattern follows a key through getPublicKey() and the with*() modifiers.
PHPSECLIB_KEY = r"""
      - pattern: $<CLS>::$<METHOD>($<...>)
        filters:
          - variable: CLS
            regex: \A\\?(?:phpseclib3\\Crypt\\)?(?:RSA|EC|DSA|PublicKeyLoader)\z
          - variable: METHOD
            regex: \A(?:createKey|load(?:PrivateKey|PublicKey|Format|PrivateKeyFormat|PublicKeyFormat)?)\z
      - pattern: $<KEY>->$<METHOD>($<...>)
        filters:
          - variable: KEY
            detection: __AUX__
            scope: cursor
          - variable: METHOD
            regex: \A(?:getPublicKey|with[A-Za-z]+)\z
      - pattern: new $<CLS>()
        filters:
          - variable: CLS
            regex: \A\\?(?:phpseclib\\Crypt\\)?RSA\z
"""
# Algorithm identifiers used by liboqs for schemes that are not a final NIST standard.
OQS_NAMES = (
    r"(?i)\A(?:CRYSTALS-)?(?:Kyber|Dilithium|SPHINCS\+?|Falcon|HQC|NTRU|sntrup|Frodo|FrodoKEM|BIKE|Saber|LightSaber|FireSaber"
    r"|Classic-McEliece|McEliece|Picnic|Rainbow|SIKE|SIDH|NewHope)[A-Za-z0-9_+-]*\z"
)
STREAM_OLD = r"STREAM_CRYPTO_METHOD_(?:TLSv1_[012]|SSLv2|SSLv3|SSLv23)_(?:CLIENT|SERVER)"
STREAM_NEW = r"STREAM_CRYPTO_METHOD_(?:TLSv1_3|TLS|ANY)_(?:CLIENT|SERVER)"
STREAM_FILTERS = rf"""
    filters:
      - variable: METHOD
        regex: {STREAM_OLD}
      - not:
          variable: METHOD
          regex: {STREAM_NEW}
"""
GROUP_FILTERS = r"""
    filters:
      - variable: GROUPS
        string_regex: \S
      - not:
          variable: GROUPS
          string_regex: (?i)(?:mlkem|kyber)
"""

RULES = {
    "key_agreement": {
        "detects": "`openssl_dh_compute_key` and `openssl_pkey_derive`, the libsodium `scalarmult`, `kx` and `box` functions, and phpseclib `DH::computeSecret`",
        "rule": r"""
patterns:
  - pattern: $<FUNC>($<...>)
    filters:
      - variable: FUNC
        regex: \A\\?(?:openssl_dh_compute_key|openssl_pkey_derive|sodium_crypto_scalarmult(?:_base)?|sodium_crypto_kx_(?:client|server)_session_keys|sodium_crypto_box(?:_open|_seal|_seal_open)?)\z
  - pattern: $<CLS>::computeSecret($<_>, $<_>)
    filters:
      - variable: CLS
        regex: \A\\?(?:phpseclib3\\Crypt\\)?DH\z
""",
        "bad": """
$sharedSecret = openssl_pkey_derive($peerPublicKey, $privateKey);
$sessionKeys = sodium_crypto_kx_client_session_keys($clientKeypair, $serverPublicKey);
""",
        "good": """
$keypair = sodium_crypto_kem_mlkem768_keypair();
$publicKey = sodium_crypto_kem_mlkem768_publickey($keypair);
$secretKey = sodium_crypto_kem_mlkem768_secretkey($keypair);
// Sender: returns an array with the ciphertext and the shared secret. Check the manual for the order.
$encapsulated = sodium_crypto_kem_mlkem768_enc($publicKey);
// Recipient: recovers the same shared secret from the ciphertext.
$sharedSecret = sodium_crypto_kem_mlkem768_dec($ciphertext, $secretKey);
""",
        "note": SODIUM_NOTE,
    },
    "rsa_encryption": {
        "detects": "`openssl_public_encrypt`, `openssl_private_decrypt`, `openssl_seal`, `openssl_open` and the PKCS#7 and CMS encryption functions, plus phpseclib RSA `encrypt` and `decrypt` calls and encryption padding constants",
        "rule": r"""
patterns:
  - pattern: $<FUNC>($<...>)
    filters:
      - variable: FUNC
        regex: \A\\?(?:openssl_public_encrypt|openssl_private_decrypt|openssl_seal|openssl_open|openssl_(?:pkcs7|cms)_(?:encrypt|decrypt))\z
  - pattern: RSA::$<PADDING>
    filters:
      - variable: PADDING
        regex: \AENCRYPTION_(?:OAEP|PKCS1|NONE)\z
  - pattern: $<KEY>->$<METHOD>($<_>)
    filters:
      - variable: KEY
        detection: __ID___phpseclib_key
        scope: cursor
      - variable: METHOD
        values:
          - encrypt
          - decrypt
auxiliary:
  - id: __ID___phpseclib_key
    patterns:
"""
        + PHPSECLIB_KEY.strip("\n").replace("__AUX__", "__ID___phpseclib_key"),
        "bad": """
openssl_public_encrypt($contentKey, $wrappedKey, $recipientPublicKey, OPENSSL_PKCS1_OAEP_PADDING);
""",
        "good": """
// Sender: encapsulate against the recipient's ML-KEM-768 public key. The call returns an
// array with the ciphertext and the shared secret. Check the manual for the order.
$encapsulated = sodium_crypto_kem_mlkem768_enc($recipientPublicKey);
// Use the shared secret as the content key and send the KEM ciphertext next to the data.
// Recipient:
$contentKey = sodium_crypto_kem_mlkem768_dec($kemCiphertext, $recipientSecretKey);
""",
        "note": SODIUM_NOTE,
    },
    "tls_max_version": {
        "detects": "`CURLOPT_SSLVERSION` with a `CURL_SSLVERSION_MAX_TLSv1_2` or lower cap, and stream `ssl` context options (`crypto_method`, `max_proto_version`) or `stream_socket_enable_crypto` calls that allow nothing above TLS 1.2",
        "rule": rf"""
patterns:
  - pattern: curl_setopt($<_>, CURLOPT_SSLVERSION, $<VERSION>)
    filters:
      - variable: VERSION
        regex: CURL_SSLVERSION_MAX_TLSv1_[012]
  - pattern: |
      [$<...>CURLOPT_SSLVERSION => $<VERSION>$<...>]
    filters:
      - variable: VERSION
        regex: CURL_SSLVERSION_MAX_TLSv1_[012]
  - pattern: $<_>[CURLOPT_SSLVERSION] = $<VERSION>
    filters:
      - variable: VERSION
        regex: CURL_SSLVERSION_MAX_TLSv1_[012]
  - pattern: |
      [$<...>'ssl' => [$<...>'crypto_method' => $<METHOD>$<...>]$<...>]
{STREAM_FILTERS.strip(chr(10))}
  - pattern: stream_context_set_option($<_>, 'ssl', 'crypto_method', $<METHOD>)
{STREAM_FILTERS.strip(chr(10))}
  - pattern: $<_>['ssl']['crypto_method'] = $<METHOD>
{STREAM_FILTERS.strip(chr(10))}
  - pattern: stream_socket_enable_crypto($<_>, $<_>, $<METHOD>$<...>)
{STREAM_FILTERS.strip(chr(10))}
  - pattern: |
      [$<...>'max_proto_version' => $<VERSION>$<...>]
    filters:
      - variable: VERSION
        regex: \ASTREAM_CRYPTO_PROTO_(?:SSLv3|TLSv1_[012])\z
""",
        "bad": """
curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
""",
        "good": """
// A minimum only. libcurl negotiates TLS 1.3 when the server supports it.
curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
""",
        "note": "PHP takes TLS from the linked OpenSSL or libcurl, and with OpenSSL 3.5 the default groups already prefer X25519MLKEM768 once TLS 1.3 is allowed. Plain `CURL_SSLVERSION_TLSv1_2` is a minimum in current libcurl and is not reported.",
    },
    "tls_classical_groups": {
        "detects": "`CURLOPT_SSL_EC_CURVES` set through `curl_setopt`, an option array or an array assignment to a literal list that has no MLKEM group",
        "rule": rf"""
patterns:
  - pattern: curl_setopt($<_>, CURLOPT_SSL_EC_CURVES, $<GROUPS>)
{GROUP_FILTERS.strip(chr(10))}
  - pattern: |
      [$<...>CURLOPT_SSL_EC_CURVES => $<GROUPS>$<...>]
{GROUP_FILTERS.strip(chr(10))}
  - pattern: $<_>[CURLOPT_SSL_EC_CURVES] = $<GROUPS>
{GROUP_FILTERS.strip(chr(10))}
""",
        "bad": """
curl_setopt($ch, CURLOPT_SSL_EC_CURVES, 'X25519:P-256');
""",
        "good": """
// Removing the option is the simplest fix. If a list is needed, put a hybrid group first.
curl_setopt($ch, CURLOPT_SSL_EC_CURVES, 'X25519MLKEM768:X25519');
""",
        "note": "With OpenSSL 3.5 the default groups already prefer X25519MLKEM768, so removing the pinned list is enough. `CURLOPT_SSL_EC_CURVES` accepts the hybrid group name when libcurl is built on OpenSSL 3.5.",
    },
    "signature": {
        "detects": "the ext-openssl sign and verify functions (including raw RSA, PKCS#7, CMS and SPKI), the libsodium `crypto_sign` functions, and phpseclib `sign` and `verify` calls and signature padding constants",
        "rule": r"""
patterns:
  - pattern: $<FUNC>($<...>)
    filters:
      - variable: FUNC
        regex: \A\\?(?:openssl_sign|openssl_verify|openssl_private_encrypt|openssl_public_decrypt|openssl_x509_verify|openssl_(?:pkcs7|cms)_(?:sign|verify)|openssl_spki_(?:new|verify)|sodium_crypto_sign(?:_detached|_open|_verify_detached)?)\z
  - pattern: RSA::$<PADDING>
    filters:
      - variable: PADDING
        regex: \ASIGNATURE_(?:PSS|PKCS1|RELAXED_PKCS1)\z
  - pattern: $<KEY>->sign($<_>)
    filters:
      - variable: KEY
        detection: __ID___phpseclib_key
        scope: cursor
  - pattern: $<KEY>->verify($<_>, $<_>)
    filters:
      - variable: KEY
        detection: __ID___phpseclib_key
        scope: cursor
auxiliary:
  - id: __ID___phpseclib_key
    patterns:
"""
        + PHPSECLIB_KEY.strip("\n").replace("__AUX__", "__ID___phpseclib_key"),
        "bad": """
openssl_sign($document, $signature, $privateKey, OPENSSL_ALGO_SHA256);
$valid = openssl_verify($document, $signature, $publicKey, OPENSSL_ALGO_SHA256);
""",
        "good": """
// The algorithm is a setting, and signing sits behind your own interface, so the
// implementation can move to a service that supports ML-DSA (a KMS, an HSM or a signing proxy).
$signature = $documentSigner->sign($document, $config['signature_algorithm']);
""",
        "note": NO_MLDSA_NOTE
        + "Until that changes, sign and verify in a component that supports ML-DSA and keep the PHP code independent of the algorithm.",
    },
    "jwt_algorithm": {
        "detects": "RS, PS, ES and EdDSA algorithm names passed to firebase/php-jwt (`JWT::encode`, `JWT::decode`, `Key`, `JWK`), `alg` header entries with a signature name or an RSA or ECDH-ES key encryption name such as `RSA-OAEP-256` or `ECDH-ES+A256KW`, the lcobucci/jwt RSA, ECDSA and EdDSA signers, and the web-token algorithm classes for signatures and RSA or ECDH-ES key encryption",
        "rule": rf"""
patterns:
  - pattern: JWT::encode($<_>, $<_>, $<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: \A{JWS}\z
  - pattern: JWT::decode($<_>, $<_>, $<ALGS>)
    filters:
      - variable: ALGS
        regex: '[''"]{JWS}[''"]'
  - pattern: new Key($<_>, $<ALG>)
    filters:
      - variable: ALG
        string_regex: \A{JWS}\z
  - pattern: JWK::$<METHOD>($<_>, $<ALG>)
    filters:
      - variable: METHOD
        values:
          - parseKeySet
          - parseKey
      - variable: ALG
        string_regex: \A{JWS}\z
  - pattern: |
      [$<...>$<NAME> => $<ALG>$<...>]
    filters:
      - variable: NAME
        string_regex: \A(?:alg|algo|algorithm)\z
      - variable: ALG
        string_regex: \A(?:{JWS}|{JWE})\z
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: \A\\?(?:[A-Za-z0-9_]+\\)*(?:(?:Rsa|Ecdsa)\\Sha(?:256|384|512)|Signer\\Eddsa|(?:RS|PS|ES)(?:256|384|512)K?|EdDSA|RSA15|RSAOAEP(?:256|384|512)?|ECDHES(?:A(?:128|192|256)KW)?)\z
  - pattern: $<CLS>::create()
    filters:
      - variable: CLS
        regex: \A\\?(?:[A-Za-z0-9_]+\\)*Ecdsa\\Sha(?:256|384|512)\z
""",
        "bad": """
$token = JWT::encode($payload, $privateKey, 'RS256');
$claims = JWT::decode($token, new Key($publicKey, 'RS256'));
""",
        "good": """
// The algorithm name comes from configuration, so it changes in one place.
$algorithm = $config['jwt']['algorithm'];
$token = JWT::encode($payload, $signingKey, $algorithm);
$claims = JWT::decode($token, new Key($verificationKey, $algorithm));
""",
        "note": NO_MLDSA_NOTE
        + "Check whether your JWT library supports the RFC 9964 identifiers before you schedule the switch, or let a gateway or identity provider that supports ML-DSA issue and verify the tokens.",
    },
    "key_generation": {
        "detects": "`openssl_pkey_new`, the libsodium `box`, `sign` and `kx` key pair functions, and phpseclib `createKey` for RSA, EC, DSA and DH",
        "rule": r"""
patterns:
  - pattern: $<FUNC>($<...>)
    filters:
      - variable: FUNC
        regex: \A\\?(?:openssl_pkey_new|sodium_crypto_(?:box|sign|kx)(?:_seed)?_keypair)\z
  - pattern: $<CLS>::createKey($<...>)
    filters:
      - variable: CLS
        regex: \A\\?(?:phpseclib3\\Crypt\\)?(?:RSA|EC|DSA|DH)\z
  - pattern: $<RSA>->createKey($<...>)
    filters:
      - variable: RSA
        detection: __ID___phpseclib2_rsa
        scope: cursor
auxiliary:
  - id: __ID___phpseclib2_rsa
    patterns:
      - pattern: new $<CLS>()
        filters:
          - variable: CLS
            regex: \A\\?(?:phpseclib\\Crypt\\)?RSA\z
""",
        "bad": """
$privateKey = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
    'private_key_bits' => 3072,
]);
""",
        "good": """
// Key establishment: an ML-KEM-768 key pair.
$keypair = sodium_crypto_kem_mlkem768_keypair();
$publicKey = sodium_crypto_kem_mlkem768_publickey($keypair);
$secretKey = sodium_crypto_kem_mlkem768_secretkey($keypair);
""",
        "note": SODIUM_VERSION
        + ". ext-openssl has no ML-KEM or ML-DSA key types on any PHP version, and PHP has no native ML-DSA, "
        + "so create signing keys in a component that supports it.",
    },
    "prestandard_algorithm": {
        "detects": "the liboqs bindings for PHP: `ALG_KYBER*` and `ALG_DILITHIUM*` constants and Kyber, Dilithium, Falcon, SPHINCS+, BIKE, HQC, FrodoKEM, NTRU or Classic McEliece names passed to `OQS\\KEM`, `OQS\\Signature`, `OqsKem` or `OqsSig`",
        "rule": rf"""
patterns:
  - pattern: $<_>::$<CONST>
    filters:
      - variable: CONST
        regex: \AALG_(?:KYBER|DILITHIUM|FALCON|SPHINCS|BIKE|HQC|FRODO|NTRU|SNTRUP|CLASSIC_MCELIECE)[A-Z0-9_]*\z
  - pattern: $<CLS>::$<_>($<NAME>$<...>)
    filters:
      - variable: CLS
        regex: \A\\?(?:OQS\\)?(?:KEM|Signature)\z
      - variable: NAME
        string_regex: {OQS_NAMES}
  - pattern: new $<CLS>($<NAME>)
    filters:
      - variable: CLS
        regex: \A\\?(?:Oqs\\)?Oqs(?:Kem|Sig)\z
      - variable: NAME
        string_regex: {OQS_NAMES}
""",
        "bad": """
$kem = new OqsKem('Kyber768');
$keys = KEM::keypair(KEM::ALG_KYBER768);
""",
        "good": """
$keypair = sodium_crypto_kem_mlkem768_keypair();
$publicKey = sodium_crypto_kem_mlkem768_publickey($keypair);
$secretKey = sodium_crypto_kem_mlkem768_secretkey($keypair);
""",
        "note": SODIUM_VERSION
        + ". With a liboqs binding, request `ML-KEM-768` or `ML-DSA-65` by name from a liboqs build that provides them.",
    },
}

KEX_CLASSICAL = r"(?:diffie-hellman-|ecdh-sha2-|curve25519-sha256|curve448-sha512)"
KEX_HYBRID = r"(?i)(?:mlkem|sntrup)"

RULES["ssh_classical_kex"] = {
    "detects": "a `kex` entry in an SSH algorithm array, as passed to phpseclib `setPreferredAlgorithms` or to `ssh2_connect`, that names classical algorithms and no `mlkem` or `sntrup` algorithm",
    "rule": rf"""
patterns:
  - pattern: |
      [$<...>'kex' => $<KEX>$<...>]
    filters:
      - variable: KEX
        regex: {KEX_CLASSICAL}
      - not:
          variable: KEX
          regex: {KEX_HYBRID}
""",
    "bad": """
$ssh->setPreferredAlgorithms(['kex' => ['curve25519-sha256', 'diffie-hellman-group14-sha256']]);
""",
    "good": """
// No kex list: the library and the server pick the best algorithm both support.
$ssh = new SSH2($host);
$ssh->login($user, $key);
""",
}

RULES["certificate_signing"] = {
    "detects": "`openssl_csr_new` and `openssl_csr_sign`, and the phpseclib `X509` methods `sign`, `signCSR`, `signCRL` and `signSPKAC`",
    "rule": r"""
patterns:
  - pattern: $<FUNC>($<...>)
    filters:
      - variable: FUNC
        regex: \A\\?openssl_csr_(?:new|sign)\z
  - pattern: $<X509>->$<METHOD>($<...>)
    filters:
      - variable: X509
        detection: __ID___phpseclib_x509
        scope: cursor
      - variable: METHOD
        values:
          - sign
          - signCSR
          - signCRL
          - signSPKAC
auxiliary:
  - id: __ID___phpseclib_x509
    patterns:
      - pattern: new $<CLS>()
        filters:
          - variable: CLS
            regex: \A\\?(?:phpseclib3?\\File\\)?X509\z
""",
    "bad": """
$csr = openssl_csr_new($subject, $privateKey, ['digest_alg' => 'sha256']);
$certificate = openssl_csr_sign($csr, $caCertificate, $caKey, 3650, ['digest_alg' => 'sha256']);
""",
    "good": """
// Keep the lifetime short so the next renewal can move to a new algorithm.
$x509->setStartDate('-1 day');
$x509->setEndDate('+90 days');
""",
}

AWS_KMS_KEYS = r"\A(?:KeySpec|CustomerMasterKeySpec|KeyPairSpec|SigningAlgorithm|EncryptionAlgorithm|SourceEncryptionAlgorithm|DestinationEncryptionAlgorithm|KeyAgreementAlgorithm|WrappingAlgorithm|WrappingKeySpec)\z"
AWS_KMS_VALUES = (
    r"\A(?:RSA_(?:2048|3072|4096)|ECC_[A-Z0-9_]+|SM2|RSASSA_[A-Z0-9_]+|ECDSA_SHA_(?:256|384|512)|ED25519_[A-Z0-9_]+"
    r"|SM2DSA|RSAES_[A-Z0-9_]+|RSA_AES_KEY_WRAP_SHA_(?:1|256)|SM2PKE|ECDH)\z"
)
GCP_KMS_VALUES = r"\A(?:RSA_SIGN_|RSA_DECRYPT_|EC_SIGN_)[A-Z0-9_]+\z"

RULES["kms_algorithm"] = {
    "detects": "AWS SDK for PHP KMS request entries (`KeySpec`, `KeyPairSpec`, `SigningAlgorithm`, `EncryptionAlgorithm`, `KeyAgreementAlgorithm` and the wrapping fields) with an RSA or elliptic-curve value, and Google Cloud KMS `RSA_SIGN_*`, `RSA_DECRYPT_*` and `EC_SIGN_*` algorithms as class constants or as an `algorithm` array entry",
    "rule": rf"""
patterns:
  - pattern: |
      [$<...>$<KEY> => $<VALUE>$<...>]
    filters:
      - variable: KEY
        string_regex: {AWS_KMS_KEYS}
      - variable: VALUE
        string_regex: {AWS_KMS_VALUES}
  - pattern: $<_>::$<CONST>
    filters:
      - variable: CONST
        regex: {GCP_KMS_VALUES}
  - pattern: |
      [$<...>'algorithm' => $<VALUE>$<...>]
    filters:
      - variable: VALUE
        string_regex: {GCP_KMS_VALUES}
""",
    "bad": """
$result = $kms->createKey(['KeySpec' => 'RSA_2048', 'KeyUsage' => 'SIGN_VERIFY']);
""",
    "good": """
// The key type comes from configuration, so it can change without a code change.
$result = $kms->createKey(['KeySpec' => $config['kms']['key_spec'], 'KeyUsage' => 'SIGN_VERIFY']);
""",
}

RULES["ssh_classical_kex"]["note"] = 'phpseclib had no hybrid key exchange when this rule was written. Removing the fixed list means your code picks one up as soon as the library adds it.'
