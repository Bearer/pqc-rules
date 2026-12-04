LANG = {"language": "go", "name": "Go", "ext": "go"}

MLKEM_NOTE = (
    "`crypto/mlkem` is part of the standard library since Go 1.24. "
    "`crypto/hpke`, since Go 1.26, covers the case where a full hybrid public key encryption scheme is needed."
)
MLDSA_NOTE = (
    "`crypto/mldsa` is part of the standard library since Go 1.27. "
    "On older Go versions `filippo.io/mldsa` and `github.com/cloudflare/circl` are third-party options for ML-DSA."
)

JWS = r"(?:(?:RS|PS|ES)(?:256|384|512)K?|EdDSA)"
JWE = r"(?:RSA-OAEP(?:-256|-384|-512)?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)"
# Algorithm identifiers used by liboqs for schemes that are not a final NIST standard.
OQS_NAMES = (
    r"(?i)\A(?:CRYSTALS-)?(?:Kyber|Dilithium|SPHINCS\+?|Falcon|HQC|NTRU|sntrup|Frodo|FrodoKEM|BIKE|Saber|LightSaber|FireSaber"
    r"|Classic-McEliece|McEliece|Picnic|Rainbow|SIKE|SIDH|NewHope)[A-Za-z0-9_+-]*\z"
)

RULES = {
    "key_agreement": {
        "detects": "`crypto/ecdh` `ECDH` calls, `curve25519` and NaCl `box` from golang.org/x/crypto, legacy `elliptic.Curve.ScalarMult`, the DHKEM constructors of `crypto/hpke` and circl `hpke`, circl `x25519` and `x448`, and the secp256k1 and ECIES shared-secret helpers",
        "rule": r"""
patterns:
  - pattern: $<_>.ECDH($<_>)
  - pattern: curve25519.$<FUNC>($<...>)
    filters:
      - variable: FUNC
        values:
          - X25519
          - ScalarMult
          - ScalarBaseMult
  - pattern: box.$<FUNC>($<_>, $<_>, $<_>, $<_>, $<_>)
    filters:
      - variable: FUNC
        values:
          - Seal
          - Open
  - pattern: box.$<FUNC>($<_>, $<_>, $<_>, $<_>)
    filters:
      - variable: FUNC
        values:
          - SealAnonymous
          - OpenAnonymous
  - pattern: box.Precompute($<_>, $<_>, $<_>)
  - pattern: $<PKG>.Shared($<_>, $<_>, $<_>)
    filters:
      - variable: PKG
        values:
          - x25519
          - x448
  - pattern: hpke.$<FUNC>($<_>)
    filters:
      - variable: FUNC
        values:
          - DHKEM
          - NewDHKEMPublicKey
          - NewDHKEMPrivateKey
  - pattern: hpke.$<KEM>
    filters:
      - variable: KEM
        regex: \AKEM_(?:P256|P384|P521|X25519|X448)_HKDF_SHA(?:256|384|512)\z
  - pattern: $<CURVE>.ScalarMult($<_>, $<_>, $<_>)
    filters:
      - either:
          - variable: CURVE
            detection: __ID___elliptic_curve
            scope: cursor
          - variable: CURVE
            regex: \A(?:[A-Za-z_][A-Za-z0-9_]*\.)+Curve\z
  - pattern: secp256k1.GenerateSharedSecret($<_>, $<_>)
  - pattern: $<_>.GenerateShared($<_>, $<_>, $<_>)
auxiliary:
  - id: __ID___elliptic_curve
    patterns:
      - pattern: elliptic.$<NAME>()
        filters:
          - variable: NAME
            values:
              - P224
              - P256
              - P384
              - P521
""",
        "bad": """
priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
shared, err := priv.ECDH(peerPublic)
""",
        "good": """
// The recipient creates the key pair and publishes dk.EncapsulationKey().
dk, _ := mlkem.GenerateKey768()
// The sender encapsulates against the public key and sends the ciphertext.
senderSecret, ciphertext := dk.EncapsulationKey().Encapsulate()
// The recipient recovers the same secret.
recipientSecret, _ := dk.Decapsulate(ciphertext)
""",
        "note": MLKEM_NOTE,
    },
    "rsa_encryption": {
        "detects": "`crypto/rsa` OAEP and PKCS#1 v1.5 encryption and decryption functions, `Decrypt` calls that pass `rsa.OAEPOptions` or `rsa.PKCS1v15DecryptOptions`, ECIES packages and `openpgp/elgamal`",
        "rule": r"""
patterns:
  - pattern: rsa.$<FUNC>($<...>)
    filters:
      - variable: FUNC
        regex: \A(?:Encrypt|Decrypt)(?:OAEP|PKCS1v15)[A-Za-z0-9]*\z
  - pattern: $<_>.Decrypt($<_>, $<_>, $<OPTS>)
    filters:
      - variable: OPTS
        regex: \A&?rsa\.(?:OAEPOptions|PKCS1v15DecryptOptions)\b
  - pattern: $<PKG>.$<FUNC>($<...>)
    filters:
      - variable: PKG
        values:
          - ecies
          - eciesgo
          - elgamal
      - variable: FUNC
        values:
          - Encrypt
          - Decrypt
""",
        "bad": """
wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, recipientKey, contentKey, nil)
""",
        "good": """
dk, _ := mlkem.GenerateKey768()                               // recipient key pair
sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate() // sender side
block, _ := aes.NewCipher(sharedKey)                          // 32 bytes, use with AES-256-GCM
recovered, _ := dk.Decapsulate(ciphertext)                    // recipient side
""",
        "note": MLKEM_NOTE,
    },
    "tls_max_version": {
        "detects": "`tls.Config` literals and assignments that set `MaxVersion` to TLS 1.2 or lower",
        "rule": r"""
patterns:
  - pattern: |
      tls.Config{$<...>MaxVersion: $<VERSION>$<...>}
    filters:
      - variable: VERSION
        regex: \A(?:tls\.Version(?:TLS1[012]|SSL30)|0x030[0-3])\z
  - pattern: $<_>.MaxVersion = $<VERSION>
    filters:
      - variable: VERSION
        regex: \A(?:tls\.Version(?:TLS1[012]|SSL30)|0x030[0-3])\z
""",
        "bad": """
cfg := &tls.Config{
    MinVersion: tls.VersionTLS12,
    MaxVersion: tls.VersionTLS12,
}
""",
        "good": """
// No MaxVersion: TLS 1.3 is negotiated when the peer supports it.
cfg := &tls.Config{
    MinVersion: tls.VersionTLS12,
}
""",
        "note": "With TLS 1.3 allowed and `CurvePreferences` unset, Go 1.24 and later offer the hybrid group `tls.X25519MLKEM768` by default.",
    },
    "tls_classical_groups": {
        "detects": "`tls.Config` `CurvePreferences` lists, in literals and assignments, that name classical curves and no MLKEM group, and `GODEBUG` set to `tlsmlkem=0` from code",
        "rule": r"""
patterns:
  - pattern: |
      tls.Config{$<...>CurvePreferences: $<GROUPS>$<...>}
    filters:
      - variable: GROUPS
        regex: \btls\.(?:X25519|CurveP(?:256|384|521))\b
      - not:
          variable: GROUPS
          regex: (?i)mlkem
  - pattern: $<_>.CurvePreferences = $<GROUPS>
    filters:
      - variable: GROUPS
        regex: \btls\.(?:X25519|CurveP(?:256|384|521))\b
      - not:
          variable: GROUPS
          regex: (?i)mlkem
  - pattern: os.Setenv("GODEBUG", $<VALUE>)
    filters:
      - variable: VALUE
        string_regex: (?:\A|,)tlsmlkem=0(?:,|\z)
""",
        "bad": """
cfg := &tls.Config{
    MinVersion:       tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
}
""",
        "good": """
// Leaving CurvePreferences unset is the simplest fix. If a list is needed, put a hybrid group first.
cfg := &tls.Config{
    MinVersion:       tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
}
""",
        "note": "`tls.X25519MLKEM768` is in the default curve preferences since Go 1.24, and `tls.SecP256r1MLKEM768` and `tls.SecP384r1MLKEM1024` since Go 1.26. Setting `CurvePreferences` explicitly drops every group that is left out.",
    },
    "signature": {
        "detects": "sign and verify functions of `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519` and `crypto/dsa`, `Sign` calls that pass `rsa.PSSOptions` or `ed25519.Options`, NaCl `sign` from golang.org/x/crypto, circl `ed448` and secp256k1 `ecdsa`",
        "rule": r"""
patterns:
  - pattern: $<PKG>.$<FUNC>($<...>)
    filters:
      - variable: PKG
        values:
          - rsa
          - ecdsa
          - ed25519
          - ed448
          - dsa
      - variable: FUNC
        regex: \A(?:Sign(?:PKCS1v15|PSS|ASN1|Ph|Compact)?|Verify(?:PKCS1v15|PSS|ASN1|WithOptions|Ph|Any)?|RecoverCompact)\z
  - pattern: $<_>.Sign($<_>, $<_>, $<OPTS>)
    filters:
      - variable: OPTS
        regex: \A&?(?:rsa\.PSSOptions|ed25519\.Options)\b
  - pattern: sign.$<FUNC>($<_>, $<_>, $<_>)
    filters:
      - variable: FUNC
        values:
          - Sign
          - Open
""",
        "bad": """
digest := sha256.Sum256(message)
signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
""",
        "good": """
sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
sig, _ := sk.Sign(nil, msg, &mldsa.Options{})
err := mldsa.Verify(sk.PublicKey(), msg, sig, &mldsa.Options{})
""",
        "note": MLDSA_NOTE,
    },
    "jwt_algorithm": {
        "detects": "RS, PS, ES and EdDSA signing methods of golang-jwt (variables, type assertions, `GetSigningMethod` and `WithValidMethods`), and the signature and RSA or ECDH-ES key management algorithms of go-jose and lestrrat-go/jwx, as constants or as names such as `RSA-OAEP-256` and `ECDH-ES+A256KW`",
        "rule": rf"""
patterns:
  - pattern: jwt.$<METHOD>
    filters:
      - variable: METHOD
        regex: \ASigningMethod(?:(?:RS|PS|ES)(?:256|384|512)|EdDSA)\z
  - pattern: $<_>.(*jwt.$<TYPE>)
    filters:
      - variable: TYPE
        regex: \ASigningMethod(?:RSA|RSAPSS|ECDSA|Ed25519)\z
  - pattern: jwt.GetSigningMethod($<ALG>)
    filters:
      - variable: ALG
        string_regex: \A{JWS}\z
  - pattern: jwt.WithValidMethods($<LIST>)
    filters:
      - variable: LIST
        regex: '"{JWS}"'
  - pattern: $<PKG>.$<ALG>
    filters:
      - variable: PKG
        values:
          - jose
          - jwa
      - variable: ALG
        regex: \A(?:{JWS}|RSA1_5|RSA_OAEP(?:_256|_384|_512)?|ECDH_ES(?:_A(?:128|192|256)KW)?)\z
  - pattern: $<PKG>.$<TYPE>($<NAME>$<...>)
    filters:
      - variable: PKG
        values:
          - jose
          - jwa
      - variable: TYPE
        regex: \A(?:Lookup|New)?(?:Key|Signature|KeyEncryption)Algorithm\z
      - variable: NAME
        string_regex: \A(?:{JWS}|{JWE})\z
""",
        "bad": """
token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
signed, err := token.SignedString(privateKey)
""",
        "good": """
// The algorithm name comes from configuration, so it can change without a code hunt.
method := jwt.GetSigningMethod(settings.JWTAlgorithm)
token := jwt.NewWithClaims(method, claims)
parser := jwt.NewParser(jwt.WithValidMethods(settings.JWTAllowedAlgorithms))
""",
        "note": "Check whether your JWT library implements the RFC 9964 identifiers before you schedule the switch. Support differs between libraries and versions.",
    },
    "key_generation": {
        "detects": "key generation in `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/dsa`, `crypto/elliptic` and `crypto/ecdh`, NaCl `box` and `sign`, circl `ed448`, `x25519` and `x448`, and the secp256k1 and ECIES packages",
        "rule": r"""
patterns:
  - pattern: $<PKG>.GenerateKey($<...>)
    filters:
      - variable: PKG
        values:
          - rsa
          - ecdsa
          - ed25519
          - ed448
          - dsa
          - elliptic
          - ecies
          - eciesgo
  - pattern: rsa.GenerateMultiPrimeKey($<...>)
  - pattern: dsa.GenerateParameters($<...>)
  - pattern: $<PKG>.NewKeyFromSeed($<_>)
    filters:
      - variable: PKG
        values:
          - ed25519
          - ed448
  - pattern: $<CURVE>.GenerateKey($<_>)
    filters:
      - variable: CURVE
        detection: __ID___ecdh_curve
        scope: cursor
  - pattern: $<PKG>.GenerateKey($<_>)
    filters:
      - variable: PKG
        values:
          - box
          - sign
  - pattern: $<PKG>.KeyGen($<_>, $<_>)
    filters:
      - variable: PKG
        values:
          - x25519
          - x448
  - pattern: secp256k1.$<FUNC>($<...>)
    filters:
      - variable: FUNC
        values:
          - GeneratePrivateKey
          - GeneratePrivateKeyFromRand
auxiliary:
  - id: __ID___ecdh_curve
    patterns:
      - pattern: ecdh.$<NAME>()
        filters:
          - variable: NAME
            values:
              - P256
              - P384
              - P521
              - X25519
""",
        "bad": """
privateKey, err := rsa.GenerateKey(rand.Reader, 3072)
""",
        "good": """
kemKey, _ := mlkem.GenerateKey768()               // key establishment
signKey, _ := mldsa.GenerateKey(mldsa.MLDSA65()) // signatures
""",
        "note": "`crypto/mlkem` is part of the standard library since Go 1.24 and `crypto/mldsa` since Go 1.27. "
        "On older Go versions `filippo.io/mldsa` and `github.com/cloudflare/circl` are third-party options for ML-DSA.",
    },
    "prestandard_algorithm": {
        "detects": "the cloudflare/circl Kyber, Dilithium, FrodoKEM, SIDH, SIKE and CSIDH packages, circl Kyber hybrids and scheme lookups by name, and liboqs-go `Init` calls with a Kyber, Dilithium, Falcon, SPHINCS+, BIKE, HQC, FrodoKEM, NTRU or Classic McEliece name",
        "rule": rf"""
patterns:
  - pattern: $<PKG>.$<_>($<...>)
    filters:
      - variable: PKG
        regex: \A(?:kyber(?:512|768|1024)|dilithium[235]|eddilithium[23]|frodo640shake|sikep(?:434|503|751)|sidh|csidh)\z
  - pattern: $<PKG>.$<FUNC>($<...>)
    filters:
      - variable: PKG
        regex: \Amode[235]\z
      - variable: FUNC
        values:
          - GenerateKey
          - NewKeyFromSeed
          - SignTo
          - Verify
          - Scheme
  - pattern: hybrid.$<FUNC>()
    filters:
      - variable: FUNC
        regex: \A[A-Za-z0-9]*Kyber[A-Za-z0-9]*\z
  - pattern: hpke.KEM_X25519_KYBER768_DRAFT00
  - pattern: schemes.ByName($<NAME>)
    filters:
      - variable: NAME
        string_regex: (?i)(?:kyber|dilithium|frodo|sike)
  - pattern: $<_>.Init($<NAME>, $<_>)
    filters:
      - variable: NAME
        string_regex: {OQS_NAMES}
""",
        "bad": """
publicKey, privateKey, err := kyber768.GenerateKeyPair(rand.Reader)
""",
        "good": """
dk, _ := mlkem.GenerateKey768()
sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()
""",
        "note": "`crypto/mlkem` is part of the standard library since Go 1.24 and `crypto/mldsa` since Go 1.27. circl ships `mlkem768` and `mldsa65` packages next to its Kyber and Dilithium packages.",
    },
}

KEX_CLASSICAL = r'(?:"(?:diffie-hellman-|ecdh-sha2-|curve25519-sha256|curve448-sha512)|ssh\.(?:Insecure)?KeyExchange(?:DH|ECDH|Curve))'
KEX_HYBRID = r"(?i)(?:mlkem|sntrup)"
KEX_FILTERS = rf"""
    filters:
      - variable: KEX
        regex: {KEX_CLASSICAL}
      - not:
          variable: KEX
          regex: {KEX_HYBRID}
""".strip("\n")

RULES["ssh_classical_kex"] = {
    "detects": "golang.org/x/crypto/ssh `KeyExchanges` lists, in `ssh.Config` literals and in assignments, that name classical algorithms and no `mlkem` or `sntrup` algorithm",
    "rule": rf"""
patterns:
  - pattern: |
      ssh.Config{{$<...>KeyExchanges: $<KEX>$<...>}}
{KEX_FILTERS}
  - pattern: $<_>.KeyExchanges = $<KEX>
{KEX_FILTERS}
""",
    "bad": """
config := &ssh.ClientConfig{
    User: user,
    Config: ssh.Config{
        KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"},
    },
}
""",
    "good": """
// No KeyExchanges list: the library and the server pick the best algorithm both support.
config := &ssh.ClientConfig{
    User:            user,
    Auth:            auth,
    HostKeyCallback: hostKeyCallback,
}
""",
}

# Keys whose type is visible where they are created or parsed.
CLASSICAL_SIGNER = r"""
      - pattern: $<PKG>.GenerateKey($<...>)
        filters:
          - variable: PKG
            values:
              - rsa
              - ecdsa
              - ed25519
      - pattern: x509.$<FUNC>($<_>)
        filters:
          - variable: FUNC
            values:
              - ParsePKCS1PrivateKey
              - ParseECPrivateKey
""".strip("\n")

RULES["certificate_signing"] = {
    "detects": "the RSA, DSA, ECDSA and Ed25519 `x509.SignatureAlgorithm` constants, and `x509.CreateCertificate`, `CreateCertificateRequest` and `CreateRevocationList` when the signing key is visibly an RSA, ECDSA or Ed25519 key",
    "rule": rf"""
patterns:
  - pattern: x509.$<ALG>
    filters:
      - variable: ALG
        regex: \A(?:(?:MD2|MD5|SHA1|SHA256|SHA384|SHA512)WithRSA(?:PSS)?|DSAWithSHA(?:1|256)|ECDSAWithSHA(?:1|256|384|512)|PureEd25519)\z
  - pattern: x509.CreateCertificate($<_>, $<_>, $<_>, $<_>, $<KEY>)
    filters:
      - variable: KEY
        detection: __ID___classical_key
        scope: cursor
  - pattern: x509.CreateCertificateRequest($<_>, $<_>, $<KEY>)
    filters:
      - variable: KEY
        detection: __ID___classical_key
        scope: cursor
  - pattern: x509.CreateRevocationList($<_>, $<_>, $<_>, $<KEY>)
    filters:
      - variable: KEY
        detection: __ID___classical_key
        scope: cursor
auxiliary:
  - id: __ID___classical_key
    patterns:
{CLASSICAL_SIGNER}
""",
    "bad": """
template.NotAfter = now.AddDate(10, 0, 0)
template.SignatureAlgorithm = x509.SHA256WithRSA
der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
""",
    "good": """
// Keep the lifetime short so the next renewal can move to a new algorithm.
template.NotBefore = now
template.NotAfter = now.AddDate(0, 0, 90)
""",
}

AWS_KMS_STRINGS = (
    r'"(?:RSA_(?:2048|3072|4096)|ECC_[A-Z0-9_]+|SM2|RSASSA_[A-Z0-9_]+|ECDSA_SHA_(?:256|384|512)|ED25519_[A-Z0-9_]+'
    r'|SM2DSA|RSAES_[A-Z0-9_]+|RSA_AES_KEY_WRAP_SHA_(?:1|256)|SM2PKE|ECDH)"'
)
AWS_KMS_CONSTANTS = (
    r"\A(?:(?:KeySpec|CustomerMasterKeySpec|DataKeyPairSpec|WrappingKeySpec)(?:Rsa[0-9]+|Ecc[A-Za-z0-9]+|Sm2)"
    r"|SigningAlgorithmSpec(?:Rsassa|Ecdsa|Ed25519|Sm2dsa)[A-Za-z0-9]*"
    r"|EncryptionAlgorithmSpec(?:RsaesOaep[A-Za-z0-9]+|Sm2pke)"
    r"|AlgorithmSpec(?:Rsa[A-Za-z0-9]+|Sm2pke)"
    r"|KeyAgreementAlgorithmSpecEcdh)\z"
)

RULES["kms_algorithm"] = {
    "detects": "AWS SDK for Go KMS key spec, signing, encryption, wrapping and key agreement values for RSA and elliptic-curve keys, as typed constants or as strings in request structs, Google Cloud KMS `CryptoKeyVersion_RSA_SIGN_*`, `RSA_DECRYPT_*` and `EC_SIGN_*` algorithms, and the RSA and EC key types, curves and algorithms of Azure `azkeys`",
    "rule": rf"""
patterns:
  - pattern: $<PKG>.$<CONST>
    filters:
      - variable: PKG
        values:
          - types
          - kmstypes
          - kms
      - variable: CONST
        regex: {AWS_KMS_CONSTANTS}
  - pattern: |
      $<_>{{$<...>$<FIELD>: $<VALUE>$<...>}}
    filters:
      - variable: FIELD
        regex: \A(?:KeySpec|CustomerMasterKeySpec|KeyPairSpec|SigningAlgorithm|EncryptionAlgorithm|SourceEncryptionAlgorithm|DestinationEncryptionAlgorithm|KeyAgreementAlgorithm|WrappingAlgorithm|WrappingKeySpec)\z
      - variable: VALUE
        regex: '{AWS_KMS_STRINGS}'
  - pattern: $<_>.$<CONST>
    filters:
      - variable: CONST
        regex: \ACryptoKeyVersion_(?:RSA_SIGN_|RSA_DECRYPT_|EC_SIGN_)[A-Z0-9_]+\z
  - pattern: azkeys.$<CONST>
    filters:
      - variable: CONST
        regex: \A(?:KeyType(?:RSA|EC)(?:HSM)?|CurveNameP[0-9]+K?|EncryptionAlgorithmRSA[A-Z0-9]*|KeyEncryptionAlgorithm[A-Z0-9]*RSA[A-Z0-9]*|SignatureAlgorithm(?:RS|PS|ES)[0-9]+K?)\z
""",
    "bad": """
input := &kms.CreateKeyInput{
    KeySpec:  types.KeySpecRsa2048,
    KeyUsage: types.KeyUsageTypeSignVerify,
}
""",
    "good": """
// The key type comes from configuration, so it can change without a code change.
input := &kms.CreateKeyInput{
    KeySpec:  types.KeySpec(settings.KMSKeySpec),
    KeyUsage: types.KeyUsageTypeSignVerify,
}
""",
}

RULES["ssh_classical_kex"]["note"] = '`golang.org/x/crypto/ssh` supports `mlkem768x25519-sha256` (`ssh.KeyExchangeMLKEM768X25519`) and puts it first by default. It needs Go 1.24 or later.'

RULES["certificate_signing"]["note"] = '`crypto/x509` creates and verifies certificates with ML-DSA keys from Go 1.27.'
