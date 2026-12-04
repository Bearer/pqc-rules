LANG = {"language": "java", "name": "Java", "ext": "java"}

JDK_NOTE = (
    "ML-KEM and ML-DSA are part of the JDK from version 24 (JEP 496 and JEP 497). "
    "On older JDKs, Bouncy Castle 1.79 or later registers the same names for key generation, key factories and signatures. "
    "The `KEM.getInstance(\"ML-KEM\")` API needs JDK 21 or later, and before JDK 24 it also needs Bouncy Castle 1.84 or later."
)

CLASSICAL_KEYS = r"(?i)\A(?:RSA|RSASSA-PSS|EC|ECDSA|ECDH|DSA|DH|DiffieHellman|XDH|X25519|X448|EdDSA|Ed25519|Ed448|ElGamal)\z"
AGREEMENTS = r"(?i)\A(?:DH|DiffieHellman|ECDH|ECDHC|ECCDH|ECMQV|MQV|XDH|X25519|X448)[A-Za-z0-9-]*\z"
SIGNATURES = (
    r"(?i)\A(?:[A-Za-z0-9/-]*with(?:RSA|ECDSA|DSA|PLAIN-ECDSA|CVC-ECDSA|ECNR|ECDDSA)[A-Za-z0-9/-]*"
    r"|RSASSA-PSS|EdDSA|Ed25519|Ed448|ECDSA|DSA|RSA)\z"
)
JWS = (
    r"\A(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:(?:[A-Za-z0-9_]*Alg(?:orithm)?s?|Jwts\.SIG)\."
    r"(?:(?:RS|PS|ES)(?:256|384|512)K?|EdDSA|Ed25519|Ed448)"
    r"|(?:JWEAlgorithm|Jwts\.KEY)\.(?:RSA_OAEP(?:_(?:256|384|512))?|RSA1_5|ECDH_ES(?:_A(?:128|192|256)KW)?))\z"
)
JWS_NAME = r"\A(?:(?:RS|PS|ES)(?:256|384|512)K?|RSA-OAEP(?:-(?:256|384|512))?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)\z"
PRESTANDARD = (
    r"(?i)\A(?:CRYSTALS-)?(?:Kyber|Dilithium|SPHINCS\+?|SPHINCSPlus|Falcon|FN-DSA|HQC|NTRU|NTRUPrime|SNTRUPrime|NTRULPRime"
    r"|Frodo|FrodoKEM|BIKE|SABER|CMCE|McEliece|Classic-McEliece|Picnic|Rainbow|SIKE|NewHope)[A-Za-z0-9_+-]*\z"
)
PRESTANDARD_CLASS = (
    r"\A(?:Kyber|Dilithium|SPHINCSPlus|Falcon|NTRU|NTRUPrime|SNTRUPrime|NTRULPRime|Frodo|BIKE|HQC|SABER|CMCE|Picnic|Rainbow|SIKE|NH)"
    r"(?:KeyPairGenerator|KeyGenerationParameters|KEMGenerator|KEMExtractor|Signer|KeyExchange[A-Za-z]*|Agreement)\z"
)
PRESTANDARD_PARAMS = (
    r"\A(?:[a-z][A-Za-z0-9_]*\.)*(?:Kyber|Dilithium|SPHINCSPlus|Falcon|NTRU|NTRUPrime|SNTRUPrime|NTRULPRime|Frodo|BIKE|HQC|SABER|CMCE|Picnic|Rainbow|SIKE)"
    r"Parameter(?:s|Spec)\.[A-Za-z0-9_]+\z"
)

RULES = {
    "key_agreement": {
        "detects": "JCA `KeyAgreement` for DH, ECDH, ECMQV, XDH, X25519 and X448, and the Bouncy Castle lightweight agreement classes",
        "rule": rf"""
patterns:
  - pattern: KeyAgreement.getInstance($<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: {AGREEMENTS}
  - pattern: javax.crypto.KeyAgreement.getInstance($<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: {AGREEMENTS}
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: \A(?:ECDH|ECDHC|ECDHCUnified|ECMQV|DH|DHUnified|MQV|X25519|X448|XDHUnified)(?:Basic)?Agreement\z
""",
        "bad": """
KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
agreement.init(privateKey);
agreement.doPhase(peerPublicKey, true);
byte[] shared = agreement.generateSecret();
""",
        "good": """
// The recipient publishes an ML-KEM-768 key. The sender encapsulates against it.
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(recipientPublicKey).encapsulate();
SecretKey senderSecret = enc.key();
// The recipient recovers the same secret from enc.encapsulation().
SecretKey recipientSecret = kem.newDecapsulator(recipientPrivateKey).decapsulate(enc.encapsulation());
""",
        "note": JDK_NOTE,
    },
    "rsa_encryption": {
        "detects": "JCA `Cipher` transformations that start with RSA, plus ECIES and ElGamal",
        "rule": r"""
patterns:
  - pattern: Cipher.getInstance($<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: (?i)\A(?:RSA|ECIES|ElGamal)(?:/.*|with.*)?\z
  - pattern: javax.crypto.Cipher.getInstance($<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: (?i)\A(?:RSA|ECIES|ElGamal)(?:/.*|with.*)?\z
""",
        "bad": """
Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
cipher.init(Cipher.WRAP_MODE, recipientPublicKey);
byte[] wrapped = cipher.wrap(contentKey);
""",
        "good": """
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(recipientPublicKey).encapsulate(0, 32, "AES");
SecretKey contentKey = enc.key();          // use with AES-256-GCM
byte[] toRecipient = enc.encapsulation();   // send next to the ciphertext
""",
        "note": JDK_NOTE,
    },
    "tls_max_version": {
        "detects": "`SSLContext.getInstance` with a protocol below TLS 1.3, protocol system properties and `setEnabledProtocols` or `setProtocols` lists without TLSv1.3, and single-version OkHttp `tlsVersions`",
        "rule": r"""
patterns:
  - pattern: SSLContext.getInstance($<PROTO>$<...>)
    filters:
      - variable: PROTO
        string_regex: (?i)\A(?:SSLv2|SSLv3|TLSv1|TLSv1\.1|TLSv1\.2)\z
  - pattern: javax.net.ssl.SSLContext.getInstance($<PROTO>$<...>)
    filters:
      - variable: PROTO
        string_regex: (?i)\A(?:SSLv2|SSLv3|TLSv1|TLSv1\.1|TLSv1\.2)\z
  - pattern: System.setProperty($<KEY>, $<VALUE>)
    filters:
      - variable: KEY
        string_regex: \A(?:jdk\.tls\.(?:client|server)\.protocols|https\.protocols)\z
      - variable: VALUE
        string_regex: (?i)(?:TLSv1|SSLv)
      - not:
          variable: VALUE
          string_regex: (?i)TLSv1\.3
  - pattern: $<_>.$<METHOD>($<PROTOCOLS>)
    filters:
      - variable: METHOD
        values:
          - setEnabledProtocols
          - setProtocols
      - variable: PROTOCOLS
        regex: (?i)"(?:TLSv1(?:\.[012])?|SSLv[23])"
      - not:
          variable: PROTOCOLS
          regex: (?i)TLSv1\.3
  - pattern: $<_>.tlsVersions($<VERSION>)
    filters:
      - variable: VERSION
        regex: \A(?:[A-Za-z_][A-Za-z0-9_]*\.)*TlsVersion\.(?:TLS_1_[012]|SSL_3_0)\z
""",
        "bad": """
SSLContext context = SSLContext.getInstance("TLSv1.2");
""",
        "good": """
SSLContext context = SSLContext.getInstance("TLSv1.3");
SSLParameters params = context.getDefaultSSLParameters();
params.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
""",
        "note": "JDK 27 (JEP 527) adds the hybrid group X25519MLKEM768 and prefers it by default for TLS 1.3.",
    },
    "tls_classical_groups": {
        "detects": "the `jdk.tls.namedGroups` system property and `SSLParameters.setNamedGroups` when no MLKEM group is listed",
        "rule": r"""
patterns:
  - pattern: System.setProperty("jdk.tls.namedGroups", $<GROUPS>)
    filters:
      - variable: GROUPS
        string_regex: \S
      - not:
          variable: GROUPS
          string_regex: (?i)mlkem
  - pattern: $<_>.setNamedGroups($<GROUPS>)
    filters:
      - variable: GROUPS
        regex: '"'
      - not:
          variable: GROUPS
          regex: (?i)mlkem
""",
        "bad": """
System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1,secp384r1");
""",
        "good": """
System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519,secp256r1");
""",
        "note": "JDK 27 (JEP 527) supports X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 and already puts X25519MLKEM768 first when no list is set.",
    },
    "signature": {
        "detects": "JCA `Signature` algorithms based on RSA, DSA, ECDSA and EdDSA, and the Bouncy Castle lightweight signers",
        "rule": rf"""
patterns:
  - pattern: Signature.getInstance($<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: {SIGNATURES}
  - pattern: java.security.Signature.getInstance($<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: {SIGNATURES}
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: \A(?:RSADigestSigner|PSSSigner|ISO9796d2Signer|ECDSASigner|DSASigner|DSADigestSigner|Ed25519Signer|Ed25519ctxSigner|Ed25519phSigner|Ed448Signer|Ed448phSigner)\z
""",
        "bad": """
Signature signer = Signature.getInstance("SHA256withECDSA");
signer.initSign(privateKey);
signer.update(message);
byte[] signature = signer.sign();
""",
        "good": """
KeyPair keys = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
Signature signer = Signature.getInstance("ML-DSA");
signer.initSign(keys.getPrivate());
signer.update(message);
byte[] signature = signer.sign();
""",
        "note": JDK_NOTE,
    },
    "jwt_algorithm": {
        "detects": "RS, PS, ES and EdDSA signing constants and RSA-OAEP and ECDH-ES encryption constants from Nimbus JOSE, JJWT and Spring Security, RS, PS, ES and EdDSA constants on any class whose name ends in `Algorithm` or `Alg`, the RS, PS, ES, RSA-OAEP, RSA1_5 and ECDH-ES names passed or assigned as strings, the Auth0 `Algorithm.RSA*` and `Algorithm.ECDSA*` factories, and JWKS-backed decoders, which always verify with a public key",
        "rule": rf"""
patterns:
  - pattern: $<_>.$<_>($<...>$<ALG>$<...>)
    filters:
      - variable: ALG
        regex: {JWS}
        contains: false
  - pattern: new $<_>($<...>$<ALG>$<...>)
    filters:
      - variable: ALG
        regex: {JWS}
        contains: false
  - pattern: $<_> $<_> = $<ALG>;
    filters:
      - variable: ALG
        regex: {JWS}
        contains: false
  - pattern: return $<ALG>;
    filters:
      - variable: ALG
        regex: {JWS}
        contains: false
  - pattern: $<_>.$<_>($<...>$<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: {JWS_NAME}
  - pattern: new $<_>($<...>$<ALG>$<...>)
    filters:
      - variable: ALG
        string_regex: {JWS_NAME}
  - pattern: $<_> $<_> = $<ALG>;
    filters:
      - variable: ALG
        string_regex: {JWS_NAME}
  - pattern: Algorithm.$<FACTORY>($<...>)
    filters:
      - variable: FACTORY
        regex: \A(?:RSA|ECDSA)(?:256|384|512)K?\z
  - pattern: $<DECODER>.$<METHOD>($<...>)
    filters:
      - variable: DECODER
        values:
          - NimbusJwtDecoder
          - NimbusReactiveJwtDecoder
      - variable: METHOD
        values:
          - withJwkSetUri
          - withPublicKey
          - withIssuerLocation
  - pattern: new JwkProviderBuilder($<...>)
  - pattern: new UrlJwkProvider($<...>)
""",
        "bad": """
String token = Jwts.builder()
    .subject(userId)
    .signWith(privateKey, Jwts.SIG.RS256)
    .compact();
""",
        "good": """
// The algorithm name comes from configuration, so ML-DSA-65 can be switched on
// once issuer and verifiers support RFC 9964.
JWSAlgorithm algorithm = JWSAlgorithm.parse(settings.jwtAlgorithm());
JWSHeader header = new JWSHeader.Builder(algorithm).keyID(settings.jwtKeyId()).build();
""",
    },
    "key_generation": {
        "detects": "JCA `KeyPairGenerator` and `KeyFactory` for RSA, EC, DSA, DH, XDH and EdDSA keys, and the Bouncy Castle lightweight key pair generators",
        "rule": rf"""
patterns:
  - pattern: $<FACTORY>.getInstance($<ALG>$<...>)
    filters:
      - variable: FACTORY
        regex: \A(?:java\.security\.)?(?:KeyPairGenerator|KeyFactory)\z
      - variable: ALG
        string_regex: {CLASSICAL_KEYS}
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: \A(?:RSA|EC|DH|DHBasic|DSA|Ed25519|Ed448|X25519|X448|ElGamal)KeyPairGenerator\z
""",
        "bad": """
KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
generator.initialize(3072);
KeyPair keys = generator.generateKeyPair();
""",
        "good": """
KeyPair kemKeys = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();        // key establishment
KeyPair signingKeys = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();     // signatures
""",
        "note": JDK_NOTE,
    },
    "prestandard_algorithm": {
        "detects": "JCA algorithm names and Bouncy Castle `pqc` classes for Kyber, Dilithium, SPHINCS+, Falcon, NTRU, FrodoKEM, BIKE, HQC, SABER, Classic McEliece, Picnic, Rainbow and SIKE",
        "rule": rf"""
patterns:
  - pattern: $<FACTORY>.getInstance($<ALG>$<...>)
    filters:
      - variable: FACTORY
        regex: \A(?:java\.security\.|javax\.crypto\.)?(?:KEM|KeyPairGenerator|KeyFactory|KeyGenerator|Signature|Cipher)\z
      - variable: ALG
        string_regex: {PRESTANDARD}
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: {PRESTANDARD_CLASS}
  - pattern: $<_>.$<_>($<...>$<PARAMS>$<...>)
    filters:
      - variable: PARAMS
        regex: {PRESTANDARD_PARAMS}
        contains: false
  - pattern: new $<_>($<...>$<PARAMS>$<...>)
    filters:
      - variable: PARAMS
        regex: {PRESTANDARD_PARAMS}
        contains: false
""",
        "bad": """
KeyPairGenerator generator = KeyPairGenerator.getInstance("Kyber", "BCPQC");
generator.initialize(KyberParameterSpec.kyber768);
""",
        "good": """
KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM-768");
KeyPair keys = generator.generateKeyPair();
""",
        "note": JDK_NOTE,
    },
}

CLASSICAL_KEX = r"(?i)(?:diffie-hellman|ecdh-sha2|curve25519|curve448)"
POST_QUANTUM_KEX = r"(?i)(?:mlkem|sntrup)"
AWS_KMS_VALUES = (
    r"\A(?:RSA_(?:2048|3072|4096)|ECC_[A-Z0-9_]+|SM2|RSASSA_[A-Z0-9_]+|ECDSA_SHA_(?:256|384|512)|ED25519_[A-Z0-9_]+"
    r"|SM2DSA|RSAES_OAEP_SHA_(?:1|256)|SM2PKE|ECDH)\z"
)
KMS_CONSTANT = (
    r"\A(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:(?:KeySpec|CustomerMasterKeySpec|DataKeyPairSpec)\.(?:RSA_[0-9]+|ECC_[A-Z0-9_]+|SM2)"
    r"|SigningAlgorithmSpec\.(?:RSASSA_[A-Z0-9_]+|ECDSA_SHA_[0-9]+|ED25519_[A-Z0-9_]+|SM2DSA)"
    r"|EncryptionAlgorithmSpec\.(?:RSAES_OAEP_SHA_[0-9]+|SM2PKE)|KeyAgreementAlgorithmSpec\.ECDH"
    r"|CryptoKeyVersionAlgorithm\.(?:RSA_SIGN_|RSA_DECRYPT_|EC_SIGN_)[A-Z0-9_]+"
    r"|KeyWrapAlgorithm\.RSA[A-Z0-9_]*|EncryptionAlgorithm\.RSA[A-Z0-9_]*|KeyType\.(?:RSA|EC)_HSM)\z"
)

RULES["ssh_classical_kex"] = {
    "detects": "the JSch `kex` setting (`setConfig` and `put`) when it names classical algorithms and no `mlkem` or `sntrup` algorithm",
    "rule": rf"""
patterns:
  - pattern: $<_>.$<METHOD>("kex", $<KEX>)
    filters:
      - variable: METHOD
        values:
          - setConfig
          - put
          - setProperty
      - variable: KEX
        string_regex: {CLASSICAL_KEX}
      - not:
          variable: KEX
          string_regex: {POST_QUANTUM_KEX}
""",
    "bad": """
session.setConfig("kex", "ecdh-sha2-nistp256,diffie-hellman-group14-sha256");
""",
    "good": """
// No "kex" setting: the library and the server pick the best algorithm both support.
Session session = jsch.getSession(user, host, 22);
session.connect();
""",
    "note": "JSch (the maintained `com.github.mwiede:jsch` fork) supports `mlkem768x25519-sha256` from version 0.2.22 and puts it first by default.",
}

RULES["certificate_signing"] = {
    "detects": "Bouncy Castle content signers created for RSA, DSA or ECDSA (`JcaContentSignerBuilder` and the `Bc...ContentSignerBuilder` classes) and `setSignatureAlgorithm` with such a name on the legacy certificate generators",
    "rule": rf"""
patterns:
  - pattern: new JcaContentSignerBuilder($<ALG>)
    filters:
      - variable: ALG
        string_regex: {SIGNATURES}
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: \ABc(?:RSA|EC|DSA|EdEC)ContentSignerBuilder\z
  - pattern: $<_>.setSignatureAlgorithm($<ALG>)
    filters:
      - variable: ALG
        string_regex: {SIGNATURES}
""",
    "bad": """
ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(caPrivateKey);
X509CertificateHolder certificate = certificateBuilder.build(signer);
""",
    "good": """
// The signature algorithm comes from configuration, so an internal CA can move
// to ML-DSA once every system that checks its certificates supports it.
ContentSigner signer = new JcaContentSignerBuilder(caSettings.signatureAlgorithm()).build(caPrivateKey);
""",
    "note": "The JDK supports ML-DSA keys from version 24 and Bouncy Castle from 1.79.",
}

RULES["kms_algorithm"] = {
    "detects": "AWS KMS `KeySpec`, `DataKeyPairSpec`, `SigningAlgorithmSpec`, `EncryptionAlgorithmSpec` and `KeyAgreementAlgorithmSpec` constants and string values for RSA and elliptic-curve keys, Google Cloud KMS RSA and EC `CryptoKeyVersionAlgorithm` constants, and Azure Key Vault `createRsaKey`, `createEcKey`, their option classes and RSA key wrap and encryption algorithms",
    "rule": rf"""
patterns:
  - pattern: $<_>.$<_>($<...>$<CONSTANT>$<...>)
    filters:
      - variable: CONSTANT
        regex: {KMS_CONSTANT}
        contains: false
  - pattern: new $<_>($<...>$<CONSTANT>$<...>)
    filters:
      - variable: CONSTANT
        regex: {KMS_CONSTANT}
        contains: false
  - pattern: $<_> $<_> = $<CONSTANT>;
    filters:
      - variable: CONSTANT
        regex: {KMS_CONSTANT}
        contains: false
  - pattern: $<_>.$<SETTER>($<VALUE>)
    filters:
      - variable: SETTER
        values:
          - keySpec
          - customerMasterKeySpec
          - keyPairSpec
          - signingAlgorithm
          - encryptionAlgorithm
          - keyAgreementAlgorithm
      - variable: VALUE
        string_regex: {AWS_KMS_VALUES}
  - pattern: $<_>.$<METHOD>($<...>)
    filters:
      - variable: METHOD
        values:
          - createRsaKey
          - createEcKey
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: \ACreate(?:Rsa|Ec)KeyOptions\z
""",
    "bad": """
CreateKeyRequest request = CreateKeyRequest.builder()
    .keySpec(KeySpec.RSA_2048)
    .keyUsage(KeyUsageType.SIGN_VERIFY)
    .build();
""",
    "good": """
// Key type and algorithm come from configuration, so a post-quantum key spec
// can replace the classical one without a code change.
CreateKeyRequest request = CreateKeyRequest.builder()
    .keySpec(kmsSettings.keySpec())
    .keyUsage(KeyUsageType.SIGN_VERIFY)
    .build();
""",
}
