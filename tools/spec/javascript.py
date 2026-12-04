LANG = {"language": "javascript", "name": "JavaScript", "ext": "js"}

NODE_NOTE = (
    "Node.js has ML-DSA from 24.6 and ML-KEM (with `crypto.encapsulate` and `crypto.decapsulate`) from 24.7. "
    "Where the runtime is older, or in browsers that do not ship the Web Crypto ML-KEM and ML-DSA algorithms yet, "
    "`@noble/post-quantum` is a maintained third-party implementation."
)

Q = r'["\x27`]'
NODE_KEYS = r"(?i)\A(?:rsa|rsa-pss|dsa|ec|ed25519|ed448|x25519|x448|dh)\z"
JOSE_KEYS = r"\A(?:(?:RS|PS|ES)(?:256|384|512)K?|EdDSA|Ed25519|RSA-OAEP(?:-(?:256|384|512))?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)\z"
JWS_NAMES = r"(?:(?:RS|PS|ES)(?:256|384|512)K?|EdDSA|Ed25519|RSA-OAEP(?:-(?:256|384|512))?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)"
NOBLE_CURVES = r"\A(?:ed25519|ed448|secp256k1|schnorr|p256|p384|p521|secp256r1|secp384r1|secp521r1)\.(?:sign|verify)\z"
PRESTANDARD = (
    r"(?i)\A(?:CRYSTALS-)?(?:Kyber|Dilithium|SPHINCS|Falcon|HQC|NTRU|sntrup|Frodo|BIKE|Saber|Classic-McEliece|McEliece|Picnic|Rainbow|SIKE|SIDH)"
    r"[A-Za-z0-9_+-]*\z"
)
PRESTANDARD_MODULES = (
    r"\A(?:crystals-kyber(?:-js)?|pqc-kyber|kyber-crystals|dilithium-crystals(?:-js)?|sphincs|supersphincs|superdilithium"
    r"|ntru|sidh|falcon-crypto|@dashlane/pqc-(?:kem|sign)-(?:kyber|dilithium|falcon|sphincs|ntru|frodo|hqc|bike|saber|mceliece)[a-z0-9-]*)\z"
)


def webcrypto(names: str) -> str:
    """Match a Web Crypto algorithm given as a string or as an object with a name."""
    return "'(?:\\A" + Q + "(?:" + names + ")" + Q + "\\z|(?:\\A|[,{])\\s*name\\s*:\\s*" + Q + "(?:" + names + ")" + Q + ")'"


SUBTLE = """
auxiliary:
  - id: __ID___subtle
    patterns:
      - pattern: crypto.subtle
      - pattern: window.crypto.subtle
      - pattern: globalThis.crypto.subtle
      - pattern: self.crypto.subtle
      - pattern: crypto.webcrypto.subtle
      - pattern: webcrypto.subtle
"""

SUBTLE_FILTER = """
      - variable: SUBTLE
        detection: __ID___subtle
        scope: cursor"""

RULES = {
    "key_agreement": {
        "detects": "Node.js `createECDH`, `createDiffieHellman`, `getDiffieHellman` and `diffieHellman`, Web Crypto `deriveBits` and `deriveKey` with ECDH, X25519 or X448, tweetnacl `box` and `scalarMult`, and `getSharedSecret` from the noble curve libraries",
        "rule": r"""
patterns:
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:crypto\.)?(?:createECDH|createDiffieHellman|createDiffieHellmanGroup|getDiffieHellman|diffieHellman)\z
  - pattern: $<SUBTLE>.$<METHOD>($<ALG>$<...>)
    filters:""" + SUBTLE_FILTER + r"""
      - variable: METHOD
        values:
          - deriveBits
          - deriveKey
      - variable: ALG
        regex: """ + webcrypto("ECDH|X25519|X448") + r"""
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \Anacl\.(?:box|box\.before|box\.open|box\.after|box\.open\.after|scalarMult)\z
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:x25519|x448|secp256k1|p256|p384|p521|secp256r1|secp384r1|secp521r1)\.getSharedSecret\z
""" + SUBTLE,
        "bad": """
const ecdh = crypto.createECDH('prime256v1');
ecdh.generateKeys();
const shared = ecdh.computeSecret(peerPublicKey);
""",
        "good": """
// The recipient owns an ML-KEM-768 key pair. The sender encapsulates against the public key.
const { sharedKey, ciphertext } = crypto.encapsulate(recipientPublicKey);
// The recipient recovers the same key from the ciphertext.
const sameKey = crypto.decapsulate(recipientPrivateKey, ciphertext);
""",
        "note": NODE_NOTE,
    },
    "rsa_encryption": {
        "detects": "Node.js `publicEncrypt` and `privateDecrypt`, Web Crypto `encrypt`, `decrypt`, `wrapKey` and `unwrapKey` with RSA-OAEP, and JSEncrypt",
        "rule": r"""
patterns:
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:crypto\.)?(?:publicEncrypt|privateDecrypt)\z
  - pattern: $<SUBTLE>.$<METHOD>($<ALG>$<...>)
    filters:""" + SUBTLE_FILTER + r"""
      - variable: METHOD
        values:
          - encrypt
          - decrypt
      - variable: ALG
        regex: """ + webcrypto("RSA-OAEP") + r"""
  - pattern: $<SUBTLE>.$<METHOD>($<_>, $<_>, $<_>, $<ALG>$<...>)
    filters:""" + SUBTLE_FILTER + r"""
      - variable: METHOD
        values:
          - wrapKey
          - unwrapKey
      - variable: ALG
        regex: """ + webcrypto("RSA-OAEP") + r"""
  - pattern: new JSEncrypt($<...>)
""" + SUBTLE,
        "bad": """
const wrapped = crypto.publicEncrypt(
  { key: recipientPublicKey, oaepHash: 'sha256' },
  contentKey,
);
""",
        "good": """
// sharedKey is 32 bytes and can key AES-256-GCM directly. Send ciphertext with the message.
const { sharedKey, ciphertext } = crypto.encapsulate(recipientPublicKey);
const cipher = crypto.createCipheriv('aes-256-gcm', sharedKey, iv);
""",
        "note": NODE_NOTE,
    },
    "tls_max_version": {
        "detects": "the `maxVersion` and `secureProtocol` TLS options in any options object (`tls`, `https`, `https.Agent` and libraries that pass them through) and `tls.DEFAULT_MAX_VERSION`",
        "rule": r"""
patterns:
  - pattern: |
      { maxVersion: $<VERSION> }
    filters:
      - variable: VERSION
        string_regex: \ATLSv1(?:\.[012])?\z
  - pattern: |
      { secureProtocol: $<METHOD> }
    filters:
      - variable: METHOD
        string_regex: \A(?:SSLv[23]|TLSv1(?:_[012])?)_(?:client_|server_)?method\z
  - pattern: tls.DEFAULT_MAX_VERSION = $<VERSION>
    filters:
      - variable: VERSION
        string_regex: \ATLSv1(?:\.[012])?\z
""",
        "bad": """
const agent = new https.Agent({ keepAlive: true, maxVersion: 'TLSv1.2' });
""",
        "good": """
const agent = new https.Agent({ keepAlive: true, minVersion: 'TLSv1.2' });
""",
        "note": "Node.js 24.5.0 and later bundle OpenSSL 3.5, which supports the hybrid group X25519MLKEM768 for TLS 1.3.",
    },
    "tls_classical_groups": {
        "detects": "the `ecdhCurve` TLS option when it names curves and none of them is an MLKEM group",
        "rule": r"""
patterns:
  - pattern: |
      { ecdhCurve: $<CURVES> }
    filters:
      - variable: CURVES
        string_regex: \S
      - not:
          variable: CURVES
          string_regex: (?i)(?:mlkem|\Aauto\z)
""",
        "bad": """
const server = tls.createServer({ key, cert, ecdhCurve: 'prime256v1:secp384r1' });
""",
        "good": """
const server = tls.createServer({ key, cert, ecdhCurve: 'X25519MLKEM768:X25519:prime256v1' });
""",
        "note": "`X25519MLKEM768` is a documented `ecdhCurve` value on Node.js builds that use OpenSSL 3.5 or later. Leaving `ecdhCurve` unset takes the OpenSSL defaults.",
    },
    "signature": {
        "detects": "Node.js `createSign`, `createVerify`, one-shot `sign` and `verify` with a digest name, `privateEncrypt` and `publicDecrypt`, Web Crypto `sign` and `verify` with RSA, ECDSA or EdDSA, tweetnacl `sign`, and the noble curve `sign` and `verify` functions",
        "rule": r"""
patterns:
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:crypto\.)?(?:createSign|createVerify|privateEncrypt|publicDecrypt)\z
  - pattern: $<FUNCTION>($<DIGEST>$<...>)
    filters:
      - variable: FUNCTION
        regex: \Acrypto\.(?:sign|verify)\z
      - variable: DIGEST
        string_regex: \S
  - pattern: $<SUBTLE>.$<METHOD>($<ALG>$<...>)
    filters:""" + SUBTLE_FILTER + r"""
      - variable: METHOD
        values:
          - sign
          - verify
      - variable: ALG
        regex: """ + webcrypto("RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|Ed25519|Ed448") + r"""
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \Anacl\.sign(?:\.detached|\.open|\.detached\.verify)?\z
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: """ + NOBLE_CURVES + r"""
""" + SUBTLE,
        "bad": """
const signer = crypto.createSign('RSA-SHA256');
signer.update(payload);
const signature = signer.sign(privateKey);
""",
        "good": """
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
const signature = crypto.sign(null, payload, privateKey);   // the algorithm argument must be null
const valid = crypto.verify(null, payload, publicKey, signature);
""",
        "note": NODE_NOTE,
    },
    "jwt_algorithm": {
        "detects": "`algorithm`, `algorithms` and `alg` options that name an RS, PS, ES or EdDSA signing algorithm or an RSA-OAEP or ECDH-ES encryption algorithm (jsonwebtoken, jose, express-jwt, passport-jwt, NestJS), jose key import with such an algorithm, and JWKS clients, which always verify with a public key",
        "rule": r"""
patterns:
  - pattern: |
      { algorithm: $<ALG> }
    filters:
      - variable: ALG
        string_regex: \A""" + JWS_NAMES + r"""\z
  - pattern: |
      { alg: $<ALG> }
    filters:
      - variable: ALG
        string_regex: \A""" + JWS_NAMES + r"""\z
  - pattern: |
      { algorithms: $<ALGS> }
    filters:
      - variable: ALGS
        regex: '""" + Q + JWS_NAMES + Q + r"""'
  - pattern: |
      { keyManagementAlgorithms: $<ALGS> }
    filters:
      - variable: ALGS
        regex: '""" + Q + JWS_NAMES + Q + r"""'
  - pattern: $<IMPORT>($<_>, $<ALG>$<...>)
    filters:
      - variable: IMPORT
        regex: \A(?:jose\.)?(?:importSPKI|importPKCS8|importX509|importJWK)\z
      - variable: ALG
        string_regex: \A""" + JWS_NAMES + r"""\z
  - pattern: $<JWKS>($<...>)
    filters:
      - variable: JWKS
        regex: \A(?:(?:jose\.)?createRemoteJWKSet|(?:jose\.)?createLocalJWKSet|jwksClient|jwksRsa|jwksRsa\.expressJwtSecret|jwksRsa\.passportJwtSecret|jwks\.expressJwtSecret)\z
  - pattern: new JwksClient($<...>)
""",
        "bad": """
const token = jwt.sign(claims, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
""",
        "good": """
// jose 6.1 or later. The allow-list comes from configuration, verifiers are updated first.
const token = await new SignJWT(claims)
  .setProtectedHeader({ alg: config.jwt.algorithm })   // for example 'ML-DSA-65'
  .sign(privateKey);
const { payload } = await jwtVerify(token, publicKey, { algorithms: config.jwt.accepted });
""",
        "note": "The `jose` package supports the RFC 9964 ML-DSA algorithms from version 6.1.0. Check your identity provider before switching the issuer.",
    },
    "key_generation": {
        "detects": "Node.js `generateKeyPair` and `generateKeyPairSync` for RSA, DSA, EC, DH, Ed25519, Ed448, X25519 and X448, Web Crypto `generateKey` for RSA, ECDSA, ECDH and the Edwards and Montgomery curves, jose `generateKeyPair`, node-forge RSA and Ed25519 key generation, node-rsa, tweetnacl key pairs and elliptic `genKeyPair`",
        "rule": r"""
patterns:
  - pattern: $<GENERATE>($<ALG>$<...>)
    filters:
      - variable: GENERATE
        regex: \A(?:crypto\.)?generateKeyPair(?:Sync)?\z
      - variable: ALG
        string_regex: """ + NODE_KEYS + r"""
  - pattern: $<GENERATE>($<ALG>$<...>)
    filters:
      - variable: GENERATE
        regex: \A(?:jose\.)?generateKeyPair\z
      - variable: ALG
        string_regex: """ + JOSE_KEYS + r"""
  - pattern: $<SUBTLE>.generateKey($<ALG>$<...>)
    filters:""" + SUBTLE_FILTER + r"""
      - variable: ALG
        regex: """ + webcrypto("RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|Ed448|X25519|X448") + r"""
  - pattern: $<FORGE>.generateKeyPair($<...>)
    filters:
      - variable: FORGE
        regex: \A(?:forge\.)?pki\.(?:rsa|ed25519)\z
  - pattern: new NodeRSA($<...>)
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \Anacl\.(?:box|sign)\.keyPair(?:\.fromSeed)?\z
  - pattern: $<_>.genKeyPair($<...>)
""" + SUBTLE,
        "bad": """
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
""",
        "good": """
const kem = crypto.generateKeyPairSync('ml-kem-768');   // key establishment
const dsa = crypto.generateKeyPairSync('ml-dsa-65');    // signatures
""",
        "note": NODE_NOTE,
    },
    "prestandard_algorithm": {
        "detects": "imports of npm packages that implement round 3 Kyber, Dilithium, SPHINCS+, Falcon, NTRU or SIDH, `Kyber512`, `Kyber768` and `Kyber1024` classes, the `crystals-kyber` function names, and liboqs-node objects created with a pre-standard name",
        "rule": r"""
patterns:
  - pattern: import $<_> from $<MODULE>
    filters:
      - variable: MODULE
        string_regex: """ + PRESTANDARD_MODULES + r"""
  - pattern: require($<MODULE>)
    filters:
      - variable: MODULE
        string_regex: """ + PRESTANDARD_MODULES + r"""
  - pattern: import($<MODULE>)
    filters:
      - variable: MODULE
        string_regex: """ + PRESTANDARD_MODULES + r"""
  - pattern: new $<CLS>($<...>)
    filters:
      - variable: CLS
        regex: \AKyber(?:512|768|1024)\z
  - pattern: new $<CLS>($<ALG>$<...>)
    filters:
      - variable: CLS
        regex: \A(?:oqs\.)?(?:KeyEncapsulation|Signature)\z
      - variable: ALG
        string_regex: """ + PRESTANDARD + r"""
  - pattern: $<_>.$<METHOD>($<...>)
    filters:
      - variable: METHOD
        regex: \A(?:KeyGen|Encrypt|Decrypt)(?:512|768|1024)\z
""",
        "bad": """
import { Kyber768 } from 'crystals-kyber-js';

const recipient = new Kyber768();
const [publicKey, secretKey] = await recipient.generateKeyPair();
""",
        "good": """
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

const { publicKey, secretKey } = ml_kem768.keygen();
const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
""",
        "note": NODE_NOTE,
    },
}

CLASSICAL_KEX = r"(?i)(?:diffie-hellman|ecdh-sha2|curve25519|curve448)"
POST_QUANTUM_KEX = r"(?i)(?:mlkem|sntrup)"
AWS_KMS_VALUES = (
    r"\A(?:RSA_(?:2048|3072|4096)|ECC_[A-Z0-9_]+|SM2|RSASSA_[A-Z0-9_]+|ECDSA_SHA_(?:256|384|512)|ED25519_[A-Z0-9_]+"
    r"|SM2DSA|RSAES_OAEP_SHA_(?:1|256)|SM2PKE|ECDH)\z"
)
GCP_KMS_VALUES = r"\A(?:RSA_SIGN_|RSA_DECRYPT_|EC_SIGN_)[A-Z0-9_]+\z"

RULES["ssh_classical_kex"] = {
    "detects": "the `kex` list in ssh2 `algorithms` options when it names classical algorithms and no `mlkem` or `sntrup` algorithm",
    "rule": r"""
patterns:
  - pattern: |
      { kex: $<KEX> }
    filters:
      - variable: KEX
        regex: """ + CLASSICAL_KEX + r"""
      - not:
          variable: KEX
          regex: """ + POST_QUANTUM_KEX + r"""
""",
    "bad": """
connection.connect({
  host,
  username,
  algorithms: { kex: ['ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'] },
});
""",
    "good": """
// No kex list: the library and the server pick the best algorithm both support.
connection.connect({ host, username });
""",
    "note": "The `ssh2` package had no hybrid key exchange when this rule was written. Removing the fixed list means your code picks one up as soon as the library adds it.",
}

RULES["certificate_signing"] = {
    "detects": "node-forge certificate and certificate request creation and signing, `selfsigned`, the `pem` package, and the `@peculiar/x509` certificate and request generators",
    "rule": r"""
patterns:
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \A(?:(?:forge\.)?pki\.(?:createCertificate|createCertificationRequest)|selfsigned\.generate|pem\.(?:createCertificate|createCSR)|(?:x509\.)?(?:X509CertificateGenerator|Pkcs10CertificateRequestGenerator)\.(?:create|createSelfSigned))\z
  - pattern: $<_>.sign($<_>, $<DIGEST>)
    filters:
      - variable: DIGEST
        regex: \A(?:forge\.)?md\.sha(?:1|256|384|512)\.create\(\)\z
""",
    "bad": """
const cert = forge.pki.createCertificate();
cert.publicKey = keys.publicKey;
cert.sign(keys.privateKey, forge.md.sha256.create());
""",
    "good": """
// Keep the lifetime short so the next renewal can move to a new algorithm.
cert.validity.notBefore = new Date();
cert.validity.notAfter = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000);
""",
}

RULES["kms_algorithm"] = {
    "detects": "AWS KMS `KeySpec`, `KeyPairSpec`, `SigningAlgorithm`, `EncryptionAlgorithm` and `KeyAgreementAlgorithm` values for RSA and elliptic-curve keys, Google Cloud KMS RSA and EC algorithm names, and Azure Key Vault `createRsaKey`, `createEcKey` and RSA or EC algorithm names passed to the cryptography client",
    "rule": r"""
patterns:
  - pattern: |
      { $<KEY>: $<VALUE> }
    filters:
      - variable: KEY
        regex: \A(?:KeySpec|CustomerMasterKeySpec|KeyPairSpec|SigningAlgorithm|EncryptionAlgorithm|KeyAgreementAlgorithm)\z
      - variable: VALUE
        string_regex: """ + AWS_KMS_VALUES + r"""
  - pattern: |
      { algorithm: $<VALUE> }
    filters:
      - variable: VALUE
        string_regex: """ + GCP_KMS_VALUES + r"""
  - pattern: $<FUNCTION>($<...>)
    filters:
      - variable: FUNCTION
        regex: \.(?:createRsaKey|createEcKey)\z
  - pattern: $<FUNCTION>($<ALGORITHM>$<...>)
    filters:
      - variable: FUNCTION
        regex: \.(?:sign|verify|signData|verifyData|wrapKey|unwrapKey)\z
      - variable: ALGORITHM
        string_regex: \A(?:(?:RS|PS|ES)(?:256|384|512)K?|RSA-OAEP(?:-256)?|RSA1_5)\z
""",
    "bad": """
await kms.send(new CreateKeyCommand({ KeySpec: 'RSA_2048', KeyUsage: 'SIGN_VERIFY' }));
""",
    "good": """
// Key type and algorithm come from configuration, so a post-quantum key spec
// can replace the classical one without a code change.
await kms.send(new CreateKeyCommand({ KeySpec: config.kms.keySpec, KeyUsage: 'SIGN_VERIFY' }));
""",
}
