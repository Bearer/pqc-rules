# Where to get ML-KEM and ML-DSA in each language

The rules tell you what to replace. This page tells you what is available to replace it with. It was checked
against upstream documentation and release notes in December 2026. Library support is moving quickly, so confirm
versions before you plan around them.

Three things hold for every language:

- For TLS you usually do not write any post-quantum code. You upgrade the runtime or TLS library, allow TLS 1.3 and
  stop pinning classical curves. The hybrid group X25519MLKEM768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html))
  is then negotiated when the peer supports it.
- OpenSSL 3.5 (April 2025, long-term support) added ML-KEM, ML-DSA and SLH-DSA and prefers X25519MLKEM768 by default.
  Many runtimes below get their support from it.
- ML-KEM-768 and ML-DSA-65 are the general-purpose parameter sets. CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87.

| Language | ML-KEM (FIPS 203) | ML-DSA (FIPS 204) | Hybrid TLS 1.3 key exchange |
| --- | --- | --- | --- |
| Java | JDK 24, `KEM.getInstance("ML-KEM")` (JEP 496) | JDK 24, `Signature.getInstance("ML-DSA")` (JEP 497) | JDK 27 (JEP 527), X25519MLKEM768 first by default |
| Android | Bouncy Castle 1.79 or later | Bouncy Castle 1.79 or later | Follows the platform TLS stack |
| Go | `crypto/mlkem`, Go 1.24 | `crypto/mldsa`, Go 1.27 | Default since Go 1.24, unless `CurvePreferences` is set |
| JavaScript (Node.js) | `node:crypto`, 24.7 (`encapsulate`, `decapsulate`) | `node:crypto`, 24.6 (`sign(null, ...)`) | `ecdhCurve: 'X25519MLKEM768'` with OpenSSL 3.5 (bundled from 24.5.0) |
| JavaScript (browser) | Web Crypto `ML-KEM-768`, still rolling out. `@noble/post-quantum` works everywhere | Web Crypto `ML-DSA-65`, still rolling out. `@noble/post-quantum` works everywhere | Handled by the browser |
| Python | `cryptography` 48 or later, `MLKEM768PrivateKey` | `cryptography` 48 or later, `MLDSA65PrivateKey` | `SSLContext.set_groups(...)` in Python 3.15, or OpenSSL 3.5 defaults |
| Ruby | `openssl` gem 4.0 can generate keys. Encapsulation is not in a released gem yet | `openssl` gem 4.0 with OpenSSL 3.5, `key.sign(nil, data)` | `ctx.groups = "X25519MLKEM768:X25519"`, `openssl` gem 4.0 |
| PHP | `ext-sodium` in PHP 8.6 with libsodium 1.0.22, `sodium_crypto_kem_mlkem768_*` | Not available natively | Follows the linked OpenSSL or libcurl |

Notes:

- JSON Web Tokens: [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) registers `ML-DSA-44`, `ML-DSA-65` and
  `ML-DSA-87`. Library support is uneven. `jose` for JavaScript has it from 6.1.0. PyJWT did
  not have it when this page was written. Your identity provider has to support it too.
- SLH-DSA (FIPS 205) is available in OpenSSL 3.5, and Node.js 24.8.
- Falcon (FN-DSA) and HQC have been selected by NIST but had no published standard in December 2026. Do not build
  on them yet.

## Cloud key services

| Service | Post-quantum support in December 2026 |
| --- | --- |
| AWS KMS | ML-DSA keys (`ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`, signing algorithm `ML_DSA_SHAKE_256`) and ML-KEM keys (`ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`). Hybrid TLS on all KMS endpoints |
| Google Cloud KMS | ML-DSA and SLH-DSA signing (`PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_65`, `PQ_SIGN_ML_DSA_87`, `PQ_SIGN_SLH_DSA_SHA2_128S`). ML-KEM (`ML_KEM_768`, `ML_KEM_1024`, `KEM_XWING`) in preview |
| Azure Key Vault | ML-DSA in a preview SDK only. No ML-KEM |
| HashiCorp Vault Transit | ML-DSA, SLH-DSA and hybrid key types in Vault Enterprise |

## Certificates

| Library | Signing certificates with ML-DSA |
| --- | --- |
| Go `crypto/x509` | Go 1.27 |
| Python `cryptography` | 49.0, `builder.sign(private_key, None)` |
| Java | ML-DSA keys in JDK 24 and Bouncy Castle 1.79 |
| OpenSSL | 3.5 |

Public certificate authorities did not issue ML-DSA certificates for TLS in December 2026. Internal certificate
authorities can move first.

## SSH libraries

OpenSSH has used a hybrid key exchange by default since 9.0 and `mlkem768x25519-sha256` since 10.0
([OpenSSH post-quantum page](https://www.openssh.org/pq.html)).

| Library | Hybrid key exchange |
| --- | --- |
| Go `golang.org/x/crypto/ssh` | `mlkem768x25519-sha256`, first in the defaults (needs Go 1.24) |
| Python paramiko | 5.1 |
| Python asyncssh | 2.18 |
| Java JSch (`com.github.mwiede:jsch`) | 0.2.22, first in the defaults |
| Java Apache MINA SSHD | 2.15 with Bouncy Castle |
| Node.js ssh2, Ruby net-ssh, Java sshj, PHP phpseclib | Not yet |

Sources: [JEP 496](https://openjdk.org/jeps/496), [JEP 497](https://openjdk.org/jeps/497),
[JEP 527](https://openjdk.org/jeps/527), [Go crypto/mlkem](https://pkg.go.dev/crypto/mlkem),
[Go crypto/mldsa](https://pkg.go.dev/crypto/mldsa), [Node.js crypto](https://nodejs.org/api/crypto.html),
[pyca/cryptography ML-KEM](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/),
[ruby/openssl history](https://github.com/ruby/openssl/blob/master/History.md),
[OpenSSL 3.5 release notes](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md).
