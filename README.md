# Post-quantum readiness rules for Bearer

Find the cryptography in your code that a quantum computer will break, and see what to replace it with.

These are rules for [Bearer CLI](https://github.com/Bearer/bearer), a free and open source code scanner. You do
not need to be a cryptographer to use them. Run one command, get a list of places to look at, each with a plain
explanation and a code fix.

## Why now

- Today's public-key cryptography (RSA, Diffie-Hellman, elliptic curves) can be broken by a large quantum computer.
- Attackers can record encrypted traffic today and decrypt it later. Data that must stay secret for years is
  already exposed.
- NIST has published the replacements and set the schedule: the old algorithms are deprecated after 2030 and
  disallowed after 2035 ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)).
- In December 2026 the NSA and eight major technology companies
  [urged everyone to move as soon as possible](https://www.cnbc.com/2026/12/03/tech-microsoft-anthropic-quantum-crypto-nsa-warning.html).

The first step of any migration is knowing where the old cryptography is. That is what these rules tell you.

## Quick start

1. Install Bearer CLI ([other install options](https://docs.bearer.com/reference/installation/)):

```bash
brew install bearer/tap/bearer
```

2. Download the rules:

```bash
git clone <this repository> pqc-rules
```

3. Scan your code:

```bash
bearer scan /path/to/your/code --external-rule-dir pqc-rules/rules --disable-default-rules
```

You get a report like this:

```text
HIGH: Quantum-vulnerable key exchange (JavaScript) [CWE-327]
File: src/session/handshake.js:8

 8   const ecdh = crypto.createECDH('prime256v1');

MEDIUM: Quantum-vulnerable JWT algorithm (JavaScript) [CWE-327]
File: src/auth/tokens.js:14

 14   return jwt.sign(claims, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
```

Add `--severity high` to see only the most urgent findings, or `--format html --output report.html` for a report
you can share. More options, Docker and CI setup are in [docs/USAGE.md](docs/USAGE.md).

## What the findings mean

A finding is not a bug that can be exploited today. It marks code that depends on an algorithm with an end date.

| Finding | In plain words | What to do |
| --- | --- | --- |
| **Key exchange** (high) | Two sides agree on a secret key with Diffie-Hellman or an elliptic curve | Move to a hybrid exchange that adds ML-KEM |
| **RSA encryption** (high) | Data or a key is encrypted with RSA | Replace with ML-KEM |
| **TLS capped below 1.3** | The code forces TLS 1.2 or older, which has no quantum-safe option | Allow TLS 1.3 |
| **TLS classical groups** | The code pins TLS to old curves and switches off the quantum-safe default | Remove the pin or add a hybrid group |
| **SSH classical key exchange** | The code pins SSH to old key exchange algorithms | Remove the pin or add a hybrid algorithm |
| **Signature** | Data is signed or verified with RSA, DSA, ECDSA or EdDSA | Plan a move to ML-DSA with whoever verifies the signature |
| **Certificate signing** | A certificate is created or signed with RSA or ECDSA | Keep lifetimes short, move internal certificates to ML-DSA |
| **JWT algorithm** | Login tokens are signed or encrypted with RS256, ES256, RSA-OAEP or similar | Make the algorithm configurable, plan with your identity provider |
| **Cloud KMS key or algorithm** | AWS KMS, Google Cloud KMS or Azure Key Vault is asked for an RSA or elliptic-curve key | Use the provider's ML-DSA and ML-KEM key types for new keys |
| **Key generation** | A new RSA or elliptic-curve key is created | Record what it is for, use ML-KEM or ML-DSA in new code |
| **Pre-standard algorithm** | An early version of a post-quantum algorithm (Kyber, Dilithium) is used | Move to the final version (ML-KEM, ML-DSA) |

Each finding includes a description, a before and after code example in your language, and the standard it maps to.

## Where to start

1. **High severity first.** These protect secrets that can be recorded now and decrypted later. Ask what data each
   one protects and how long it must stay secret.
2. **Then the TLS and SSH findings.** They are usually the cheapest fix: allow TLS 1.3, remove pinned curves and
   algorithm lists, update the runtime. No cryptography code to write.
3. **Then signatures and JWT.** Nothing breaks today, but every verifier has to change before the signer does, so
   start the conversation early.
4. **Use the rest as your inventory.** Key generation and cloud KMS findings tell you which keys exist and will
   need replacing.

[docs/PQC_LIBRARIES.md](docs/PQC_LIBRARIES.md) shows which version of each language has the new algorithms.

## Languages

Go, Java, JavaScript, TypeScript, PHP, Python and Ruby, the languages the open source Bearer CLI scans. There are 66
rules, all in the Bearer V1 rule format. [docs/RULES.md](docs/RULES.md) says exactly what each rule matches, and
[docs/USAGE.md](docs/USAGE.md#cycode) shows how to import the rules into Cycode.

## Standards

Every finding maps to [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) and names its replacement: FIPS 203
(ML-KEM) for key exchange and encryption, FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) for signatures, and the CNSA 2.0
parameter set where one applies.

Each finding also lists the general controls it supports: OWASP Top 10 (Cryptographic Failures), OWASP ASVS 5.0,
PCI DSS 4.0.1 requirement 12.3.3, NIST SP 800-53, NIST CSF 2.0, ISO/IEC 27001 and NIS2.

The full tables, the regulatory dates and the references are in [docs/STANDARDS.md](docs/STANDARDS.md).
[mapping.csv](mapping.csv) has one row per rule for spreadsheets and GRC tools.

## What is not reported, on purpose

- **AES and SHA-256.** NIST considers them strong enough against quantum computers.
- **MD5, SHA-1, DES and other old algorithms.** Bearer's default rules already find them. Remove
  `--disable-default-rules` to see them.
- **Code that already uses ML-KEM, ML-DSA or SLH-DSA.**

## Not covered

These rules read application source code. They do not see:

- Keys and settings inside HSMs, cloud KMS and certificate authorities
- Certificates and what they are signed with
- TLS handled outside your code: load balancers, ingress, CDNs, service meshes
- Configuration files: nginx, sshd, Kubernetes, `.properties`, YAML
- VPN, database and message broker encryption
- Cryptography inside third-party libraries, binaries and SaaS products
- What a live connection actually negotiates

## Terms

| Term | Meaning |
| --- | --- |
| PQC | Post-quantum cryptography: algorithms a quantum computer cannot break |
| ML-KEM | The new standard for agreeing on a secret key (FIPS 203). Replaces RSA encryption and Diffie-Hellman |
| ML-DSA | The new standard for digital signatures (FIPS 204). Replaces RSA and ECDSA signatures |
| Hybrid | A classical and a post-quantum algorithm used together, safe if either one holds |
| X25519MLKEM768 | The hybrid key exchange for TLS 1.3 that current libraries offer by default |
| Harvest now, decrypt later | Recording encrypted data today to decrypt it once a quantum computer exists |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Rules are generated from `tools/spec/`, and every rule has test fixtures
under `tests/`.
