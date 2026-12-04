"""Rule families shared by every language.

Each family describes one kind of finding. The per-language files in
tools/spec/ supply the patterns and code examples; everything a reader sees
in the remediation text comes from here so that all languages stay in step.
"""

IR8547 = "[NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)"
FIPS203 = "[FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)"
FIPS204 = "[FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)"
FIPS205 = "[FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)"
SP800227 = "[NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final)"
SP800208 = "[NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes](https://csrc.nist.gov/pubs/sp/800/208/final)"
CSWP39 = "[NIST CSWP 39, Considerations for Achieving Crypto Agility: Strategies and Practices](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)"
RFC10024 = "[RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)"
RFC9964 = "[RFC 9964, ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html)"
PQC_FAQ = "[NIST Post-Quantum Cryptography FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)"
RFC9881 = "[RFC 9881, ML-DSA in X.509 certificates](https://www.rfc-editor.org/rfc/rfc9881.html)"
RFC10042 = "[RFC 10042, hybrid ML-KEM key exchange for SSH](https://www.rfc-editor.org/rfc/rfc10042.html)"

# Compliance frameworks that the findings support. Keys are used in each family below.
FRAMEWORKS = {
    "owasp_top10": "OWASP Top 10 A04:2025 Cryptographic Failures (A02:2021)",
    "owasp_asvs": "OWASP ASVS 5.0",
    "pci_dss": "PCI DSS 4.0.1",
    "nist_800_53": "NIST SP 800-53 Rev. 5",
    "iso_27001": "ISO/IEC 27001:2022 A.8.24",
    "nist_csf": "NIST CSF 2.0",
    "nis2": "NIS2 Implementing Regulation (EU) 2024/2690, Annex 9.2",
}

# Order matters: it is the order used in the generated documentation.
FAMILIES = {
    "key_agreement": {
        "title": "Quantum-vulnerable key exchange",
        "severity": "high",
        "cwe": [327],
        "priority": "1. Fix first (harvest now, decrypt later)",
        "summary": "Diffie-Hellman, ECDH, X25519 and X448 shared-secret derivation",
        "description": "This code agrees on a shared secret key using Diffie-Hellman or an elliptic curve (ECDH, X25519, X448). A future quantum computer can break this. Attackers can record the encrypted traffic today and decrypt it once such a computer exists, so anything that must stay secret for years is already at risk. NIST deprecates these algorithms after 2030 and disallows them after 2035.",
        "do": [
            "**Do** use a hybrid key exchange that adds ML-KEM (FIPS 203) to the classical curve. It stays safe as long as either part holds.",
            "**Do** let a standard protocol handle it where you can: TLS 1.3 with the X25519MLKEM768 group, or HPKE.",
            "**Do** fix first the exchanges that protect data which must stay secret past 2030.",
        ],
        "dont": [
            "**Do not** rely on a classical key exchange alone for long-lived secrets.",
            "**Do not** swap in ML-KEM without authenticating the other side. Like Diffie-Hellman, it does not prove who you are talking to.",
        ],
        "mapping": [
            "NIST IR 8547, Table 4: finite-field DH and MQV, and elliptic-curve DH and MQV, are deprecated after 2030 and disallowed after 2035.",
            "Replacement: FIPS 203 (ML-KEM), used as described in NIST SP 800-227. NIST IR 8547 recommends ML-KEM-768 as the default parameter set.",
            "Hybrid TLS 1.3 groups: RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).",
            "CNSA 2.0: ML-KEM-1024.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.2"], "pci_dss": ["12.3.3", "4.2.1"], "nist_800_53": ["SC-8", "SC-12", "SC-13"], "nist_csf": ["PR.DS-02"]},
        "references": [
            IR8547,
            FIPS203,
            SP800227,
            RFC10024,
        ],
        "nist_table": "IR 8547 Table 4",
        "replacement": "FIPS 203 (ML-KEM), hybrid per RFC 10024 / SP 800-227",
        "cnsa": "ML-KEM-1024",
    },
    "rsa_encryption": {
        "title": "Quantum-vulnerable RSA encryption",
        "severity": "high",
        "cwe": [327],
        "priority": "1. Fix first (harvest now, decrypt later)",
        "summary": "RSA-OAEP and RSA PKCS#1 v1.5 encryption, decryption and key wrapping",
        "description": "This code encrypts or decrypts with RSA, usually to send a secret key to someone. A future quantum computer can break RSA. Attackers can record the encrypted data today and decrypt it later, so long-lived secrets are already at risk. NIST deprecates RSA after 2030 and disallows it after 2035.",
        "do": [
            "**Do** replace RSA key transport with ML-KEM (FIPS 203). It gives sender and recipient the same secret key, which you then use with AES-256-GCM.",
            "**Do** keep a decrypt-only path for data that is already encrypted with RSA, and plan to re-encrypt stored keys.",
        ],
        "dont": [
            "**Do not** use RSA encryption in new code.",
        ],
        "mapping": [
            "NIST IR 8547, Table 4: RSA key establishment is deprecated after 2030 and disallowed after 2035.",
            "Replacement: FIPS 203 (ML-KEM), used as described in NIST SP 800-227.",
            "CNSA 2.0: ML-KEM-1024.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.2"], "pci_dss": ["12.3.3", "4.2.1"], "nist_800_53": ["SC-8", "SC-12", "SC-13"], "nist_csf": ["PR.DS-02"]},
        "references": [
            IR8547,
            FIPS203,
            SP800227,
        ],
        "nist_table": "IR 8547 Table 4",
        "replacement": "FIPS 203 (ML-KEM) per SP 800-227",
        "cnsa": "ML-KEM-1024",
    },
    "tls_max_version": {
        "title": "TLS version capped below 1.3",
        "severity": "medium",
        "cwe": [327],
        "priority": "2. Unblock post-quantum TLS and SSH",
        "summary": "TLS pinned or capped at 1.2 or lower, which rules out hybrid post-quantum key exchange",
        "description": "This code limits TLS to version 1.2 or lower. Quantum-safe key exchange is only available in TLS 1.3, so these connections can never use it, even when the TLS library supports it.",
        "do": [
            "**Do** allow TLS 1.3. Keep TLS 1.2 as the minimum if older peers still need it.",
            "**Do** keep the runtime and TLS library up to date. Recent versions add the quantum-safe group X25519MLKEM768 on their own.",
        ],
        "dont": [
            "**Do not** set TLS 1.2 or lower as the maximum or the only version.",
        ],
        "mapping": [
            "RFC 10024: hybrid ML-KEM key exchange is defined for TLS 1.3 only.",
            "NIST IR 8547: key establishment in protocols such as TLS is an early priority for migration because of harvest now, decrypt later.",
            "NIST SP 800-52 Rev. 2 requires support for TLS 1.3. OMB M-26-15 sets 2 January 2030 as the TLS 1.3 date for US federal agencies.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.2"], "pci_dss": ["12.3.3", "4.2.1"], "nist_800_53": ["SC-8", "SC-13"], "nist_csf": ["PR.DS-02"]},
        "references": [
            RFC10024,
            IR8547,
            "[NIST SP 800-52 Rev. 2, Guidelines for the Selection, Configuration, and Use of TLS Implementations](https://csrc.nist.gov/pubs/sp/800/52/r2/final)",
        ],
        "nist_table": "IR 8547 Table 4 (prerequisite)",
        "replacement": "TLS 1.3 with an RFC 10024 hybrid group",
        "cnsa": "TLS 1.3 with ML-KEM-1024 (check whether a hybrid group is accepted)",
    },
    "tls_classical_groups": {
        "title": "TLS key exchange pinned to classical groups",
        "severity": "medium",
        "cwe": [327],
        "priority": "2. Unblock post-quantum TLS and SSH",
        "summary": "Explicit TLS group or curve lists that contain no ML-KEM hybrid group",
        "description": "This code sets a fixed list of TLS key exchange groups (curves) and none of them is quantum-safe. Recent TLS libraries offer a quantum-safe hybrid group by default, and a fixed classical list switches it off.",
        "do": [
            "**Do** remove the list and use the library defaults, or put a hybrid ML-KEM group such as X25519MLKEM768 first.",
            "**Do** check a real connection afterwards to confirm that the hybrid group is used.",
        ],
        "dont": [
            "**Do not** restrict key exchange to classical curves.",
        ],
        "mapping": [
            "RFC 10024 defines the hybrid TLS 1.3 groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024.",
            "NIST IR 8547, Table 4: ECDH on its own is deprecated after 2030 and disallowed after 2035.",
            "CNSA 2.0 requires ML-KEM-1024. Check with your CNSA authority whether a hybrid group is accepted for your system.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.2"], "pci_dss": ["12.3.3", "4.2.1"], "nist_800_53": ["SC-8", "SC-12", "SC-13"], "nist_csf": ["PR.DS-02"]},
        "references": [
            RFC10024,
            IR8547,
            FIPS203,
        ],
        "nist_table": "IR 8547 Table 4",
        "replacement": "RFC 10024 hybrid group (X25519MLKEM768 by default)",
        "cnsa": "ML-KEM-1024 (check whether a hybrid group is accepted)",
    },
    "ssh_classical_kex": {
        "title": "SSH key exchange pinned to classical algorithms",
        "severity": "medium",
        "cwe": [327],
        "priority": "2. Unblock post-quantum TLS and SSH",
        "summary": "Explicit SSH key exchange lists that contain no hybrid post-quantum algorithm",
        "description": "This code sets a fixed list of SSH key exchange algorithms and none of them is quantum-safe. Recorded SSH sessions can be decrypted later by a quantum computer. Current OpenSSH versions use a quantum-safe hybrid key exchange by default, and a fixed classical list switches it off.",
        "do": [
            "**Do** remove the list and use the library defaults when they include a hybrid algorithm, or put one such as `mlkem768x25519-sha256` or `sntrup761x25519-sha512` first.",
            "**Do** update the SSH library and the servers you connect to. Both sides have to support the hybrid algorithm.",
        ],
        "dont": [
            "**Do not** restrict SSH key exchange to classical algorithms.",
        ],
        "note": "OpenSSH has used a hybrid key exchange by default since version 9.0 (`sntrup761x25519-sha512`) and uses `mlkem768x25519-sha256` by default since version 10.0.",
        "mapping": [
            "RFC 10042 defines the hybrid SSH key exchange `mlkem768x25519-sha256`.",
            "NIST IR 8547, Table 4: DH and ECDH on their own are deprecated after 2030 and disallowed after 2035.",
            "Replacement: FIPS 203 (ML-KEM) in a hybrid key exchange.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.2"], "pci_dss": ["12.3.3", "4.2.1"], "nist_800_53": ["SC-8", "SC-12", "SC-13"], "nist_csf": ["PR.DS-02"]},
        "references": [
            RFC10042,
            IR8547,
            FIPS203,
        ],
        "nist_table": "IR 8547 Table 4",
        "replacement": "Hybrid SSH key exchange per RFC 10042",
        "cnsa": "ML-KEM-1024",
    },
    "signature": {
        "title": "Quantum-vulnerable digital signature",
        "severity": "medium",
        "cwe": [327],
        "priority": "3. Plan with relying parties",
        "summary": "RSA, DSA, ECDSA and EdDSA signing and verification",
        "description": "This code signs or verifies data with RSA, DSA, ECDSA or EdDSA. A future quantum computer can forge these signatures. Nothing breaks today, but signatures that must be trusted for years (software releases, firmware, certificates, signed records) need a plan now. NIST deprecates these algorithms after 2030 and disallows them after 2035.",
        "do": [
            "**Do** sign new data with ML-DSA (FIPS 204). SLH-DSA (FIPS 205) is a more conservative alternative with larger signatures.",
            "**Do** agree the change with everyone who verifies the signature. Verifiers must accept the new algorithm before signers switch.",
            "**Do** keep verifying existing signatures for as long as old data needs to be checked.",
        ],
        "dont": [
            "**Do not** create new long-lived signatures with classical algorithms.",
        ],
        "mapping": [
            "NIST IR 8547, Table 2: ECDSA, EdDSA and RSA signatures are deprecated after 2030 and disallowed after 2035. FIPS 186-5 already withdrew DSA for signature generation.",
            "Replacement: FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA). NIST SP 800-208 (LMS, XMSS) is an option for firmware and software signing.",
            "CNSA 2.0: ML-DSA-87, and LMS or XMSS for firmware and software signing.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.1"], "pci_dss": ["12.3.3"], "nist_800_53": ["SC-13"], "nist_csf": ["ID.AM-08"]},
        "references": [
            IR8547,
            FIPS204,
            FIPS205,
            SP800208,
        ],
        "nist_table": "IR 8547 Table 2",
        "replacement": "FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)",
        "cnsa": "ML-DSA-87 (LMS/XMSS for firmware)",
    },
    "certificate_signing": {
        "title": "Quantum-vulnerable certificate signing",
        "severity": "medium",
        "cwe": [327],
        "priority": "3. Plan with relying parties",
        "summary": "X.509 certificates and certificate requests created or signed with RSA or ECDSA",
        "description": "This code creates or signs a certificate or certificate request with RSA or ECDSA. A future quantum computer can forge such a signature, and certificates are often trusted for years, so these are among the first signatures to plan for. NIST deprecates these algorithms after 2030 and disallows them after 2035.",
        "do": [
            "**Do** sign new internal certificates with ML-DSA (FIPS 204, RFC 9881) once every system that checks them supports it.",
            "**Do** find out who has to trust the certificate. Public web certificates follow what browsers and certificate authorities support. For internal certificates you control both sides and can move sooner.",
            "**Do** keep certificate lifetimes short so that the algorithm can change at the next renewal.",
        ],
        "dont": [
            "**Do not** issue long-lived certificates (root and intermediate CAs, device certificates) with RSA or ECDSA without a replacement plan.",
        ],
        "note": "In December 2026 public certificate authorities did not yet issue ML-DSA certificates for TLS, so this mostly applies to internal certificate authorities, device certificates and code signing.",
        "mapping": [
            "NIST IR 8547, Table 2: RSA and ECDSA signatures are deprecated after 2030 and disallowed after 2035.",
            "Replacement: FIPS 204 (ML-DSA) in X.509 certificates as defined by RFC 9881.",
            "CNSA 2.0: ML-DSA-87.",
        ],
        "frameworks": {"owasp_asvs": ["11.1.2", "11.6.1"], "pci_dss": ["12.3.3", "4.2.1.1"], "nist_800_53": ["SC-13", "SC-17"], "nist_csf": ["ID.AM-08"]},
        "references": [
            IR8547,
            FIPS204,
            RFC9881,
        ],
        "nist_table": "IR 8547 Table 2",
        "replacement": "FIPS 204 (ML-DSA) per RFC 9881",
        "cnsa": "ML-DSA-87",
    },
    "jwt_algorithm": {
        "title": "Quantum-vulnerable JWT algorithm",
        "severity": "medium",
        "cwe": [327],
        "priority": "3. Plan with relying parties",
        "summary": "RS*, PS*, ES*, EdDSA, RSA-OAEP and ECDH-ES algorithms selected for JSON Web Tokens",
        "description": "This code signs, verifies or encrypts JSON Web Tokens with an RSA or elliptic-curve algorithm (RS256, PS256, ES256, EdDSA, RSA-OAEP, ECDH-ES and similar). A future quantum computer can forge or decrypt these tokens. Tokens are short-lived, but the issuer, every service that checks tokens and the published keys (JWKS) all have to change together, which takes time to plan.",
        "do": [
            "**Do** keep the algorithm in configuration, with an explicit list of accepted algorithms, so that it can change without a code change.",
            "**Do** plan the move to ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, defined for JWT in RFC 9964) for when your JWT library and identity provider support it.",
            "**Do** ask your identity provider about its timeline. The issuer usually sets the pace.",
        ],
        "dont": [
            "**Do not** hard-code a classical algorithm in many places.",
            "**Do not** switch to HS256 as a shortcut. It is quantum-safe, but it shares one secret between issuer and verifiers, which is a different security model.",
        ],
        "mapping": [
            "NIST IR 8547, Table 2: RSA, ECDSA and EdDSA signatures are deprecated after 2030 and disallowed after 2035.",
            "Replacement: FIPS 204 (ML-DSA) with the JOSE identifiers from RFC 9964.",
            "NIST CSWP 39: algorithm choices should be configurable rather than scattered through code.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.1"], "pci_dss": ["12.3.3"], "nist_800_53": ["SC-13"], "nist_csf": ["ID.AM-08"]},
        "references": [
            IR8547,
            RFC9964,
            FIPS204,
            CSWP39,
        ],
        "nist_table": "IR 8547 Table 2",
        "replacement": "FIPS 204 (ML-DSA) via RFC 9964",
        "cnsa": "ML-DSA-87",
    },
    "kms_algorithm": {
        "title": "Quantum-vulnerable cloud KMS key or algorithm",
        "severity": "medium",
        "cwe": [327],
        "priority": "4. Inventory",
        "summary": "RSA and elliptic-curve keys and algorithms requested from AWS KMS, Google Cloud KMS or Azure Key Vault",
        "description": "This code asks a cloud key service (AWS KMS, Google Cloud KMS, Azure Key Vault) to create or use an RSA or elliptic-curve key. The key lives in the cloud, but the algorithm is still one that a future quantum computer can break. NIST deprecates these algorithms after 2030 and disallows them after 2035. Symmetric (AES) keys are not reported.",
        "do": [
            "**Do** check which post-quantum key types your cloud provider offers and use them for new keys: ML-DSA for signing, ML-KEM for key exchange.",
            "**Do** keep the key type and algorithm in configuration so that they can change without a code change.",
            "**Do** list these keys in your inventory with their purpose. Keys that encrypt or wrap long-lived data come first.",
        ],
        "dont": [
            "**Do not** create new long-lived RSA or elliptic-curve keys in the key service without a plan to rotate them to a post-quantum type.",
        ],
        "note": "What the providers offered in December 2026: AWS KMS has ML-DSA keys (`ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`, signed with `ML_DSA_SHAKE_256`) and ML-KEM keys (`ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`). Google Cloud KMS has ML-DSA and SLH-DSA signing (`PQ_SIGN_ML_DSA_65` and others) and ML-KEM in preview. Azure Key Vault has ML-DSA in a preview SDK only.",
        "mapping": [
            "NIST IR 8547, Tables 2 and 4: RSA, ECDSA, EdDSA and ECDH are deprecated after 2030 and disallowed after 2035.",
            "Replacement: FIPS 203 (ML-KEM) for key establishment, FIPS 204 (ML-DSA) for signatures.",
            "CNSA 2.0: ML-KEM-1024 and ML-DSA-87.",
        ],
        "frameworks": {"owasp_asvs": ["11.1.2", "11.2.2", "11.6.1"], "pci_dss": ["12.3.3", "3.7"], "nist_800_53": ["SC-12", "SC-13"], "nist_csf": ["ID.AM-08"]},
        "references": [
            IR8547,
            FIPS203,
            FIPS204,
        ],
        "nist_table": "IR 8547 Tables 2 and 4",
        "replacement": "FIPS 203, FIPS 204",
        "cnsa": "ML-KEM-1024, ML-DSA-87",
    },
    "key_generation": {
        "title": "Quantum-vulnerable key pair generation",
        "severity": "medium",
        "cwe": [327],
        "priority": "4. Inventory",
        "summary": "Creation of RSA, DSA, DH and elliptic-curve key pairs",
        "description": "This code creates an RSA, DSA, Diffie-Hellman or elliptic-curve key pair. A future quantum computer can break all of these, and NIST deprecates them after 2030 and disallows them after 2035. Each new key is something you will have to replace, so note what it is used for.",
        "do": [
            "**Do** use ML-KEM (FIPS 203) keys for key exchange and ML-DSA (FIPS 204) keys for signatures in new code. ML-KEM-768 and ML-DSA-65 are the usual choices.",
            "**Do** record what the key is for and who depends on it. That list is your migration inventory.",
            "**Do** keep the algorithm choice in one place so that it is easy to change.",
        ],
        "dont": [
            "**Do not** add new long-lived RSA or elliptic-curve keys without a plan to replace them.",
        ],
        "mapping": [
            "NIST IR 8547, Tables 2 and 4: RSA, ECDSA, EdDSA, DH, ECDH and MQV are deprecated after 2030 and disallowed after 2035.",
            "Replacement: FIPS 203 (ML-KEM) for key establishment, FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) for signatures.",
            "CNSA 2.0: ML-KEM-1024 and ML-DSA-87.",
        ],
        "frameworks": {"owasp_asvs": ["11.1.2", "11.2.2", "11.6.1"], "pci_dss": ["12.3.3", "3.7"], "nist_800_53": ["SC-12", "SC-13"], "nist_csf": ["ID.AM-08"]},
        "references": [
            IR8547,
            FIPS203,
            FIPS204,
            FIPS205,
            CSWP39,
        ],
        "nist_table": "IR 8547 Tables 2 and 4",
        "replacement": "FIPS 203, FIPS 204, FIPS 205",
        "cnsa": "ML-KEM-1024, ML-DSA-87",
    },
    "prestandard_algorithm": {
        "title": "Pre-standard post-quantum algorithm",
        "severity": "medium",
        "cwe": [327],
        "priority": "5. Clean up early adoption",
        "summary": "Kyber, Dilithium, SPHINCS+, Falcon and other names that are not a final NIST standard",
        "description": "This code uses an early or unofficial post-quantum algorithm such as Kyber, Dilithium, SPHINCS+, Falcon, NTRU, FrodoKEM, BIKE, HQC or SIKE. The early versions of Kyber, Dilithium and SPHINCS+ do not work with the final standards (ML-KEM, ML-DSA, SLH-DSA). Falcon and HQC are not standardised yet, and SIKE and Rainbow have been broken.",
        "do": [
            "**Do** move to the final names: ML-KEM instead of Kyber, ML-DSA instead of Dilithium, SLH-DSA instead of SPHINCS+.",
            "**Do** check what the old name means in your library version. Some libraries keep it as an alias for the final algorithm, others still ship the early version.",
        ],
        "dont": [
            "**Do not** use algorithms without a final standard in production.",
        ],
        "mapping": [
            "FIPS 203, FIPS 204 and FIPS 205 (final, August 2024) define the only approved parameter sets: ML-KEM-512/768/1024, ML-DSA-44/65/87 and the twelve SLH-DSA sets.",
            "NIST IR 8547, Tables 3 and 5, list the approved post-quantum signature and key establishment algorithms.",
            "FN-DSA (Falcon) and HQC have been selected by NIST but have no published standard as of December 2026.",
        ],
        "frameworks": {"owasp_asvs": ["11.2.2", "11.6.1", "11.6.2"], "pci_dss": ["12.3.3"], "nist_800_53": ["SC-13"], "nist_csf": ["ID.AM-08"]},
        "references": [
            FIPS203,
            FIPS204,
            FIPS205,
            IR8547,
            "[NIST Post-Quantum Cryptography Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization)",
        ],
        "nist_table": "IR 8547 Tables 3 and 5",
        "replacement": "FIPS 203, FIPS 204, FIPS 205 final parameter sets",
        "cnsa": "ML-KEM-1024, ML-DSA-87",
    },
}
