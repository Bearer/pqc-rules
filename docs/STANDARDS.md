# Standards mapping

The rules are about post-quantum readiness, so the primary mapping is to the NIST post-quantum documents. Each
finding also supports controls in the general security frameworks listed further down. Both mappings are written
into the remediation text of each rule, so they travel with the finding. [mapping.csv](../mapping.csv) has one row
per rule for spreadsheets and GRC tools. Every rule carries CWE-327 (use of a broken or risky cryptographic
algorithm).

## Post-quantum standards

| Finding | NIST IR 8547 | Replacement | CNSA 2.0 |
| --- | --- | --- | --- |
| Key exchange | Table 4, deprecated after 2030, disallowed after 2035 | FIPS 203 ML-KEM, hybrid per RFC 10024 and SP 800-227 | ML-KEM-1024 |
| RSA encryption | Table 4, same dates | FIPS 203 ML-KEM per SP 800-227 | ML-KEM-1024 |
| TLS capped below 1.3 | Prerequisite for the Table 4 migration | TLS 1.3 with an RFC 10024 group | TLS 1.3 with ML-KEM-1024 (check with your CNSA authority whether a hybrid group is accepted) |
| TLS classical groups | Table 4 | RFC 10024 hybrid group | ML-KEM-1024 (check with your CNSA authority whether a hybrid group is accepted) |
| SSH classical key exchange | Table 4 | Hybrid SSH key exchange per RFC 10042 | ML-KEM-1024 |
| Signatures | Table 2, deprecated after 2030, disallowed after 2035 | FIPS 204 ML-DSA, FIPS 205 SLH-DSA | ML-DSA-87, LMS or XMSS for firmware |
| Certificate signing | Table 2 | FIPS 204 ML-DSA in X.509 per RFC 9881 | ML-DSA-87 |
| JWT algorithms | Table 2 | FIPS 204 ML-DSA through RFC 9964 | ML-DSA-87 |
| Cloud KMS keys and algorithms | Tables 2 and 4 | FIPS 203, FIPS 204 key types offered by the provider | ML-KEM-1024, ML-DSA-87 |
| Key generation | Tables 2 and 4 | FIPS 203, 204, 205 | ML-KEM-1024, ML-DSA-87 |
| Pre-standard names | Tables 3 and 5 list what is approved | FIPS 203, 204, 205 final parameter sets | ML-KEM-1024, ML-DSA-87 |

## Other frameworks

A post-quantum finding is also evidence for these controls. The exact control numbers per rule are in `mapping.csv`.

| Framework | Control | What it asks for | Which findings |
| --- | --- | --- | --- |
| OWASP Top 10 | A04:2025 Cryptographic Failures (A02 in the 2021 edition) | Sound cryptography. The 2025 text tells teams to prepare for post-quantum cryptography | All |
| OWASP ASVS 5.0 | 11.1.2 | An up-to-date inventory of keys, algorithms and certificates | Key generation, KMS, certificates |
| OWASP ASVS 5.0 | 11.1.4 | The inventory includes a migration plan to post-quantum cryptography | The report as a whole |
| OWASP ASVS 5.0 | 11.2.2 | Crypto agility: algorithms can be swapped, which enables post-quantum upgrades | All |
| OWASP ASVS 5.0 | 11.6.1, 11.6.2 | Approved algorithms for signatures, key generation and key exchange | Signatures, JWT, certificates, key exchange, TLS, SSH |
| PCI DSS 4.0.1 | 12.3.3 | Yearly review of the cryptographic protocols in use, with an inventory and a plan for expected weaknesses | All |
| PCI DSS 4.0.1 | 4.2.1, 4.2.1.1 | Strong cryptography for data in transit, inventory of trusted keys and certificates | Key exchange, RSA encryption, TLS, SSH, certificates |
| NIST SP 800-53 Rev. 5 | SC-8, SC-12, SC-13, SC-17 | Transmission protection, key establishment, cryptographic protection, PKI certificates | By finding type |
| NIST CSF 2.0 | PR.DS-02, ID.AM-08 | Data in transit is protected, assets are managed through their life cycle | Transport findings, inventory findings |
| ISO/IEC 27001:2022 | A.8.24 | Rules for the use of cryptography, including key management | All |
| EU NIS2 implementing regulation 2024/2690 | Annex 9.2 | Approved algorithms and a crypto agility approach where appropriate | All |
| EU DORA, delegated regulation 2024/1774 | Article 6(4) | Update cryptographic technology as cryptanalysis develops | All |
| US OMB M-23-02 and M-26-15 | | Yearly inventory of quantum-vulnerable cryptography (M-23-02), a continuously updated automated inventory and a migration plan (M-26-15) | The report as a whole |

The report can also feed a cryptographic bill of materials (CBOM, part of CycloneDX since version 1.6).

## Dates

| Source | Date | What it says |
| --- | --- | --- |
| NIST IR 8547 | after 2030 | RSA, DH, ECDH, ECDSA and EdDSA deprecated |
| NIST IR 8547 | after 2035 | The same algorithms disallowed |
| US executive order of 22 June 2026 | end of 2030 | Federal high-value systems use post-quantum key establishment |
| US executive order of 22 June 2026 | end of 2031 | The same systems use post-quantum signatures |
| OMB M-26-15 | 2 January 2030 | Federal agencies support TLS 1.3 |
| NSA CNSA 2.0 | 2027 to 2035 | New national security system acquisitions from 2027, everything by 2035 |
| UK NCSC | 2028, 2031, 2035 | Plan, migrate high-priority systems, finish |
| EU roadmap | end of 2030 | High-risk use cases migrated |

## Why AES-128 and SHA-256 are not reported

NIST's position is that symmetric algorithms and hashes with at least 128 bits of classical strength remain
acceptable, and that Grover's algorithm is unlikely to give a practical advantage against AES
([NIST PQC FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)). CNSA 2.0 does require AES-256 and
SHA-384 for US national security systems. If that applies to you, treat it as a separate policy.

## References

- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final)
- [NIST CSWP 39, Considerations for Achieving Crypto Agility: Strategies and Practices](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
- [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [RFC 9964, ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html)
- [RFC 9881, ML-DSA in X.509 certificates](https://www.rfc-editor.org/rfc/rfc9881.html) and [RFC 10042, hybrid key exchange for SSH](https://www.rfc-editor.org/rfc/rfc10042.html)
- [OWASP Top 10:2025 A04 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/) and [OWASP ASVS 5.0, V11 Cryptography](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)
- [OMB M-23-02, Migrating to Post-Quantum Cryptography](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf)
- [CycloneDX cryptographic bill of materials](https://cyclonedx.org/capabilities/cbom/)
- [US executive order "Securing the Nation Against Advanced Cryptographic Attacks"](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/) and [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- [CISA, NSA and NIST: Quantum-Readiness, Migration to Post-Quantum Cryptography](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography)
- [UK NCSC post-quantum migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- [EU coordinated implementation roadmap for the transition to post-quantum cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
