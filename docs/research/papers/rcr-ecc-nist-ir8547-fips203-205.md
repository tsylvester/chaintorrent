# Primary-Source Capture: NIST IR 8547, FIPS 203–205, HQC, EO 14412, OMB M-26-15, and Symmetric/KDF Standards

## Capture Metadata
- **Research area:** `root-custody-recovery-ux`
- **Question:** `Q-ECC-RISK-AND-PQ-NATIVE-POSTURE`
- **Capture date:** 2026-12-26
- **Access method:** Live web search grounding (`search_web`, 2026-12-26) verifying official `csrc.nist.gov`, `datatracker.ietf.org`, `whitehouse.gov`, and `cisa.gov` records, cross-checked against existing repository entries `E50`, `E69`, `E70`, `E85`.
- **Evidence level:** `reviewed` (official publication dates, identifiers, deprecation/disallowance deadlines, algorithm roles, and parameter tables verified across official NIST/IETF/federal publication records).

## Source 1: NIST IR 8547 (Final) — Transition to Post-Quantum Cryptography Standards
- **Canonical URL:** `https://csrc.nist.gov/pubs/ir/8547/final`
- **Publication dates:** Initial Public Draft November 2024; **Final published October 27, 2026**.
- **Core transition deadlines for quantum-vulnerable asymmetric algorithms (RSA, ECDSA, EdDSA, DH/ECDH/MQV):**
  - **After December 31, 2030 — Deprecation:** All quantum-vulnerable public-key cryptography algorithms and parameter sets (including RSA-3072, P-256, P-384, Ed25519, X25519) are officially deprecated (use discouraged; new deployments should avoid them).
  - **After December 31, 2035 — Disallowance:** All legacy quantum-vulnerable public-key algorithms are disallowed under NIST standards and guidelines and lose approved status.
- **Scope exclusion for symmetric and hash primitives:** Symmetric encryption (`AES-256`, `AES-128`) and standard hash functions (`SHA-2`, `SHA-3`) are **not** targeted for retirement by NIST IR 8547; doubling symmetric key lengths (e.g., `AES-256`) and using wide digests (`SHA-384`/`SHA-512`/`SHAKE256`) address Grover's quadratic speedup.
- **Federal policy alignment incorporated into Final IR 8547:**
  - **Executive Order 14412** (*Securing the Nation Against Advanced Cryptographic Attacks*, signed **June 22, 2026**).
  - **OMB Memorandum M-26-15** (*Execution of the Migration to Post-Quantum Cryptography*, issued **June 24, 2026**):
    - **October 22, 2026:** FCEB agencies submit PQC migration plans, automated CBOM inventories, and crypto-agility roadmaps to OMB/ONCD.
    - **January 2, 2030:** Full TLS 1.3 support across applicable federal systems.
    - **December 31, 2030:** High-Value Assets (HVAs) and High-Impact Information Systems complete migration to NIST-approved PQC **key establishment** (e.g., `ML-KEM`); planned FAR rules align covered federal contractors.
    - **December 31, 2031:** HVAs and High-Impact Information Systems complete migration to NIST-approved PQC **digital signatures** (e.g., `ML-DSA`, `SLH-DSA`).

## Source 2: NIST Post-Quantum Cryptography Standards (FIPS 203, 204, 205) & 2025–2026 Updates
- **FIPS 203 — ML-KEM** (*Module-Lattice-Based Key-Encapsulation Mechanism Standard*, finalized **August 13, 2024**, `https://csrc.nist.gov/pubs/fips/203/final`):
  - Derived from CRYSTALS-Kyber; primary NIST standard for general encryption and key establishment (`ML-KEM-512` Cat 1, `ML-KEM-768` Cat 3, `ML-KEM-1024` Cat 5).
- **FIPS 204 — ML-DSA** (*Module-Lattice-Based Digital Signature Standard*, finalized **August 13, 2024**, `https://csrc.nist.gov/pubs/fips/204/final`):
  - Derived from CRYSTALS-Dilithium; primary NIST standard for digital signatures.
  - `ML-DSA-65` (NIST Cat 3, 6x5 matrix): pk 1,952 B, sk 4,032 B, sig 3,309 B.
  - `ML-DSA-87` (NIST Cat 5, 8x7 matrix): pk 2,592 B, sk 4,896 B, sig 4,627 B (CNSA 2.0 general signature target and ChainTorrent's committed `ExplicitRotation` root authority scheme).
- **FIPS 205 — SLH-DSA** (*Stateless Hash-Based Digital Signature Standard*, finalized **August 13, 2024**, `https://csrc.nist.gov/pubs/fips/205/final`):
  - Derived from SPHINCS+; stateless hash-based backup signature standard providing non-lattice assumption diversity.
- **HQC Backup KEM Selection (March 11, 2025, NIST IR 8545):**
  - Following Round 4 evaluation, NIST selected code-based **Hamming Quasi-Cyclic (HQC)** as its fifth PQC algorithm to serve as a non-lattice backup KEM alongside `ML-KEM`, targeting draft/final standardization around 2027.
- **FN-DSA (FIPS 206 track):**
  - Standardization work on FALCON-derived compact lattice signatures (`FN-DSA`) continued through 2025–2026 for specialized compact-signature use cases.

## Source 3: Symmetric, AEAD, Sponge/KDF, and Password-KDF Standards Referenced in Recovery Audit
- **NIST SP 800-38D** (*Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, published **November 28, 2007**, `https://csrc.nist.gov/pubs/sp/800/38/d/final`):
  - Defines `AES-256-GCM` authenticated encryption with associated data (AAD); NIST Category 5 symmetric confidentiality (`AES-256`) with zero asymmetric/ECC dependency.
- **NIST SP 800-185** (*SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, and ParallelHash*, published **December 21, 2016**, `https://csrc.nist.gov/pubs/sp/800/185/final`):
  - Defines `cSHAKE256` and `KMAC256` over the `Keccak-f[1600]` sponge (`c = 512`, 256-bit collision / 512-bit preimage / 256-bit keyed PRF security); zero asymmetric/ECC dependency.
- **IETF RFC 9106** (*Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, published **September 7, 2021**, `https://datatracker.ietf.org/doc/html/rfc9106`):
  - Standardizes `Argon2id` (hybrid data-independent/data-dependent memory-hard password KDF built on symmetric `BLAKE2b`); zero asymmetric/ECC dependency.
