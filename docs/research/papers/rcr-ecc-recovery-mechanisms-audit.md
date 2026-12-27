# Primary-Source Capture: ECC/AEC Dependency Audit Across Recovery Mechanisms

## Capture Metadata
- **Research area:** `root-custody-recovery-ux`
- **Question:** `Q-ECC-RISK-AND-PQ-NATIVE-POSTURE`
- **Capture date:** 2026-12-26
- **Access method:** Live web search grounding (`search_web`, 2026-12-26) verifying official specifications for Argon2id (`RFC 9106`), AES-256-GCM (`NIST SP 800-38D`), KMAC256/cSHAKE256 (`NIST SP 800-185`), ML-DSA-87 (`FIPS 204`), BIP-39 (`bip-0039`), BIP-350 Bech32m, SLIP-39 (`slip-0039`), W3C WebAuthn Level 3 PRF (`§10.1.4`) & FIDO2 CTAP2.1 (`fidoalliance.org`), Matrix Client-Server API (`spec.matrix.org`), and Signal SVR2/SVR3 (`signalapp/SecureValueRecovery2`).
- **Evidence level:** `reviewed` (exact cryptographic primitives and protocol-layer dependencies verified from primary standards/specification definitions).

## Mechanism 1: Argon2id + AES-256-GCM Local Recovery Bundle
- **Primary specs:** IETF RFC 9106 (*Argon2 Memory-Hard Function*, Sept 7, 2021, `https://datatracker.ietf.org/doc/html/rfc9106`); NIST SP 800-38D (*Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, Nov 28, 2007, `https://csrc.nist.gov/pubs/sp/800/38/d/final`).
- **Primitives:** Argon2id uses `BLAKE2b` (symmetric sponge/ChaCha-derived hash) over a memory-hard matrix to derive a 256-bit key; `AES-256-GCM` performs symmetric block-cipher CTR encryption + GHASH universal-hash authentication over `GF(2^128)` binding cleartext metadata as AAD.
- **ECC/AEC dependency:** **NONE (0%).** Pure symmetric + memory-hard hash construction. Unaffected by Shor's algorithm or ECC cryptanalysis; `AES-256` meets NIST Category 5 and CNSA 2.0.

## Mechanism 2: KMAC256 / cSHAKE256-512 Key Derivation & Commitments
- **Primary specs:** NIST SP 800-185 (*SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, and ParallelHash*, Dec 21, 2016, `https://csrc.nist.gov/pubs/sp/800/185/final`); FIPS 202 (`Keccak-f[1600]`).
- **Primitives:** Single `Keccak-f[1600]` sponge with capacity `c = 512` bits (`256`-bit collision resistance, `512`-bit preimage resistance, `256`-bit keyed PRF/KDF security; already adopted in ChainTorrent `S41` / `CustodyKdfProfile::Kmac256Sp800_185`).
- **ECC/AEC dependency:** **NONE (0%).** Pure symmetric sponge construction; NIST Category 5.

## Mechanism 3: ML-DSA-87 Root Signing & ExplicitRotation Guard
- **Primary specs:** NIST FIPS 204 (*Module-Lattice-Based Digital Signature Standard*, Aug 13, 2024, `https://csrc.nist.gov/pubs/fips/204/final`); ChainTorrent `packages/custody-port/src/declaration/mod.rs` (`SignatureSchemeId::MlDsa87`, `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`).
- **Primitives:** Module-LWE / Module-SIS lattice signatures (`8 x 7` matrix; pk 2,592 B, sk 4,896 B, sig 4,627 B; `SHAKE256` internal hashing).
- **ECC/AEC dependency:** **NONE (0%).** Pure post-quantum lattice construction; NIST Category 5 and CNSA 2.0 approved.

## Mechanism 4: BIP-39 Mnemonic & BIP-350 Bech32m Checksummed Encoding
- **Primary specs:** BIP-0039 (`https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki`); BIP-350 Bech32m (`https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki`).
- **Primitives:** BIP-39 encodes 256-bit entropy + 8-bit `SHA-256` checksum into 24 words from a 2,048-word list (optional passphrase stretching via `PBKDF2-HMAC-SHA512`). BIP-350 Bech32m encodes arbitrary bytes over a 32-char alphabet with a BCH/Reed-Solomon checksum over `GF(32)`.
- **ECC/AEC dependency:** **NONE (0%) when used strictly as seed encoding/checksumming** (i.e., encoding raw 256-bit `holder_seed` directly, *without* running BIP-32/secp256k1 HD wallet derivation). Note: if BIP-39 is combined with BIP-32 (`secp256k1`), that downstream derivation introduces ECC, which ChainTorrent does NOT use (`CustodyKdfProfile::Kmac256Sp800_185`).

## Mechanism 5: SLIP-39 (Shamir's Secret-Sharing for Mnemonic Codes)
- **Primary spec:** SatoshiLabs `SLIP-0039` (`https://github.com/satoshilabs/slips/blob/master/slip-0039.md`).
- **Primitives:** Shamir's Secret Sharing polynomial interpolation over `GF(256)` (information-theoretic threshold secrecy), wrapped with a 4-round symmetric Feistel cipher driven by `PBKDF2-HMAC-SHA256` for passphrase encryption, and protected by a Reed-Solomon `RS1024` checksum over a 1,024-word list.
- **ECC/AEC dependency:** **NONE (0%).** Pure information-theoretic secret sharing + symmetric KDF/Feistel + error-correcting code. Fully compatible with a strictly zero-ECC V2 seam (`P-V2-SEAMS`).

## Mechanism 6: W3C WebAuthn Level 3 PRF / FIDO2 CTAP2.1 `hmac-secret` / Platform Passkeys
- **Primary specs:** W3C WebAuthn Level 3 §10.1.4 PRF Extension (`https://w3c.github.io/webauthn/#prf-extension`); FIDO Alliance CTAP v2.1 (`https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html`); IETF RFC 9964 (COSE `ML-DSA` identifiers `-48`/`-49`/`-50`, May 2026).
- **Primitives & exact ECC/AEC dependencies:**
  1. **Internal PRF evaluation:** CTAP2 `hmac-secret` computes symmetric `HMAC-SHA-256` inside the authenticator using credential-scoped `CredRandomWithUV` / `CredRandomWithoutUV` — symmetric on-chip.
  2. **Host–authenticator transport (`CTAP2 PIN/UV Auth Protocol` One & Two):** **DEPENDS ON NIST P-256 ECDH.** Both Protocol One (ECDH P-256 + SHA-256 + AES-256-CBC) and Protocol Two (ECDH P-256 + HKDF-SHA-256 + AES-256-CBC + HMAC-SHA-256) establish the shared transport secret `Z` via ephemeral **P-256 ECDH** (`platformKeyAgreementKey`, `authenticatorKeyAgreementKey`) to encrypt the `hmac-secret` salt and returned symmetric key material over USB/NFC/BLE!
  3. **Passkey credential signatures:** Deployed OS platform passkeys and FIDO2 hardware keys overwhelmingly use **ES256 (ECDSA over NIST P-256)**. While `RFC 9964` registered COSE `ML-DSA` IDs (`-48`/`-49`/`-50`) and libraries like SimpleWebAuthn began previewing `ML-DSA-44` in 2026, neither mainstream OS platform passkey stores nor CTAP2.1 transport have completed migration to PQ-native key exchange and signatures as of December 2026.
- **ECC/AEC dependency verdict:** **YES — HEAVY 256-BIT ECC (`P-256` ECDH + `ES256`) DEPENDENCY TODAY.** Inadmissible for a zero-ECC MVP ceremony and inadmissible as a standalone V2 recovery factor unless/until replaced by a PQ-native hardware interface or pure-symmetric HSM key wrap.

## Mechanism 7: Matrix SSSS (Secret Storage and Sharing)
- **Primary spec:** Matrix Client-Server API Specification (`https://spec.matrix.org/latest/client-server-api/#secret-storage`).
- **Primitives:** Secret Storage encryption (`m.secret_storage.v1.aes-hmac-sha2`) uses symmetric `AES-256-CTR` + `HMAC-SHA-256` + `HKDF`/`PBKDF2` (Argon2id in modern Element clients) — symmetric at the outer blob layer. **However**, Matrix's recovery ecosystem protects and depends on **Curve25519** Megolm key backup (`m.megolm_backup.v1.curve25519-aes-sha2`) and **Ed25519** cross-signing identity keys, and mandates a writable homeserver (violating `R-NO-CENTRAL-SERVER`).
- **ECC/AEC dependency verdict:** **PARTIAL/ECOSYSTEM ECC (`Curve25519` + `Ed25519`)** in full Matrix recovery (symmetric only in the outer `m.secret_storage` envelope, which cannot be used without a central homeserver).

## Mechanism 8: Signal Secure Value Recovery (SVR2 / SVR3)
- **Primary specs:** Signal SVR blog (`https://signal.org/blog/secure-value-recovery/`) and `signalapp/SecureValueRecovery2` (`https://github.com/signalapp/SecureValueRecovery2`); SVR3 / Juicebox heterogeneous TEE architecture.
- **Primitives:** Relies on remote Intel SGX (SVR2) or heterogeneous TEEs (SVR3) with **ECDSA P-256** hardware remote attestation (SGX DCAP), **Curve25519 / `ristretto255`** OPRF / password-protected secret sharing, and classical/hybrid TLS/Noise enclave channels — plus mandates a centralized proprietary TEE enclave cluster (violating `R-NO-CENTRAL-SERVER`).
- **ECC/AEC dependency verdict:** **YES — MULTI-LAYER 256-BIT ECC (`P-256` SGX attestation + `Curve25519`/`ristretto255` OPRF)** plus hard violation of `R-NO-CENTRAL-SERVER`.
