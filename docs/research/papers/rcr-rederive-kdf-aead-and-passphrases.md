# Primary-Source Capture: KDF (Argon2id), Key-Committing AEAD, Passphrase Policy, Vault Precedents, and Rust Crates

Captured: `2026-12-27` via `search_web` grounding against IETF RFCs, NIST publications, OWASP, IACR/USENIX cryptographic literature, vendor security whitepapers, and RustSec/crates.io records.
Scope: Independent verification of `I-KDF-AND-ENTROPY`, `R-SECRET-HYGIENE-PQ`, `R-NO-CENTRAL-SERVER`, and `NF-M13` for `root-custody-recovery-ux`.

---

## `E-RFC9106-ARGON2` — IETF RFC 9106 (Argon2 Memory-Hard Function)

- **Source:** A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, IETF RFC 9106 (`rfc-editor.org`, September 2021), Section 4 (*Parameter Choice*).
- **Evidence level:** `reviewed` (exact Section 4 parameter recommendations, salt/tag sizes, and variant selection verified).
- **Verified primary claims:**
  1. **Variant:** `Argon2id` is recommended as the general-purpose hybrid combining data-independent first-pass resistance against side-channel timing attacks (`Argon2i`) and data-dependent resistance against GPU/ASIC trade-off attacks (`Argon2d`).
  2. **FIRST RECOMMENDED option** (environments with abundant memory): `m = 2^21 KiB` (**2 GiB**), `t = 1` pass, `p = 4` lanes, **128-bit (16-byte) salt**, **256-bit (32-byte) tag**.
  3. **SECOND RECOMMENDED option** (memory-constrained environments): `m = 2^16 KiB` (**64 MiB**), `t = 3` passes, `p = 4` lanes, **128-bit (16-byte) salt**, **256-bit (32-byte) tag**.

---

## `E-OWASP-PASSWORD-STORAGE` — OWASP Password Storage Cheat Sheet (Argon2id Baselines)

- **Source:** OWASP Cheat Sheet Series, *Password Storage Cheat Sheet* (`cheatsheetseries.owasp.org`).
- **Evidence level:** `reviewed` (exact equivalent Argon2id minimum parameter table verified).
- **Verified primary claims:**
  1. OWASP recommends `Argon2id` as primary password KDF with equivalent minimum baseline configurations (`p = 1`):
     - `m = 47,104 KiB` (~46 MiB), `t = 1`, `p = 1`
     - `m = 19,456 KiB` (~19 MiB), `t = 2`, `p = 1` (OWASP stated minimum baseline)
     - `m = 12,288 KiB` (~12 MiB), `t = 3`, `p = 1`
     - `m = 9,216 KiB` (~9 MiB), `t = 4`, `p = 1`
     - `m = 7,168 KiB` (~7 MiB), `t = 5`, `p = 1`
  2. Context distinction: OWASP's ~19 MiB baseline targets interactive high-concurrency web authentication servers; offline local key-wrapping vaults (rare decrypt frequency, adversary holds ciphertext offline) warrant higher memory bounds such as RFC 9106's `64 MiB, t = 3, p = 4` or above.

---

## `E-ARGON2-GROVER-PQ` — Post-Quantum / Grover Scaling of Argon2 and Symmetric Primitives

- **Sources:** NIST Post-Quantum Cryptography Security Category definitions (`csrc.nist.gov`) and quantum-resistance analyses of memory-hard password KDFs (BLAKE2b internals, Grover's quadratic search speedup).
- **Evidence level:** `abstract` (asymptotic Grover square-root bound and NIST Category 5 definition verified; concrete QRAM/quantum-circuit memory-hard cost models not independently derived here).
- **Verified primary claims:**
  1. Shor's algorithm does not apply to symmetric ciphers, sponge hashes, or Argon2 (BLAKE2b).
  2. Grover's algorithm provides at most a quadratic search speedup ($O(\sqrt{N})$), halving effective bit security of brute-force key search (`256-bit` key -> `~128-bit` quantum security = NIST Category 5).
  3. Memory-hard functions like `Argon2id` impose high quantum circuit/QRAM space-time overhead per oracle evaluation, compounding resistance alongside high-entropy passphrases (e.g., >= 78–128 bits classical entropy).

---

## `E-SP800-185-COMMITTING-AEAD` — Key-Committing AEAD (`CMT-4`) and NIST SP 800-185 (`cSHAKE256`, `KMAC256`)

- **Sources:**
  - NIST SP 800-185, *SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, and ParallelHash* (`csrc.nist.gov`, December 2016).
  - A. Albertini, T. Duong, S. Gueron, S. Kölbl, A. Luykx, S. Schmieg, *"How to Abuse and Fix Authenticated Encryption Without Key Commitment"*, IACR ePrint 2020/1456 & USENIX Security 2022 (`iacr.org`, `usenix.org`).
  - M. Bellare & V. T. Hoang, *"Efficient Schemes for Committing Authenticated Encryption"*, EUROCRYPT 2022 (`iacr.org`).
- **Evidence level:** `reviewed` for NIST SP 800-185 primitives (`cSHAKE256`, `KMAC256`) and key-commitment threat model (`CMT-1`..`CMT-4`, multi-key ciphertext ambiguity); `abstract` for formal EUROCRYPT 2022 proof reductions (full theorem proofs not locally inspected).
- **Verified primary claims:**
  1. Standard AEADs (`AES-256-GCM`, `ChaCha20-Poly1305`) do NOT provide key commitment: an adversary can craft a ciphertext valid under multiple distinct keys, enabling partitioning-oracle and cross-format/envelope substitution attacks (Albertini et al. 2020/2022).
  2. Bellare & Hoang (2022) formalize context commitment (`CMT-4`), requiring that a ciphertext uniquely binds `(Key, Nonce, Associated Data, Plaintext)`.
  3. `cSHAKE256` provides domain-separated XOF key derivation; `KMAC256` with a full 256-bit tag provides a Keccak sponge-based MAC/PRF whose collision/second-preimage resistance supports `CMT-4`-grade context binding when composed in Encrypt-then-MAC (`AES-256-CTR` + `KMAC256` authenticating the key-derived subkey context, canonical header AAD, nonce/IV, and ciphertext).

---

## `E-SP800-63B-REV4-EFF` — NIST SP 800-63B Rev. 4 (2025) and EFF Diceware Wordlist

- **Sources:** NIST SP 800-63B Rev. 4, *Digital Identity Guidelines: Authentication and Authenticator Management* (`csrc.nist.gov`, finalized mid-2025); Electronic Frontier Foundation (EFF) Long Wordlist (7,776 words = $6^5$).
- **Evidence level:** `reviewed` (exact Rev. 4 passphrase length rules, Unicode/space rules, and EFF wordlist entropy math verified).
- **Verified primary claims:**
  1. **NIST SP 800-63B Rev. 4:** Replaces legacy character-composition rules (mandatory symbols/case) with length-based guidance: minimum **15 characters** for standalone memorized secrets (8 characters with MFA); verifiers MUST support at least **64 characters**, accept spaces and full Unicode, and forbid silent truncation.
  2. **EFF 7,776-word Diceware entropy:** $\log_2(7776) \approx 12.925$ bits/word:
     - 4 words ≈ 51.7 bits; 5 words ≈ 64.6 bits; **6 words ≈ 77.5 bits**; **7 words ≈ 90.5 bits**; **8 words ≈ 103.4 bits**.

---

## `E-VAULT-PRECEDENTS` — Comparative Zero-Knowledge Vault & Recovery Precedents

- **Sources:** 1Password Security Design White Paper (`1password.com`, Two-Secret Key Derivation `2SKD` and Emergency Kit); `age` file encryption specification (passphrase mode with `scrypt`); KeePass `KDBX 4` format specification (`Argon2id` + authenticated header).
- **Evidence level:** `reviewed` (architectural split-factor and local-KDF mechanics verified).
- **Verified primary claims:**
  1. **1Password 2SKD + Emergency Kit:** Combines a locally generated **128-bit random Secret Key** with a human-memorized Account Password via key derivation (`PBKDF2-HMAC-SHA256`), neutralizing offline brute-force against weak human passphrases if ciphertext leaks. The printable Emergency Kit prints the Secret Key and leaves a **blank analog write-in box** for the Account Password (split-factor physical recovery).
  2. **KeePass `KDBX 4` & `age`:** Demonstrate server-free, portable, single-file authenticated encrypted vaults using memory-hard KDFs (`Argon2id` in KDBX 4; `scrypt` in `age`) without cloud-custodian or TEE dependencies.

---

## `E-RUSTSEC-ARGON2-CRATES` — Rust Crate Maintenance, Licensing, and Advisory Posture (`NF-M13`)

- **Sources:** `crates.io`, `docs.rs`, and RustSec Advisory Database (`rustsec.org`) checked `2026-12-27`.
- **Evidence level:** `reviewed` (crate versions, licenses, and exact 2026 RustSec advisory IDs verified).
- **Verified primary claims:**
  1. **RustCrypto `argon2` crate (`0.5.3` / `0.6.x`):** Dual-licensed `MIT OR Apache-2.0`; pure Rust; **zero direct security advisories** in RustSec as of late December 2026.
  2. **`bech32` crate (`0.11.x`, rust-bitcoin):** Licensed `MIT`; supports BIP-350 Bech32m; zero advisories found.
  3. **Critical integration advisory — `RUSTSEC-2026-0613` & `RUSTSEC-2026-0618` (`CVE-2026-115837`):** Reported in late 2026 against downstream consumers (`sequoia-openpgp`, `sqz`) where untrusted Argon2 S2K header parameters were not bounded by intake policy, allowing crafted inputs to trigger excessive RAM/CPU allocation Denial of Service. Proves mandatory pre-allocation upper/lower parameter bounds in ChainTorrent's untrusted recovery bundle decoder (`XA-01`).
