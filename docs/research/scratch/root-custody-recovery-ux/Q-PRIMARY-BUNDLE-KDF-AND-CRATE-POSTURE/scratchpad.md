# Research Scratchpad: `Q-PRIMARY-BUNDLE-KDF-AND-CRATE-POSTURE`

- **Research Area:** `root-custody-recovery-ux`
- **Step Bridged:** Step 3 — Server-free primary recovery artifact, KDF/AEAD construction, passphrase policy, and untrusted intake safety
- **Requirements & Open Interpretations Addressed:** `R-NO-CENTRAL-SERVER`, `R-NO-SILENT-FORK`, `R-SECRET-HYGIENE-PQ`, `R-PORT-COMPAT`, `I-KDF-AND-ENTROPY`, `P-TREAT-DRAFT-AS-LEAD`, `P-PQ-NATIVE-RECOVERY-PREFERENCE`, `XA-01`, `NF-M13`, `CR-07`, `ST-04`
- **Date:** 2026-12-26

## 1. Premise Check & Scope Discipline

- **Notebook Baseline Checked:** [root-custody-recovery-ux-research-notebook.md](../../../root-custody-recovery-ux-research-notebook.md) currently holds zero settled (`S-`), candidate (`C-`), excluded (`X-`), or evidence (`E-`) entries; Step 1 is closed from committed ChainTorrent sources (`ICustodyPort::RecoverRootFromHolderSeed`, `adapter-at-rest-cipher-aes-gcm`, `concrete-kdf-kmac256`, `concrete-signature-ml-dsa-87`, and workspace `Cargo.toml`). No prior settled or excluded entry is reopened.
- **Draft Lead Treatment (`P-TREAT-DRAFT-AS-LEAD`):** [Root Custody Recovery UX.md](../../../Root%20Custody%20Recovery%20UX.md) was read strictly as an unverified lead to identify the draft's Option A, Option B (`Argon2id` + `AES-256-GCM` JSON), Option C, and comparative claims so every claim could be independently tested against fetched primary sources. Zero draft claims are treated as evidence.
- **Cross-Step Handoffs Preserved:**
  - Step 2 (`Q-ECC-RISK-AND-PQ-NATIVE-POSTURE`) owns the formal ECC/AEC admissibility rule; however, every recommended primitive in Step 3 (`Argon2id`, `KMAC256`, `AES-256-GCM`, optional `ML-DSA-87`) is **strictly pure symmetric + PQ lattice with zero ECC/AEC dependency**, satisfying `P-PQ-NATIVE-RECOVERY-PREFERENCE` unconditionally regardless of how Step 2 resolves V2 seams.
  - Step 4 (`Q-OFFLINE-KIT-AND-COMPARABLES`) owns the final disposition of optional plaintext printable/checksummed offline recovery kits (`I-OFFLINE-KIT-POSTURE`) and primary-source evaluation of Option C's WebAuthn PRF / SLIP-39 comparables. Step 3 does not preempt Step 4's exclusions.
  - Step 5 (`Q-RESTORE-STATE-MACHINE-AND-QUORUM`) owns the 2-of-3 quorum ledger verification state machine (`XA-06`) that consumes the AAD metadata and recovered `SecretWrapper` material produced by Step 3's primary bundle.

## 2. Primary-Source Findings (Source Claims vs. Area Deductions)

### 2.1 RFC 9106 (Argon2) and OWASP Password Storage Guidance
- **Sourced Claims (`E-RFC9106-ARGON2`, `E-OWASP-PASSWORD-STORAGE`):**
  - RFC 9106 (September 2021) specifies `Argon2id` (`y = 2`, version `v = 0x13`) as the hybrid memory-hard variant combining data-independent first half-pass memory access (cache side-channel resistance) with data-dependent passes thereafter (GPU/ASIC time-memory trade-off resistance).
  - RFC 9106 §3.1/§4.2 mandates `m >= 8 * p` KiB (`t >= 1`, `p >= 1`), recommends **128-bit (16-byte) salt** (minimum 8 bytes) and **256-bit (32-byte) output tag**, and supports optional secret `K` and associated data `X`.
  - RFC 9106 §4/§7.4 defines two uniformly safe defaults:
    1. **1st Recommended:** `Argon2id`, `m = 2^21 KiB` (2 GiB), `t = 1`, `p = 4`, 16-byte salt, 32-byte tag.
    2. **2nd Recommended (memory-constrained):** `Argon2id`, `m = 2^16 KiB` (64 MiB), `t = 3`, `p = 4`, 16-byte salt, 32-byte tag.
  - OWASP Password Storage Cheat Sheet designates `Argon2id` as primary choice with equivalent minimum rows at `p = 1`: `47_104 KiB` (46 MiB, `t = 1`), `19_456 KiB` (19 MiB, `t = 2`, baseline minimum), `12_288 KiB` (12 MiB, `t = 3`), `9_216 KiB` (9 MiB, `t = 4`), `7_168 KiB` (7 MiB, `t = 5`).
  - OWASP lists `scrypt` only as a fallback (`N = 2^17` = 128 MiB, `r = 8`, `p = 1`), restricts `bcrypt` to legacy (72-byte password truncation limit), and restricts `PBKDF2-HMAC-SHA256` (`>= 600,000` iterations) to FIPS-140 compliance because it is not memory-hard.
- **Area Deductions:**
  - RFC 9106's 1st Recommended profile (`2 GiB`) risks OOM crashes on headless developer VMs, containers, CI devboxes, and constrained laptops (`R-CROSS-OS-SURFACE-A11Y`).
  - RFC 9106's 2nd Recommended profile (`m = 65_536 KiB` = 64 MiB, `t = 3`, `p = 4`) is safe across Windows/macOS/Linux desktops and constrained devboxes while exceeding OWASP's baseline minimum (`19 MiB, t = 2, p = 1`) by >3x memory-time product.
  - Using a **32-byte (256-bit) salt** (exceeding RFC 9106's 16-byte recommendation) and **32-byte (256-bit) output** preserves full 128-bit post-quantum collision/multi-target and Grover margins (`R-SECRET-HYGIENE-PQ`).
  - For genuinely low-memory hosts (`< 512 MiB` free RAM), an explicit opt-in constrained generation profile at `m = 19_456 KiB` (19 MiB), `t = 4`, `p = 1` (exceeding OWASP's `19 MiB, t = 2` floor by 2x passes) avoids OOM without falling below OWASP minimums.

### 2.2 NIST SP 800-63B-4, EFF Wordlists, and Offline Brute-Force Cost Analysis
- **Sourced Claims (`E-NIST-800-63B4-EFF-ENTROPY`):**
  - NIST SP 800-63B-4 (August 2025, §3.1.1) renames "memorized secrets" to "passwords", mandates **minimum 15 characters** for single-factor passwords (8 only with MFA), **prohibits (`SHALL NOT`)** character-class composition rules and periodic forced resets, recommends supporting **>= 64 characters** with all printing ASCII including spaces, and requires breach-corpus blocklisting plus **online verifier rate-limiting**.
  - EFF Long Wordlist (`7,776 = 6^5` curated words) provides `log2(7,776) = 12.9248 bits/word`: 5 words = `64.62 bits`, 6 words = `77.55 bits`, 7 words = `90.47 bits`, 8 words = `103.40 bits`.
  - Empirical Hashcat (`mode 13700`) GPU benchmarks (`lead`) report roughly `~1,700 H/s` for `Argon2id(64 MiB, t = 3)` on an NVIDIA RTX 4090 (24 GB VRAM), vs. `10^9–10^11 H/s` for fast non-memory-hard hashes.
- **Area Deductions:**
  - **Critical Online-vs-Offline Distinction:** NIST SP 800-63B-4's 15-character floor assumes an online verifier enforcing strict throttling. An exfiltrated `.ctrecovery.json` bundle has **zero online rate-limiting**.
  - At `~1,700 H/s` per RTX 4090, a 1,000-GPU cluster achieves `~1.7 × 10^6 H/s ≈ 2^45.6 guesses/year`. Expected brute-force search of a uniformly generated **6-word EFF passphrase** (`2^76.5` expected guesses) requires `~2^30.9` years (~2 billion years) classically, and `~2^20.9` years (~2 million years) even on a 1,000,000-GPU state-level cluster.
  - Under hypothetical fault-tolerant quantum Grover search (quadratic speedup, `O(sqrt(N))` sequential memory-hard oracle queries):
    - 6-word EFF (`77.55 bits`) → `~38.8` sequential memory-hard Argon2id steps (hard due to memory-hardness per step, but below 64/128-bit PQ margins);
    - 8-word EFF (`103.40 bits`) → `~51.7` sequential steps;
    - 256-bit uniform random Recovery Key (`256 bits`) → `128` sequential steps (full NIST Cat 5 PQ margin).
  - Because `.ctrecovery.json` is strictly local/private and NEVER posted on any public blockchain (`R-SECRET-HYGIENE-PQ`), an attacker gains zero public HNDL ciphertext on chain.
  - **Policy Synthesis (`I-KDF-AND-ENTROPY`):**
    1. Default backup UX generates and offers a **6-word EFF Long Wordlist passphrase** (`~77.5 bits`, CSPRNG via `entropy-port`), with an explicit selector for **8-word EFF** (`~103.4 bits`) or a **256-bit machine-generated Recovery Key** (recommended for users storing secrets in password managers who want full 128-bit PQ margin).
    2. Custom user-entered passphrases MUST enforce **>= 15 Unicode characters** (aligned with NIST SP 800-63B-4, zero composition rules, spaces and full Unicode permitted, bounded `<= 1,024` UTF-8 bytes for `XA-01`, no silent truncation), reject common/breached passwords against a compact embedded blocklist, and display a clear offline-attack warning below ~70 bits estimated entropy.
    3. Fast non-memory-hard KDFs (`KMAC256`, `PBKDF2`) are **strictly forbidden** for user-entered passphrases because GPU/ASIC cracking jumps by `10^6–10^8x`.

### 2.3 Server-Dependent Exclusions (`R-NO-CENTRAL-SERVER`) and Public-Chain HNDL Exclusion
- **Sourced Claims (`E-MATRIX-SSSS-SIGNAL-SVR2`):**
  - Matrix Secret Storage (`m.secret_storage.v1.aes-hmac-sha2`) requires a writable homeserver storing `account_data` (`m.secret_storage.key.*`, `m.secret_storage.default_key`, ciphertext blobs) and uses non-memory-hard `m.pbkdf2` in v1.
  - Signal SVR2 requires centrally operated remote servers running Intel SGX enclaves (SVR3: multi-cloud Intel SGX / AMD SEV-SNP / AWS Nitro TEEs) to rate-limit low-entropy PINs.
- **Area Deductions:**
  - Both Matrix SSSS and Signal SVR2 fail `R-NO-CENTRAL-SERVER` (`PCN-PROTOCOL-NOT-PLATFORM`, `PCN-KEY-CUSTODY`).
  - Using `Base` or `Chain_PQ` as a server-free substitute to store password-encrypted `holder_seed` blobs fails `R-SECRET-HYGIENE-PQ` by creating permanent public HNDL exposure for offline classical/quantum guessing.
  - Matrix's *explicit fresh-device identity check* is adoptable without a server by putting `(principal_id, handshake_commitment, pq_anchor_commitment)` in authenticated local bundle AAD and verifying against the 2-of-3 quorum ledger view (Step 5).

### 2.4 Local Bundle Comparables, AEAD Key Commitment, Optional `ML-DSA-87` Seal, and Local Crate Alignment
- **Sourced Claims (`E-LOCAL-BUNDLES-AND-AEAD-COMMIT`):**
  - **Ethereum Keystore V3** uses `aes-128-ctr`, `scrypt`/`pbkdf2`, and `keccak256(dk[16..32] || ciphertext)`; cleartext `address`, `version`, and `kdfparams` are **unauthenticated** (no AEAD AAD), and `AES-128` yields only 64-bit PQ Grover security.
  - **Bitwarden Password-Protected Encrypted JSON Export** uses portable JSON (`salt`, `kdfType` `0` PBKDF2 / `1` Argon2id, `kdfMemory = 64`, `kdfParallelism = 4`, `kdfIterations = 3`, `encKeyValidation_DO_NOT_EDIT`, HKDF + AES-256 + MAC).
  - **KeePassXC / KDBX 4** defaults to `Argon2id` (64 MiB baseline) and computes a **Header HMAC-SHA-256** over the entire cleartext header verified *before* payload decryption, inside a full binary/XML password-vault format.
  - **NIST SP 800-38D** (`AES-GCM`, Nov 2007) optimizes 96-bit IVs, recommends 128-bit tags, authenticates AAD via GHASH, and caps random-IV invocations per key at `2^32` (§8.3).
  - **Albertini et al. (USENIX Security 2022)** proves standard `AES-256-GCM` **lacks key commitment** (multi-key ciphertext collisions exist), fixed by explicitly committing to the key and context/AAD.
  - **NIST SP 800-185** (`KMAC256`, Dec 2016) provides a 256-bit classical / 128-bit PQ customizable PRF/MAC with built-in `"KMAC"` and caller customization-string separation.
  - **NIST FIPS 204** (`ML-DSA-87`, Aug 2024) defines Cat-5 lattice signatures with 2,592-byte public keys and 4,627-byte signatures plus explicit context `ctx`.
- **Area Deductions & Local Codebase Verification (`Cargo.toml`, `at-rest-cipher-port`, `adapter-at-rest-cipher-aes-gcm`):**
  - ChainTorrent already pins and audits `aes-gcm = "0.11.1"`, `tiny-keccak = "2.0"` (`kmac`/`cshake`), `fips204 = "0.5.2"` (`ml-dsa-87`), `zeroize = "1.9"`, `subtle = "2.6"`, and `serde_json = "1.0"` in workspace `Cargo.toml`.
  - `at-rest-cipher-port` (`IAtRestCipherPort`) models OS-bound erasable custody slots (`HolderKeyring`, `InFlightLease`, `SettledOutcomeSlot`, `PairwiseReaderSync`), NOT portable passphrase-wrapped recovery bundles. Keeping the portable recovery-bundle codec in a dedicated module/crate above `ICustodyPort` preserves **zero churn** to `custody-port`, `adapter-custody-keyring`, and `at-rest-cipher-port` (`R-PORT-COMPAT`).
  - **Closing AES-256-GCM's Key-Commitment Gap with Zero Extra Crates (Proposed Composition):**
    - Derive `ikm = Argon2id(passphrase_utf8, salt_32b, m_kib, t_cost, p_cost, 32)` (or `ikm = recovery_key_32b` in 256-bit Recovery Key mode).
    - Stretch `ikm` via `KMAC256` (`SP 800-185`) over canonical binary AAD bytes (`aad_bytes`) into two domain-separated outputs:
      1. `aead_key = KMAC256(ikm, aad_bytes, 32, b"chaintorrent.recovery-bundle.v1.aead-key")`
      2. `key_commitment = KMAC256(ikm, nonce_12b || aad_bytes, 32, b"chaintorrent.recovery-bundle.v1.key-commit")`
    - Verify `key_commitment` in constant time (`subtle::ConstantTimeEq`) alongside `AES-256-GCM` decryption (fresh random 32-byte salt + fresh random 12-byte nonce per export => strictly single-use key, far below SP 800-38D §8.3's `2^32` limit). This provides `CMT-4` key-and-AAD commitment and KDBX-4-style fast wrong-passphrase rejection before payload parsing.
  - **AEAD AAD + `KMAC256` Key-Commitment vs. Optional `ML-DSA-87` Bundle Provenance Seal:**
    - *AEAD AAD + `KMAC256` Key-Commitment (Mandatory):* Compact (~1 KiB JSON), zero public-key expansion, authenticates 100% of header identity/commitment/KDF/cipher fields once passphrase is entered.
    - *Optional Additive `ML-DSA-87` Provenance Seal:* Signed by `RootPqAnchorKey` (`ctx = "chaintorrent.recovery-bundle.v1"`) over `b"chaintorrent.recovery-bundle.v1.provenance" || aad_bytes || key_commitment || ciphertext_and_tag`. Adds 2,592 + 4,627 = 7,219 raw bytes (~9.6 KiB base64), embeds the public key whose `cSHAKE256-512` hash matches `pq_anchor_commitment`, and lets a fresh profile detect file corruption or header tampering **before** running `Argon2id` or prompting for the passphrase — with **zero ECC dependency**. Making `pq_provenance` optional (default-attached when `RootPqAnchorKey` is present on export, verified pre-KDF whenever present and failing closed on mismatch) gives pre-KDF tamper detection without breaking compact or pre-anchor exports.

### 2.5 RustCrypto `argon2` Crate Posture (`NF-M13`) and Untrusted Intake Bounds (`XA-01`)
- **Sourced Claims (`E-RUST-ARGON2-AND-RUSTSEC`):**
  - RustCrypto `argon2` (`0.5.3` / `0.6.x` track aligned with `blake2 0.11`) is actively maintained, pure Rust (`#![forbid(unsafe_code)]`), dual-licensed `MIT OR Apache-2.0`, `no_std`-compatible (`default-features = false, features = ["alloc", "zeroize"]`), and exposes raw `Argon2::hash_password_into` without needing PHC string parsing.
  - Core `argon2` has **zero open RustSec advisories**; `RUSTSEC-2019-0019` affected only `blake2 < 0.8.1` HMAC block size.
  - **`RUSTSEC-2026-0613` & `RUSTSEC-2026-0618` (`CVE-2026-115837`):** Unbounded Argon2 S2K memory/iteration parameters from untrusted OpenPGP inputs caused OOM/CPU Denial of Service in `sequoia-openpgp < 2.5.0` and `sqz < 0.2.0`.
- **Area Deductions (`XA-01` Intake Ceilings & `fuzz.md` Surface):**
  - Untrusted `.ctrecovery.json` parsing MUST enforce hard pre-allocation bounds BEFORE invoking `serde_json` or `Argon2id`:
    - `MAX_RECOVERY_BUNDLE_BYTES = 32_768` (32 KiB) pre-parse byte ceiling (covers ~1 KiB core + ~10 KiB optional `ML-DSA-87` seal with >2x headroom; blocks JSON bombs).
    - Strict flat JSON depth `<= 4`; **unknown fields refused fail-closed** per `bundle_version` (additive evolution uses `"v2"`, never ignoring unknown keys).
    - Passphrase UTF-8 intake ceiling `<= 1_024` bytes (preventing giant passphrase buffers while exceeding NIST SP 800-63B-4's >= 64-char guidance by >16x).
    - Strict Argon2id parameter admission window (refusing both OOM DoS and weak KDF downgrade):
      - `m_kib`: `19_456..=262_144` (19 MiB floor per OWASP ..= 256 MiB ceiling per `RUSTSEC-2026-0613` lesson)
      - `t_cost`: `2..=16` passes
      - `p_cost`: `1..=8` lanes, with `m_kib >= 8 * p_cost` (`RFC 9106` §3.1)
      - Combined work floor & ceiling: `38_912 <= u64::from(m_kib) * u64::from(t_cost) <= 1_048_576` KiB·passes (checked arithmetic, zero overflow)
      - `salt`: exact `32` bytes, non-zero; `nonce`: exact `12` bytes, non-zero; `key_commitment`: exact `32` bytes, non-zero
      - Decrypted plaintext framing: version byte `0x01`, `holder_seed` exact `32` bytes (non-zero), optional `publisher_derivation_seed` exact `32` bytes (non-zero, strictly matching `has_publisher_derivation_seed` AAD bit), zero trailing bytes — materialized directly into `SecretWrapper` (`SecretCustodyClass::CustodyProtected`) with `zeroize` on all transient buffers (`CR-07`).
  - **Coverage-Guided Fuzzing (`XA-01`, `fuzz.md`):** Two complementary fuzz targets in the recovery-bundle package:
    1. `fuzz_recovery_bundle_parse_and_admit`: feeds arbitrary bytes into pre-parse ceiling, JSON parser, schema/version/KDF-bound admission, canonical binary AAD encoder, and optional `ML-DSA-87` signature verifier (fast: >10k execs/s, no Argon2id latency).
    2. `fuzz_recovery_bundle_decrypt_framing`: feeds arbitrary ciphertext/header tuples past a test-only fixed-key hook into `KMAC256` key-commitment check, `AES-256-GCM` open, and decrypted plaintext framing decoder (fast: >10k execs/s, covers all AEAD & post-decrypt parsing branches).
    - Both seeded from a shrinking `proptest` generator (`arb_malformed_recovery_bundle_bytes`) covering every boundary extreme and persisted regression fixtures replayed in unit tests.

## 3. Candidate Bridge Evaluations (Step 3)

Per [candidates-and-exclusions.md](../../../../agents/standards/planning/research/candidates-and-exclusions.md), each candidate records exact source/version, mechanism, assumptions, participant lifecycle state/actions, costs, and cases examined.

### 3.1 `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC` (Recommended Primary Bridge — Refined Draft Option B)
- **Source & Version:** Proposed composition grounded in `E-RFC9106-ARGON2` (RFC 9106 v1.3 / `0x13`, Sep 2021), `E-OWASP-PASSWORD-STORAGE`, `E-NIST-800-63B4-EFF-ENTROPY` (NIST SP 800-63B-4 Aug 2025 + EFF Long Wordlist), `E-LOCAL-BUNDLES-AND-AEAD-COMMIT` (NIST SP 800-38D Nov 2007, NIST SP 800-185 Dec 2016, NIST FIPS 204 Aug 2024, Albertini et al. USENIX 2022, Bitwarden/KDBX 4 patterns), and `E-RUST-ARGON2-AND-RUSTSEC` (RustCrypto `argon2` `0.5.3`/`0.6.x`, `aes-gcm` `0.11.1`, `tiny-keccak` `2.0`, `fips204` `0.5.2`).
- **Mechanism:**
  - Portable additive-versioned UTF-8 JSON file (`.ctrecovery.json`, `bundle_version: "v1"`, pre-parse ceiling `<= 32_768` bytes, zero ECC/AEC).
  - Supports two KDF profiles under the same authenticated envelope:
    1. `argon2id_v0x13` (default): `Argon2id(v=0x13, m=65_536 KiB, t=3, p=4)` (opt-in low-RAM `m=19_456 KiB, t=4, p=1`), 32-byte CSPRNG salt, 32-byte `ikm`, driven by a default-generated 6-word EFF passphrase (`~77.5` bits) or 8-word EFF (`~103.4` bits) or custom `>= 15`-char passphrase (NIST SP 800-63B-4, no composition rules, breached-password blocklist + offline warning).
    2. `recovery_key_kmac256` (optional password-manager / max-PQ mode): 256-bit uniform random Recovery Key (`ikm = recovery_key_32b`, 128-bit PQ Grover margin, zero Argon2 latency).
  - Canonical binary AAD (`b"CT-RECOVERY-BUNDLE-AAD-V1" || deterministic_fields`) binds `bundle_version`, `principal_id_form`, `principal_id`, `signing_scheme`, `handshake_commitment_form`, `handshake_commitment`, `pq_anchor_commitment_form`, `pq_anchor_commitment`, `has_publisher_derivation_seed`, `kdf_profile`, `kdf_params`, `cipher_profile`, `nonce`, and `created_at_utc_secs`.
  - Domain-separated `KMAC256` key derivation produces `aead_key` (32 B) and `key_commitment` (32 B, verified constant-time to close Albertini et al.'s GCM key-commitment flaw).
  - Single-use `AES-256-GCM` (fresh 32-byte salt + fresh 12-byte nonce per export, 16-byte tag) wraps `[0x01 || holder_seed_32b || optional_publisher_seed_32b]`.
  - Optional additive `pq_provenance` (`ML-DSA-87`, `FIPS 204`, `ctx = "chaintorrent.recovery-bundle.v1"`) signs header + `key_commitment` + ciphertext using `RootPqAnchorKey`, allowing pre-KDF tamper detection against `pq_anchor_commitment` before prompting for the passphrase.
- **Assumptions:**
  - User stores `.ctrecovery.json` privately (password manager, encrypted drive, local/offline backup) and NEVER posts it on a public chain (`R-SECRET-HYGIENE-PQ`).
  - Passphrase (or Recovery Key) is retained separately from or securely inside a user-controlled vault (`P-HOLDER-LIABILITY`).
  - Host OS provides `>= 64 MiB` free RAM for default profile (`>= 19 MiB` for constrained profile) and cryptographic entropy via `entropy-port`.
  - Exact `argon2` crate SemVer passes live `cargo audit` / `cargo deny` at implementation admission (`NF-M13`).
- **Participants & Lifecycle Events:**
  - *Holder (`DeviceRole::Root` user):*
    - **Backup:** Authorizes export via `XA-02` local presence (Step 7); accepts generated 6-word/8-word EFF passphrase (or 256-bit Recovery Key, or enters custom `>= 15`-char passphrase); saves `.ctrecovery.json` to user-chosen destination (excluded from `ST-04` settings exports).
    - **Storage / Idle:** Holds `.ctrecovery.json` and passphrase; no ChainTorrent server holds any copy (`R-NO-CENTRAL-SERVER`).
    - **Fresh-Profile Restore (same or cross-OS):** Supplies `.ctrecovery.json` + passphrase via `XA-02` presence surface; confirms verified identity metadata & quorum state (Step 5).
    - **Rotation / Re-export:** Re-exports new `.ctrecovery.json` with fresh salt/nonce after `ExplicitRotation` (`ML-DSA-87`) or passphrase change.
  - *ChainTorrent Recovery Codec (`apps/daemon` shared Rust library, strictly above `ICustodyPort`):*
    - **Backup:** Reads `holder_seed` (and optional `publisher_derivation_seed`) from `ICustodyPort` (`DeviceRole::Root` only, `MemoryOnly` excluded); draws fresh salt & nonce from `entropy-port`; computes `Argon2id` + `KMAC256` + `AES-256-GCM` (+ optional `ML-DSA-87` provenance seal); performs in-memory setup round-trip decrypt verification; zeroizes all transient keys/passphrases (`CR-07`).
    - **Restore:** Enforces `<= 32 KiB` pre-parse ceiling, JSON depth `<= 4`, unknown-field refusal, KDF parameter floor/ceiling bounds; if `pq_provenance` present, verifies `cSHAKE256-512(pk) == pq_anchor_commitment` and `ML-DSA-87` signature pre-KDF; runs bounded `Argon2id` + `KMAC256` constant-time `key_commitment` check + `AES-256-GCM` open; parses fixed-width payload directly into `SecretWrapper`; zeroizes transient buffers; hands `SecretWrapper` + AAD metadata to Step 5 quorum check and `ICustodyPort::RecoverRootFromHolderSeed`.
  - *`ICustodyPort` / `adapter-custody-keyring` & `at-rest-cipher-port`:*
    - Holds OS-keystore-wrapped custody blobs locally; experiences **zero API or schema churn** (`R-PORT-COMPAT`).
  - *Public Ledger (`Base` / `Chain_PQ`):*
    - Holds only public identity commitments and encrypted entitlement envelopes (`E_n`), NEVER `.ctrecovery.json` ciphertext (`R-SECRET-HYGIENE-PQ`).
- **Costs:**
  - Bundle size: ~1.0–1.5 KiB JSON without `pq_provenance`; ~10.8–11.5 KiB JSON with optional `ML-DSA-87` provenance seal.
  - Runtime memory/time: 64 MiB RAM, ~150–400 ms unmeasured estimate on desktop (`m=65_536, t=3, p=4`); 19 MiB RAM on constrained profile (`m=19_456, t=4, p=1`); <1 ms in 256-bit Recovery Key mode.
  - Supply chain: adds exactly **one** pure-Rust, `#![forbid(unsafe_code)]`, MIT/Apache-2.0 crate (`argon2`) to workspace `Cargo.toml`; zero new AEAD, KDF, signature, or JSON crates.
- **Cases Examined:** Normal desktop backup/restore; cross-OS transfer (macOS ↔ Linux ↔ Windows); low-memory container/devbox (`19 MiB` floor); wrong passphrase (constant-time `key_commitment` failure before decrypt); tampered cleartext `principal_id` or `pq_anchor_commitment` (detected pre-KDF via optional `ML-DSA-87` seal AND post-KDF via AAD + `key_commitment`); multi-key GCM collision attack (blocked by `KMAC256` `key_commitment`); malicious OOM/CPU DoS bundle (`m > 256 MiB`, `m*t > 1 GiB·pass`, >32 KiB JSON, deep nesting — rejected pre-allocation); KDF downgrade bundle (`m < 19 MiB` or `t < 2` — rejected); optional `publisher_derivation_seed` absent vs. present.

### 3.2 `C-RECOVERY-BUNDLE-SCRYPT-AES256GCM` (Viable Fallback — Dominated by Argon2id)
- **Source & Version:** `E-OWASP-PASSWORD-STORAGE` (`scrypt`, RFC 7914: `N = 2^17` = 128 MiB, `r = 8`, `p = 1`) + `E-LOCAL-BUNDLES-AND-AEAD-COMMIT` (`AES-256-GCM` + `KMAC256`).
- **Mechanism:** Identical `.ctrecovery.json` envelope, canonical AAD, `KMAC256` key-commitment, and `AES-256-GCM` wrapping as `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC`, substituting `scrypt` for `Argon2id`.
- **Assumptions:** Same private-storage, entropy, and bounded-intake assumptions; requires adding RustCrypto `scrypt` crate.
- **Participants & Lifecycle Events:** Identical participant lifecycle to `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC`.
- **Costs:** Requires **128 MiB RAM** (2x `Argon2id`'s 64 MiB RFC 9106 2nd recommendation) for OWASP baseline defense; lacks `Argon2id`'s data-independent first half-pass side-channel resistance; still adds one new external Rust crate (`scrypt`).
- **Cases Examined:** Compared against `Argon2id` on memory footprint, OWASP preference order, side-channel resistance, and crate count. Strictly dominated by `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC`; retained as documented fallback only if an unforeseeable advisory blocks `argon2`.

### 3.3 `C-RECOVERY-KEY-ONLY-KMAC256-AES256GCM` (Zero-New-Crate Pure-Symmetric Mode)
- **Source & Version:** `E-LOCAL-BUNDLES-AND-AEAD-COMMIT` (`NIST SP 800-185` `KMAC256` + `NIST SP 800-38D` `AES-256-GCM`) using existing ChainTorrent `concrete-kdf-kmac256` (`tiny-keccak 2.0`) and `aes-gcm 0.11.1`.
- **Mechanism:** Encrypts `.ctrecovery.json` using strictly a machine-generated **256-bit uniform random Recovery Key** (`ikm`) stretched via `KMAC256` (no human-chosen passphrase allowed).
- **Assumptions:** User stores a 256-bit random key string (e.g., grouped Bech32m/Base32) in a password manager or offline medium and never chooses a memorable passphrase.
- **Participants & Lifecycle Events:** Same bundle/custody participants as `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC`, except Holder cannot enter a memorable passphrase and must store/transcribe a 256-bit random token.
- **Costs:** **Zero new Rust crates** (`NF-M13` minimal); <1 ms derivation; full 128-bit PQ Grover margin; **UX cost:** forces every developer to manage an unmemorable 256-bit random token even when they want a memorable passphrase.
- **Cases Examined:** Evaluated both as sole primary mode (high UX friction if passphrases are banned) and as a second KDF profile (`recovery_key_kmac256`) inside `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC` (strictly superior composition: gives password-manager users full 128-bit PQ margin without removing passphrase ergonomics).

### 3.4 `C-OPTION-A-PLAIN-MNEMONIC-ONLY` (Re-Testing Draft Option A — Handoff to Step 4)
- **Source & Version:** Unverified lead in `Root Custody Recovery UX.md` Option A (24-word mnemonic / Bech32m plaintext seed without encrypted bundle); primary-source mnemonic/Bech32m evaluation owned by Step 4 (`Q-OFFLINE-KIT-AND-COMPARABLES`).
- **Mechanism:** Encodes 256-bit `holder_seed` directly as a plaintext 24-word checksummed phrase or Bech32m string with no KDF/AEAD wrapping.
- **Assumptions:** User physically safeguards plaintext seed material against photography, cloud-folder sync, and local malware.
- **Participants & Lifecycle Events:** Holder writes/prints plaintext seed at backup and re-types 24 words on fresh-profile restore; daemon decodes seed directly into `SecretWrapper` and relies exclusively on Step 5's quorum lookup (no authenticated AAD metadata in raw seed).
- **Costs:** Zero KDF crate, zero forgotten-passphrase risk; **severe Step 3 gaps as *primary* mechanism:** plaintext bearer exposure on disk/PDF/clipboard (`R-SECRET-HYGIENE-PQ`), zero authenticated `principal_id`/`pq_anchor_commitment` AAD envelope (`R-NO-SILENT-FORK`), and high transcription friction (`R-ONBOARDING-CACHE-ONLY`).
- **Cases Examined:** Evaluated strictly as a *primary* recovery mechanism (dominated by `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC`). Whether it remains admissible as an *optional secondary* offline kit is left strictly open for Step 4 (`I-OFFLINE-KIT-POSTURE`).

## 4. Missing Evidence, Unmeasured Quantities, and Step Handoffs

Stated plainly per [evidence.md](../../../../agents/standards/planning/research/evidence.md):
1. **Unverified Live Lockfile Resolution (`NF-M13`):** Exact SemVer resolution of RustCrypto `argon2` (`0.5.3` vs. `0.6.x`) and its transitive dependency tree (`blake2`, `zeroize = "1.9"`) against ChainTorrent's `Cargo.lock` (`edition = "2024"`, `rust-version = "1.98"`) was not executed in this document-view run (terminal denied by policy) and MUST be verified by `cargo audit` and `cargo deny` before implementation admission.
2. **Unmeasured Cross-Host Argon2id Wall-Clock Latency:** Execution timing of `Argon2id(m=65_536 KiB, t=3, p=4)` and `Argon2id(m=19_456 KiB, t=4, p=1)` on target Windows, macOS, Linux, and low-RAM CI hosts is estimated (~150–400 ms), not locally benchmarked; actual timings should be measured during implementation calibration.
3. **GPU Cracking Rate Is Hardware- and Epoch-Specific (`lead`):** The `~1,700 H/s` RTX 4090 Argon2id benchmark is an order-of-magnitude `lead`; future VRAM-rich GPUs/ASICs will scale throughput, reinforcing the recommendation to offer 8-word EFF (`~103.4` bits) and 256-bit Recovery Key modes alongside the 6-word EFF default (`~77.5` bits).
4. **Deferred to Other Queue Questions (Not Decided Here):**
   - Step 2 (`Q-ECC-RISK-AND-PQ-NATIVE-POSTURE`): formal ECC/AEC risk ruling (Step 3's primary bundle already uses **zero ECC/AEC**).
   - Step 4 (`Q-OFFLINE-KIT-AND-COMPARABLES`): plaintext vs. encrypted/analog-box offline kits (`I-OFFLINE-KIT-POSTURE`), BIP-39/SLIP-39, 1Password/Proton kits, WebAuthn PRF (Draft Option C), and V2 seams.
   - Step 5 (`Q-RESTORE-STATE-MACHINE-AND-QUORUM`): pre-binding backups, 2-of-3 quorum verification (`XA-06`), `ExplicitRotation` (`ML-DSA-87`), and `> 256` envelope batching.

## 5. Answer and Proposed Integration Entries

### Answer to `Q-PRIMARY-BUNDLE-KDF-AND-CRATE-POSTURE`

Primary-source verification confirms **a refined version of Draft Option B (`C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC`)** as the primary server-free recovery artifact bridging Step 3, while tightening four critical weaknesses left unaddressed in the unverified draft (`P-TREAT-DRAFT-AS-LEAD`):

1. **Primary Artifact & Cryptographic Construction (Pure Symmetric + Optional PQ Lattice, Zero ECC/AEC):**
   - Portable, additive-versioned UTF-8 JSON file (`.ctrecovery.json`, `bundle_version: "v1"`, strictly local/private, **never** stored on `Base` or `Chain_PQ` per `R-SECRET-HYGIENE-PQ`, excluded from `ST-04` settings exports).
   - **Two KDF Profiles in One Authenticated Envelope:**
     - `argon2id_v0x13` (default): `Argon2id` (`RFC 9106`, `v = 0x13`, `m = 65_536 KiB` = 64 MiB, `t = 3`, `p = 4`, 32-byte CSPRNG salt, 32-byte `ikm`, matching RFC 9106 §7.4's 2nd Recommended Option and exceeding OWASP minimums by >3x; opt-in constrained-RAM profile `m = 19_456 KiB`, `t = 4`, `p = 1`).
     - `recovery_key_kmac256` (optional max-PQ / password-manager mode): 256-bit uniform random Recovery Key (`ikm = recovery_key_32b`, 128-bit PQ Grover margin).
   - **Closing AES-GCM Key Commitment (`E-LOCAL-BUNDLES-AND-AEAD-COMMIT`):** Standard `AES-256-GCM` lacks key commitment (Albertini et al., USENIX 2022). Using ChainTorrent's already-committed `KMAC256` (`SP 800-185`), stretch `ikm` over canonical binary AAD (`b"CT-RECOVERY-BUNDLE-AAD-V1" || deterministic_header_fields`) into domain-separated `aead_key` (32 B) and `key_commitment` (32 B, checked constant-time via `subtle`), then seal `[0x01 || holder_seed_32b || optional_publisher_seed_32b]` with single-use `AES-256-GCM` (`SP 800-38D`, fresh 96-bit nonce, 128-bit tag).
   - **Optional Additive `ML-DSA-87` (`FIPS 204`) Pre-KDF Provenance Seal:** When `RootPqAnchorKey` is available at backup, attach `pq_provenance` (`ML-DSA-87`, `ctx = "chaintorrent.recovery-bundle.v1"`, ~7.2 KiB raw / ~9.6 KiB base64) signing `aad_bytes || key_commitment || ciphertext_and_tag`. Verified *before* running `Argon2id` or prompting for the passphrase whenever present, enabling pre-KDF tamper detection with zero ECC dependency.
2. **Passphrase Policy (`I-KDF-AND-ENTROPY`):**
   - Default UX generates a **6-word EFF Long Wordlist passphrase** (`~77.5` bits, `entropy-port` CSPRNG; classically infeasible against a 1,000-RTX-4090 cluster under `Argon2id(64 MiB, t=3, p=4)`), with explicit selection for **8-word EFF** (`~103.4` bits) or **256-bit Recovery Key** (128-bit PQ Grover margin).
   - Custom passphrases follow **NIST SP 800-63B-4** (Aug 2025): **>= 15 Unicode characters**, zero composition rules, spaces and Unicode permitted, `<= 1_024` UTF-8 bytes, no silent truncation, plus embedded breached-password blocklist and visible offline-attack warning below ~70 bits estimated entropy (closing NIST 800-63B-4's online-rate-limiting gap).
3. **Hard `XA-01` Untrusted Intake Bounds & Coverage-Guided Fuzzing (`RUSTSEC-2026-0613` Lesson):**
   - Pre-parse byte ceiling `MAX_RECOVERY_BUNDLE_BYTES = 32_768`; JSON nesting depth `<= 4`; unknown fields refused fail-closed per version; Argon2id admission window `m_kib in 19_456..=262_144`, `t_cost in 2..=16`, `p_cost in 1..=8`, `m_kib >= 8 * p_cost`, checked work product `38_912 <= m_kib * t_cost <= 1_048_576` KiB·passes; non-zero fixed-width salt (32 B), nonce (12 B), key commitment (32 B), and seeds (32 B).
   - Two fast coverage-guided fuzz targets (`fuzz_recovery_bundle_parse_and_admit` and `fuzz_recovery_bundle_decrypt_framing`) seeded from `arb_malformed_recovery_bundle_bytes` with persisted regression fixtures (`fuzz.md`).
4. **Rust Crate Posture (`NF-M13`) & Zero Port Churn (`R-PORT-COMPAT`):**
   - Adds exactly **one** new external crate: RustCrypto `argon2` (pure Rust, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`, `default-features = false, features = ["alloc", "zeroize"]`, raw `Argon2::hash_password_into`, zero open RustSec advisories), reusing workspace `aes-gcm` (`0.11.1`), `tiny-keccak` (`2.0`), `fips204` (`0.5.2`), `zeroize` (`1.9`), `subtle` (`2.6`), and `serde_json` (`1.0`). Live `cargo audit`/`cargo deny` SemVer check (`0.5.3` vs. `0.6.x`) required at implementation admission.
   - Zero API or schema churn to `custody-port`, `adapter-custody-keyring`, or `at-rest-cipher-port` (the recovery bundle codec sits strictly above `ICustodyPort::RecoverRootFromHolderSeed`).
5. **Verified Exclusions:** Matrix SSSS (`X-MATRIX-SSSS-HOMESERVER`), Signal SVR2 (`X-SIGNAL-SVR2-TEE-ENCLAVE`), public-chain encrypted seed blobs (`X-PUBLIC-CHAIN-ENCRYPTED-SEED-BLOB`), Ethereum Keystore V3 as specified (`X-ETH-KEYSTORE-V3-AS-SPECIFIED`), direct `KMAC256`/`PBKDF2` passphrase stretching (`X-PASSPHRASE-KMAC256-OR-PBKDF2-DIRECT`), unbounded Argon2 intake (`X-UNBOUNDED-ARGON2-INTAKE`), and raw KeePassXC KDBX 4 format (`X-KEEPASSXC-KDBX4-FORMAT`).

---

### Proposed Evidence Entries (`E-`)

| ID | Primary source | Level | Evidence and use |
| --- | --- | --- | --- |
| `E-RFC9106-ARGON2` | [rcr-kdf-rfc9106-argon2.md](../../../papers/rcr-kdf-rfc9106-argon2.md) — RFC 9106 (Biryukov et al., Sep 2021, `https://www.rfc-editor.org/rfc/rfc9106`) | `reviewed` | Establishes `Argon2id` (`v=0x13`), `m >= 8*p`, 1st recommended (`2 GiB, t=1, p=4`) vs. 2nd recommended (`64 MiB, t=3, p=4`), 128-bit+ salt, 256-bit tag, and BLAKE2b / memory-hard PQ properties. |
| `E-OWASP-PASSWORD-STORAGE` | [rcr-kdf-owasp-password-storage.md](../../../papers/rcr-kdf-owasp-password-storage.md) — OWASP Password Storage Cheat Sheet (`https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html`) | `reviewed` | Confirms `Argon2id` dominates `scrypt` (`128 MiB`), `bcrypt` (72-byte cap), and `PBKDF2` (`600k` non-memory-hard), and fixes low-RAM minimum floor (`19 MiB, t=2, p=1`). |
| `E-NIST-800-63B4-EFF-ENTROPY` | [rcr-kdf-nist-800-63b4-and-eff-wordlists.md](../../../papers/rcr-kdf-nist-800-63b4-and-eff-wordlists.md) — NIST SP 800-63B-4 (Aug 2025, `10.6028/NIST.SP.800-63B-4`), EFF Long Wordlist (`https://www.eff.org/dice`), RTX 4090 Hashcat benchmark (`lead`) | `reviewed` (NIST/EFF); `lead` (GPU H/s) | Grounds 15-char custom passphrase floor, zero composition rules, spaces/Unicode support, online-vs-offline rate-limiting gap, EFF 6-word (`77.5` bits) / 8-word (`103.4` bits) vs. 256-bit key offline and Grover cost bounds. |
| `E-MATRIX-SSSS-SIGNAL-SVR2` | [rcr-kdf-server-exclusions-matrix-signal.md](../../../papers/rcr-kdf-server-exclusions-matrix-signal.md) — Matrix Client-Server API SSSS (`https://spec.matrix.org/latest/client-server-api/#secret-storage`), Signal SVR2 (`https://signal.org/blog/secure-value-recovery/`, `github.com/signalapp/SecureValueRecovery2`) | `reviewed` | Verifies homeserver `account_data` + `m.pbkdf2` dependency in Matrix SSSS and centralized Intel SGX / multi-cloud TEE dependency in Signal SVR2/SVR3, grounding `R-NO-CENTRAL-SERVER` exclusions. |
| `E-LOCAL-BUNDLES-AND-AEAD-COMMIT` | [rcr-kdf-local-bundles-eth-bitwarden-keepassxc.md](../../../papers/rcr-kdf-local-bundles-eth-bitwarden-keepassxc.md) — ETH Keystore V3, Bitwarden JSON Export, KeePassXC KDBX 4, NIST SP 800-38D (Nov 2007), NIST SP 800-185 (Dec 2016), FIPS 204 (Aug 2024), Albertini et al. (USENIX 2022) | `reviewed` | Grounds Keystore V3 flaws (`AES-128-CTR`, unauthenticated `address`), Bitwarden/KDBX 4 portable Argon2id + header-auth patterns, `AES-256-GCM` key-commitment fix via `KMAC256`, and optional `ML-DSA-87` seal sizing (`2,592` B pk, `4,627` B sig). |
| `E-RUST-ARGON2-AND-RUSTSEC` | [rcr-kdf-rust-argon2-and-rustsec.md](../../../papers/rcr-kdf-rust-argon2-and-rustsec.md) — RustCrypto `argon2` (`crates.io/crates/argon2`), RustSec `RUSTSEC-2019-0019`, `RUSTSEC-2026-0613`, `RUSTSEC-2026-0618` | `reviewed` (crate/RustSec); `lead` (live `Cargo.lock`) | Verifies RustCrypto `argon2` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`, `no_std`/`alloc`/`zeroize`, `hash_password_into`, zero open advisories) and `RUSTSEC-2026-0613` OOM DoS motivating hard `XA-01` KDF ceilings. |

---

### Proposed Candidate Entries (`C-`)

| ID | Mechanism & source | Disposition for Step 3 |
| --- | --- | --- |
| `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC` | Portable additive-versioned `.ctrecovery.json` (`v1`) with `Argon2id` (`64 MiB, t=3, p=4`; opt-in `19 MiB, t=4, p=1`) + optional `256-bit` `recovery_key_kmac256` mode → `KMAC256` key-split & `CMT-4` `key_commitment` + single-use `AES-256-GCM` over canonical binary AAD + optional pre-KDF `ML-DSA-87` provenance seal (`E-RFC9106-ARGON2`, `E-OWASP-PASSWORD-STORAGE`, `E-NIST-800-63B4-EFF-ENTROPY`, `E-LOCAL-BUNDLES-AND-AEAD-COMMIT`, `E-RUST-ARGON2-AND-RUSTSEC`). | **Selected primary bridge for Step 3** (pure symmetric + optional PQ lattice, zero ECC, zero `custody-port` / `at-rest-cipher-port` churn, `XA-01` bounded & fuzzable). |
| `C-RECOVERY-BUNDLE-SCRYPT-AES256GCM` | Same `.ctrecovery.json` envelope using `scrypt` (`N=2^17` = 128 MiB, `r=8, p=1`) instead of `Argon2id` (`E-OWASP-PASSWORD-STORAGE`). | Retained as documented fallback; dominated by `Argon2id` (2x RAM, lacks data-independent first half-pass, still adds one crate). |
| `C-RECOVERY-KEY-ONLY-KMAC256-AES256GCM` | Zero-new-crate `.ctrecovery.json` accepting strictly a 256-bit uniform random Recovery Key stretched via `KMAC256` (`E-LOCAL-BUNDLES-AND-AEAD-COMMIT`). | Folded into `C-RECOVERY-BUNDLE-ARGON2ID-AES256GCM-KMAC` as optional `recovery_key_kmac256` KDF profile; rejected as sole mode due to human-passphrase UX friction. |
| `C-OPTION-A-PLAIN-MNEMONIC-ONLY` | Plaintext 24-word mnemonic / Bech32m seed without encrypted bundle (Draft Option A lead). | Dominated as *primary* artifact (bearer leak, zero authenticated AAD metadata, high transcription friction); optional secondary offline-kit disposition deferred to Step 4 (`Q-OFFLINE-KIT-AND-COMPARABLES`). |

---

### Proposed Exclusion Entries (`X-`)

| ID | Method or assumption | Disposition and reason | Reopen only if |
| --- | --- | --- | --- |
| `X-MATRIX-SSSS-HOMESERVER` | Matrix Secret Storage (`m.secret_storage.v1.aes-hmac-sha2`, homeserver `account_data`, `m.pbkdf2`; `E-MATRIX-SSSS-SIGNAL-SVR2`) | **Excluded:** Fails `R-NO-CENTRAL-SERVER` (mandates writable homeserver) and uses non-memory-hard `PBKDF2` in v1. | Owner revokes `R-NO-CENTRAL-SERVER` (`PCN-PROTOCOL-NOT-PLATFORM`). |
| `X-SIGNAL-SVR2-TEE-ENCLAVE` | Signal SVR2/SVR3 server-side Intel SGX / multi-cloud TEE PIN rate-limiting (`E-MATRIX-SSSS-SIGNAL-SVR2`) | **Excluded:** Fails `R-NO-CENTRAL-SERVER` on both centralized server cluster and proprietary TEE/HSM enclave dependency. | Owner revokes `R-NO-CENTRAL-SERVER` (`PCN-PROTOCOL-NOT-PLATFORM`, `PCN-KEY-CUSTODY`). |
| `X-PUBLIC-CHAIN-ENCRYPTED-SEED-BLOB` | Storing password-encrypted `holder_seed` ciphertext blobs on `Base` or `Chain_PQ` (`E-MATRIX-SSSS-SIGNAL-SVR2`, `E-NIST-800-63B4-EFF-ENTROPY`) | **Excluded:** Fails `R-SECRET-HYGIENE-PQ` by exposing password-derived ciphertext permanently on a public ledger to unconstrained classical and quantum HNDL offline brute-force. | Owner revokes `R-SECRET-HYGIENE-PQ` HNDL prohibition. |
| `X-ETH-KEYSTORE-V3-AS-SPECIFIED` | Ethereum Web3 Secret Storage V3 (`aes-128-ctr` + `keccak256` MAC + unauthenticated `address`; `E-LOCAL-BUNDLES-AND-AEAD-COMMIT`) | **Excluded:** Fails `R-SECRET-HYGIENE-PQ` (`AES-128` has only 64-bit PQ Grover security) and `R-NO-SILENT-FORK` (`address` and `kdfparams` lack AEAD AAD authentication). | A standardized V4+ upgrades to Cat-5 key-committing AEAD with full metadata AAD. |
| `X-PASSPHRASE-KMAC256-OR-PBKDF2-DIRECT` | Stretching human-chosen passphrases directly with `KMAC256` (`SP 800-185`) or `PBKDF2` (`E-OWASP-PASSWORD-STORAGE`, `E-NIST-800-63B4-EFF-ENTROPY`) | **Excluded:** Fails `R-SECRET-HYGIENE-PQ`; non-memory-hard KDFs allow `10^6–10^8x` faster GPU/ASIC offline cracking against offline recovery files. | Never for human passphrases (admissible only for >= 256-bit uniform random machine keys under `recovery_key_kmac256`). |
| `X-UNBOUNDED-ARGON2-INTAKE` | Passing untrusted bundle `m_kib`, `t_cost`, `p_cost`, or arbitrary JSON sizes directly to `Argon2id` (`E-RUST-ARGON2-AND-RUSTSEC`) | **Excluded:** Fails `R-SECRET-HYGIENE-PQ` (`XA-01`) via OOM/CPU Denial of Service as proven by `RUSTSEC-2026-0613` / `RUSTSEC-2026-0618`. | Never (unbounded untrusted resource allocation violates `XA-01`). |
| `X-KEEPASSXC-KDBX4-FORMAT` | Adopting KeePassXC's full KDBX 4 binary/compressed-XML database format directly as the primary bundle (`E-LOCAL-BUNDLES-AND-AEAD-COMMIT`) | **Excluded:** Fails `R-SECRET-HYGIENE-PQ` (`XA-01`, `NF-M13`) by introducing an unnecessary general-purpose binary/XML vault parser surface; its header-auth-before-decrypt lesson is adopted cleanly inside `.ctrecovery.json`. | ChainTorrent decides to ship a general-purpose KDBX password manager. |

---

### Proposed Settled Reasoning Entries (`S-`)

| ID | Conclusion | Limit of the conclusion and reopening condition |
| --- | --- | --- |
| `S-PRIMARY-BUNDLE-FORMAT-AND-AEAD-COMMIT` | Primary server-free recovery artifact is a local, additive-versioned `.ctrecovery.json` (`v1`, `<= 32_768` B, zero ECC, excluded from `ST-04` and public chains) sealing `[0x01 || holder_seed_32b || optional_publisher_seed_32b]` with single-use `AES-256-GCM` (`SP 800-38D`), canonical binary AAD (`b"CT-RECOVERY-BUNDLE-AAD-V1"`), `KMAC256` (`SP 800-185`) `aead_key` + constant-time `key_commitment` (`E-LOCAL-BUNDLES-AND-AEAD-COMMIT`), and optional pre-KDF `ML-DSA-87` seal, with zero `custody-port`/`at-rest-cipher-port` churn (`R-PORT-COMPAT`). | Covers primary encrypted bundle only; offline kit posture remains open in Step 4 (`I-OFFLINE-KIT-POSTURE`). Reopen if `AES-256-GCM`/`KMAC256`/`ML-DSA-87` breaks or Step 2/5 adds a conflicting field. |
| `S-ARGON2ID-KDF-BOUNDS-AND-PASSPHRASE-POLICY` | Resolves `I-KDF-AND-ENTROPY`: default `Argon2id` (`RFC 9106` `v=0x13`, `64 MiB`, `t=3`, `p=4`, 32 B salt/output; opt-in low-RAM `19 MiB`, `t=4`, `p=1`) plus optional 256-bit `recovery_key_kmac256` profile (`E-RFC9106-ARGON2`, `E-OWASP-PASSWORD-STORAGE`). Default generates 6-word EFF passphrase (`~77.5` bits) with 8-word (`~103.4` bits) and 256-bit key options; custom passphrases enforce NIST SP 800-63B-4 `>= 15` chars, zero composition rules, `<= 1_024` B UTF-8, blocklist, and `< 70`-bit offline warnings (`E-NIST-800-63B4-EFF-ENTROPY`). | Cross-host Argon2id latency and GPU scaling need calibration measurement. Reopen if NIST/OWASP/IRTF deprecates `Argon2id` or raises RAM floors above `64 MiB`, or if latency exceeds 2 s on target hosts. |
| `S-INTAKE-BOUNDS-FUZZ-AND-CRATE-POSTURE` | Untrusted `.ctrecovery.json` intake enforces `<= 32_768` B ceiling, JSON depth `<= 4`, unknown-field refusal, Argon2id bounds (`m in 19_456..=262_144`, `t in 2..=16`, `p in 1..=8`, `m >= 8*p`, `38_912 <= m*t <= 1_048_576`), and two fast fuzz targets seeded from shrinking malformed generators (`XA-01`, `E-RUST-ARGON2-AND-RUSTSEC`). Adds one crate: RustCrypto `argon2` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`, `alloc`+`zeroize`, `hash_password_into`), reusing workspace `aes-gcm`, `tiny-keccak`, `fips204`, `zeroize`, `subtle`, `serde_json`. | Live `cargo audit`/`cargo deny` SemVer check (`0.5.3` vs. `0.6.x`) against `Cargo.lock` runs at implementation admission (`NF-M13`). Reopen if an advisory hits `argon2`/`blake2` (fallback: `scrypt` or `recovery_key_kmac256`). |


