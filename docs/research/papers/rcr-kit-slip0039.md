# Primary Source Capture: SLIP-0039 (Shamir's Secret-Sharing for Mnemonic Codes)

- **Capture ID:** `E-KIT-SLIP39`
- **Question:** `Q-OFFLINE-KIT-AND-COMPARABLES` (`root-custody-recovery-ux`, Step 4)
- **Captured Date:** 2026-12-26 (verified via web search against SatoshiLabs SLIPs repository and official SLIP-0039 docs)
- **Evidence Level:** `reviewed` (binary share layout, RS1024 checksum bounds, GF(256) secret sharing, 4-round Feistel master-secret encryption, and 128-bit vs. 256-bit word counts verified against primary specification)

---

## 1. Source Identity
- **Title:** SLIP-0039: Shamir's Secret-Sharing for Mnemonic Codes
- **Type / Status:** Standard / Final
- **Authors:** Pavol Rusnak, Andrew Kozlik, Ondrej Vejpustek, Tomas Susanka, Marek Palatinus, Jochen Hoenicke
- **Created:** 2017-12-18 (subsequently revised to add the extendable backup flag `ext`)
- **Canonical URL:** https://github.com/satoshilabs/slips/blob/master/slip-0039.md
- **Passages / Sections Examined:** *Metadata*, *Wordlist*, *Format of the Share Mnemonic*, *Encryption of the Master Secret*, *Shamir's Secret Sharing*, *RS1024 Checksum*

---

## 2. Sourced Specification Facts

### 2.1 Cryptographic Basis (Information-Theoretic + Pure Symmetric)
1. **Threshold Splitting:** Uses Shamir's Secret Sharing over the finite field `GF(256)` (the same byte-oriented Galois field used in AES).
   - **Security Guarantee:** Information-theoretic security — any set of shares below the configured threshold reveals zero information about the encrypted master secret.
   - **Two-Level Hierarchy:** Supports group-of-groups threshold schemes (up to 16 groups, up to 16 members per group).
2. **Master Secret Encryption (Passphrase Layer):**
   - Before Shamir splitting, the master secret (`MS`) is encrypted into an Encrypted Master Secret (`EMS`) using a **4-round Luby-Rackoff Feistel network** (wide-block pseudorandom permutation).
   - Each Feistel round uses `PBKDF2-HMAC-SHA256` as its round function.
   - Total PBKDF2 iterations across the 4 rounds are `10000 * 2^e` (`2500 * 2^e` per round), parameterized by the 4-bit iteration exponent `e`.
   - **Passphrase Derivation Behavior:** Because the 4-round Feistel network is a bijection on bitstrings, decrypting `EMS` with *any* passphrase succeeds syntactically without raising an integrity error and yields a different master secret (plausible deniability, identical in silent-fork behavior to BIP-0039 unless externally authenticated).
3. **ECC/AEC Dependency:** **Zero.** SLIP-0039 relies exclusively on `GF(256)` polynomial interpolation, `PBKDF2-HMAC-SHA256`, and `RS1024` Reed-Solomon checksums over `GF(1024)`.

### 2.2 Wordlist and RS1024 Checksum
1. **Wordlist:** `1,024` English words (`10` bits per word), curated so that:
   - The minimum **Damerau-Levenshtein distance** between any two words is at least `2` (reducing single-edit transcription and spelling confusion).
   - Every word has a unique 4-letter prefix.
2. **RS1024 Checksum:**
   - Appends a **3-word (`30`-bit)** Reed-Solomon checksum over `GF(1024)` to every share.
   - **Error Detection Guarantee:** Guarantees detection of any error affecting **up to 3 words** per share (and can locate a single erroneous word).
   - Random undetected error probability is `<= 2^-30` (`< 10^-9`).

### 2.3 Binary Share Layout and Word Counts
Every share packs the following fields into 10-bit words:
- `15` bits: Random identifier (`id`), identical across all shares of a set to prevent mixing unrelated backup sets.
- `1` bit: Extendable backup flag (`ext`). When `ext = 0`, `id` is bound into the Feistel PBKDF2 salt; when `ext = 1`, `id` is excluded from the salt so additional share sets can be generated later for the same master secret and passphrase.
- `4` bits: Iteration exponent (`e`), setting total PBKDF2 iterations to `10000 * 2^e`.
- `4` bits: Group index (`GI`, `0..15`).
- `4` bits: Group threshold minus 1 (`Gt`, `0..15`).
- `4` bits: Group count minus 1 (`g`, `0..15`).
- `4` bits: Member index (`I`, `0..15`).
- `4` bits: Member threshold minus 1 (`t`, `0..15`).
- Variable (`psv`): Padded share value, padded to a multiple of `10` bits:
  - For a **128-bit** master secret: `130` bits (`13` words).
  - For a **256-bit** master secret: `260` bits (`26` words).
- `30` bits: `RS1024` checksum (`3` words).

**Exact Share Word Counts:**
- Metadata header (`40` bits = `4` words) + `RS1024` checksum (`30` bits = `3` words) = `70` bits (`7` words) overhead per share.
- **128-bit secret:** `7 + 13 = 20` words per share (`200` bits).
- **256-bit secret:** `7 + 26 = 33` words per share (`330` bits).

---

## 3. Area Deductions (Separated from Source Claims)
1. **Correction of Unverified Draft (`P-TREAT-DRAFT-AS-LEAD`):**
   - `docs/research/Root Custody Recovery UX.md` claimed that a 3-of-5 SLIP-0039 backup requires transcribing "100 words" (assuming 20-word 128-bit shares).
   - Because ChainTorrent's `holder_seed` is a **256-bit** NIST Category 5 root secret, SLIP-0039 requires **33 words per share**:
     - A 2-of-3 backup requires writing **99 words** (entering **66 words** at restore).
     - A 3-of-5 backup requires writing **165 words** (entering **99 words** at restore).
   - This makes SLIP-0039 even less viable for default MVP onboarding (`SI-19`) than the unverified draft estimated.
2. **Zero-ECC Fitness for V2 (`P-V2-SEAMS`):**
   - Because SLIP-0039 has **zero ECC/AEC dependency** (pure `GF(256)` + `HMAC-SHA256`), it remains unconditionally admissible as an additive V2 seam even under the strictest pure-symmetric + PQ-lattice admissibility boundary from Step 2.
3. **Silent-Fork Mitigation Required in V2:**
   - Because SLIP-0039's 4-round Feistel passphrase decryption never fails on a wrong passphrase, any V2 ChainTorrent integration MUST verify the recovered `holder_seed` against authenticated commitment metadata and the 2-of-3 quorum ledger state before calling `ICustodyPort::RecoverRootFromHolderSeed` (or use SLIP-0039 to split a 256-bit KEK that decrypts an authenticated `.ctrecovery.json` bundle carrying both `holder_seed` and optional `publisher_derivation_seed`).
