# Primary Source Capture: BIP-0039, BIP-0173 (Bech32), and BIP-0350 (Bech32m)

- **Capture IDs:** `E-KIT-BIP39`, `E-KIT-BIP350`
- **Question:** `Q-OFFLINE-KIT-AND-COMPARABLES` (`root-custody-recovery-ux`, Step 4)
- **Captured Date:** 2026-12-26 (verified via web search against official Bitcoin BIPs repository and `bips.dev`)
- **Evidence Level:** `reviewed` (core specification parameters, checksum bounds, length limits, and derivation behavior verified against primary BIP specifications)

---

## 1. BIP-0039: Mnemonic Code for Generating Deterministic Keys

- **Exact Identity:** Bitcoin Improvement Proposal 39 (BIP-0039), *Mnemonic code for generating deterministic keys*
- **Authors:** Marek Palatinus, Pavol Rusnak, Aaron Voisine, Sean Bowe
- **Created:** 2013-09-10
- **Canonical URLs:**
  - https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
  - https://bips.dev/39/
- **Passages / Sections Examined:** *Generating the mnemonic*, *Wordlist*, *From mnemonic to seed*

### Sourced Specification Facts
1. **Entropy and Checksum Bits:**
   - Initial entropy (`ENT`) must be a multiple of 32 bits, with allowed sizes `128–256` bits.
   - Checksum length is `CS = ENT / 32` bits, formed by taking the first `CS` bits of `SHA-256(ENT)`.
   - Combined bitstring length is `ENT + CS`, split into 11-bit groups mapping to indices `0..2047` (`2^11 = 2048`):
     - `128`-bit entropy → `4`-bit checksum → `12` words.
     - `256`-bit entropy → `8`-bit checksum → `24` words.
2. **Wordlist Properties:**
   - Uses a `2,048`-word dictionary.
   - In the English wordlist, no two words share the same first 4 letters (unique 4-letter prefix, or 3 letters for 3-letter words).
3. **Seed Derivation and Optional Passphrase Behavior:**
   - Mnemonic sentence (UTF-8 NFKD) is passed as the password to `PBKDF2-HMAC-SHA512`.
   - Optional user passphrase (UTF-8 NFKD; empty string `""` if omitted) forms the salt: `"mnemonic" + passphrase`.
   - Iteration count is fixed at `2048`; output length is `512` bits (`64` bytes).
   - **Silent-Derivation / Plausible Deniability Property:** The passphrase has **no checksum or authentication tag**. Supplying a mistyped or different passphrase never produces an error; it silently derives a completely different valid `512`-bit binary seed and thus a different wallet/identity.
4. **Cryptographic Primitives Used:**
   - `SHA-256` (checksum) and `PBKDF2-HMAC-SHA512` (seed stretching).
   - **ECC/AEC Dependency:** None (pure symmetric hash/HMAC primitives).

---

## 2. BIP-0173 (Bech32) and BIP-0350 (Bech32m)

- **Exact Identity:**
  - BIP-0173, *Base32 address format for native v0-16 witness outputs* (Pieter Wuille, Greg Maxwell; Created: 2017-03-20)
  - BIP-0350, *Bech32m format for v1+ witness addresses* (Pieter Wuille; Created: 2020-12-16)
- **Canonical URLs:**
  - https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
  - https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
  - https://bips.dev/350/
- **Passages / Sections Examined:** *Bech32 / Bech32m Specification*, *Checksum Design*, *Motivation (length-extension mutation fix)*, *Error-detection bounds*

### Sourced Specification Facts
1. **Structure and Alphabet:**
   - Format: `<human-readable part (HRP)> + '1' + <data part (5-bit Base32)> + <6-character checksum>`.
   - Case-insensitive 32-character alphabet (`qpzry9x8gf2tvdw0s3jn54khce6mua7l`), excluding visually ambiguous characters `1`, `b`, `i`, `o`.
   - Checksum uses a 6-character (`30`-bit) BCH error-detecting code over `GF(32)`.
2. **BIP-0350 Mutation Fix (`Bech32m`):**
   - Original Bech32 (final XOR constant `1`) exhibited an insertion/deletion weakness: whenever the final character of a Bech32 string is `p` (value `1`), inserting or deleting any number of `q` characters (value `0`) immediately before it yields another valid checksum.
   - BIP-0173 SegWit v0 addresses avoided exploitation only because their payload lengths were fixed (42 or 62 total characters).
   - BIP-0350 fixes this for variable-length payloads by replacing the final polynomial XOR constant `1` with `BECH32M_CONST = 0x2bc830a3`.
3. **Length Limits and Error-Detection Guarantees:**
   - **Specification Maximum Total Length:** **90 characters** (HRP + `'1'` + data + 6-character checksum).
   - **Guaranteed Error Detection:** The chosen BCH generator polynomial (selected from 159,605 candidate BCH codes across maximum lengths 93, 151, 165, 341, 1023, and 1057) guarantees detection of **any error pattern affecting up to 4 characters** for strings up to **89 characters** in length (specifically optimized for 4 errors up to 71 characters and guaranteed up to 89 characters).
   - **Degradation Beyond 89 Characters:** The generator polynomial remains mathematically viable up to **1023 characters** (with degraded multi-error guarantees beyond 89 characters); above 1023 characters, the BCH code's cyclic period wraps and guarantees fail.
   - **Residual Random Error Probability:** For more than 4 errors, the probability of an accidental error passing the 30-bit checksum is less than `1 in 10^9` (`< 10^-9`).
4. **Cryptographic Primitives Used:**
   - Pure finite-field BCH polynomial arithmetic over `GF(32)`.
   - **ECC/AEC Dependency:** None.

---

## 3. Area Deductions (Separated from Source Claims)
- **ChainTorrent Byte-Budget Check for Bech32m:**
  - Encoding a single 256-bit (`32`-byte) `holder_seed` in 5-bit Base32 requires `ceil(256 / 5) = 52` data characters. With a 6-character HRP (e.g., `ctroot`) + `'1'` + `6` checksum characters, total length is **65 characters** (`<= 89` and `<= 90`), preserving the full 4-error detection guarantee.
  - Encoding both a `32`-byte `holder_seed` and an optional `32`-byte `publisher_derivation_seed` (`64` bytes = `103` Base32 chars) in one Bech32m string yields `>= 116` characters, **exceeding the 90-character BIP-0350 ceiling** and forfeiting the 89-character 4-error guarantee.
  - Encoding an entire encrypted recovery bundle (ciphertext + salt + nonce + metadata >= 100 bytes) in a single Bech32m string likewise violates the 90-character limit.
- **ChainTorrent Checksum Comparison:**
  - BIP-0039's 8-bit checksum on 256-bit entropy has a `1 / 256` (`~3.9e-3`) random collision rate, roughly `4 million` times weaker than Bech32m's 30-bit BCH checksum (`< 10^-9`).
  - BIP-0039's optional passphrase directly triggers `R-NO-SILENT-FORK` if used without authenticated metadata and on-chain commitment checks, because any passphrase typo silently derives a valid different root seed.
