# Primary Source Capture: Local Encrypted Bundles (Keystore V3, Bitwarden, KDBX 4) and Cryptographic Primitives (SP 800-38D, SP 800-185, FIPS 204, AEAD Key Commitment)

- **Evidence ID (proposed):** `E-LOCAL-BUNDLES-AND-AEAD-COMMIT`
- **Canonical Citations:**
  1. Ethereum Foundation, *Web3 Secret Storage Definition (Keystore Version 3)*, living specification.
  2. Bitwarden, *Encrypted Exports (Password-Protected JSON)*, product documentation and client format specification.
  3. KeePass / KeePassXC, *KDBX 4 Database Format Specification* and *KeePassXC User Guide*.
  4. NIST, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, November 2007.
  5. NIST, *SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, and ParallelHash*, NIST SP 800-185, December 2016.
  6. NIST, *Module-Lattice-Based Digital Signature Standard (ML-DSA)*, FIPS 204, August 2024.
  7. A. Albertini, T. Duong, S. Gueron, S. Kölbl, A. Luykx, and S. Schmieg, *How to Abuse and Fix Authenticated Encryption Without Key Commitment*, 31st USENIX Security Symposium, August 2022.
- **Exact URLs:**
  - https://ethereum.org/en/developers/docs/data-structures-and-encoding/web3-secret-storage/
  - https://bitwarden.com/help/encrypted-export/
  - https://keepass.info/help/kb/kdbx_4.html
  - https://keepassxc.org/docs/KeePassXC_UserGuide
  - https://csrc.nist.gov/pubs/sp/800/38/d/final
  - https://csrc.nist.gov/pubs/sp/800/185/final
  - https://csrc.nist.gov/pubs/fips/204/final
  - https://www.usenix.org/conference/usenixsecurity22/presentation/albertini
- **Accessed:** 2026-12-26 (via `search_web`)
- **Evidence Level:** `reviewed` (mechanisms, cipher/KDF fields, authentication coverage, parameter sizes, and key-commitment flaw/remediation verified)

## Verified Claims from Sources

1. **Ethereum Web3 Secret Storage (Keystore V3):**
   - JSON schema (`version: 3`, `id`, cleartext `address`, `crypto` block).
   - Mandatory cipher: **`aes-128-ctr`** with `iv` in `cipherparams`.
   - KDF: `scrypt` (commonly `n = 262144, r = 8, p = 1, dklen = 32`) or `pbkdf2` (HMAC-SHA256).
   - Integrity check: `mac = keccak256(dk[16..32] || ciphertext)` — covers only the second 16 bytes of the derived key and the ciphertext; **cleartext `address`, `version`, and `kdfparams` are NOT authenticated** by AEAD AAD.
2. **Bitwarden Password-Protected Encrypted JSON Export:**
   - Portable JSON fields: `encrypted: true`, `passwordProtected: true`, `salt`, `kdfType` (`0` = PBKDF2-HMAC-SHA256, `1` = Argon2id), `kdfIterations`, `kdfMemory` (MiB, e.g., 64), `kdfParallelism` (e.g., 4), `encKeyValidation_DO_NOT_EDIT` (encrypted random UUID to detect wrong passwords cleanly), and `data` (HKDF-stretched AES-256 + MAC).
   - Portable across accounts/machines without server involvement; relies strictly on export passphrase strength because exported files do not auto-rotate KDF parameters.
3. **KeePassXC / KDBX 4:**
   - Supports `Argon2id` (default 64 MiB memory, auto-tuned ~1-second iteration count), `Argon2d`, and legacy AES-KDF.
   - Authenticates the **entire unencrypted header** via **Header HMAC-SHA-256** verified *before* payload decryption, failing closed immediately on header tampering or wrong password.
   - Payload encrypted with `AES-256-CBC`, `ChaCha20`, or `Twofish` over a complex binary/XML database format.
4. **NIST SP 800-38D (AES-GCM, November 2007):**
   - 96-bit (12-byte) IV is directly padded to `J_0` without GHASH; 128-bit (16-byte) authentication tag is the strongest standard tag (tags < 96 bits phased out).
   - AAD is authenticated alongside ciphertext and IV via GHASH.
   - Section 8.3 caps invocations per key at `2^32` for random 96-bit IVs to prevent catastrophic IV reuse.
5. **Albertini et al. (USENIX Security 2022 — AEAD Key Commitment):**
   - Standard `AES-GCM` (and `ChaCha20-Poly1305`) **lacks key commitment**: an attacker can construct a single ciphertext that decrypts validly under two different keys (`K_1`, `K_2`) to different plaintexts.
   - Remediation: explicit key commitment (e.g., deriving a separate commitment tag bound to the key and associated data/context, or protocol-level key+AAD commitment check).
6. **NIST SP 800-185 (KMAC256 / cSHAKE256, December 2016):**
   - Defines `KMAC256(K, X, L, S)` over `cSHAKE256` with built-in `"KMAC"` function-name separation and caller customization string `S` (`bytepad(encode_string(K), 136) || X || right_encode(L)`).
   - Provides 256-bit classical / 128-bit PQ PRF & MAC security; NOT a memory-hard password KDF.
7. **NIST FIPS 204 (`ML-DSA-87`, August 2024):**
   - NIST Category 5 lattice signature parameter set: **2,592-byte** public key, **4,627-byte** signature, **4,896-byte** secret key, with explicit domain-separation context string `ctx`.

## Relevance to `root-custody-recovery-ux` (`Q-PRIMARY-BUNDLE-KDF-AND-CRATE-POSTURE`)

- **Keystore V3 Fails Cat-5 and AAD Requirements:** `AES-128-CTR` gives only 64-bit PQ Grover security, and unauthenticated `address` permits metadata spoofing.
- **Bitwarden & KDBX 4 Validate Portable Argon2id Architecture:** Both prove portable server-free `Argon2id` (64 MiB baseline) files work cross-OS; KDBX 4's header-authentication-before-decrypt lesson is adopted without KDBX's bloated binary/XML parser surface.
- **Proposed Composition (Separated from Source Claims):** Combine `Argon2id` (`RFC 9106`) → `KMAC256` (`SP 800-185`) domain-separated key splitting into `(aead_key, key_commitment_tag)` + `AES-256-GCM` (`SP 800-38D`, 96-bit nonce, 128-bit tag, single-use key per export) over canonical binary AAD (authenticating all header/identity/commitment/KDF metadata), closing Albertini et al.'s GCM key-commitment gap with zero new crates. Optional additive `ML-DSA-87` (`FIPS 204`) provenance signature (~7.2 KiB raw / ~9.6 KiB base64) enables pre-KDF tamper detection with zero ECC dependency.
