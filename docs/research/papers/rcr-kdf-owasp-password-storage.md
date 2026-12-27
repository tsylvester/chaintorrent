# Primary Source Capture: OWASP Password Storage Cheat Sheet

- **Evidence ID (proposed):** `E-OWASP-PASSWORD-STORAGE`
- **Canonical Citation:** OWASP Cheat Sheet Series, *Password Storage Cheat Sheet* (living standard).
- **Exact URL:** https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- **Accessed:** 2026-12-26 (via `search_web` targeting `cheatsheetseries.owasp.org`)
- **Evidence Level:** `reviewed` (Argon2id, scrypt, bcrypt, and PBKDF2 recommendation tables verified)

## Verified Claims from Source

1. **Argon2id (Primary Recommended Algorithm):**
   - OWASP recommends `Argon2id` as the primary algorithm for password hashing and key stretching, citing the following equivalent minimum configurations (all at `p = 1`):
     - `m = 47_104 KiB` (~46 MiB), `t = 1`, `p = 1`
     - `m = 19_456 KiB` (~19 MiB), `t = 2`, `p = 1` (text baseline minimum)
     - `m = 12_288 KiB` (~12 MiB), `t = 3`, `p = 1`
     - `m = 9_216 KiB` (~9 MiB), `t = 4`, `p = 1`
     - `m = 7_168 KiB` (~7 MiB), `t = 5`, `p = 1`
   - OWASP cautions web-login servers not to needlessly combine high memory and high iterations across rows so routine login latency stays bounded.
2. **scrypt (Secondary Fallback When Argon2id Is Unavailable):**
   - Minimum CPU/memory cost: `N = 2^17` (**128 MiB**), block size `r = 8` (1,024 bytes), `p = 1`.
   - Alternative balanced rows trade memory for parallelism: e.g., `N = 2^16` (64 MiB) with `p = 2`, down to `N = 2^13` (8 MiB) with `p = 10`.
3. **bcrypt (Legacy Systems Only):**
   - Minimum work factor `>= 10`; **hard 72-byte password truncation limit** makes it unsuitable for long passphrases and key derivation.
4. **PBKDF2 (FIPS-140 Compliance Only):**
   - Minimum **600,000 iterations** with `HMAC-SHA-256` (not memory-hard; vulnerable to GPU/ASIC parallelization compared to Argon2id and scrypt).

## Relevance to `root-custody-recovery-ux` (`Q-PRIMARY-BUNDLE-KDF-AND-CRATE-POSTURE`)

- Confirms `Argon2id` dominates `scrypt` (needs ~2x RAM at 128 MiB vs. 46–64 MiB for baseline defense), `bcrypt` (72-byte cap), and `PBKDF2` (non-memory-hard).
- Provides a verified low-memory minimum floor (`m = 19_456 KiB`, `t = 2`, `p = 1`, work product `38_912 KiB·passes`) for constrained hosts and for rejecting downgraded KDF parameters on untrusted bundle intake (`XA-01`).
- Area deduction: unlike high-frequency web login servers, ChainTorrent recovery backup/restore is a rare ceremony; adopting RFC 9106's 2nd recommended profile (`64 MiB, t = 3, p = 4`) exceeds OWASP's minimum rows by >3x memory-time product with acceptable ~150–400 ms latency.
