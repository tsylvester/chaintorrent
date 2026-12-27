# Primary Source Capture: RFC 9106 (Argon2 Memory-Hard Function)

- **Evidence ID (proposed):** `E-RFC9106-ARGON2`
- **Canonical Citation:** A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, RFC 9106 (Informational, IRTF CFRG), September 2021.
- **Exact URL:** https://www.rfc-editor.org/rfc/rfc9106
- **Accessed:** 2026-12-26 (via `search_web` targeting `rfc-editor.org`)
- **Evidence Level:** `reviewed` (Sections 1, 3.1, 4, 4.2, 7.1, 7.2, and 7.4 verified via primary-domain retrieval; full verbatim RFC text not mirrored locally)

## Verified Claims from Source

1. **Algorithm Variants and Version (Sections 1 & 3.1):**
   - Version number field `v` is one byte set to `0x13` (decimal 19, representing Argon2 v1.3).
   - Type identifier `y`: `0` = `Argon2d` (data-dependent memory access, maximizes GPU/TMTO resistance), `1` = `Argon2i` (data-independent memory access, resists cache side-channel timing attacks), `2` = `Argon2id` (hybrid: data-independent first half-pass, data-dependent thereafter).
2. **Input Parameters and Validity Bounds (Sections 3.1 & 4.2):**
   - Password `P`: byte string up to `2^32 - 1` bytes.
   - Salt `S`: **128 bits (16 bytes) is RECOMMENDED** for password hashing and general applications (minimum 8 bytes / 64 bits only under tight space constraints).
   - Parallelism `p`: number of independent computational lanes (`1..=2^24 - 1`).
   - Memory size `m`: integer number of kibibytes (KiB) from **`8 * p`** up to `2^32 - 1`.
   - Iterations `t`: number of passes (`t >= 1`), scaling execution time independently of memory.
   - Tag length `T`: **256 bits (32 bytes) is RECOMMENDED** for password hashing and key derivation.
   - Optional secret `K` and associated data `X`: up to `2^32 - 1` bytes each.
3. **Recommended Parameter Profiles (Sections 4 & 7.4):**
   - **First Recommended Option** (uniformly safe when abundant RAM is available): `Argon2id` (`v = 0x13`), `t = 1`, `p = 4` lanes, `m = 2^21 KiB` (**2 GiB**), 128-bit salt, 256-bit tag.
   - **Second Recommended Option** (uniformly safe for memory-constrained environments): `Argon2id` (`v = 0x13`), `t = 3`, `p = 4` lanes, `m = 2^16 KiB` (**64 MiB**), 128-bit salt, 256-bit tag.
4. **Security Analysis (Sections 7.1 & 7.2):**
   - Collision resistance anchors to underlying `BLAKE2b` (`2^256` inputs) and preimage resistance to `2^512` inputs.
   - Section 7.2 analyzes time-space trade-off attacks against memory-hard functions across `Argon2i`, `Argon2d`, and `Argon2id`, motivating `Argon2id` as the default general-purpose choice.

## Relevance to `root-custody-recovery-ux` (`Q-PRIMARY-BUNDLE-KDF-AND-CRATE-POSTURE`)

- Grounds `Argon2id` (`v = 0x13`) as the primary memory-hard KDF for passphrase-protected recovery bundles (`I-KDF-AND-ENTROPY`).
- Establishes `m = 65_536 KiB` (64 MiB), `t = 3`, `p = 4` (2nd recommended option) as the cross-OS desktop/CLI default, avoiding 2 GiB OOM risk on developer containers and low-RAM hosts while maintaining memory-hardness.
- Establishes structural validity invariants (`m >= 8 * p`, `t >= 1`, `p >= 1`, `salt >= 16 bytes`, `tag = 32 bytes`) for `XA-01` untrusted intake validation.
- Pure symmetric / hash-based (`BLAKE2b`): zero ECC/AEC dependency; 256-bit derived key preserves 128-bit post-quantum Grover security margin (NIST Category 5).
