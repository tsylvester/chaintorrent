# Primary Source Capture: RustCrypto `argon2` Crate and RustSec Advisory Posture (`NF-M13`, `XA-01`)

- **Evidence ID (proposed):** `E-RUST-ARGON2-AND-RUSTSEC`
- **Canonical Citations:**
  1. RustCrypto `password-hashes` / `argon2` crate (`crates.io/crates/argon2`, `docs.rs/argon2`, `github.com/RustCrypto/password-hashes`).
  2. RustSec Advisory Database (`rustsec.org`): `RUSTSEC-2019-0019` (`blake2 < 0.8.1`), `RUSTSEC-2026-0613` (`sequoia-openpgp < 2.5.0`, `CVE-2026-115837`), and `RUSTSEC-2026-0618` (`sqz < 0.2.0`, `CVE-2026-115837`).
- **Exact URLs:**
  - https://crates.io/crates/argon2
  - https://docs.rs/argon2
  - https://github.com/RustCrypto/password-hashes
  - https://rustsec.org/advisories/RUSTSEC-2019-0019.html
  - https://rustsec.org/advisories/RUSTSEC-2026-0613.html
  - https://rustsec.org/advisories/RUSTSEC-2026-0618.html
- **Accessed:** 2026-12-26 (via `search_web`)
- **Evidence Level:** `reviewed` for crate architecture, features, license, raw KDF API, and RustSec advisory records; `lead` for exact live `Cargo.lock` SemVer resolution against workspace `Cargo.toml` (must be confirmed via `cargo audit` / `cargo deny` at dependency admission time)

## Verified Claims from Sources

1. **RustCrypto `argon2` Crate Architecture & Features:**
   - Pure-Rust implementation of Argon2 (`Argon2d`, `Argon2i`, `Argon2id`, `Version::V0x13`) maintained by the RustCrypto organization (superseding legacy `rust-argon2`).
   - **License:** Dual-licensed `MIT OR Apache-2.0`.
   - **Memory safety:** Pure Rust following RustCrypto `#![forbid(unsafe_code)]` safety discipline; uses `zeroize` to scrub sensitive intermediate buffers and passwords.
   - **`no_std` & minimal features:** Supports `no_std`; `alloc` enables `Argon2::hash_password_into(password, salt, &mut out)` for raw key derivation without pulling in PHC string parsing (`password-hash` trait is optional/separate from raw `hash_password_into`); `hash_password_into_with_memory` supports caller-provided buffers; `zeroize` scrubs internal state; `std` / `rayon` are optional.
   - **Tracks & transitive deps:** Stable `0.5.x` (`0.5.3`) and `0.6.x` track (`blake2 0.11` + zeroize propagation aligned with RustCrypto's 2025–2026 crate wave).
2. **RustSec Advisory Records (`NF-M13`):**
   - **Core `argon2` crate:** Zero open RustSec advisories recorded against RustCrypto `argon2`.
   - **Legacy `rust-argon2`:** Superseded in maintenance by RustCrypto `argon2`; avoid for new adoption.
   - **Transitive `blake2` (`RUSTSEC-2019-0019` / `CVE-2019-16143`):** Critical HMAC block-size bug affecting only `blake2 < 0.8.1` (patched in `>= 0.8.1`; does not affect standard digest usage or modern `blake2 0.10`/`0.11`).
   - **Downstream Argon2 Intake DoS (`RUSTSEC-2026-0613` & `RUSTSEC-2026-0618` / `CVE-2026-115837`):** Medium-severity Denial-of-Service vulnerability in `sequoia-openpgp < 2.5.0` and `sqz < 0.2.0` caused by accepting unbounded Argon2 S2K memory/iteration parameters from untrusted inputs, allowing attackers to force excessive RAM allocation / OOM. Fixed by enforcing strict parameter bounds in policy before invoking Argon2.

## Local Workspace Alignment (ChainTorrent `Cargo.toml`, Verified from Disk)

- ChainTorrent's workspace (`Cargo.toml`, `edition = "2024"`, `rust-version = "1.98"`, `[workspace.lints.rust] unsafe_code = "forbid"`) already pins and audits:
  - `aes-gcm = { version = "0.11.1", default-features = false }` (used in `adapter-at-rest-cipher-aes-gcm` with `features = ["aes", "alloc", "zeroize"]`)
  - `tiny-keccak = "2.0"` (used in `concrete-kdf-kmac256` with `features = ["kmac"]` and `concrete-signature-ml-dsa-87` with `features = ["cshake"]`)
  - `fips204 = { version = "0.5.2", default-features = false }` (used in `concrete-signature-ml-dsa-87` with `features = ["ml-dsa-87"]`)
  - `zeroize = "1.9"`, `serde_json = "1.0"`, `rand_core = "0.10"`, `subtle = "2.6"`.
- Adding `argon2` (lockfile-pinned latest audited release compatible with `zeroize = "1.9"` and `blake2` with `default-features = false, features = ["alloc", "zeroize"]`) adds **exactly one** audited, pure-Rust, MIT/Apache-2.0 memory-hard KDF crate to the workspace, while reusing existing workspace `aes-gcm`, `tiny-keccak` (`KMAC256`), `fips204` (`ML-DSA-87`), `zeroize`, `subtle`, and `serde_json`.

## Missing / Deferred Verification (Stated Plainly per `evidence.md`)

- Exact SemVer selection (`0.5.3` vs. `0.6.x`) and live transitive `cargo audit` / `cargo deny` pass against `Cargo.lock` were not executed in this document-view run (terminal execution denied by policy) and remain mandatory admission checks at implementation time (`NF-M13`).
- Native execution latency of `Argon2id(m=65_536 KiB, t=3, p=4)` across Windows/macOS/Linux and constrained CI hosts is unmeasured locally and should be recorded in `apps/calibration` or bundle benchmarks at implementation time.
