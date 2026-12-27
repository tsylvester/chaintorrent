//! Plan-only pure symmetric + PQ-native `.ctrecovery.json` `v1` (zero ECC/AEC) encoder and bounded `XA-01` intake parser (`<= 32_768` B, depth `<= 4`, strict duplicate-key/unknown-field refusal), canonical binary AAD (`b"CT-RECOVERY-BUNDLE-AAD-V1"`), RustCrypto `argon2` (`Argon2id` `v0x13` `64`/`19`/`256` MiB) and 256-bit `recovery_key_kmac256` KDFs, `KMAC256` `aead_key` + constant-time `CMT-4` `key_commitment`, single-use `AES-256-GCM`, optional pre-KDF `ML-DSA-87` provenance (`ctx = "chaintorrent.recovery-bundle.v1"`), EFF 6/8-word and NIST SP 800-63B-4 passphrase policy, and additive V2 seams `D-V2-{SLIP39-THRESHOLD-SHARES,HSM-WRAPPING-PKCS11-V32,SPLIT-SECRET-2SKD}` (`+ fuzz/fuzz_targets/fuzz_recovery_bundle_parse_and_admit.rs` and `+ fuzz/fuzz_targets/fuzz_recovery_bundle_decrypt_framing.rs`).
//!
//! Cross-references [`crate::settings`], [`crate::error`], [`boundary_wrappers`], [`protocol_products`], [`entropy_port`], [`hashing_port`], [`kdf_port`], and [`signature_port`].
//!
//! Requirements:
//! - `IW-05`
//! - `CR-07`
//! - `XA-01`
//! - `NF-M13`
//! - `X33`
