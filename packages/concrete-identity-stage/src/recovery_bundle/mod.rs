//! Plan-only pure symmetric + PQ-native `.ctrecovery.json` `v1` (zero ECC/AEC) encoder and bounded `XA-01` intake parser (`<= 32_768` B, depth `<= 4`, strict duplicate-key/unknown-field refusal), canonical binary AAD (`b"CT-RECOVERY-BUNDLE-AAD-V1"`), RustCrypto `argon2` (`Argon2id` `v0x13` `64`/`19`/`256` MiB) and 256-bit `recovery_key_kmac256` KDFs, `KMAC256` `aead_key` + constant-time `CMT-4` `key_commitment`, single-use `AES-256-GCM`, optional pre-KDF `ML-DSA-87` provenance (`ctx = "chaintorrent.recovery-bundle.v1"`), EFF 6/8-word and NIST SP 800-63B-4 passphrase policy, and additive V2 seams `D-V2-{SLIP39-THRESHOLD-SHARES,HSM-WRAPPING-PKCS11-V32,SPLIT-SECRET-2SKD}` (`+ fuzz/fuzz_targets/fuzz_recovery_bundle_parse_and_admit.rs` and `+ fuzz/fuzz_targets/fuzz_recovery_bundle_decrypt_framing.rs`).
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::error`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`]
//! - Process inner port: [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], [`kdf_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`]
//!
//! Requirements:
//! - `IW-05`
//! - `CR-07`
//! - `XA-01`
//! - `NF-M13`
//! - `X33`
