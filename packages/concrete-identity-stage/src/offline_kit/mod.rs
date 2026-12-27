//! Plan-only split-factor offline recovery kit renderer and decoder (zero plaintext `holder_seed` PDFs): default zero-secret `C-KIT-COMPANION-SHEET` (HTML/PDF and UTF-8 CLI/`IC-10` parity + anti-reset warning + blank analog passphrase box) and optional `C-KIT-ENCRYPTED-PAPER-QR` (encrypted binary record QR v12–16 EC M/Q + pure-Rust `<= 65`-char chunked BIP-350 Bech32m `0x2bc830a3` + blank passphrase box) (`+ fuzz/fuzz_targets/offline_kit.rs`).
//!
//! Cross-references:
//! - Intra-package: [`crate::error`], [`crate::recovery_bundle`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`]
//! - Cryptographic inner port: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`]
//!
//! Requirements:
//! - `IW-05`
//! - `IC-10`
//! - `CR-07`
//! - `XA-01`
