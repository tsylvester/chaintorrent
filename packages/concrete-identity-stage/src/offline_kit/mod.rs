//! Plan-only split-factor offline recovery kit renderer and decoder (zero plaintext `holder_seed` PDFs): default zero-secret `C-KIT-COMPANION-SHEET` (HTML/PDF and UTF-8 CLI/`IC-10` parity + anti-reset warning + blank analog passphrase box) and optional `C-KIT-ENCRYPTED-PAPER-QR` (encrypted binary record QR v12–16 EC M/Q + pure-Rust `<= 65`-char chunked BIP-350 Bech32m `0x2bc830a3` + blank passphrase box) (`+ fuzz/fuzz_targets/offline_kit.rs`).
//!
//! Cross-references [`crate::error`], [`crate::recovery_bundle`], [`boundary_wrappers`], [`protocol_products`], and [`hashing_port`].
//!
//! Requirements:
//! - `IW-05`
//! - `IC-10`
//! - `CR-07`
//! - `XA-01`
