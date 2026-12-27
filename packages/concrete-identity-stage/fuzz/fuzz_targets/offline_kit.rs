//! Plan-only coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_stage::offline_kit` split-factor QR v12–16 and pure-Rust chunked BIP-350 Bech32m (`0x2bc830a3`) decoding (`XA-01`, `IW-05`, `IC-10`).
//!
//! Configuration: `-max_len=8192 -max_total_time=60 -runs=100000` (bounded per-input length and explicit run/time ceiling; implemented alongside `src/offline_kit`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|_data: &[u8]| {});
