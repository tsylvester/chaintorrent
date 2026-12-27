//! Plan-only coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_stage::recovery_bundle` canonical AAD, `KMAC256` `CMT-4` `key_commitment`, and single-use `AES-256-GCM` decrypt framing (`XA-01`, `IW-05`, `CR-07`).
//!
//! Configuration: `-max_len=36864 -max_total_time=60 -runs=100000` (bounded per-input length and explicit run/time ceiling; implemented alongside `src/recovery_bundle`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|_data: &[u8]| {});
