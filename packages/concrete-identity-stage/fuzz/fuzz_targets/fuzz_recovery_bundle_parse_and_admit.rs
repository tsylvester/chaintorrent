//! Plan-only coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_stage::recovery_bundle` `.ctrecovery.json` `v1` bounded parsing and parameter admission (`XA-01`, `IW-05`, `NF-M13`).
//!
//! Configuration: `-max_len=36864 -max_total_time=60 -runs=100000` (bounded per-input length above the `32_768`-byte pre-parse ceiling with explicit run/time ceiling; implemented alongside `src/recovery_bundle`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|_data: &[u8]| {});
