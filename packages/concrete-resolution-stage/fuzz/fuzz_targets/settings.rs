//! Plan-only coverage-guided `libfuzzer-sys` fuzz target for `concrete_resolution_stage::settings` (`XA-01`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length and explicit run/time ceiling; implemented alongside `src/settings`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|_data: &[u8]| {});
