//! Native-host-only `L0` workspace test-support telemetry-capture package (`#![forbid(unsafe_code)]`,
//! zero workspace package dependencies, excluded on `wasm32` targets via `--exclude ct-test-support`),
//! exporting all items strictly behind `feature = "test-support"` for adapter `[dev-dependencies]`
//! and optional `test-support` wiring alone (with zero production consumers).
//!
//! Owns the workspace's single global `std::sync::OnceLock` `tracing::Subscriber` installed via
//! `tracing::subscriber::set_global_default` (panicking with the `Err` message on failure),
//! returning `Interest::sometimes()` from `register_callsite`, `None` from `max_level_hint`, and
//! per-thread arming state from `enabled`, built directly on lockfile-pinned `tracing` (`0.1.45`,
//! minimal `std` feature) with zero additional third-party capture crates.
//!
//! Provides a thread-local arming guard that disarms on normal drop and panic unwind, invokes
//! `tracing::callsite::rebuild_interest_cache()` at every arm, filters by caller-specified targets,
//! fails the test on bounded record overflow, returns consumer-agnostic recorded span and event
//! data types, and proves deterministic unarmed-first-callsite capture across parallel and
//! process-isolated test runners (`RO-04`, `RO-05`, `XA-07`).

#![forbid(unsafe_code)]

#[cfg(any(test, feature = "test-support"))]
pub mod capture;
