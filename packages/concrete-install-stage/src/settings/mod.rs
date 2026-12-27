//! Plan-only untrusted JSON configuration admission for `concrete-install-stage` covering active probe timeout, checkpoint lease TTL, six-store-root defaults, service elevation policy, artifact ceiling, and `CacheOnly`/`FullNetworked` defaults (`+ fuzz/fuzz_targets/settings.rs`).
//!
//! Cross-references:
//! - Shared products: [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`], [`install_stage_port::port`]
//!
//! Requirements:
//! - `XA-01`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-13`
//! - `SI-15`
//! - `SI-19`
//! - `SI-20`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-07`
//! - `IC-08`
