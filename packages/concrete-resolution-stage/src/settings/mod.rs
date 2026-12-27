//! Plan-only untrusted JSON configuration admission for `concrete-resolution-stage` covering hedge delay, bounded grant-wait budget, health-probe deadline, grant batch size, prefetch concurrency, outage packument version ceiling, and `DefaultHedged`/`CacheOnly` policy (`+ fuzz/fuzz_targets/settings.rs`).
//!
//! Cross-references:
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`protocol_products::intent_and_voucher_forms`]
//! - Owning family port: [`resolution_stage_port::declaration`]
//!
//! Requirements:
//! - `XA-01`
//! - `PR-03`
//! - `PR-09`
//! - `PR-10`
//! - `PR-11`
//! - `LC-12`
//! - `SI-13`
//! - `SI-20`
