//! Plan-only untrusted JSON configuration admission for `concrete-identity-stage` covering `Argon2id` presets and hard bounds (`m in 19_456..=262_144`, `t in 2..=16`, `p in 1..=8`, `m >= 8 * p`, `38_912 <= m * t <= 1_048_576`), `τ_soft` quorum freshness, `> 256` `PersistEntitlementEnvelope` overflow chunking, `EC-04` revocation-view age ceiling, and `IW-02` upgrade version policy (`+ fuzz/fuzz_targets/settings.rs`).
//!
//! Cross-references [`boundary_wrappers`], [`protocol_products`], and [`identity_stage_port::declaration`].
//!
//! Requirements:
//! - `XA-01`
//! - `IW-01`
//! - `IW-02`
//! - `IW-03`
//! - `IW-04`
//! - `IW-05`
//! - `IW-06`
//! - `IW-07`
//! - `EC-04`
//! - `LC-13`
//! - `XA-06`
//! - `NF-M13`
//! - `X33`
