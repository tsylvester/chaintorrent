//! Layer-2 `seeder_map` peer-discovery configuration admission (`DiscoveryIdentifier::SeederMap`) over [`discovery_port::declaration`] and [`protocol_products::deployment_identity`].
//!
//! Owns the pre-fold configuration intake boundary for `adapter-discovery-seeder-map`: narrowing untrusted JSON documents at entry (`XA-01`) with explicit document size, key-count, and field-length ceilings, admitting deployment-locator query limits, minimum settlement-tier floor (`SettlementTierIdentifier`), per-query candidate limits (`DiscoveryPerSourceCandidateLimit`), per-query call deadlines, and `XA-10@v3` retry-backoff ceilings with declared defaults, returning a distinct pre-fold configuration refusal separate from `DiscoveryError` and `SeederMapDiscoveryError`.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `BS16@v2`
//! - `BS20@v2`
//! - `XA-10@v3`
//!
//! Architectural surface:
//! - Pre-admission document size, key-count, and string-length ceilings paired with operational bounds and declared defaults for deployment-locator query limits, minimum settlement-tier floor over [`protocol_products::deployment_identity`], per-query candidate limits over [`discovery_port::declaration`], call deadlines, and retry-backoff windows.
//! - Admitted `SeederMapDiscoverySettings` value object bound to `DiscoveryIdentifier::SeederMap`, standalone pre-fold settings admission function narrowing untrusted JSON documents, and distinct pre-fold refusal error holding zero secrets.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and shrinking malformed-settings generator seeding `fuzz/fuzz_targets/settings.rs` with persisted regression fixtures.
