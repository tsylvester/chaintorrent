//! HTTP/UDP tracker peer-discovery configuration admission (`DiscoveryIdentifier::Tracker`) over [`discovery_port::declaration`].
//!
//! Narrows untrusted `serde_json::Value` configuration documents at the process boundary ahead of the DAG fold, enforcing explicit pre-parse size, key-count, and string-length ceilings and bounded operational parameters for `DiscoveryIdentifier::Tracker` without network, socket, clock, or runtime handles.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `XA-10@v3`
//!
//! Architectural surface:
//! - Pre-fold tracker settings value type admitting a validated HTTP/UDP tracker endpoint URL list, announce fan-out and response-size bounds, per-source candidate-peer limits bounded by [`discovery_port::declaration`], per-query call deadlines, and `XA-10@v3` exponential retry-backoff ceiling and attempt-budget settings with declared defaults.
//! - Distinct pre-fold configuration refusal error (uniquely owned, thread-safe, secret-free) rejecting malformed JSON documents, oversized inputs, unknown or invalid setting identifiers, invalid or unsupported tracker URLs, and out-of-range announce, candidate-limit, deadline, or backoff-ceiling values.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and shrinking malformed-settings generators seeding coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` with persisted unit-test regression replay.
