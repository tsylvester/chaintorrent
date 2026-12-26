//! Peer-exchange (PEX) peer-discovery configuration admission (`DiscoveryIdentifier::Pex`) over [`discovery_port::declaration`].
//!
//! Narrows untrusted `serde_json::Value` configuration documents at the process boundary ahead of the DAG fold, enforcing explicit pre-parse size, key-count, and string-length ceilings and bounded operational parameters for `DiscoveryIdentifier::Pex` without network, socket, clock, or runtime handles.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `XA-10@v3`
//!
//! Architectural surface:
//! - Pre-fold PEX settings value type admitting bounded PEX observation fan-out and round limits, per-source candidate-peer limits bounded by [`discovery_port::declaration`], per-query call deadlines, and `XA-10@v3` exponential retry-backoff ceiling and attempt-budget settings with declared defaults.
//! - Distinct pre-fold configuration refusal error (uniquely owned, thread-safe, secret-free) rejecting malformed JSON documents, oversized inputs, unknown or invalid setting identifiers, and out-of-range fan-out, candidate-limit, deadline, or backoff-ceiling values.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and shrinking malformed-settings generators seeding coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` with persisted unit-test regression replay.
