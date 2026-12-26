//! Mainline DHT peer-discovery configuration admission (`DiscoveryIdentifier::Dht`) over [`discovery_port::declaration`].
//!
//! Narrows untrusted `serde_json::Value` configuration documents at the process boundary ahead of the DAG fold, enforcing explicit pre-parse size ceilings and bounded operational parameters for `DiscoveryIdentifier::Dht` without exposing vendor or runtime handles.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `XA-10@v3`
//!
//! Architectural surface:
//! - Pre-fold DHT settings value type admitting a bounded bootstrap node list, query fan-out and lookup-concurrency bounds, per-source candidate-peer limits bounded by [`discovery_port::declaration`], UDP socket bind/receive operational bounds, and call-deadline / `XA-10@v3` exponential retry-backoff ceiling settings.
//! - Distinct pre-fold configuration refusal error (uniquely owned, thread-safe, secret-free) rejecting malformed JSON documents, oversized inputs, empty or invalid bootstrap endpoints, and out-of-range fan-out, candidate-limit, deadline, or backoff-ceiling values.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and shrinking malformed-settings generators seeding coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` with persisted unit-test regression replay.
