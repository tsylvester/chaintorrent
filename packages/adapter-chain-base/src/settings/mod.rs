//! Stage-1 `Base` chain adapter configuration admission (`ChainIdentifier::Base`) over [`protocol_products::deployment_identity`], [`chain_forms_port::declaration`], [`chain_port::ledger_views`], and [`chain_port::declaration`].
//!
//! Narrows untrusted `serde_json::Value` configuration documents at the process boundary ahead of the DAG fold, enforcing explicit pre-parse size, key-count, and string-length ceilings and bounded Stage-1 `Base` operational parameters with zero network, RPC, TLS, or clock side effects.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `LC-03`
//! - `XA-10@v3`
//! - `XA-11@v2`
//! - `R-14`
//!
//! Architectural surface:
//! - Pre-fold `Base` settings value type admitting bounded RPC and archive endpoint lists requiring `0-RTT`-rejecting `XA-11@v2` TLS 1.3 profiles (`RFC 10024` `0x11ED`/`0x11EC`), validated `20 B` `Registry` and `AdapterRegistry` contract addresses over [`protocol_products::deployment_identity`] and [`chain_forms_port::declaration`], `$0.00` public-plaintext and public dogfood pricing-policy selection over [`chain_port::ledger_views`] and [`chain_port::declaration`], gas-oracle and fee-estimation bounds, per-call deadlines, and `XA-10@v3` exponential retry-backoff ceilings and attempt budgets with declared defaults.
//! - Distinct pre-fold configuration refusal error (uniquely owned, thread-safe, secret-free) rejecting malformed JSON documents, oversized inputs, unknown or invalid setting identifiers, non-HTTPS or `0-RTT`-permitting endpoint profiles, malformed `20 B` contract addresses, and out-of-range gas-oracle, deadline, or backoff-ceiling values.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and shrinking malformed-settings generators seeding coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` with persisted unit-test regression replay.
