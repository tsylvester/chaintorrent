//! Pre-fold read-only Stage-1 `Base` service-declaration reader over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`chain_forms_port::declaration`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], and [`chain_port::port`].
//!
//! Opens a strictly read-only pre-fold capability session against admitted `Base` endpoints from [`crate::settings`] to probe chain ID, `Registry`, `AdapterRegistry` (`R-14`), `$0.00` public-only and public dogfood policy (`LC-03`, `S23`), `FF-04` state-locked `deployment_id`, `R10` dynamic unbounded supply, `LC-11` delivery-only and reentrancy guards, `RIP-7212` (`LC08`), and mandatory Day-1 `bytes64` `pq_key_commitment` with `ML-DSA-87` rotation guard (`X33@v2`), raising `ServiceDeclarationRefusal` on failure with zero on-chain mutations.
//!
//! Requirements:
//! - `IC-05`
//! - `LC-01`
//! - `LC-03`
//! - `FF-04`
//! - `LI-01`
//! - `R10`
//! - `LC-11`
//! - `LC08`
//! - `S23`
//! - `R-14`
//! - `X33@v2`
//! - `XA-04`
//! - `XA-11@v2`
//!
//! Architectural surface:
//! - Pre-fold read-only capability-session reader producing `ChainMemberDeclaration` and `BaseServiceCapabilities` over [`chain_port::declaration`], [`chain_port::ledger_views`], and [`chain_port::port`] with `ChainIdentifier::Base`, `EVM` `20 B` principal/word forms over [`chain_forms_port::declaration`] and [`protocol_products::deployment_identity`], mandatory Day-1 `bytes64` `pq_key_commitment` posture over [`protocol_products::key_commitment`], and idempotency compatibility over [`boundary_wrappers::idempotency_primitives`].
//! - Fail-closed refusal returning `ServiceDeclarationRefusal` from [`chain_port::error`] on unreachable endpoints, mismatched chain ID, missing or incompatible `Registry` or `AdapterRegistry` (`R-14`), unsupported `RIP-7212` (`LC08`), or missing `$0.00`/dogfood, `FF-04`, `R10`, `LC-11`, or `X33@v2` capability invariants, with zero `From` conversion to `ChainError` and zero state mutations.
//! - `#[cfg(any(test, feature = "test-support"))]` builders for probe parameters, capability snapshots, and refusal fixtures.
