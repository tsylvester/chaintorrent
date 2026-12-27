//! Internal Stage-1 `Base` archive calldata and event-log decoder over [`crate::error`], [`crate::rpc_transport`], [`crate::abi_bindings`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`].
//!
//! Cross-references protocol-product and inner-port dependencies [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], and [`envelope_port::call`].
//!
//! Recovers permanent `E_n` credential envelopes from `Base` archive transaction calldata and event logs (`CD-04`), verifies `ML-DSA-87` `pq_key_commitment` rotation calldata self-signatures with zero `secp256k1` rotation authority (`X33@v2`), and validates `HARD` `B_freeze`-ready state export integrity.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `LC-01`
//! - `CD-04`
//! - `CR-03@v4`
//! - `CR-04@v3`
//! - `X33@v2`
//!
//! Architectural surface:
//! - Package-visible (`pub(crate)`) archive recovery pipeline fetching historical `Base` transactions and logs via [`crate::rpc_transport`], decoding canonical EVM calldata and event records via [`crate::abi_bindings`], and recovering validated `E_n` envelope products over [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`envelope_port::call`] (`CD-04`, `CR-03@v4`, `CR-04@v3`).
//! - Fail-closed `ML-DSA-87` `pq_key_commitment` rotation calldata verification via [`signature_port::call`] over [`protocol_products::key_commitment`] enforcing zero `secp256k1` authority over PQ key rotation (`X33@v2`), together with `HARD`-finalized `B_freeze`-ready export consistency checks and secret/single-use custody preservation over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], surfacing failures via [`crate::error`].
//! - `#[cfg(any(test, feature = "test-support"))]` archive calldata/event fixtures and shrinking malformed archive-record generators seeding coverage-guided fuzz target `fuzz/fuzz_targets/archive_decoder.rs` with persisted unit-test regression replay.
