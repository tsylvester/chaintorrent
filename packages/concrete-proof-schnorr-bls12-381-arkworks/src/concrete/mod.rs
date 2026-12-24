//! Plan-only thin pure-Rust `Send`-future `IDeliveryProofPort` concrete implementation folder for `BLS12-381` `arkworks` `E_o`-chained `G2DirectMsm` Schnorr verifiable delivery proofs (zero `lattice-capability` dependency; external `criterion` microbenchmark target `bench.rs`).
//!
//! Composes [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], [`hash_to_scalar_capability::scalar_hash_trait`], [`hash_to_scalar_capability::keccak256_scalar`], [`pairing_protocol_capability::elgamal_envelope`], [`pairing_protocol_capability::schnorr_prover`], and [`pairing_protocol_capability::schnorr_verifier`].
//! Invokes injected inner [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], and [`entropy_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], and [`chain_forms_port::call`], [`kem_port::declaration`], [`kem_port::error`], [`kem_port::port`], [`kem_port::acceptance`], and [`kem_port::call`], and [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], and [`envelope_port::call`] collaborators to implement [`proof_port::declaration`], [`proof_port::error`], [`proof_port::port`], [`proof_port::acceptance`], and [`proof_port::call`].

#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "Test-support inner port substitute integration: [`entropy_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "Test-only instrumentation capture integration: [`telemetry_capture::capture`]."
)]
