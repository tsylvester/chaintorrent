//! Thin pure-Rust `Send`-future `IKemPort` concrete implementation for `BLS12-381` `arkworks` depth-one Boneh–Boyen credential key encapsulation (`AssetAndEntitlement`, supply-independent `O(1)` capsules, unbounded-hop `reissue`, zero `lattice-capability` dependency, and external `criterion` microbenchmark target `bench.rs`).
//!
//! Composes [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], [`hash_to_scalar_capability::scalar_hash_trait`], [`hash_to_scalar_capability::keccak256_scalar`], and [`pairing_protocol_capability::bb1_kem`].
//! Invokes injected inner [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], and [`entropy_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`], and [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], and [`kdf_port::call`] collaborators to implement [`kem_port::declaration`], [`kem_port::error`], [`kem_port::port`], [`kem_port::acceptance`], and [`kem_port::call`].

#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "Test-support inner port substitute integration: [`entropy_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "Test-only instrumentation capture integration: [`telemetry_capture::capture`]."
)]
