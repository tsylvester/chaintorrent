//! Cohesive family-port package for capability-isolated verifiable credential delivery-proof minting, transfer proving, and verification.
//!
//! Owns the closed `DeliveryProofIdentifier` member identifier across `lnp22_ve_cat5`, `lnp22_ve_cat3`, `dual_lnp22_schnorr_bls12_381`, `schnorr_bls12_381_arkworks`, `schnorr_bls12_381_halo2curves`, `schnorr_bn254_arkworks`, and `schnorr_bn254_halo2curves`, closed curve, lattice-category, and `VerifierForm` properties covering `LNP22` 1-step unchained `E_n` proofs (exact `c_bar = 1` with 512-bit round-chained QROM Fiat-Shamir and zero outer parallel repetition), `Alternative D` conjunctive `AlternativeDConjunctive` proofs, and classical `E_o`-chained proofs, and static member declarations with zero concrete, vendor, or algebraic-capability types on the port.
//! Owns concrete-independent `DeliveryProofDisposition` and `DeliveryProofRefusalDetail` failure classifications and thread-safe `DeliveryProofError` carrying opaque member sources and returning unconsumed single-use witness wrappers by move on pre-effect refusal.
//! Exposes the cohesive dynamically dispatchable `IDeliveryProofPort` (`prove_mint`, `prove_transfer`, and `verify`) trait over `boundary-wrappers` and `protocol-products/delivery_statements` with zero leaked algebraic types, the delivery-proof cross-slot form acceptance function enforcing KEM, envelope, chain-forms, and verifier-form agreement across slots, the single `proof-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
