//! Cohesive family-port package for capability-isolated recipient, dual, and `Q17g` pairwise envelope key generation, proof-of-possession verification, credential wrapping, and credential unwrapping.
//!
//! Owns the closed `EnvelopeIdentifier` member identifier across `mlwe_cat5`, `mlwe_cat3`, `ml_kem_1024`, `ml_kem_1024_p384`, `dual_mlwe_elgamal_bls12_381`, `elgamal_bls12_381_arkworks`, `elgamal_bls12_381_halo2curves`, `elgamal_bn254_arkworks`, and `elgamal_bn254_halo2curves`, closed envelope-algebra, credential-form compatibility, and proof-of-possession form descriptors covering `Module-LWE` (`cat5` and `cat3`), `Q17g` pairwise `ML-KEM-1024` (`0x0042`) and `MLKEM1024-P384` (`0x0051`), `Alternative D` `DualModuleLweBls12_381`, and curve-instantiated `ElGamal` forms, and static member declarations with zero concrete, vendor, or algebraic-capability types on the port.
//! Owns concrete-independent `EnvelopeDisposition` and `EnvelopeRefusalDetail` failure classifications and thread-safe `EnvelopeError` carrying opaque member sources and returning unconsumed single-use inputs by move on pre-effect refusal.
//! Exposes the cohesive dynamically dispatchable `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, and `unwrap`) trait over `boundary-wrappers` and `protocol-products` with zero leaked algebraic types, the envelope algebra, credential-form compatibility, and proof-of-possession form acceptance function, the single `envelope-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
