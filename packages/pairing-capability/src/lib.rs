//! Upstream bilinear-pairing algebraic capability below classical pairing-based and dual-combiner concretes and chain adapters, providing the generic `IPairingCapability` trait, curve, verifier-form, and target-group encoding identifiers, subgroup-checked source-group arithmetic and pairing-product verification, `BN254` (`EIP-196` and `EIP-197`) and `BLS12-381` (`EIP-2537` and CFRG) implementations across `arkworks` and `halo2curves` with exact `(p^12 - 1) / r` target-group encoding parity, and `test-support` generic element builders and pairing conformance runners over `boundary-wrappers` and `canonical-codec`.

pub mod bls12_381_arkworks;
pub mod bls12_381_halo2curves;
pub mod bn254_arkworks;
pub mod bn254_halo2curves;
pub mod pairing_trait;
