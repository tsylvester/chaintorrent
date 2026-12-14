//! Cohesive family-port package for capability-isolated verifiable credential key encapsulation, issuance, re-issuance, encapsulation, and decapsulation.
//!
//! Owns the closed `KemIdentifier` member identifier across `c12_mp_cat5`, `c12_mp_cat3`, `dual_c12_bls12_381`, `bb1_bls12_381_arkworks`, `bb1_bls12_381_halo2curves`, `bb1_bn254_arkworks`, and `bb1_bn254_halo2curves`, closed form properties for algebraic capability choice (`ModuleLweCat5`, `ModuleLweCat3`, `Bls12_381`, `Bn254`, and `DualModuleLweBls12_381`), supply-independent `O(1)` capsule geometry, unbounded-hop `reissue`, and `IdentityScope` (`AssetScope` versus `EntitlementScope`) with static member declarations and zero concrete, vendor, or algebraic-capability types on the port, together with concrete-independent `KemDisposition` and `KemRefusalDetail` failure classifications and thread-safe `KemError` carrying opaque member sources and returning unconsumed single-use issuance and credential wrappers by move on pre-effect refusal.
//! Exposes the cohesive dynamically dispatchable `IKemPort` (`setup`, `issue`, `reissue`, `encapsulate`, and `decapsulate`) trait over `boundary-wrappers` and `protocol-products` with zero leaked algebraic types, the KEM identity-scope and form acceptance function (refusing holder-assisted grant authorship under `EntitlementScope`), the single `kem-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
