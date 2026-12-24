//! Classical `BLS12-381` `arkworks` Boneh–Boyen credential key-encapsulation concrete package implementing `kem-port` for `KemIdentifier::Bb1Bls12_381Arkworks` over `boundary-wrappers`, `protocol-products`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`, and injected `entropy-port`, `hashing-port`, and `kdf-port` calls, with zero `lattice-capability` dependency.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static `BLS12-381` `arkworks` Boneh–Boyen member declaration (`KemIdentifier::Bb1Bls12_381Arkworks`, `KemSupportedScopes::AssetAndEntitlement`, `ClassicalPairing` with `Keccak256` scalar hashing and `Bls12_381CfrgEip2537` target-group encoding, supply-independent `O(1)` capsule geometry, unbounded-hop `reissue`, fixed inner `entropy-port`, `hashing-port`, and `kdf-port` selections, and zero `lattice-capability` dependency), and uniquely owned thread-safe `Bb1Bls12_381ArkworksError` preserving inner `EntropyError`, `HashingError`, and `KdfError` failures unchanged and returning unconsumed single-use inputs by move with zero vendor or algebraic-capability type leakage.
//! Exposes the thin pure-Rust `Send`-future `IKemPort` (`setup`, `issue`, `reissue`, `encapsulate`, and `decapsulate`) concrete implementation delegating depth-one Boneh–Boyen credential KEM operations to `pairing-protocol-capability/bb1_kem`, `pairing-capability/bls12_381_arkworks`, and `hash-to-scalar-capability/keccak256_scalar` over injected `entropy-port`, `hashing-port`, and `kdf-port` calls, verified against `kem-port` `test-support` producer and consumer contract runners, `telemetry-capture`, and `criterion` microbenchmarks.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
