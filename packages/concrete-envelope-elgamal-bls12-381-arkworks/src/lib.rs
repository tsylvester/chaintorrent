//! Classical `BLS12-381` `arkworks` recipient ElGamal and Schnorr proof-of-possession envelope concrete package implementing `envelope-port` for `EnvelopeIdentifier::ElgamalBls12_381Arkworks` over `boundary-wrappers`, `protocol-products`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`, and injected `entropy-port` and `hashing-port` calls, with zero `lattice-capability` and zero `kdf-port` dependency.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static `BLS12-381` `arkworks` ElGamal member declaration (`EnvelopeIdentifier::ElgamalBls12_381Arkworks`, `RecipientDelivery`, `Keccak256` scalar hashing, `Bls12_381CfrgEip2537` target-group encoding, fixed inner `entropy-port` and `hashing-port` selections, and zero `lattice-capability` or `kdf-port` dependency), and uniquely owned thread-safe `ElgamalBls12_381ArkworksError` preserving inner `EntropyError` and `HashingError` failures unchanged and returning unconsumed single-use `WrapCoinsProduct` inputs by move with zero vendor or algebraic-capability type leakage.
//! Exposes the thin pure-Rust `Send`-future `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, and `unwrap`) concrete implementation delegating dual-secret pairing ElGamal and Schnorr proof-of-possession operations to `pairing-protocol-capability/elgamal_envelope`, `pairing-capability/bls12_381_arkworks`, and `hash-to-scalar-capability/keccak256_scalar` over injected `entropy-port` and `hashing-port` calls, verified against `envelope-port` `test-support` producer and consumer contract runners, `telemetry-capture`, and `criterion` microbenchmarks.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
