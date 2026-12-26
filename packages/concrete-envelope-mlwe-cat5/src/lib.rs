//! Post-quantum Category 5 `Module-LWE` recipient bearer-credential envelope concrete package implementing `envelope-port` for `EnvelopeIdentifier::MlweCat5` over `boundary-wrappers`, `protocol-products`, `lattice-capability`, and injected `entropy-port`, `hashing-port`, and `kdf-port` calls, with zero `pairing-capability`, `hash-to-scalar-capability`, or `pairing-protocol-capability` dependency.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static Category 5 `Module-LWE` member declaration (`EnvelopeIdentifier::MlweCat5`, `RecipientDelivery`, `C12MpCat5Asset` credential compatibility, fixed inner `entropy-port`, `hashing-port`, and `kdf-port` selections, and zero pairing collaborator dependency), and uniquely owned thread-safe `MlweCat5EnvelopeError` preserving inner `EntropyError`, `HashingError`, and `KdfError` failures unchanged and returning unconsumed single-use `WrapCoinsProduct` inputs by move with zero vendor or algebraic-capability type leakage.
//! Exposes the thin pure-Rust `Send`-future `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, and `unwrap`) concrete implementation delegating recipient `(seed_B, t_B)` key generation, `0x09` `T1` short-key proof-of-possession, and credential stream masking to `lattice-capability/mlwe_envelope_pop` over injected `entropy-port`, `hashing-port`, and `kdf-port` calls, verified against `envelope-port` `test-support` producer and consumer contract runners and external `criterion` microbenchmarks.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
