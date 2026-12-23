//! Classical `BLAKE3` keyed-derivation concrete package implementing `kdf-port` for `KdfIdentifier::Blake3Keyed` over `boundary-wrappers`, `canonical-codec`, `protocol-products`, and pure-Rust `blake3`.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static `KdfMemberDeclaration` for `KdfIdentifier::Blake3Keyed` confined strictly to classical `Base` `DomainSeparatedDerivation` profiles while refusing `DualPrfCombine` and post-quantum profiles, and uniquely owned secret-free thread-safe `Blake3KeyedKdfError` confining derivation and framing failures and recovering `KdfUnconsumedInputs` by move with zero vendor type leakage.
//! Exposes the synchronous `IKdfPort` concrete implementation over private `blake3` keyed and context derivation and `canonical-codec` framing returning `SecretWrapper`-backed derived key products, verified against `kdf-port` `test-support` producer and consumer contract test runners and benchmarked via `criterion`.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
