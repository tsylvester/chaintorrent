//! Post-quantum key-derivation concrete package implementing `kdf-port` for `NIST SP 800-185` `KMAC256` over `boundary-wrappers`, `canonical-codec`, `protocol-products`, and pure-Rust `tiny-keccak`.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static `NIST SP 800-185` `KMAC256` member declaration for domain-separated off-chain key derivation and dual-PRF combiner forms, and uniquely owned thread-safe `Kmac256Error` over customization and output-width refusals with zero vendor type leakage.
//! Exposes the pure-Rust `tiny-keccak` (`kmac`) `IKdfPort` concrete implementation returning `SecretWrapper`-backed derived key products over canonical domain-separated inputs, verified against NIST CAVP test vectors and `kdf-port` `test-support` producer and consumer contract test runners and benchmarked via `criterion`.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod concrete;
