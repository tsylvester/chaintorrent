//! Post-quantum digital signature concrete package implementing `signature-port` for Category 3 `FIPS 204` `ML-DSA-65` over `boundary-wrappers`, `protocol-products`, injected `entropy-port`, and pure-Rust `fips204`.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys (`CR-03`), the static Category 3 `FIPS 204` `ML-DSA-65` member declaration (`SignatureIdentifier::MlDsa65`, domain-separation context `ctx` bounded to `255 B` without address derivation or subset-only public-key recovery, and fixed `32 B` inner `entropy-port` selection; `CR-03`, `LC-13`), and uniquely owned thread-safe `MlDsa65Error` preserving inner `EntropyError` failures unchanged, recovering unconsumed `SingleUseSigningMaterial`, and confining `fips204` key, context, and signing refusals with zero vendor type leakage.
//! Exposes the cohesive pure-Rust `fips204` `ISignaturePort` concrete implementation drawing hedged randomness strictly through injected `entropy-port` in narrow `deps`, zeroizing transient secret material, and operating over `boundary-wrappers` and `protocol-products` signature forms, verified against NIST ACVP and Wycheproof test vectors and `signature-port` `test-support` producer and consumer contract test runners with `entropy-port` `test-support` port substitutes and benchmarked via `criterion` (`E93`).

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
