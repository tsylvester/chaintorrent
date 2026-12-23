//! Post-quantum digital signature concrete package implementing `signature-port` for Category 5 `FIPS 204` `ML-DSA-87` over `boundary-wrappers`, `protocol-products`, injected `entropy-port`, private pure-Rust `fips204`, and private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` key-commitment verification.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static Category 5 `FIPS 204` `ML-DSA-87` member declaration (`uint16` `SignatureSchemeId`, domain-separation context `ctx` bounded to `255 B` without address derivation or subset-only public-key recovery, and fixed inner `entropy-port` selection), and uniquely owned thread-safe `MlDsa87Error` preserving inner `EntropyError` failures unchanged and confining `fips204` and `CT-KEY-COMMIT-V1` key, context, commitment, signing, and verification refusals with zero vendor type leakage.
//! Exposes the cohesive pure-Rust `fips204` `ISignaturePort` concrete implementation verifying `NIST SP 800-185` `cSHAKE256-512` `CT-KEY-COMMIT-V1` key commitments via private `tiny-keccak`, drawing hedged randomness strictly through injected `entropy-port` in narrow `deps`, zeroizing transient secret material, and operating over `boundary-wrappers` and `protocol-products` signature forms, verified against NIST ACVP and Wycheproof test vectors, `signature-port` `test-support` producer and consumer contract test runners with `entropy-port` `test-support` port substitutes, and `telemetry-capture` `test-support` instrumentation capture, and benchmarked via `criterion`.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
