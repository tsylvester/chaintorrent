//! Classical deterministic `RFC 6979` `ECDSA P-256` digital signature concrete package implementing `signature-port` for `SignatureIdentifier::P256` (`SignatureSchemeId::EcdsaP256`) over `boundary-wrappers`, `protocol-products`, and private RustCrypto `p256`, holding zero `entropy-port` dependency.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys (`CR-03`, `LC08`), the static `P256Declaration` (`SignatureIdentifier::P256`, `SignatureCollaboratorSet::None`, `LC08` upstream ingest attestation, Stage-1 `Base`, and claim-voucher scoping without address derivation, subset-only public-key recovery, or post-quantum rotation and `Chain_PQ` migration authority; `CR-03`, `IW-07`, `LC-13`, `LC08`), and uniquely owned secret-free thread-safe `P256Error` recovering unconsumed `SingleUseSigningMaterial` by move and confining RustCrypto `p256` key, signature, and verification refusals with zero vendor type leakage.
//! Exposes the cohesive deterministic `ISignaturePort` concrete implementation over private RustCrypto `p256` with zero `entropy-port` in `deps`, zeroizing transient secret material, and operating over `boundary-wrappers` and `protocol-products` signature forms, verified against Wycheproof test vectors and `signature-port` `test-support` producer and consumer contract test runners.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
