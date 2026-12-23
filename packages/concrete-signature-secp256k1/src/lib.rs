//! Classical deterministic `RFC 6979` `secp256k1` digital signature concrete package implementing `signature-port` for `SignatureIdentifier::Secp256k1` (`SignatureSchemeId::Secp256k1`) over `boundary-wrappers`, `protocol-products`, and private RustCrypto `k256`, holding zero `entropy-port` dependency.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys (`CR-03`, `X33`), the static `Secp256k1Declaration` (`SignatureIdentifier::Secp256k1`, `SignatureCollaboratorSet::None`, Stage-1 `Base` chain and claim-voucher scoping without address derivation or subset-only public-key recovery and with zero `pq_key_commitment` rotation or `Chain_PQ` migration authority; `CR-03`, `IW-07`, `LC-13`, `X33`), and uniquely owned secret-free thread-safe `Secp256k1Error` recovering unconsumed `SingleUseSigningMaterial` by move and confining `k256` key, signature, and verification refusals with zero vendor type leakage.
//! Exposes the cohesive deterministic `ISignaturePort` concrete implementation over private `k256` with zero `entropy-port` in `deps`, zeroizing transient secret material, and operating over `boundary-wrappers` and `protocol-products` signature forms, verified against Wycheproof test vectors and `signature-port` `test-support` producer and consumer contract test runners.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
