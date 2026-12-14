//! Cohesive family-port package for protocol, account, attestation, and voucher digital signature generation and verification without address derivation or subset-only public-key recovery.
//!
//! Owns the closed `SignatureIdentifier` member identifier across `ml_dsa_87`, `ml_dsa_65`, `composite_mldsa87_p384`, `composite_mldsa65_p384`, `ed25519`, `secp256k1`, `p256`, and `p384`, `uint16` `SignatureSchemeId` mappings, domain-context bounds without address derivation or subset-only public-key recovery, and static member declarations without concrete or vendor types on the port, together with concrete-independent `SignatureDisposition` and `SignatureRefusalDetail` failure classifications and thread-safe `SignatureError` carrying opaque member sources and returning unconsumed single-use signing-material inputs on refusal.
//! Exposes the cohesive dynamically dispatchable `ISignaturePort` (`sign` and `verify`) trait over `boundary-wrappers` and `protocol-products`, the signature scheme, `RFC 10073` component-key non-reuse, layer-authority (`secp256k1` carrying zero rotation or migration authority), and context-bound acceptance function, the single `signature-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;
