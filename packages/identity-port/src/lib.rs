//! In-process family-port package for publisher authority binding, zero-maintainer escrow identity, and `W3C CID v1.0` / `RFC 9964` `AKP` (`priv` forbidden) and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchor construction and verification (zero `reconcile` and zero `port_substitute`).
//!
//! Owns the closed `IdentityIdentifier` member identifier (`publisher_authority`, `escrow`), `W3C CID v1.0` `RFC 9964` `AKP` (`priv` forbidden) and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID forms, static member declarations, and concrete-independent `IdentityDisposition` and `IdentityRefusalDetail` failure classifications with thread-safe `IdentityError` carrying opaque member sources (`IW-01`, `IW-03`, `PC-01`, `PC-02`, `XA-04`, `S42`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IIdentityPort` trait for publisher authority binding, zero-maintainer escrow identity, and `bytes64` DID anchor construction and verification without leaking concrete or adapter types, the identity authority-mode, key-commitment, and DID-anchor form acceptance function (`IC-05`), the single `identity-port` family call entrypoint, and `test-support` producer and consumer contract runners over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;
