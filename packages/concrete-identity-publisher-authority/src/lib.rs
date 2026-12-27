//! In-process publisher-authority identity concrete package implementing `identity-port` for `IdentityIdentifier::PublisherAuthority` (`ExplicitPublisher`, `NonIrreversible`, `Evm` and `ChainPq`, `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint with `priv` forbidden, and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchors) over `boundary-wrappers`, `protocol-products`, `hashing-port`, `signature-port`, `chain-forms-port`, and `chain-port`, carrying zero `tracing` or `telemetry-capture` dependency.
//!
//! Planned flat child node folders (`settings`, `declaration`, `error`, `concrete`):
//! - `settings`: strict zero-setting JSON configuration admission refusing unknown or extra keys and enforcing the pre-parse byte ceiling, paired with `fuzz/fuzz_targets/settings.rs` (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).
//! - `declaration`: static `IdentityMemberDeclaration` declaring `IdentityIdentifier::PublisherAuthority`, `DeploymentAuthorityPosture::ExplicitPublisher`, `IdentityFinalityMode::NonIrreversible`, `BindPublisherAuthority`/`ConstructDidAnchor`/`VerifyDidAnchor`, `Evm` and `ChainPq`, and `W3C CID v1.0` `AKP` (`priv` forbidden) plus `Multikey` representations (`IW-01`, `IW-03`, `PC-01`, `S42`).
//! - `error`: uniquely owned thread-safe `PublisherAuthorityIdentityError` preserving inner `HashingError`, `SignatureError`, `ChainFormsError`, and `ChainError` unchanged and recovering unconsumed single-use wrappers by move (`IW-01`, `IW-03`, `PC-01`, `XA-04`, `S42`).
//! - `concrete`: cohesive `Send`-future `IIdentityPort` implementation over `hashing-port/call`, `signature-port/call`, `chain-forms-port/call`, and `chain-port/call`, verified via `identity-port/call` `test-support` producer and consumer contract runners (`IW-01@v3`, `IW-03@v3`, `PC-01@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`, `CR-09@v4`, `LC-13@v4`, `XA-04`).

pub mod settings;

pub mod declaration;

pub mod error;

pub mod concrete;
