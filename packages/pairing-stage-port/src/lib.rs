//! Separated cohesive non-irreversible in-process family-port package for `Q17g` commit-then-reveal reader pairing, SAS confirmation, and hedged `ML-KEM` `0x0042`/`0x0051` session establishment with immediate `dk_pair` and coin `m` erasure (zero `reconcile` and zero `port_substitute`).
//!
//! Owns the closed `PairingStageIdentifier` member identifier (`q17g`), `Q17g` commit-then-reveal, SAS confirmation, and hedged `ML-KEM` `0x0042`/`0x0051` session form descriptors, static member declarations, and concrete-independent `PairingStageDisposition` and `PairingStageRefusalDetail` failure classifications with thread-safe `PairingStageError` carrying opaque member sources and returning unconsumed single-use pairing inputs by move on pre-effect refusal (`IW-05`, `XA-02`, `XA-04`, `X33`).
//!
//! Exposes the cohesive dynamically dispatchable `Send`-future `IPairingStagePort` trait executing `Q17g` `0x0042`/`0x0051` reader pairing with immediate `dk_pair` and coin `m` erasure without leaking concrete or adapter types, the pairing-stage cipher-suite, local-presence, and single-use form acceptance function (`IC-05`), the single `pairing-stage-port` family call entrypoint, and `test-support` producer and consumer contract runners over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;
