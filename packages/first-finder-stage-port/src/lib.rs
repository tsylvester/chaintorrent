//! Write-path irreversible in-process application stage family-port package for First Finder bootstrap: neutral `u64` streaming Content Object foreground CAS serve (`0`-byte objects valid, `<= 1 MiB` verified slice / `<= 2 MiB` frame ceilings, optional bounded opaque RFC 6838 `media_type` descriptor never branched on, adapter `ContentByteLimitPolicy`, zero logical-object cap beyond `u64` Merkle framing) with asynchronous KEM setup, state-locked registry-assigned `deployment_id` (`FF-04`), `k_j`-zeroized AES-256-CTR encryption (`CR-05`), race-safe escrow, seeding, self-grant, and lapsed-lease First Finder bootstrap and escrow reconciliation (`+ reconcile`, zero `port_substitute`).
//!
//! Owns the closed `FirstFinderStageIdentifier` member identifier (`bootstrap`), foreground CAS serve, `FF-04` registry-assigned `deployment_id`, KEM, encryption, escrow, seeding, and self-grant form descriptors (`FF-01` to `FF-09`, `CR-05`), static member declarations with `compensable`, `terminal`, and `resumable` finality modes, and concrete-independent `FirstFinderStageDisposition` and `FirstFinderStageRefusalDetail` failure classifications with thread-safe `FirstFinderStageError` carrying opaque member sources and returning unconsumed single-use issuance and key inputs by move on pre-effect refusal (`FF-01` to `FF-09`, `CR-05`, `XA-04`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IFirstFinderStagePort` trait running foreground CAS serve, state-locked `FF-04` `deployment_id` registration, `k_j`-zeroized encryption, race-safe escrow, seeding, and self-grant without leaking concrete or adapter types, the first-finder-stage compatibility-suite, `FF-04` `deployment_id`, escrow, and finality acceptance function (`IC-05`), the single `first-finder-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes with `test-support` producer and consumer contract runners, and the lapsed-lease First Finder bootstrap and escrow reconciliation entrypoint over `idempotency-store-port` and `IFirstFinderStagePort` (`XA-03`, `FF-03` to `FF-07`) over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;
