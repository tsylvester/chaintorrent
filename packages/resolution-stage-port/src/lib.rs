//! Write-path irreversible in-process application stage family-port package for `SI-20` `PCN-CACHE-ONLY-MODE` bypass versus strict 5-stage hedged `PR-03` resolution, batched `LC-12` and `PR-10` grant requests, `SET_MATCH` prefetch (`PR-11`), independence health, and lapsed-lease grant-request batch and prefetch reconciliation (`+ reconcile`, zero `port_substitute`).
//!
//! Owns the closed `ResolutionStageIdentifier` member identifier (`hedged_resolution`), `SI-20` `PCN-CACHE-ONLY-MODE`, strict 5-stage hedged `PR-03` resolution, batched `LC-12` and `PR-10` grant-request, `SET_MATCH` prefetch (`PR-11`), and independence-health form descriptors (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`), static member declarations with `compensable` and `resumable` finality modes, and concrete-independent `ResolutionStageDisposition` and `ResolutionStageRefusalDetail` failure classifications with thread-safe `ResolutionStageError` carrying opaque member sources (`PR-03`, `PR-06` to `PR-12`, `SI-20`, `XA-04`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IResolutionStagePort` trait executing cache-only bypass, 5-stage hedged `PR-03` resolution, batched grant-request enqueue, `SET_MATCH` prefetch, and independence health without leaking concrete or adapter types, the resolution-stage mode, hedge-deadline, request-batching, and finality acceptance function (`IC-05`), the single `resolution-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes with `test-support` producer and consumer contract runners, and the lapsed-lease grant-request batch and prefetch reconciliation entrypoint over `idempotency-store-port` and `IResolutionStagePort` (`XA-03`, `PR-10`, `PR-11`, `LC-12`) over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;
