//! Family-port package for explicit-`IntentNonce` intent submission, sponsorship routing, receipt queries, and lapsed-lease chain-state reconciliation across outside-service submission boundaries (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
//!
//! Owns the closed `SubmissionIdentifier` member identifier (`self_funded`, `paymaster`, `relayer`, with zero separate `bundler` family `RO-01` and nonzero paid intents routed directly via `self_funded` `RO-02`), spanning Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` native `LC07` `Sponsorship Envelope` and `QuotaAllowance` forms, explicit monotonic `IntentNonce` deduplication identity (`X33`, never signature bytes), `0-RTT`-rejecting `XA-11` TLS 1.3 profile descriptors, declared finality modes (`compensable`, `terminal`, `resumable`), additive-versioned data-only settlement outcome forms, and concrete-independent `SubmissionDisposition` and `SubmissionRefusalDetail` failure classifications with thread-safe `SubmissionError` returning unconsumed single-use signed intents on pre-effect refusal (`XA-04`).
//!
//! Exposes the dynamically dispatchable `Send`-future `ISubmissionPort` trait for routing nonzero paid intents via `self_funded`, sponsored intents via `paymaster` or `relayer`, and receipt queries without leaking concrete or adapter types, the submission nonce-policy (`X33`), nonzero-paid `self_funded` guard (`RO-02`), `XA-11` TLS 1.3, and finality acceptance function (`IC-05`), the single `submission-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease intent-submission chain-state reconciliation entrypoint over `idempotency-store-port` and `ISubmissionPort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `ISubmissionPort` substitute simulating nonce replay, budget exhaustion, and chain confirmation over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
