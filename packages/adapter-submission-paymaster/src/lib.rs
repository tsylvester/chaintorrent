//! Sponsored explicit-`IntentNonce` paymaster submission process-boundary adapter package implementing `submission-port` (`SubmissionIdentifier::Paymaster`, `SubmissionFundingMode::Sponsored`) across Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` `LC07` without a separate `bundler` family (`RO-01`), refusing nonzero paid intents and `IntentActionKind::Lock` (`RO-02`), enforcing explicit `IntentNonce` replay protection (`X33`), and requiring `0-RTT`-rejecting `XA-11` TLS 1.3 transport.
//!
//! Depends strictly inward on `submission-port`, declared inner-call family ports (`clock-port`, `idempotency-store-port`, `signature-port`, `chain-forms-port`, `chain-port`), Ring 1 `boundary-wrappers`, `canonical-codec`, `protocol-products`, and lockfile-pinned runtime/serialization/tracing crates, with zero production edges to sibling concrete or adapter packages and zero HTTP/TLS vendor handle leakage across its public API.
//! Planned across four flat child node folders (`settings`, `declaration`, `error`, and `adapter`) plus two coverage-guided fuzz targets (`fuzz/fuzz_targets/settings.rs` and `fuzz/fuzz_targets/adapter.rs`; zero `bench.rs`), emitting secret-free direct `tracing` spans and structured outcome events with zero measured durations verified in `#[cfg(test)]` exclusively via `telemetry-capture/capture` alongside real inner concretes and `test-support` `port_substitute`s wired strictly in `[dev-dependencies]`.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
