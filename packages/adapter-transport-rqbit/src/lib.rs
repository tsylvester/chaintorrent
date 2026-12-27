//! Swarm object transport process-boundary adapter package implementing `transport-port` (`TransportIdentifier::Rqbit`) over `boundary-wrappers`, `protocol-products`, `clock-port`, `hashing-port`, and runtime-agnostic `Send` futures with zero sibling concrete or adapter production dependencies and zero engine handle shared with `discovery-port`.
//!
//! Planned flat child node folders own holder-scoped `TransportHolderScope`, listen interface/port, UPnP/NAT toggle, peer connection limits, peer-encryption requirement, and call-deadline/backoff-ceiling configuration admission narrowing untrusted JSON documents (`settings`), the static `TransportDeclaration` declaring `StreamingMerkleRootOnly` verification, `NonIrreversible` finality, and inner `hashing-port` selection with `MerkleStreamNative` reserved for V2 (`declaration`), and the uniquely owned thread-safe `RqbitTransportError` confining vendor transport errors locally while preserving inner `HashingError` and `ClockError` causes unchanged (`error`).
//! An internal `pub(crate)` streaming piece verifier (`piece_verifier`) enforces post-SHA-1 Option C1 `CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao` Merkle piece and `EmptyObjectRootLeaf` verification via `hashing-port/call` before any piece enters storage or emission, and the `Send`-future `ITransportPort` adapter (`adapter`) manages independent torrents per ciphertext and per-live-set sidecar object over injected `CandidatePeerProduct` data forms, split `clock-port/call` direct no-deadline time reads vs. separate deadlined retry waits (`XA-10@v3`), and secret-free direct `tracing` spans and structured events with zero measured durations (`RO-04`, `RO-05@v2`), verified against `transport-port` `test-support` producer, consumer, and deterministic port-contract runners using `telemetry-capture/capture` in `#[cfg(test)]`.

pub mod adapter;
pub mod declaration;
pub mod error;
pub(crate) mod piece_verifier;
pub mod settings;
