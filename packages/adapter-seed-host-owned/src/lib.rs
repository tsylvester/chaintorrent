//! Owned local ciphertext and sidecar seed-host process-boundary adapter package implementing `seed-host-port` (`SeedHostIdentifier::Owned`) over `boundary-wrappers`, `canonical-codec`, `protocol-products`, `clock-port`, `filesystem-port`, `idempotency-store-port`, `hashing-port`, `storage-port`, `transport-port`, and runtime-agnostic `Send` futures with zero sibling concrete or adapter production dependencies.
//!
//! Planned flat child node folders own holder-scoped `SeedHostAuthorityScope`, ciphertext store root, quota/eviction policy, bandwidth, schedule window, battery/metered pause, and call-deadline configuration admission narrowing untrusted JSON documents (`settings`), the static `SeedHostDeclaration` declaring `compensable`/`resumable` finality and inner `filesystem-port`, `storage-port`, `transport-port`, `hashing-port`, and `idempotency-store-port` selections (`declaration`), and the uniquely owned thread-safe `OwnedSeedHostError` preserving inner port errors unchanged with unconsumed `SeedHostSingleUseTicket` move recovery (`error`).
//! The `Send`-future `ISeedHostPort` adapter (`adapter`) owns `bytes64`-root-keyed session-independent local ciphertext storage (`obligated` vs. `voluntary` holding retention, `3.125%` outboards, lease-fenced custody, split `clock-port/call` direct no-deadline time reads vs. separate deadlined waits, and secret-free direct `tracing` spans and structured events with zero measured durations), verified against `seed-host-port` `test-support` producer, consumer, and deterministic port-contract runners using `telemetry-capture/capture` in `#[cfg(test)]`.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
