//! HTTP/UDP tracker `IDiscoveryPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], and [`discovery_port::call`].
//!
//! Implements `Send`-future `IDiscoveryPort` for `DiscoveryIdentifier::Tracker` over `SwarmLocatorProduct` inputs emitting bounded source-tagged `CandidatePeerProduct` batches with zero `adapter-transport-rqbit` dependency and zero shared torrent engine handle, using split `clock-port/call` direct no-deadline time reads and separate deadlined retry waits (`XA-10@v3`) and secret-free direct `tracing` spans and structured events with zero measured durations (`RO-04`, `RO-05@v2`).
//!
//! Requirements:
//! - `SW-02@v3`
//! - `XA-04@v4`
//! - `XA-10@v3`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface:
//! - `TrackerDiscoveryAdapter` implementing dynamically dispatchable `Send + Sync` `IDiscoveryPort` ([`discovery_port::port`]) returning cancel-safe `DiscoveryPortCallFuture<'a>` with zero lock guards or borrowed cells held across `.await`, zero network side effects at construction, and zero `adapter-transport-rqbit` or sibling adapter imports.
//! - Fail-closed refusal of unsupported resume envelopes and pre-decode `accept_discovery` ([`discovery_port::acceptance`]) receipt gating ahead of `SwarmLocatorProduct::decode_receipt` ([`protocol_products::swarm_locators`]) and multi-homed target `MerkleRoot` verification, followed by bounded HTTP/UDP tracker announces emitting `DiscoverySourceId::Tracker`-tagged `CandidatePeerProduct` batches inside `DiscoveryMemberCandidateBatch` or uniquely owned `TrackerDiscoveryError` via `DiscoveryError::from_member_source`.
//! - Split [`clock_port::call`] integration invoking direct no-deadline `read_clock` for time reads and separate future-returning deadlined `wait_clock_retry` for `XA-10@v3` retry-backoff waits, alongside secret-free direct `tracing` spans and structured outcome, retry, deadline, and candidate-bound events with zero measured durations (`RO-04`, `RO-05@v2`).
//! - `#[cfg(test)]` verification against `discovery-port` `test-support` producer, consumer, and deterministic port-contract runners (`discovery_port::call`, `discovery_port::port_substitute`), `clock_port::port_substitute`, and `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero production dependency).
#![cfg_attr(
    test,
    doc = "",
    doc = "Cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
