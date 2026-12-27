//! Layer-2 `seeder_map` `IDiscoveryPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], and [`discovery_port::call`].
//!
//! Implements `Send`-future `IDiscoveryPort` for `DiscoveryIdentifier::SeederMap` (`BS16@v2`) resolving authenticated `Hash-Card` magnet-sufficient `Deployment.locators` (`SwarmLocatorProduct` hints `BS20@v2`) via read-only `chain-port/call` without Layer-1 raw `ip:port` literals or static seeder-map writes (`BX09`, `BX12`) and with zero `adapter-transport-rqbit` dependency or shared torrent engine handle, using split `clock-port/call` direct no-deadline time reads and separate deadlined retry waits (`XA-10@v3`) and secret-free direct `tracing` spans and structured events with zero measured durations (`RO-04`, `RO-05@v2`).
//!
//! Requirements:
//! - `SW-02@v3`
//! - `BS16@v2`
//! - `BS20@v2`
//! - `BX09`
//! - `BX12`
//! - `XA-04@v4`
//! - `XA-10@v3`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface:
//! - `SeederMapDiscoveryAdapter` implementing dynamically dispatchable `Send + Sync` `IDiscoveryPort` ([`discovery_port::port`]) returning cancel-safe `DiscoveryPortCallFuture<'a>` with zero lock guards or borrowed cells held across `.await`, zero chain or network side effects at construction, and zero `adapter-transport-rqbit` or sibling adapter imports.
//! - Fail-closed refusal of unsupported resume envelopes and pre-decode `accept_discovery` ([`discovery_port::acceptance`]) receipt gating ahead of `SwarmLocatorProduct::decode_receipt` ([`protocol_products::swarm_locators`]) and deployment-scoped locator verification, followed by read-only [`chain_port::call`] `Deployment.locators` lookup enforcing the admitted settlement-tier floor and emitting `DiscoverySourceId::SeederMap`-tagged `CandidatePeerProduct` batches inside `DiscoveryMemberCandidateBatch` or uniquely owned `SeederMapDiscoveryError` via `DiscoveryError::from_member_source`.
//! - Split [`clock_port::call`] integration invoking direct no-deadline `read_clock` for time reads and separate future-returning deadlined `wait_clock_retry` for `XA-10@v3` retry-backoff waits, alongside secret-free direct `tracing` spans and structured outcome, retry, deadline, and candidate-bound events with zero measured durations (`RO-04`, `RO-05@v2`).
//! - `#[cfg(test)]` verification against `discovery-port` `test-support` producer, consumer, and deterministic port-contract runners (`discovery_port::call`, `discovery_port::port_substitute`), `chain_port::port_substitute`, `clock_port::port_substitute`, and `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero production dependency).
#![cfg_attr(
    test,
    doc = "",
    doc = "Cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
