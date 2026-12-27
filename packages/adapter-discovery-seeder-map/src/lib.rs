//! Layer-2 `seeder_map` peer-discovery process-boundary adapter package implementing `discovery-port` (`BS16@v2`) over `boundary-wrappers`, `protocol-products`, `chain-port`, `clock-port`, and runtime-agnostic `Send` futures with zero `adapter-transport-rqbit`, transport-engine handle, Layer-1 raw `ip:port`, static seeder snapshot (`BX09`, `BX12`), or sibling adapter dependency.
//!
//! Owns four flat child node folders: deployment-locator query limit, minimum settlement-tier floor, and call-deadline/backoff-ceiling configuration admission narrowing untrusted JSON documents for `DiscoveryIdentifier::SeederMap` (`settings`), the static `DiscoveryDeclaration` (`DiscoveryIdentifier::SeederMap`, `SeederMapInnerChainReadExpectation` enforcing deployment-scoped `Deployment.locators` and `OverlayRelay` `EndpointId` commitments) (`declaration`), and the uniquely owned thread-safe `SeederMapDiscoveryError` preserving inner `ChainError` and `ClockError` causes unchanged (`error`).
//! Exposes the `Send`-future `IDiscoveryPort` adapter implementation (`adapter`) resolving authenticated `Hash-Card` magnet-sufficient `Deployment.locators` (`SwarmLocatorProduct` hints `BS20@v2`) via `chain-port/call` and split `clock-port/call` direct no-deadline time reads and separate deadlined retry waits (`XA-10@v3`), with secret-free direct `tracing` spans and structured events and zero measured durations (`RO-04`, `RO-05@v2`), verified against `discovery-port` `test-support` producer, consumer, and deterministic port-contract runners using `telemetry-capture/capture` in `#[cfg(test)]`.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
