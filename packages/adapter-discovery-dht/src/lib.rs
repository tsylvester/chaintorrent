//! Mainline DHT peer-discovery process-boundary adapter package implementing `discovery-port` over `boundary-wrappers`, `protocol-products`, `clock-port`, non-blocking UDP sockets, and runtime-agnostic `Send` futures with zero `adapter-transport-rqbit` or sibling adapter dependency.
//!
//! Owns four flat child node folders: DHT bootstrap node list, query fan-out bounds, and call-deadline/backoff-ceiling configuration admission narrowing untrusted JSON documents for `DiscoveryIdentifier::Dht` (`settings`), the static `DiscoveryDeclaration` (`DiscoveryIdentifier::Dht`, `ReadOnlyNonIrreversible`, `DiscoveryInnerServiceExpectation::None`) (`declaration`), and the uniquely owned thread-safe `DhtDiscoveryError` preserving inner `ClockError` causes unchanged while confining socket and runtime handles locally (`error`).
//! Exposes the `Send`-future `IDiscoveryPort` adapter implementation (`adapter`) over `SwarmLocatorProduct` inputs emitting source-tagged `CandidatePeerProduct` batches using split `clock-port/call` direct no-deadline time reads and separate deadlined retry waits (`XA-10@v3`), with secret-free direct `tracing` spans and structured events and zero measured durations (`RO-04`, `RO-05@v2`), verified against `discovery-port` `test-support` producer, consumer, and deterministic port-contract runners using `telemetry-capture/capture` in `#[cfg(test)]`.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
