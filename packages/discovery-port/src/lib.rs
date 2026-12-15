//! Family-port package for non-authoritative multi-source peer discovery across process boundaries.
//!
//! Owns the closed `DiscoveryIdentifier` member identifier (`local`, `dht`, `pex`, `tracker`, `seeder_map`), Layer-2 `seeder_map` (`BS16`) and magnet-sufficient `protocol-products/swarm_locators` (`BS20`) locator-query and source-tagged candidate-peer form descriptors and member declarations with zero Layer-1 `ip:port` or static seeder snapshots (`BX09`, `BX12`) and zero engine handle shared with `transport-port`, and concrete-independent `DiscoveryDisposition` and `DiscoveryRefusalDetail` failure classifications with thread-safe `DiscoveryError` carrying opaque member sources.
//! Exposes the dynamically dispatchable `IDiscoveryPort` trait consuming locator data products and returning source-tagged candidate peer products, the discovery locator-form acceptance function, the `admit_peers` bogon and malformed-endpoint validation and first-arrival deduplication helper, lock-free-across-`await` concurrent multi-source peer aggregation where no single source is authoritative, the single `discovery-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IDiscoveryPort` substitute injecting overlapping, unavailable, and malicious peer sets over `boundary-wrappers` and `protocol-products`.

pub mod acceptance;
pub mod admit_peers;
pub mod aggregate;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
