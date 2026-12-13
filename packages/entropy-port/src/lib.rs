//! Upstream process-boundary family port for operating-system cryptographic randomness over `boundary-wrappers`, providing closed `EntropyIdentifier` member identification, draw-width bounded form descriptors and member declarations, concrete-independent failure dispositions and thread-safe `EntropyError` carrying opaque member sources, dynamically dispatchable `IEntropyPort` returning secret-wrapped random byte products, slot form acceptance, the single `entropy-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a deterministic seeded and fault-injectable stateful `IEntropyPort` substitute.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
