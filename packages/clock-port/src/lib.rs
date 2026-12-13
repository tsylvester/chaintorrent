//! Upstream process-boundary family port for operating-system monotonic and wall-clock time over `boundary-wrappers`, providing closed `ClockIdentifier` member identification, wall-clock and monotonic timestamp form descriptors and member declarations, concrete-independent `ClockDisposition` and `ClockRefusalDetail` failure classifications with thread-safe `ClockError` carrying opaque member sources, dynamically dispatchable `IClockPort` for lease issue times, `τ_soft` and `τ_wallet` freshness checks, and retry windows, clock slot form acceptance, the single `clock-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a controllable advancing stateful `IClockPort` substitute.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
