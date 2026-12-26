//! Upstream process-boundary family port for operating-system monotonic and wall-clock time over `boundary-wrappers` with zero telemetry reporting (adapters alone report telemetry), providing closed `ClockIdentifier` member identification, wall-clock and monotonic timestamp form descriptors and member declarations, concrete-independent `ClockDisposition` and `ClockRefusalDetail` failure classifications with thread-safe `ClockError` carrying opaque member sources, dynamically dispatchable `IClockPort` splitting direct no-deadline time reads (`read` for lease issue times and `τ_soft`/`τ_wallet` freshness checks) from future-returning deadlined retry waits (`wait_retry`), clock slot form acceptance, the split `clock-port/call` family entrypoints (`read_clock` and `wait_clock_retry`), and `test-support` producer, consumer, and port contract runners alongside a controllable advancing stateful `IClockPort` substitute.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
