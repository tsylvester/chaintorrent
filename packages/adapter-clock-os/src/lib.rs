//! Operating-system clock and timer process-boundary adapter package implementing `clock-port` over `boundary-wrappers` and non-blocking `tokio` timers.
//!
//! Owns holder-scoped `ClockAuthorityScope` and operational call-deadline configuration admission narrowing untrusted JSON documents for `ClockIdentifier::OsClock`, the static `ClockDeclaration` with monotonic authority-scope narrowing, and the uniquely owned thread-safe `OsClockError` confining OS clock, timer, and deadline failures with zero vendor or runtime type leakage.
//! Exposes the `Send`-future `IClockPort` adapter implementation over non-blocking OS wall-clock, monotonic, `XA-06` freshness-window, and cancel-safe `XA-10` retry-backoff timers, verified against `clock-port` `test-support` producer, consumer, and port contract test runners.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
