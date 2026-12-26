//! Operating-system clock and retry-timer process-boundary adapter package implementing split `IClockPort` from `clock-port` over `boundary-wrappers` and non-blocking `tokio` timers.
//!
//! Owns holder-scoped `ClockAuthorityScope` and retry-wait-scoped `call_deadline_millis` configuration admission narrowing untrusted JSON documents for `ClockIdentifier::OsClock`, the static `ClockDeclaration` with monotonic authority-scope narrowing, and the uniquely owned thread-safe `OsClockError` confining direct read refusals, pre-epoch or out-of-range OS clock readings, and retry-wait deadline failures with zero vendor or runtime type leakage.
//! Exposes the split `IClockPort` adapter implementation providing direct synchronous no-deadline OS wall-clock, monotonic, and `XA-06` freshness-window reads alongside a separate `Send`-future deadlined cancel-safe `XA-10` retry-backoff wait, verified against `clock-port` `test-support` producer, consumer, and port contract test runners.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
