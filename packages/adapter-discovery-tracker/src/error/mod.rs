//! Thread-safe uniquely owned `TrackerDiscoveryError` over [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! Confines local socket, HTTP/UDP tracker protocol framing, and runtime errors locally without leaking OS or vendor types while preserving inner `ClockError` causes unchanged for typed reference downcasting.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `XA-04@v4`
//!
//! Architectural surface:
//! - Uniquely owned thread-safe `TrackerDiscoveryError` (`Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secrets) classifying socket/transport failures, HTTP/UDP tracker protocol/response refusals, target refusals, call-deadline expiry, and inner `ClockError` propagation from [`clock_port::error`] with `ClockOperationKind` context from [`clock_port::declaration`].
//! - Preserves inner `ClockError` unchanged via `std::error::Error::source` for reference downcasting and maps failures into `DiscoveryError` (`DiscoveryDisposition::PreEffectFailure` and `DiscoveryDisposition::ValueRefusal`) via `DiscoveryError::from_member_source` over [`discovery_port::error`] and [`discovery_port::declaration`].
//! - `#[cfg(any(test, feature = "test-support"))]` builders for `TrackerDiscoveryError` variants and inner-cause fixtures.
