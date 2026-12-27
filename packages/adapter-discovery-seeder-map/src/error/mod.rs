//! Thread-safe uniquely owned `SeederMapDiscoveryError` over [`crate::declaration`], [`chain_port::declaration`], [`chain_port::error`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! Confines Layer-2 `seeder_map` locator-resolution failures locally without leaking vendor or runtime handles while preserving inner `ChainError` and `ClockError` causes unchanged for typed reference downcasting.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `XA-04@v4`
//!
//! Architectural surface:
//! - Uniquely owned thread-safe `SeederMapDiscoveryError` (`Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secrets) classifying deployment-locator query refusals, settlement-tier floor refusals, malformed or non-deployment-scoped locator-hint refusals, call-deadline expiry, inner `ChainError` propagation from [`chain_port::error`] with `ChainOperation` context from [`chain_port::declaration`], and inner `ClockError` propagation from [`clock_port::error`] with `ClockOperationKind` context from [`clock_port::declaration`].
//! - Preserves inner `ChainError` and `ClockError` unchanged via `std::error::Error::source` for reference downcasting and maps failures into `DiscoveryError` (`DiscoveryDisposition::PreEffectFailure` and `DiscoveryDisposition::ValueRefusal`) via `DiscoveryError::from_member_source` over [`discovery_port::error`] and [`discovery_port::declaration`].
//! - `#[cfg(any(test, feature = "test-support"))]` builders for `SeederMapDiscoveryError` variants and inner-cause fixtures.
