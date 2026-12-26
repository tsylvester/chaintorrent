//! Plan-only thread-safe uniquely owned `LocalDiscoveryError` over [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! Depends on [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`] to confine local socket and runtime failures without vendor type leakage while preserving inner `ClockError` causes unchanged for typed reference downcasting (`SW-02@v2`, `XA-04@v4`).
