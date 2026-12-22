//! `Send`-future `IClockPort` operating-system adapter over non-blocking wall-clock, monotonic, freshness-window, and cancel-safe retry-backoff timers with contract runners over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], and [`clock_port::call`].
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//! - [`clock_port::port`]
//! - [`clock_port::acceptance`]
//! - [`clock_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`clock_port::port_substitute`]"
)]
