//! Internal `Base` JSON-RPC transport over [`crate::settings`], [`crate::error`], [`protocol_products::deployment_identity`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], and [`clock_port::call`].
//!
//! Encapsulates the private `alloy` `2.5.0` JSON-RPC client over a `0-RTT`-rejecting `XA-11@v2` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 channel (`FIPS 203` encapsulation-key check) with `XA-10@v3` bounded exponential retry backoff driven through split `clock-port/call` without leaking vendor or runtime types.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `XA-06@v3`
//! - `XA-10@v3`
//! - `XA-11@v2`
//!
//! Architectural surface:
//! - Package-visible (`pub(crate)`) JSON-RPC transport client constructed solely from admitted [`crate::settings`] and enforcing `0-RTT`-disabled `XA-11@v2` TLS 1.3 negotiation, per-call freshness and deadline bounds (`XA-06@v3`), bounded response-size ceilings (`XA-01@v2`), and cancel-safe execution with zero lock guards held across `.await`.
//! - Split [`clock_port::call`] integration using direct no-deadline time reads for freshness checks alongside separate future-returning deadlined retry waits for `XA-10@v3` bounded exponential backoff, classifying transport, TLS, framing, and deadline failures into [`crate::error`] while preserving [`clock_port::error`] causes unchanged.
//! - `#[cfg(any(test, feature = "test-support"))]` transport fixtures and shrinking malformed JSON-RPC response generators seeding coverage-guided fuzz target `fuzz/fuzz_targets/rpc_transport.rs` with persisted unit-test regression replay.
