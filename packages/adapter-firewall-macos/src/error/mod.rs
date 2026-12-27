//! Plan-only uniquely owned thread-safe `MacosFirewallError` confining macOS `pf` and Application Firewall handles and errors locally, preserving inner `IdempotencyStoreError` unchanged, and recovering unconsumed single-use `FirewallPresenceNonce` values by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`firewall_port::declaration`], and [`firewall_port::error`].
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//! - `XA-04@v2`
