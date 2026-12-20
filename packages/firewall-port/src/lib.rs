//! Family-port package for consented compensable and resumable operating-system host firewall rules and lapsed-lease firewall-rule reconciliation across process boundaries.
//!
//! Owns the closed `FirewallIdentifier` member identifier (`windows`, `macos`, `linux`), consented listening-port rule form descriptors, member declarations including `compensable` and `resumable` finality modes, and concrete-independent `FirewallDisposition` and `FirewallRefusalDetail` failure classifications with thread-safe `FirewallError` carrying opaque member sources and single-use input recovery on pre-effect refusal (`SI-19`, `ST-06`, `XA-04`).
//! Exposes the dynamically dispatchable `Send`-future `IFirewallPort` trait applying, querying, and compensating consented host firewall rules without leaking concrete or adapter types, the firewall consent-scope, port-range, and finality acceptance function (`IC-05`), the single `firewall-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease firewall-rule reconciliation entrypoint over `idempotency-store-port` and `IFirewallPort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IFirewallPort` substitute simulating privilege refusals and compensating removal over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
