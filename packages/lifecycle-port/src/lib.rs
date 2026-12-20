//! Family-port package for single-instance lock management, compensable and resumable operating-system service persistence, and lapsed-lease service-registration reconciliation across process boundaries.
//!
//! Owns the closed `LifecycleIdentifier` member identifier (`systemd`, `launchd`, `windows_service`, `scheduled_task`), single-instance lock and OS service form descriptors, member declarations including `compensable` and `resumable` finality modes, and concrete-independent `LifecycleDisposition` and `LifecycleRefusalDetail` failure classifications with thread-safe `LifecycleError` carrying opaque member sources and single-use input recovery on pre-effect refusal (`SI-06`, `IC-03`, `XA-04`).
//! Exposes the dynamically dispatchable `Send`-future `ILifecyclePort` trait managing single-instance locks and OS service install, start, stop, restart, enable, inspect, and remove without leaking concrete or adapter types, the lifecycle platform, lock-scope, and finality acceptance function (`IC-05`), the single `lifecycle-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease OS service registration reconciliation entrypoint over `idempotency-store-port` and `ILifecyclePort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `ILifecyclePort` substitute simulating lock contention and service-state transitions over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
