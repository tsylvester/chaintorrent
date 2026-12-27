//! Thread-safe uniquely owned `DhtDiscoveryError`, closed UDP-socket, KRPC-refusal, and recovery identifiers, and `DiscoveryError` conversion over [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! This adapter error folder sits directly above [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`] inside `adapter-discovery-dht` with zero sibling-adapter, transport-engine, `tracing`, or `telemetry-capture` dependencies (telemetry reporting belongs exclusively to `adapter-discovery-dht/adapter`).
//! It confines non-blocking UDP socket, mainline DHT KRPC protocol/framing, bootstrap exhaustion, operational call-deadline, and retry-budget failures behind closed, totally ordered identifiers without leaking `std::io::Error`, `tokio`, or OS socket handles onto the public surface, preserves inner `ClockError` (from [`clock_port::error`]) and `DhtDiscoveryDeclarationError` (from [`crate::declaration`]) causes unchanged for typed reference downcasting, and projects every failure onto its concrete-independent `DiscoveryDisposition` and safe, secret-free recovery action (`SW-02@v2`, `XA-04@v4`).
//! Because `DiscoveryIdentifier::Dht` operates under `DiscoveryEffectPosture::ReadOnlyNonIrreversible` over multi-use non-secret `SwarmLocatorProduct` inputs, `DhtDiscoveryError` carries zero single-use input recovery wrappers and zero raw secret bytes, and remains strictly distinct from pre-fold configuration and declaration refusals.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types (zero shared word prefix or suffix across any closed enum's variants, zero `Arc` or `Rc`, zero `unsafe`, zero production `Default` implementations, and zero vendor, `std::io::Error`, or `tokio` types on the public surface):
//! - Closed-set diagnostic, socket-phase, I/O-classification, KRPC-refusal, and recovery-action identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), all omitting `std::fmt::Display` so boundary rendering routes exclusively through exhaustive `const fn name(self) -> &'static str` with derived `Ord` matching strictly ascending `ALL`:
//!   - `DhtDiscoveryFailureKind` (`ALL: [Self; 7]`): `ClockDependency` (`"clock_dependency"`), `DeclarationInvariant` (`"declaration_invariant"`), `UdpSocketIo` (`"udp_socket_io"`), `KrpcProtocolRefusal` (`"krpc_protocol_refusal"`), `BootstrapUnreachable` (`"bootstrap_unreachable"`), `CallDeadlineExpired` (`"call_deadline_expired"`), and `RetryBudgetExhausted` (`"retry_budget_exhausted"`).
//!   - `DhtSocketPhase` (`ALL: [Self; 3]`): `Bind` (`"bind"`), `QuerySend` (`"query_send"`), and `ResponseReceive` (`"response_receive"`).
//!   - `DhtSocketErrorKind` (`ALL: [Self; 7]`): `PermissionDenied` (`"permission_denied"`), `AddressInUse` (`"address_in_use"`), `AddressNotAvailable` (`"address_not_available"`), `NetworkUnreachable` (`"network_unreachable"`), `TimedOut` (`"timed_out"`), `Interrupted` (`"interrupted"`), and `OtherIo` (`"other_io"`), exposing total `const fn from_io_error_kind(kind: std::io::ErrorKind) -> Self` so `std::io::Error` stays confined inside `adapter-discovery-dht` without entering `DhtDiscoveryError`'s fields.
//!   - `DhtKrpcRefusalReason` (`ALL: [Self; 4]`): `OversizedDatagram` (`"oversized_datagram"`), `MalformedBencode` (`"malformed_bencode"`), `UnexpectedTransactionId` (`"unexpected_transaction_id"`), and `InvalidCompactPeerPayload` (`"invalid_compact_peer_payload"`).
//!     Rationale: classifies untrusted mainline DHT KRPC framing and compact-peer response refusals without echoing raw untrusted packet bytes into diagnostics.
//!   - `DhtDiscoveryRecoveryAction` (`ALL: [Self; 5]`): `RetryWithBoundedBackoff` (`"retry_with_bounded_backoff"`), `InspectUdpBindScope` (`"inspect_udp_bind_scope"`), `VerifyBootstrapEndpoints` (`"verify_bootstrap_endpoints"`), `IsolateMalformedDhtPeer` (`"isolate_malformed_dht_peer"`), and `CheckClockOrDeclarationConfig` (`"check_clock_or_declaration_config"`), pairing every failure with actionable, secret-free recovery guidance that never suggests weakening peer admission or skipping checks (`XA-04@v4`).
//! - Named single-struct constructor parameter types (`Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!   - `DhtClockDependencyErrorParams { pub operation: ClockOperationKind, pub source: ClockError }` (over `ClockOperationKind` from [`clock_port::declaration`] and uniquely owned `ClockError` from [`clock_port::error`]).
//!   - `DhtDeclarationInvariantErrorParams { pub source: DhtDiscoveryDeclarationError }` (over `DhtDiscoveryDeclarationError` from [`crate::declaration`]).
//!   - `DhtUdpSocketIoErrorParams { pub phase: DhtSocketPhase, pub io_kind: DhtSocketErrorKind, pub raw_os_code: Option<i32> }`.
//!   - `DhtKrpcProtocolRefusalErrorParams { pub reason: DhtKrpcRefusalReason, pub datagram_byte_length: usize }` (recording the closed KRPC refusal reason and rejected datagram byte length without echoing untrusted packet bytes into diagnostics).
//!   - `DhtBootstrapUnreachableErrorParams { pub attempted_bootstrap_nodes: usize, pub deadline_millis: u64 }` (recording attempted bootstrap endpoint count and configured deadline ceiling with zero measured elapsed duration).
//!   - `DhtCallDeadlineExpiredErrorParams { pub deadline_millis: u64, pub attempts_completed: u8 }` (recording configured deadline ceiling and attempt count with zero measured elapsed duration).
//!   - `DhtRetryBudgetExhaustedErrorParams { pub max_retry_attempts: u8, pub deadline_millis: u64 }`.
//! - Pointer-sized, uniquely owned, thread-safe member error `DhtDiscoveryError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, omitting `Clone` and prohibiting `Arc` or `Rc`):
//!   - Holds private `repr: Box<DhtDiscoveryErrorRepr>` so `std::mem::size_of::<DhtDiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes, keeping every `Result<_, DhtDiscoveryError>` within `clippy::result_large_err` bounds while preserving unique `!Clone` ownership over `ClockError`).
//!   - Total constructors: `from_clock_error(DhtClockDependencyErrorParams) -> Self`, `from_declaration_error(DhtDeclarationInvariantErrorParams) -> Self`, `from_udp_socket_io(DhtUdpSocketIoErrorParams) -> Self`, `from_krpc_protocol_refusal(DhtKrpcProtocolRefusalErrorParams) -> Self`, `from_bootstrap_unreachable(DhtBootstrapUnreachableErrorParams) -> Self`, `from_call_deadline_expired(DhtCallDeadlineExpiredErrorParams) -> Self`, and `from_retry_budget_exhausted(DhtRetryBudgetExhaustedErrorParams) -> Self`.
//!   - Read-only accessors: `const fn member(&self) -> DiscoveryIdentifier` (always `DiscoveryIdentifier::Dht` from [`discovery_port::declaration`]), `const fn kind(&self) -> DhtDiscoveryFailureKind`, `const fn disposition(&self) -> DiscoveryDisposition` (from [`discovery_port::error`]), `const fn recovery_action(&self) -> DhtDiscoveryRecoveryAction`, `const fn clock_operation(&self) -> Option<ClockOperationKind>`, `const fn clock_error(&self) -> Option<&ClockError>`, `const fn declaration_error(&self) -> Option<&DhtDiscoveryDeclarationError>`, `const fn socket_phase(&self) -> Option<DhtSocketPhase>`, `const fn socket_error_kind(&self) -> Option<DhtSocketErrorKind>`, `const fn raw_os_code(&self) -> Option<i32>`, and `const fn krpc_refusal_reason(&self) -> Option<DhtKrpcRefusalReason>`.
//!   - Family-error conversion: consuming `fn into_discovery_error(self) -> DiscoveryError` moves `self` unchanged inside `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!   - Implements structural outer `PartialEq` and `Eq` (delegating to `ClockError::eq` and `DhtDiscoveryDeclarationError::eq`), secret-free diagnostics-only `std::fmt::Display` rendering canonical `name()` spellings and numeric bounds without `Debug` formatting or raw datagram bytes, and `std::error::Error::source` returning `Some(source)` unchanged on `ClockDependency` and `DeclarationInvariant` and `None` on all leaf UDP socket, KRPC refusal, bootstrap, deadline, and retry-budget variants.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `DhtClockDependencyErrorParams` (defaulting `operation` to `ClockOperationKind::RetryBackoffWait` and `source` via `build_clock_error` from [`clock_port::error`]), `DhtDeclarationInvariantErrorParams` (defaulting `source` to `DhtDiscoveryDeclarationError::PlanExcludesDhtSource` from [`crate::declaration`]), `DhtUdpSocketIoErrorParams`, `DhtKrpcProtocolRefusalErrorParams`, `DhtBootstrapUnreachableErrorParams`, `DhtCallDeadlineExpiredErrorParams`, `DhtRetryBudgetExhaustedErrorParams`, and `DhtDiscoveryError`, plus convenience builders `build_clock_dht_discovery_error` and `build_udp_socket_io_dht_discovery_error`.
//!
//! Branches (`name` on `DhtDiscoveryFailureKind`, `DhtSocketPhase`, `DhtSocketErrorKind`, `DhtKrpcRefusalReason`, and `DhtDiscoveryRecoveryAction`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `DhtDiscoveryFailureKind`, `DhtSocketPhase`, `DhtSocketErrorKind`, `DhtKrpcRefusalReason`, or `DhtDiscoveryRecoveryAction` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arm maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//!
//! Branches (canonical closed-set ordering across `DhtDiscoveryFailureKind`, `DhtSocketPhase`, `DhtSocketErrorKind`, `DhtKrpcRefusalReason`, and `DhtDiscoveryRecoveryAction`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of each identifier enum's `ALL` slice are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) ranks every closed set strictly in ascending declaration order matching its `ALL` slice. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (`DhtSocketErrorKind::from_io_error_kind`):
//! - `BRANCH-SOCKET-IO-KIND-MAPPED`: Condition: `kind` is `std::io::ErrorKind::PermissionDenied`, `AddrInUse`, `AddrNotAvailable`, `NetworkUnreachable`, `TimedOut`, or `Interrupted`.
//!   Decision: maps each recognized UDP socket `std::io::ErrorKind` to its closed `DhtSocketErrorKind` variant (`PermissionDenied`, `AddressInUse`, `AddressNotAvailable`, `NetworkUnreachable`, `TimedOut`, or `Interrupted`). Dependency: none.
//!   Outcome: returns the matching closed `DhtSocketErrorKind` variant.
//! - `BRANCH-SOCKET-IO-KIND-OTHER`: Condition: `kind` is any other `std::io::ErrorKind` variant.
//!   Decision: maps unrecognized or platform-specific `std::io::ErrorKind` variants onto `DhtSocketErrorKind::OtherIo` so no OS I/O error type escapes `adapter-discovery-dht`. Dependency: none.
//!   Outcome: returns `DhtSocketErrorKind::OtherIo`.
//!
//! Branches (`DhtDiscoveryError` total constructors and read-only accessors):
//! - `BRANCH-ERROR-FROM-CLOCK`: Condition: `DhtDiscoveryError::from_clock_error(params)` receives `DhtClockDependencyErrorParams { operation, source }`.
//!   Decision: moves `operation` and uniquely owned `source` unchanged into boxed `DhtDiscoveryErrorRepr::ClockDependency` without lossy text conversion or reference sharing (`XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `DhtDiscoveryError` with `member() == DiscoveryIdentifier::Dht`, `kind() == DhtDiscoveryFailureKind::ClockDependency`, `clock_operation() == Some(operation)`, `clock_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-DECLARATION`: Condition: `DhtDiscoveryError::from_declaration_error(params)` receives `DhtDeclarationInvariantErrorParams { source }`.
//!   Decision: moves `source` unchanged into boxed `DhtDiscoveryErrorRepr::DeclarationInvariant` (`SW-02@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `DhtDiscoveryError` with `member() == DiscoveryIdentifier::Dht`, `kind() == DhtDiscoveryFailureKind::DeclarationInvariant`, `declaration_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-UDP-SOCKET-IO`: Condition: `DhtDiscoveryError::from_udp_socket_io(params)` receives `DhtUdpSocketIoErrorParams { phase, io_kind, raw_os_code }`.
//!   Decision: stores closed `phase`, closed `io_kind`, and optional `raw_os_code` inside boxed `DhtDiscoveryErrorRepr::UdpSocketIo` with zero `std::io::Error` or socket handle retention (`SW-02@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `DhtDiscoveryError` with `member() == DiscoveryIdentifier::Dht`, `kind() == DhtDiscoveryFailureKind::UdpSocketIo`, `socket_phase() == Some(phase)`, `socket_error_kind() == Some(io_kind)`, `raw_os_code() == raw_os_code`, and dependency and KRPC accessors returning `None`.
//! - `BRANCH-ERROR-FROM-KRPC-REFUSAL`: Condition: `DhtDiscoveryError::from_krpc_protocol_refusal(params)` receives `DhtKrpcProtocolRefusalErrorParams { reason, datagram_byte_length }`.
//!   Decision: stores closed `reason` and rejected `datagram_byte_length` inside boxed `DhtDiscoveryErrorRepr::KrpcProtocolRefusal` with zero raw datagram bytes retained (`SW-02@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `DhtDiscoveryError` with `member() == DiscoveryIdentifier::Dht`, `kind() == DhtDiscoveryFailureKind::KrpcProtocolRefusal`, `krpc_refusal_reason() == Some(reason)`, and dependency and socket accessors returning `None`.
//! - `BRANCH-ERROR-FROM-BOOTSTRAP-DEADLINE-OR-RETRY`: Condition: `from_bootstrap_unreachable`, `from_call_deadline_expired`, or `from_retry_budget_exhausted` receives its parameter struct.
//!   Decision: stores the attempted bootstrap count, declared deadline ceiling, or attempt count inside boxed `BootstrapUnreachable`, `CallDeadlineExpired`, or `RetryBudgetExhausted` with zero measured elapsed duration (`SW-02@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `DhtDiscoveryError` with `member() == DiscoveryIdentifier::Dht`, matching `DhtDiscoveryFailureKind`, and `None` from dependency, socket, and KRPC accessors.
//!
//! Branches (`DhtDiscoveryError::disposition`):
//! - `BRANCH-DISPOSITION-FROM-CLOCK-ERROR`: Condition: `self` is `ClockDependency { source, .. }`.
//!   Decision: exhaustive `match` over `source.disposition()` preserves `ClockDisposition::ValueRefusal` -> `DiscoveryDisposition::ValueRefusal`, `PreEffectFailure` -> `PreEffectFailure`, `SettledPostEffectFailure` -> `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` -> `AmbiguousInFlightFailure` (`SW-02@v2`, `XA-04@v4`). Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns the matching concrete-independent `DiscoveryDisposition`.
//! - `BRANCH-DISPOSITION-VALUE-REFUSAL`: Condition: `self` is `DeclarationInvariant` or `KrpcProtocolRefusal`.
//!   Decision: classifies DHT declaration mismatch and untrusted malformed KRPC responses as `DiscoveryDisposition::ValueRefusal` eligible for non-authoritative source isolation (`SW-02@v2`). Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-PRE-EFFECT-FAILURE`: Condition: `self` is `UdpSocketIo`, `BootstrapUnreachable`, `CallDeadlineExpired`, or `RetryBudgetExhausted`.
//!   Decision: classifies UDP socket faults, unreachable bootstrap nodes, elapsed call deadlines, and exhausted retry budgets on read-only DHT discovery as `DiscoveryDisposition::PreEffectFailure` eligible for non-authoritative source isolation (`SW-02@v2`). Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::PreEffectFailure`.
//!
//! Branches (`DhtDiscoveryError::recovery_action`):
//! - `BRANCH-RECOVERY-CLOCK-OR-DECLARATION`: Condition: `self` is `DeclarationInvariant`, or `ClockDependency { source, .. }` with `source.disposition() == ClockDisposition::ValueRefusal`.
//!   Decision: directs callers to verify `clock-port` authority scope or `adapter-discovery-dht` declaration parameters without weakening checks (`XA-04@v4`). Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `DhtDiscoveryRecoveryAction::CheckClockOrDeclarationConfig`.
//! - `BRANCH-RECOVERY-INSPECT-UDP-BIND`: Condition: `self` is `UdpSocketIo` with `phase == DhtSocketPhase::Bind`.
//!   Decision: directs callers to inspect local UDP bind availability and admitted `DhtUdpBindScope` / `udp_bind_port` settings (`XA-04@v4`). Dependency: none.
//!   Outcome: returns `DhtDiscoveryRecoveryAction::InspectUdpBindScope`.
//! - `BRANCH-RECOVERY-VERIFY-BOOTSTRAP`: Condition: `self` is `BootstrapUnreachable`.
//!   Decision: directs callers to verify configured mainline DHT bootstrap endpoints and outbound UDP reachability (`SW-02@v2`, `XA-04@v4`). Dependency: none.
//!   Outcome: returns `DhtDiscoveryRecoveryAction::VerifyBootstrapEndpoints`.
//! - `BRANCH-RECOVERY-ISOLATE-MALFORMED-PEER`: Condition: `self` is `KrpcProtocolRefusal`.
//!   Decision: directs callers to isolate the malformed DHT peer response and continue non-authoritative multi-source aggregation (`SW-02@v2`, `XA-04@v4`). Dependency: none.
//!   Outcome: returns `DhtDiscoveryRecoveryAction::IsolateMalformedDhtPeer`.
//! - `BRANCH-RECOVERY-RETRY-BOUNDED-BACKOFF`: Condition: `self` is `CallDeadlineExpired`, `RetryBudgetExhausted`, `UdpSocketIo` with `phase` matching `QuerySend` or `ResponseReceive`, or `ClockDependency` with a non-`ValueRefusal` `ClockDisposition`.
//!   Decision: directs callers to retry under bounded `XA-10` backoff or rely on sibling concurrent discovery sources (`SW-02@v2`, `XA-04@v4`). Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `DhtDiscoveryRecoveryAction::RetryWithBoundedBackoff`.
//!
//! Branches (`DhtDiscoveryError::into_discovery_error`):
//! - `BRANCH-INTO-DISCOVERY-ERROR`: Condition: caller converts any `DhtDiscoveryError` into the family error `DiscoveryError`.
//!   Decision: computes `disposition = self.disposition()`, moves `self` unchanged into `Box::new(self)`, and delegates to `DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams { disposition, member: DiscoveryIdentifier::Dht, source })` so downstream callers recover `&DhtDiscoveryError` via `DiscoveryError::downcast_member_source::<DhtDiscoveryError>()` and inner `ClockError` or `DhtDiscoveryDeclarationError` via `clock_error()`, `declaration_error()`, or `std::error::Error::source()` (`SW-02@v2`, `XA-04@v4`). Dependency: `DhtDiscoveryError::disposition`, `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!   Outcome: returns `DiscoveryError` attributed to `DiscoveryIdentifier::Dht` preserving `self` and its inner cause chain unchanged.
//!
//! Branches (`PartialEq::eq`, `Display::fmt`, and `std::error::Error::source` on `DhtDiscoveryError`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `DhtDiscoveryError` instances are compared via `PartialEq::eq`.
//!   Decision: dereferences both `Box<DhtDiscoveryErrorRepr>` values and compares variants structurally, delegating `ClockDependency` to `(left_op == right_op && left_source == right_source)` (outer `ClockError` equality) and `DeclarationInvariant` to `DhtDiscoveryDeclarationError::eq`. Dependency: `ClockError::eq` from [`clock_port::error`], `DhtDiscoveryDeclarationError::eq` from [`crate::declaration`].
//!   Outcome: returns deterministic equality boolean satisfying `Eq`.
//! - `BRANCH-ERROR-DISPLAY`: Condition: any `DhtDiscoveryError` variant is formatted via `std::fmt::Display::fmt`.
//!   Decision: writes secret-free diagnostics-only text naming `DiscoveryIdentifier::Dht.name()`, `self.kind().name()`, `self.disposition().name()`, `self.recovery_action().name()`, and variant-specific closed identifiers, numeric bounds, or inner dependency `Display` text, with zero `Debug` formatting, zero raw datagram bytes, and zero insecure bypass suggestions (`XA-04@v4`). Dependency: identifier `name()` accessors, `DiscoveryIdentifier::name` from [`discovery_port::declaration`], `DiscoveryDisposition::name` from [`discovery_port::error`], `ClockOperationKind::name` from [`clock_port::declaration`], `ClockError::fmt` from [`clock_port::error`], and `DhtDiscoveryDeclarationError::fmt` from [`crate::declaration`].
//!   Outcome: writes canonical diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DEPENDENCY`: Condition: `std::error::Error::source` is called on `ClockDependency { source, .. }` or `DeclarationInvariant { source }`.
//!   Decision: exposes the preserved inner `ClockError` or `DhtDiscoveryDeclarationError` unchanged as `&(dyn std::error::Error + 'static)` for standard error-chain traversal and downcasting (`XA-04@v4`). Dependency: none.
//!   Outcome: returns `Some(source)` referencing the unchanged inner `ClockError` or `DhtDiscoveryDeclarationError`.
//! - `BRANCH-ERROR-SOURCE-LEAF-NONE`: Condition: `std::error::Error::source` is called on `UdpSocketIo`, `KrpcProtocolRefusal`, `BootstrapUnreachable`, `CallDeadlineExpired`, or `RetryBudgetExhausted`.
//!   Decision: confirms zero underlying `std::error::Error` object is retained on leaf UDP socket, KRPC refusal, bootstrap, deadline, or retry-budget failures. Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod impls;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_builders;
#[cfg(test)]
mod test_conversion_and_traits;

pub use self::interface::{
    DhtBootstrapUnreachableErrorParams, DhtCallDeadlineExpiredErrorParams,
    DhtClockDependencyErrorParams, DhtDeclarationInvariantErrorParams, DhtDiscoveryError,
    DhtDiscoveryFailureKind, DhtDiscoveryRecoveryAction, DhtKrpcProtocolRefusalErrorParams,
    DhtKrpcRefusalReason, DhtRetryBudgetExhaustedErrorParams, DhtSocketErrorKind, DhtSocketPhase,
    DhtUdpSocketIoErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DhtBootstrapUnreachableErrorParamsOverrides, DhtCallDeadlineExpiredErrorParamsOverrides,
    DhtClockDependencyErrorParamsOverrides, DhtDeclarationInvariantErrorParamsOverrides,
    DhtDiscoveryErrorOverrides, DhtKrpcProtocolRefusalErrorParamsOverrides,
    DhtRetryBudgetExhaustedErrorParamsOverrides, DhtUdpSocketIoErrorParamsOverrides,
    build_clock_dht_discovery_error, build_dht_bootstrap_unreachable_error_params,
    build_dht_call_deadline_expired_error_params, build_dht_clock_dependency_error_params,
    build_dht_declaration_invariant_error_params, build_dht_discovery_error,
    build_dht_krpc_protocol_refusal_error_params, build_dht_retry_budget_exhausted_error_params,
    build_dht_udp_socket_io_error_params, build_udp_socket_io_dht_discovery_error,
};
