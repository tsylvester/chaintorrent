//! Thread-safe uniquely owned `LocalDiscoveryError`, closed local-socket and recovery identifiers, and `DiscoveryError` conversion over [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! This adapter error folder sits directly above [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`] inside `adapter-discovery-local` with zero sibling-adapter, transport-engine, `tracing`, or `telemetry-capture` dependencies (telemetry reporting belongs exclusively to `adapter-discovery-local/adapter`).
//! It confines local UDP/mDNS socket, operational call-deadline, malformed-datagram, and retry-budget failures behind closed, totally ordered identifiers without leaking `std::io::Error`, `tokio`, or OS socket handles onto the public surface, preserves inner `ClockError` (from [`clock_port::error`]) and `LocalDiscoveryDeclarationError` (from [`crate::declaration`]) causes unchanged for typed reference downcasting, and projects every failure onto its concrete-independent `DiscoveryDisposition` and safe, secret-free recovery action (`SW-02@v2`, `XA-04@v4`).
//! Because `DiscoveryIdentifier::Local` operates under `DiscoveryEffectPosture::ReadOnlyNonIrreversible` over multi-use non-secret `SwarmLocatorProduct` inputs, `LocalDiscoveryError` carries zero single-use input recovery wrappers and zero raw secret bytes, and remains strictly distinct from pre-fold configuration and declaration refusals.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types (zero shared word prefix or suffix across any closed enum's variants, zero `Arc` or `Rc`, zero `unsafe`, zero production `Default` implementations, and zero vendor, `std::io::Error`, or `tokio` types on the public surface):
//! - Closed-set diagnostic, socket-phase, I/O-classification, and recovery-action identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), all omitting `std::fmt::Display` so boundary rendering routes exclusively through exhaustive `const fn name(self) -> &'static str` with derived `Ord` matching strictly ascending `ALL`:
//!   - `LocalDiscoveryFailureKind` (`ALL: [Self; 6]`): `ClockDependency` (`"clock_dependency"`), `DeclarationInvariant` (`"declaration_invariant"`), `SocketIo` (`"socket_io"`), `CallDeadlineExpired` (`"call_deadline_expired"`), `MalformedPeerDatagram` (`"malformed_peer_datagram"`), and `RetryBudgetExhausted` (`"retry_budget_exhausted"`).
//!   - `LocalDiscoverySocketPhase` (`ALL: [Self; 4]`): `Bind` (`"bind"`), `MulticastJoin` (`"multicast_join"`), `BroadcastSend` (`"broadcast_send"`), and `DatagramReceive` (`"datagram_receive"`).
//!   - `LocalDiscoverySocketErrorKind` (`ALL: [Self; 7]`): `PermissionDenied` (`"permission_denied"`), `AddressInUse` (`"address_in_use"`), `AddressNotAvailable` (`"address_not_available"`), `NetworkUnreachable` (`"network_unreachable"`), `TimedOut` (`"timed_out"`), `Interrupted` (`"interrupted"`), and `OtherIo` (`"other_io"`), exposing total `const fn from_io_error_kind(kind: std::io::ErrorKind) -> Self` so `std::io::Error` stays confined inside `adapter-discovery-local` without entering `LocalDiscoveryError`'s fields.
//!   - `LocalDiscoveryRecoveryAction` (`ALL: [Self; 4]`): `RetryWithBoundedBackoff` (`"retry_with_bounded_backoff"`), `InspectLocalNetworkInterface` (`"inspect_local_network_interface"`), `IsolateMalformedLanSource` (`"isolate_malformed_lan_source"`), and `CheckClockOrDeclarationConfig` (`"check_clock_or_declaration_config"`), pairing every failure with actionable, secret-free recovery guidance that never suggests weakening peer admission or skipping checks (`XA-04@v4`).
//! - Named single-struct constructor parameter types (`Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!   - `ClockDependencyErrorParams { pub operation: ClockOperationKind, pub source: ClockError }` (over `ClockOperationKind` from [`clock_port::declaration`] and uniquely owned `ClockError` from [`clock_port::error`]).
//!   - `DeclarationInvariantErrorParams { pub source: LocalDiscoveryDeclarationError }` (over `LocalDiscoveryDeclarationError` from [`crate::declaration`]).
//!   - `SocketIoErrorParams { pub phase: LocalDiscoverySocketPhase, pub io_kind: LocalDiscoverySocketErrorKind, pub raw_os_code: Option<i32> }`.
//!   - `CallDeadlineExpiredErrorParams { pub deadline_millis: u64, pub attempts_completed: u8 }` (recording configured deadline ceiling and attempt count with zero measured elapsed duration).
//!   - `MalformedPeerDatagramErrorParams { pub datagram_byte_length: usize }` (recording rejected datagram byte length without echoing untrusted packet bytes into diagnostics).
//!   - `RetryBudgetExhaustedErrorParams { pub max_retry_attempts: u8, pub deadline_millis: u64 }`.
//! - Pointer-sized, uniquely owned, thread-safe member error `LocalDiscoveryError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, omitting `Clone` and prohibiting `Arc` or `Rc`):
//!   - Holds private `repr: Box<LocalDiscoveryErrorRepr>` so `std::mem::size_of::<LocalDiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes, keeping every `Result<_, LocalDiscoveryError>` within `clippy::result_large_err` bounds while preserving unique `!Clone` ownership over `ClockError`).
//!   - Total constructors: `from_clock_error(ClockDependencyErrorParams) -> Self`, `from_declaration_error(DeclarationInvariantErrorParams) -> Self`, `from_socket_io(SocketIoErrorParams) -> Self`, `from_call_deadline_expired(CallDeadlineExpiredErrorParams) -> Self`, `from_malformed_peer_datagram(MalformedPeerDatagramErrorParams) -> Self`, and `from_retry_budget_exhausted(RetryBudgetExhaustedErrorParams) -> Self`.
//!   - Read-only accessors: `const fn member(&self) -> DiscoveryIdentifier` (always `DiscoveryIdentifier::Local` from [`discovery_port::declaration`]), `const fn kind(&self) -> LocalDiscoveryFailureKind`, `const fn disposition(&self) -> DiscoveryDisposition` (from [`discovery_port::error`]), `const fn recovery_action(&self) -> LocalDiscoveryRecoveryAction`, `const fn clock_operation(&self) -> Option<ClockOperationKind>`, `const fn clock_error(&self) -> Option<&ClockError>`, `const fn declaration_error(&self) -> Option<&LocalDiscoveryDeclarationError>`, `const fn socket_phase(&self) -> Option<LocalDiscoverySocketPhase>`, `const fn socket_error_kind(&self) -> Option<LocalDiscoverySocketErrorKind>`, and `const fn raw_os_code(&self) -> Option<i32>`.
//!   - Family-error conversion: consuming `fn into_discovery_error(self) -> DiscoveryError` moves `self` unchanged inside `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!   - Implements structural outer `PartialEq` and `Eq` (delegating to `ClockError::eq` and `LocalDiscoveryDeclarationError::eq`), secret-free diagnostics-only `std::fmt::Display` rendering canonical `name()` spellings and numeric bounds without `Debug` formatting or raw datagram bytes, and `std::error::Error::source` returning `Some(source)` unchanged on `ClockDependency` and `DeclarationInvariant` and `None` on all leaf local-socket, deadline, datagram, and retry-budget variants.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `ClockDependencyErrorParams` (defaulting `operation` to `ClockOperationKind::RetryBackoffWait` and `source` via `build_clock_error` from [`clock_port::error`]), `DeclarationInvariantErrorParams` (defaulting `source` to `LocalDiscoveryDeclarationError::PlanExcludesLocalSource` from [`crate::declaration`]), `SocketIoErrorParams`, `CallDeadlineExpiredErrorParams`, `MalformedPeerDatagramErrorParams`, `RetryBudgetExhaustedErrorParams`, and `LocalDiscoveryError`, plus convenience builders `build_clock_local_discovery_error` and `build_socket_io_local_discovery_error`.
//!
//! Branches (`name` on `LocalDiscoveryFailureKind`, `LocalDiscoverySocketPhase`, `LocalDiscoverySocketErrorKind`, and `LocalDiscoveryRecoveryAction`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `LocalDiscoveryFailureKind`, `LocalDiscoverySocketPhase`, `LocalDiscoverySocketErrorKind`, or `LocalDiscoveryRecoveryAction` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arm maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//!
//! Branches (canonical closed-set ordering across `LocalDiscoveryFailureKind`, `LocalDiscoverySocketPhase`, `LocalDiscoverySocketErrorKind`, and `LocalDiscoveryRecoveryAction`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of each identifier enum's `ALL` slice are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) ranks every closed set strictly in ascending declaration order matching its `ALL` slice. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (`LocalDiscoverySocketErrorKind::from_io_error_kind`):
//! - `BRANCH-SOCKET-IO-KIND-MAPPED`: Condition: `kind` is `std::io::ErrorKind::PermissionDenied`, `AddrInUse`, `AddrNotAvailable`, `NetworkUnreachable`, `TimedOut`, or `Interrupted`.
//!   Decision: maps each recognized local-socket `std::io::ErrorKind` to its closed `LocalDiscoverySocketErrorKind` variant (`PermissionDenied`, `AddressInUse`, `AddressNotAvailable`, `NetworkUnreachable`, `TimedOut`, or `Interrupted`). Dependency: none.
//!   Outcome: returns the matching closed `LocalDiscoverySocketErrorKind` variant.
//! - `BRANCH-SOCKET-IO-KIND-OTHER`: Condition: `kind` is any other `std::io::ErrorKind` variant.
//!   Decision: maps unrecognized or platform-specific `std::io::ErrorKind` variants onto `LocalDiscoverySocketErrorKind::OtherIo` so no OS I/O error type escapes `adapter-discovery-local`. Dependency: none.
//!   Outcome: returns `LocalDiscoverySocketErrorKind::OtherIo`.
//!
//! Branches (`LocalDiscoveryError` total constructors and read-only accessors):
//! - `BRANCH-ERROR-FROM-CLOCK`: Condition: `LocalDiscoveryError::from_clock_error(params)` receives `ClockDependencyErrorParams { operation, source }`.
//!   Decision: moves `operation` and uniquely owned `source` unchanged into boxed `LocalDiscoveryErrorRepr::ClockDependency` without lossy text conversion or reference sharing (`XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `LocalDiscoveryError` with `member() == DiscoveryIdentifier::Local`, `kind() == LocalDiscoveryFailureKind::ClockDependency`, `clock_operation() == Some(operation)`, `clock_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-DECLARATION`: Condition: `LocalDiscoveryError::from_declaration_error(params)` receives `DeclarationInvariantErrorParams { source }`.
//!   Decision: moves `source` unchanged into boxed `LocalDiscoveryErrorRepr::DeclarationInvariant` (`SW-02@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `LocalDiscoveryError` with `member() == DiscoveryIdentifier::Local`, `kind() == LocalDiscoveryFailureKind::DeclarationInvariant`, `declaration_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-SOCKET-IO`: Condition: `LocalDiscoveryError::from_socket_io(params)` receives `SocketIoErrorParams { phase, io_kind, raw_os_code }`.
//!   Decision: stores closed `phase`, closed `io_kind`, and optional `raw_os_code` inside boxed `LocalDiscoveryErrorRepr::SocketIo` with zero `std::io::Error` or socket handle retention (`SW-02@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `LocalDiscoveryError` with `member() == DiscoveryIdentifier::Local`, `kind() == LocalDiscoveryFailureKind::SocketIo`, `socket_phase() == Some(phase)`, `socket_error_kind() == Some(io_kind)`, `raw_os_code() == raw_os_code`, and dependency accessors returning `None`.
//! - `BRANCH-ERROR-FROM-DEADLINE-DATAGRAM-OR-RETRY`: Condition: `from_call_deadline_expired`, `from_malformed_peer_datagram`, or `from_retry_budget_exhausted` receives its parameter struct.
//!   Decision: stores the declared deadline/attempt counts or rejected datagram byte length inside boxed `CallDeadlineExpired`, `MalformedPeerDatagram`, or `RetryBudgetExhausted` with zero measured duration and zero raw datagram bytes (`SW-02@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `LocalDiscoveryError` with `member() == DiscoveryIdentifier::Local`, matching `LocalDiscoveryFailureKind`, and `None` from dependency and socket accessors.
//!
//! Branches (`LocalDiscoveryError::disposition`):
//! - `BRANCH-DISPOSITION-FROM-CLOCK-ERROR`: Condition: `self` is `ClockDependency { source, .. }`.
//!   Decision: exhaustive `match` over `source.disposition()` preserves `ClockDisposition::ValueRefusal` -> `DiscoveryDisposition::ValueRefusal`, `PreEffectFailure` -> `PreEffectFailure`, `SettledPostEffectFailure` -> `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` -> `AmbiguousInFlightFailure` (`SW-02@v2`, `XA-04@v4`). Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns the matching concrete-independent `DiscoveryDisposition`.
//! - `BRANCH-DISPOSITION-VALUE-REFUSAL`: Condition: `self` is `DeclarationInvariant` or `MalformedPeerDatagram`.
//!   Decision: classifies local declaration mismatch and untrusted malformed LAN datagrams as `DiscoveryDisposition::ValueRefusal` eligible for non-authoritative source isolation (`SW-02@v2`). Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-PRE-EFFECT-FAILURE`: Condition: `self` is `SocketIo`, `CallDeadlineExpired`, or `RetryBudgetExhausted`.
//!   Decision: classifies local socket faults, elapsed call deadlines, and exhausted retry budgets on read-only local discovery as `DiscoveryDisposition::PreEffectFailure` eligible for non-authoritative source isolation (`SW-02@v2`). Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::PreEffectFailure`.
//!
//! Branches (`LocalDiscoveryError::recovery_action`):
//! - `BRANCH-RECOVERY-CLOCK-OR-DECLARATION`: Condition: `self` is `DeclarationInvariant`, or `ClockDependency { source, .. }` with `source.disposition() == ClockDisposition::ValueRefusal`.
//!   Decision: directs callers to verify `clock-port` authority scope or `adapter-discovery-local` declaration parameters without weakening checks (`XA-04@v4`). Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `LocalDiscoveryRecoveryAction::CheckClockOrDeclarationConfig`.
//! - `BRANCH-RECOVERY-INSPECT-INTERFACE`: Condition: `self` is `SocketIo` with `phase` matching `LocalDiscoverySocketPhase::Bind` or `LocalDiscoverySocketPhase::MulticastJoin`.
//!   Decision: directs callers to inspect local network interface availability and admitted `LocalInterfaceScope` settings (`XA-04@v4`). Dependency: none.
//!   Outcome: returns `LocalDiscoveryRecoveryAction::InspectLocalNetworkInterface`.
//! - `BRANCH-RECOVERY-ISOLATE-MALFORMED-SOURCE`: Condition: `self` is `MalformedPeerDatagram`.
//!   Decision: directs callers to isolate the malformed LAN packet and continue non-authoritative multi-source aggregation (`SW-02@v2`, `XA-04@v4`). Dependency: none.
//!   Outcome: returns `LocalDiscoveryRecoveryAction::IsolateMalformedLanSource`.
//! - `BRANCH-RECOVERY-RETRY-BOUNDED-BACKOFF`: Condition: `self` is `CallDeadlineExpired`, `RetryBudgetExhausted`, `SocketIo` with `phase` matching `BroadcastSend` or `DatagramReceive`, or `ClockDependency` with a non-`ValueRefusal` `ClockDisposition`.
//!   Decision: directs callers to retry under bounded `XA-10` backoff or rely on sibling concurrent discovery sources (`SW-02@v2`, `XA-04@v4`). Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `LocalDiscoveryRecoveryAction::RetryWithBoundedBackoff`.
//!
//! Branches (`LocalDiscoveryError::into_discovery_error`):
//! - `BRANCH-INTO-DISCOVERY-ERROR`: Condition: caller converts any `LocalDiscoveryError` into the family error `DiscoveryError`.
//!   Decision: computes `disposition = self.disposition()`, moves `self` unchanged into `Box::new(self)`, and delegates to `DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams { disposition, member: DiscoveryIdentifier::Local, source })` so downstream callers recover `&LocalDiscoveryError` via `DiscoveryError::downcast_member_source::<LocalDiscoveryError>()` and inner `ClockError` or `LocalDiscoveryDeclarationError` via `clock_error()`, `declaration_error()`, or `std::error::Error::source()` (`SW-02@v2`, `XA-04@v4`). Dependency: `LocalDiscoveryError::disposition`, `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!   Outcome: returns `DiscoveryError` attributed to `DiscoveryIdentifier::Local` preserving `self` and its inner cause chain unchanged.
//!
//! Branches (`PartialEq::eq`, `Display::fmt`, and `std::error::Error::source` on `LocalDiscoveryError`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `LocalDiscoveryError` instances are compared via `PartialEq::eq`.
//!   Decision: dereferences both `Box<LocalDiscoveryErrorRepr>` values and compares variants structurally, delegating `ClockDependency` to `(left_op == right_op && left_source == right_source)` (outer `ClockError` equality) and `DeclarationInvariant` to `LocalDiscoveryDeclarationError::eq`. Dependency: `ClockError::eq` from [`clock_port::error`], `LocalDiscoveryDeclarationError::eq` from [`crate::declaration`].
//!   Outcome: returns deterministic equality boolean satisfying `Eq`.
//! - `BRANCH-ERROR-DISPLAY`: Condition: any `LocalDiscoveryError` variant is formatted via `std::fmt::Display::fmt`.
//!   Decision: writes secret-free diagnostics-only text naming `DiscoveryIdentifier::Local.name()`, `self.kind().name()`, `self.disposition().name()`, `self.recovery_action().name()`, and variant-specific closed identifiers, numeric bounds, or inner dependency `Display` text, with zero `Debug` formatting, zero raw datagram bytes, and zero insecure bypass suggestions (`XA-04@v4`). Dependency: identifier `name()` accessors, `DiscoveryIdentifier::name` from [`discovery_port::declaration`], `DiscoveryDisposition::name` from [`discovery_port::error`], `ClockOperationKind::name` from [`clock_port::declaration`], `ClockError::fmt` from [`clock_port::error`], and `LocalDiscoveryDeclarationError::fmt` from [`crate::declaration`].
//!   Outcome: writes canonical diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DEPENDENCY`: Condition: `std::error::Error::source` is called on `ClockDependency { source, .. }` or `DeclarationInvariant { source }`.
//!   Decision: exposes the preserved inner `ClockError` or `LocalDiscoveryDeclarationError` unchanged as `&(dyn std::error::Error + 'static)` for standard error-chain traversal and downcasting (`XA-04@v4`). Dependency: none.
//!   Outcome: returns `Some(source)` referencing the unchanged inner `ClockError` or `LocalDiscoveryDeclarationError`.
//! - `BRANCH-ERROR-SOURCE-LEAF-NONE`: Condition: `std::error::Error::source` is called on `SocketIo`, `CallDeadlineExpired`, `MalformedPeerDatagram`, or `RetryBudgetExhausted`.
//!   Decision: confirms zero underlying `std::error::Error` object is retained on leaf local-socket, deadline, datagram, or retry-budget failures. Dependency: none.
//!   Outcome: returns `None`.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;

use std::error::Error;
use std::fmt::{Display, Formatter};

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockDisposition, ClockError};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
};

use crate::declaration::LocalDiscoveryDeclarationError;

use self::interface::LocalDiscoveryErrorRepr;

pub use self::interface::{
    CallDeadlineExpiredErrorParams, ClockDependencyErrorParams, DeclarationInvariantErrorParams,
    LocalDiscoveryError, LocalDiscoveryFailureKind, LocalDiscoveryRecoveryAction,
    LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase, MalformedPeerDatagramErrorParams,
    RetryBudgetExhaustedErrorParams, SocketIoErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CallDeadlineExpiredErrorParamsOverrides, ClockDependencyErrorParamsOverrides,
    DeclarationInvariantErrorParamsOverrides, LocalDiscoveryErrorOverrides,
    MalformedPeerDatagramErrorParamsOverrides, RetryBudgetExhaustedErrorParamsOverrides,
    SocketIoErrorParamsOverrides, build_call_deadline_expired_error_params,
    build_clock_dependency_error_params, build_clock_local_discovery_error,
    build_declaration_invariant_error_params, build_local_discovery_error,
    build_malformed_peer_datagram_error_params, build_retry_budget_exhausted_error_params,
    build_socket_io_error_params, build_socket_io_local_discovery_error,
};

impl LocalDiscoveryError {
    /// Constructs a [`LocalDiscoveryError`] preserving an upstream [`ClockError`] and its
    /// [`ClockOperationKind`] unchanged (`XA-04@v4`).
    #[must_use]
    pub fn from_clock_error(params: ClockDependencyErrorParams) -> Self {
        Self {
            repr: Box::new(LocalDiscoveryErrorRepr::ClockDependency {
                operation: params.operation,
                source: params.source,
            }),
        }
    }

    /// Constructs a [`LocalDiscoveryError`] preserving an inner [`LocalDiscoveryDeclarationError`]
    /// unchanged (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn from_declaration_error(params: DeclarationInvariantErrorParams) -> Self {
        Self {
            repr: Box::new(LocalDiscoveryErrorRepr::DeclarationInvariant {
                source: params.source,
            }),
        }
    }

    /// Constructs a [`LocalDiscoveryError`] from closed local-socket phase, I/O classification,
    /// and optional raw OS error code (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn from_socket_io(params: SocketIoErrorParams) -> Self {
        Self {
            repr: Box::new(LocalDiscoveryErrorRepr::SocketIo {
                phase: params.phase,
                io_kind: params.io_kind,
                raw_os_code: params.raw_os_code,
            }),
        }
    }

    /// Constructs a [`LocalDiscoveryError`] recording an expired operational call deadline ceiling
    /// and completed attempt count with zero measured elapsed duration (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn from_call_deadline_expired(params: CallDeadlineExpiredErrorParams) -> Self {
        Self {
            repr: Box::new(LocalDiscoveryErrorRepr::CallDeadlineExpired {
                deadline_millis: params.deadline_millis,
                attempts_completed: params.attempts_completed,
            }),
        }
    }

    /// Constructs a [`LocalDiscoveryError`] recording a rejected LAN peer datagram's byte length
    /// without retaining raw packet bytes (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn from_malformed_peer_datagram(params: MalformedPeerDatagramErrorParams) -> Self {
        Self {
            repr: Box::new(LocalDiscoveryErrorRepr::MalformedPeerDatagram {
                datagram_byte_length: params.datagram_byte_length,
            }),
        }
    }

    /// Constructs a [`LocalDiscoveryError`] recording an exhausted bounded retry budget and its
    /// configured call deadline ceiling (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn from_retry_budget_exhausted(params: RetryBudgetExhaustedErrorParams) -> Self {
        Self {
            repr: Box::new(LocalDiscoveryErrorRepr::RetryBudgetExhausted {
                max_retry_attempts: params.max_retry_attempts,
                deadline_millis: params.deadline_millis,
            }),
        }
    }

    /// Returns the emitting discovery member identifier, always [`DiscoveryIdentifier::Local`].
    #[must_use]
    pub const fn member(&self) -> DiscoveryIdentifier {
        let _ = self;
        DiscoveryIdentifier::Local
    }

    /// Returns the closed [`LocalDiscoveryFailureKind`] classifying this error.
    #[must_use]
    pub const fn kind(&self) -> LocalDiscoveryFailureKind {
        match &*self.repr {
            LocalDiscoveryErrorRepr::ClockDependency { .. } => {
                LocalDiscoveryFailureKind::ClockDependency
            }
            LocalDiscoveryErrorRepr::DeclarationInvariant { .. } => {
                LocalDiscoveryFailureKind::DeclarationInvariant
            }
            LocalDiscoveryErrorRepr::SocketIo { .. } => LocalDiscoveryFailureKind::SocketIo,
            LocalDiscoveryErrorRepr::CallDeadlineExpired { .. } => {
                LocalDiscoveryFailureKind::CallDeadlineExpired
            }
            LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. } => {
                LocalDiscoveryFailureKind::MalformedPeerDatagram
            }
            LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => {
                LocalDiscoveryFailureKind::RetryBudgetExhausted
            }
        }
    }

    /// Projects this error onto its concrete-independent [`DiscoveryDisposition`] (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub const fn disposition(&self) -> DiscoveryDisposition {
        match &*self.repr {
            LocalDiscoveryErrorRepr::ClockDependency { source, .. } => match source.disposition() {
                ClockDisposition::ValueRefusal => DiscoveryDisposition::ValueRefusal,
                ClockDisposition::PreEffectFailure => DiscoveryDisposition::PreEffectFailure,
                ClockDisposition::SettledPostEffectFailure => {
                    DiscoveryDisposition::SettledPostEffectFailure
                }
                ClockDisposition::AmbiguousInFlightFailure => {
                    DiscoveryDisposition::AmbiguousInFlightFailure
                }
            },
            LocalDiscoveryErrorRepr::DeclarationInvariant { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. } => {
                DiscoveryDisposition::ValueRefusal
            }
            LocalDiscoveryErrorRepr::SocketIo { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => {
                DiscoveryDisposition::PreEffectFailure
            }
        }
    }

    /// Returns the closed, secret-free [`LocalDiscoveryRecoveryAction`] paired with this error (`XA-04@v4`).
    #[must_use]
    pub const fn recovery_action(&self) -> LocalDiscoveryRecoveryAction {
        match &*self.repr {
            LocalDiscoveryErrorRepr::DeclarationInvariant { .. } => {
                LocalDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
            }
            LocalDiscoveryErrorRepr::ClockDependency { source, .. } => match source.disposition() {
                ClockDisposition::ValueRefusal => {
                    LocalDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
                }
                ClockDisposition::PreEffectFailure
                | ClockDisposition::SettledPostEffectFailure
                | ClockDisposition::AmbiguousInFlightFailure => {
                    LocalDiscoveryRecoveryAction::RetryWithBoundedBackoff
                }
            },
            LocalDiscoveryErrorRepr::SocketIo { phase, .. } => match phase {
                LocalDiscoverySocketPhase::Bind | LocalDiscoverySocketPhase::MulticastJoin => {
                    LocalDiscoveryRecoveryAction::InspectLocalNetworkInterface
                }
                LocalDiscoverySocketPhase::BroadcastSend
                | LocalDiscoverySocketPhase::DatagramReceive => {
                    LocalDiscoveryRecoveryAction::RetryWithBoundedBackoff
                }
            },
            LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. } => {
                LocalDiscoveryRecoveryAction::IsolateMalformedLanSource
            }
            LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => {
                LocalDiscoveryRecoveryAction::RetryWithBoundedBackoff
            }
        }
    }

    /// Returns the failed [`ClockOperationKind`] when this error is a `ClockDependency` failure.
    #[must_use]
    pub const fn clock_operation(&self) -> Option<ClockOperationKind> {
        match &*self.repr {
            LocalDiscoveryErrorRepr::ClockDependency { operation, .. } => Some(*operation),
            LocalDiscoveryErrorRepr::DeclarationInvariant { .. }
            | LocalDiscoveryErrorRepr::SocketIo { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Borrows the preserved inner [`ClockError`] when this error is a `ClockDependency` failure.
    #[must_use]
    pub const fn clock_error(&self) -> Option<&ClockError> {
        match &*self.repr {
            LocalDiscoveryErrorRepr::ClockDependency { source, .. } => Some(source),
            LocalDiscoveryErrorRepr::DeclarationInvariant { .. }
            | LocalDiscoveryErrorRepr::SocketIo { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Borrows the preserved inner [`LocalDiscoveryDeclarationError`] when this error is a
    /// `DeclarationInvariant` failure.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&LocalDiscoveryDeclarationError> {
        match &*self.repr {
            LocalDiscoveryErrorRepr::DeclarationInvariant { source } => Some(source),
            LocalDiscoveryErrorRepr::ClockDependency { .. }
            | LocalDiscoveryErrorRepr::SocketIo { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Returns the closed [`LocalDiscoverySocketPhase`] when this error is a `SocketIo` failure.
    #[must_use]
    pub const fn socket_phase(&self) -> Option<LocalDiscoverySocketPhase> {
        match &*self.repr {
            LocalDiscoveryErrorRepr::SocketIo { phase, .. } => Some(*phase),
            LocalDiscoveryErrorRepr::ClockDependency { .. }
            | LocalDiscoveryErrorRepr::DeclarationInvariant { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Returns the closed [`LocalDiscoverySocketErrorKind`] when this error is a `SocketIo` failure.
    #[must_use]
    pub const fn socket_error_kind(&self) -> Option<LocalDiscoverySocketErrorKind> {
        match &*self.repr {
            LocalDiscoveryErrorRepr::SocketIo { io_kind, .. } => Some(*io_kind),
            LocalDiscoveryErrorRepr::ClockDependency { .. }
            | LocalDiscoveryErrorRepr::DeclarationInvariant { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Returns the optional raw OS error code when this error is a `SocketIo` failure.
    #[must_use]
    pub const fn raw_os_code(&self) -> Option<i32> {
        match &*self.repr {
            LocalDiscoveryErrorRepr::SocketIo { raw_os_code, .. } => *raw_os_code,
            LocalDiscoveryErrorRepr::ClockDependency { .. }
            | LocalDiscoveryErrorRepr::DeclarationInvariant { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Moves `self` unchanged into the family [`DiscoveryError`] attributed to
    /// [`DiscoveryIdentifier::Local`] (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn into_discovery_error(self) -> DiscoveryError {
        let disposition = self.disposition();
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition,
            member: DiscoveryIdentifier::Local,
            source: Box::new(self),
        })
    }
}

impl PartialEq for LocalDiscoveryError {
    fn eq(&self, other: &Self) -> bool {
        self.repr.as_ref() == other.repr.as_ref()
    }
}

impl Eq for LocalDiscoveryError {}

impl Display for LocalDiscoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "discovery member {} failed ({}, disposition={}, recovery={}): ",
            self.member().name(),
            self.kind().name(),
            self.disposition().name(),
            self.recovery_action().name(),
        )?;
        match &*self.repr {
            LocalDiscoveryErrorRepr::ClockDependency { operation, source } => {
                write!(f, "clock operation {} failed: {}", operation.name(), source)
            }
            LocalDiscoveryErrorRepr::DeclarationInvariant { source } => {
                write!(f, "declaration invariant violated: {source}")
            }
            LocalDiscoveryErrorRepr::SocketIo {
                phase,
                io_kind,
                raw_os_code,
            } => {
                write!(
                    f,
                    "socket phase {} failed with {}",
                    phase.name(),
                    io_kind.name()
                )?;
                if let Some(code) = raw_os_code {
                    write!(f, " (os_code={code})")?;
                }
                Ok(())
            }
            LocalDiscoveryErrorRepr::CallDeadlineExpired {
                deadline_millis,
                attempts_completed,
            } => {
                write!(
                    f,
                    "call deadline {deadline_millis} ms expired after {attempts_completed} completed attempts"
                )
            }
            LocalDiscoveryErrorRepr::MalformedPeerDatagram {
                datagram_byte_length,
            } => {
                write!(
                    f,
                    "rejected malformed LAN peer datagram of {datagram_byte_length} bytes"
                )
            }
            LocalDiscoveryErrorRepr::RetryBudgetExhausted {
                max_retry_attempts,
                deadline_millis,
            } => {
                write!(
                    f,
                    "retry budget of {max_retry_attempts} attempts exhausted within {deadline_millis} ms deadline"
                )
            }
        }
    }
}

impl Error for LocalDiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.repr {
            LocalDiscoveryErrorRepr::ClockDependency { source, .. } => Some(source),
            LocalDiscoveryErrorRepr::DeclarationInvariant { source } => Some(source),
            LocalDiscoveryErrorRepr::SocketIo { .. }
            | LocalDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | LocalDiscoveryErrorRepr::MalformedPeerDatagram { .. }
            | LocalDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }
}
