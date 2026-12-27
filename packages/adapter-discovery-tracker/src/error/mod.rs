//! Thread-safe uniquely owned `TrackerDiscoveryError` over [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! This folder confines local TCP/UDP socket faults, HTTP (BEP-3) and UDP (BEP-15) tracker protocol/response refusals, query/target refusals, call-deadline expiry, and inner `ClockError` propagation locally inside `adapter-discovery-tracker` without leaking OS, `std::io::Error`, HTTP client, bencode, or UDP socket vendor types on the public surface.
//! Boxing the private representation (`repr: Box<TrackerDiscoveryErrorRepr>`) keeps `std::mem::size_of::<TrackerDiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes, keeping every `Result<_, TrackerDiscoveryError>` return within `clippy::result_large_err` bounds) while preserving unique `!Clone` ownership (`Send + Sync + 'static`, zero `Arc`, zero `Rc`, zero `unsafe`, zero raw secrets).
//! Preserving inner `ClockError` unchanged via `std::error::Error::source` enables typed reference downcasting (`downcast_ref::<ClockError>()`), and `into_discovery_error` maps every failure into pointer-sized `DiscoveryError` attributed to `TRACKER_DISCOVERY_IDENTIFIER` (`DiscoveryIdentifier::Tracker` from [`crate::declaration`] and [`discovery_port::declaration`]) with `DiscoveryDisposition::ValueRefusal` or `DiscoveryDisposition::PreEffectFailure` via `DiscoveryError::from_member_source` over [`discovery_port::error`] so non-authoritative tracker failures isolate cleanly while sibling configured discovery sources succeed (`SW-02@v2`).
//! Because `TRACKER_EFFECT_POSTURE` is `DiscoveryEffectPosture::ReadOnlyNonIrreversible` over multi-use `SwarmLocatorProduct` inputs, `TrackerDiscoveryError` carries zero single-use input recovery slots and zero secret wrappers.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero `Display` implementations on closed identifier enums, zero `Arc` or `Rc`, zero `unsafe`, and zero OS, socket, HTTP, or bencode vendor types on the public surface):
//! - Closed identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; omitting `std::fmt::Display` so boundary and diagnostic rendering routes exclusively through exhaustive `const fn name(self) -> &'static str` while `Debug` remains strictly diagnostics-only), each declaring its complete member array `ALL` in strictly ascending derived `Ord` declaration order:
//!   - `TrackerDiscoveryErrorKind`: `SocketTransport` (`"socket_transport"`), `ProtocolResponse` (`"protocol_response"`), `TargetRefusal` (`"target_refusal"`), `CallDeadlineExceeded` (`"call_deadline_exceeded"`), and `InnerClockFailure` (`"inner_clock_failure"`); `ALL: [Self; 5]`; exposes `const fn name(self) -> &'static str` and `const fn default_disposition(self) -> DiscoveryDisposition` mapping `ProtocolResponse` and `TargetRefusal` to `DiscoveryDisposition::ValueRefusal` and `SocketTransport`, `CallDeadlineExceeded`, and `InnerClockFailure` to `DiscoveryDisposition::PreEffectFailure`.
//!   - `TrackerProtocolScheme`: `Http` (`"http"` for BEP-3 HTTP/HTTPS tracker announces) and `Udp` (`"udp"` for BEP-15 binary UDP tracker announces); `ALL: [Self; 2]`; exposes `const fn name(self) -> &'static str`.
//!     Rationale: models the closed two-protocol tracker transport surface as a narrow typed identifier rather than arbitrary scheme text.
//!   - `TrackerSocketStage`: `Bind` (`"bind"`), `Connect` (`"connect"`), `Send` (`"send"`), and `Receive` (`"receive"`); `ALL: [Self; 4]`; exposes `const fn name(self) -> &'static str`.
//!     Rationale: classifies local socket/transport failure stages as a closed identifier without leaking `std::io::Error` or vendor socket types.
//!   - `TrackerProtocolRefusalReason`: `HttpStatusRejected` (`"http_status_rejected"`), `MalformedBencode` (`"malformed_bencode"`), `TrackerFailureReason` (`"tracker_failure_reason"`), `TruncatedFrame` (`"truncated_frame"`), `OversizedResponse` (`"oversized_response"`), `TransactionIdMismatch` (`"transaction_id_mismatch"`), `UnexpectedAction` (`"unexpected_action"`), and `MalformedPeerList` (`"malformed_peer_list"`); `ALL: [Self; 8]`; exposes `const fn name(self) -> &'static str`.
//!     Rationale: classifies HTTP/UDP tracker protocol and response refusals as a closed identifier without exposing raw untrusted tracker strings or parser vendor types.
//!   - `TrackerTargetRefusalReason`: `UnacceptedQueryForm` (`"unaccepted_query_form"`), `UnsupportedOutputCodec` (`"unsupported_output_codec"`), `MissingBitTorrentV1Infohash` (`"missing_bittorrent_v1_infohash"`), and `NoAdmittedTrackerEndpoints` (`"no_admitted_tracker_endpoints"`); `ALL: [Self; 4]`; exposes `const fn name(self) -> &'static str`.
//!     Rationale: classifies query-form, output-codec, infohash, and endpoint-availability refusals as a closed identifier without arbitrary reason text.
//! - Constructor parameter structs (zero production `Default` derives):
//!   - `TrackerSocketTransportErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub scheme: TrackerProtocolScheme, pub stage: TrackerSocketStage, pub endpoint_index: usize }`.
//!     Rationale: identifies the failing configured tracker by its zero-based index into the admitted tracker list rather than storing raw endpoint URLs, query parameters, or credentials inside the error.
//!   - `TrackerProtocolResponseErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub scheme: TrackerProtocolScheme, pub reason: TrackerProtocolRefusalReason, pub endpoint_index: usize, pub status_code: Option<u16> }`.
//!   - `TrackerTargetRefusalErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub reason: TrackerTargetRefusalReason }`.
//!   - `TrackerCallDeadlineErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub scheme: TrackerProtocolScheme, pub endpoint_index: usize, pub deadline_millis: u64 }`.
//!   - `TrackerInnerClockErrorParams` (`Debug`, `PartialEq`, `Eq`; `!Clone` because `ClockError` is `!Clone`): `{ pub operation: ClockOperationKind, pub source: ClockError }` over [`clock_port::declaration`] and [`clock_port::error`].
//! - Uniquely owned, pointer-sized, thread-safe member error `TrackerDiscoveryError` (`Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, `!Clone`, zero `Default`, zero `Arc` or `Rc`, zero `unsafe`):
//!   - Holds private `repr: Box<TrackerDiscoveryErrorRepr>` (private five-variant enum covering `SocketTransport`, `ProtocolResponse`, `TargetRefusal`, `CallDeadlineExceeded`, and `InnerClockFailure`) so `std::mem::size_of::<TrackerDiscoveryError>() == std::mem::size_of::<usize>()`.
//!   - Total infallible constructors (zero `unwrap` or `expect` on failure paths): `socket_transport(TrackerSocketTransportErrorParams) -> Self`, `protocol_response(TrackerProtocolResponseErrorParams) -> Self`, `target_refusal(TrackerTargetRefusalErrorParams) -> Self`, `call_deadline_exceeded(TrackerCallDeadlineErrorParams) -> Self`, and `inner_clock_failure(TrackerInnerClockErrorParams) -> Self`.
//!   - Inspection accessors: `kind(&self) -> TrackerDiscoveryErrorKind`, `disposition(&self) -> DiscoveryDisposition`, `scheme(&self) -> Option<TrackerProtocolScheme>`, `socket_stage(&self) -> Option<TrackerSocketStage>`, `protocol_refusal_reason(&self) -> Option<TrackerProtocolRefusalReason>`, `target_refusal_reason(&self) -> Option<TrackerTargetRefusalReason>`, `endpoint_index(&self) -> Option<usize>`, `status_code(&self) -> Option<u16>`, `deadline_millis(&self) -> Option<u64>`, `clock_operation(&self) -> Option<ClockOperationKind>`, and `inner_clock_error(&self) -> Option<&ClockError>`.
//!   - Family-error conversion `into_discovery_error(self) -> DiscoveryError` moving `self` unchanged into `DiscoveryError::from_member_source` attributed to `TRACKER_DISCOVERY_IDENTIFIER` (`DiscoveryIdentifier::Tracker`) with `self.disposition()` (`DiscoveryDisposition::ValueRefusal` or `DiscoveryDisposition::PreEffectFailure`).
//!   - Structural `PartialEq`/`Eq` over `repr` (delegating to `ClockError::eq` on `InnerClockFailure`), secret-free diagnostics-only `Display` rendering canonical `.name()` spellings and numeric metadata (plus inner `ClockError`'s `Display` on `InnerClockFailure`) with zero `Debug` output or raw tracker payload bytes, and `std::error::Error::source` exposing `Some(source)` (`&ClockError`) on `InnerClockFailure` and `None` on all non-clock variants.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `TrackerSocketTransportErrorParams`, `TrackerProtocolResponseErrorParams`, `TrackerTargetRefusalErrorParams`, `TrackerCallDeadlineErrorParams`, and `TrackerInnerClockErrorParams` (defaulting `operation` to `ClockOperationKind::RetryBackoffWait` and `source` via `build_clock_error` from [`clock_port::error`]).
//!   - Variant builders `build_tracker_socket_transport_error`, `build_tracker_protocol_response_error`, `build_tracker_target_refusal_error`, `build_tracker_call_deadline_error`, `build_tracker_inner_clock_error`, `build_tracker_discovery_error` (defaulting to a `SocketTransport` error), and inner-cause fixture builder `build_tracker_inner_clock_member_error` wrapping a `SyntheticClockMemberError`-backed `ClockError` from [`clock_port::error`] for multi-hop reference downcasting verification.
//!
//! Branches (canonical `Ord` and `ALL` ordering across `TrackerDiscoveryErrorKind`, `TrackerProtocolScheme`, `TrackerSocketStage`, `TrackerProtocolRefusalReason`, and `TrackerTargetRefusalReason`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members in `ALL` on any owned identifier enum are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed-set enum strictly in ascending declaration order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (`name` on `TrackerDiscoveryErrorKind`, `TrackerProtocolScheme`, `TrackerSocketStage`, `TrackerProtocolRefusalReason`, and `TrackerTargetRefusalReason`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling with zero `Display` implementation on the identifier enum.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling.
//!
//! Branches (`TrackerDiscoveryErrorKind::default_disposition`):
//! - `BRANCH-KIND-DEFAULT-DISPOSITION-VALUE-REFUSAL`: Condition: `self` is `TrackerDiscoveryErrorKind::ProtocolResponse` or `TrackerDiscoveryErrorKind::TargetRefusal`.
//!   Decision: exhaustive `match` classifies untrusted protocol/response and target rejections as concrete-independent value refusals with zero effect performed.
//!   Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::ValueRefusal` from [`discovery_port::error`].
//! - `BRANCH-KIND-DEFAULT-DISPOSITION-PRE-EFFECT`: Condition: `self` is `TrackerDiscoveryErrorKind::SocketTransport`, `TrackerDiscoveryErrorKind::CallDeadlineExceeded`, or `TrackerDiscoveryErrorKind::InnerClockFailure`.
//!   Decision: exhaustive `match` classifies local socket faults, elapsed call deadlines, and inner clock faults as pre-effect operational failures.
//!   Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::PreEffectFailure` from [`discovery_port::error`].
//!
//! Branches (`TrackerDiscoveryError::socket_transport`, `protocol_response`, `target_refusal`, `call_deadline_exceeded`, and `inner_clock_failure`):
//! - `BRANCH-TRACKER-ERROR-SOCKET-TRANSPORT`: Condition: `TrackerDiscoveryError::socket_transport(params)` receives `TrackerSocketTransportErrorParams { scheme, stage, endpoint_index }`.
//!   Decision: boxes `TrackerDiscoveryErrorRepr::SocketTransport { scheme, stage, endpoint_index }` inside `repr: Box<TrackerDiscoveryErrorRepr>` so `TrackerDiscoveryError` remains pointer-sized and vendor-free.
//!   Dependency: `Box::new`.
//!   Outcome: returns `TrackerDiscoveryError` with `kind() == TrackerDiscoveryErrorKind::SocketTransport`, `disposition() == DiscoveryDisposition::PreEffectFailure`, `scheme() == Some(scheme)`, `socket_stage() == Some(stage)`, and `endpoint_index() == Some(endpoint_index)`.
//! - `BRANCH-TRACKER-ERROR-PROTOCOL-RESPONSE`: Condition: `TrackerDiscoveryError::protocol_response(params)` receives `TrackerProtocolResponseErrorParams { scheme, reason, endpoint_index, status_code }`.
//!   Decision: boxes `TrackerDiscoveryErrorRepr::ProtocolResponse { scheme, reason, endpoint_index, status_code }` inside `repr: Box<TrackerDiscoveryErrorRepr>` confining untrusted HTTP/UDP protocol failures locally.
//!   Dependency: `Box::new`.
//!   Outcome: returns `TrackerDiscoveryError` with `kind() == TrackerDiscoveryErrorKind::ProtocolResponse`, `disposition() == DiscoveryDisposition::ValueRefusal`, `scheme() == Some(scheme)`, `protocol_refusal_reason() == Some(reason)`, `endpoint_index() == Some(endpoint_index)`, and `status_code() == status_code`.
//! - `BRANCH-TRACKER-ERROR-TARGET-REFUSAL`: Condition: `TrackerDiscoveryError::target_refusal(params)` receives `TrackerTargetRefusalErrorParams { reason }`.
//!   Decision: boxes `TrackerDiscoveryErrorRepr::TargetRefusal { reason }` inside `repr: Box<TrackerDiscoveryErrorRepr>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns `TrackerDiscoveryError` with `kind() == TrackerDiscoveryErrorKind::TargetRefusal`, `disposition() == DiscoveryDisposition::ValueRefusal`, and `target_refusal_reason() == Some(reason)`.
//! - `BRANCH-TRACKER-ERROR-CALL-DEADLINE`: Condition: `TrackerDiscoveryError::call_deadline_exceeded(params)` receives `TrackerCallDeadlineErrorParams { scheme, endpoint_index, deadline_millis }`.
//!   Decision: boxes `TrackerDiscoveryErrorRepr::CallDeadlineExceeded { scheme, endpoint_index, deadline_millis }` inside `repr: Box<TrackerDiscoveryErrorRepr>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns `TrackerDiscoveryError` with `kind() == TrackerDiscoveryErrorKind::CallDeadlineExceeded`, `disposition() == DiscoveryDisposition::PreEffectFailure`, `scheme() == Some(scheme)`, `endpoint_index() == Some(endpoint_index)`, and `deadline_millis() == Some(deadline_millis)`.
//! - `BRANCH-TRACKER-ERROR-INNER-CLOCK`: Condition: `TrackerDiscoveryError::inner_clock_failure(params)` receives `TrackerInnerClockErrorParams { operation, source }`.
//!   Decision: moves `operation` (`ClockOperationKind` from [`clock_port::declaration`]) and uniquely owned `source` (`ClockError` from [`clock_port::error`]) unchanged into `Box::new(TrackerDiscoveryErrorRepr::InnerClockFailure { operation, source })` with zero lossy string conversion and zero `Arc` or `Rc`.
//!   Dependency: `Box::new`.
//!   Outcome: returns `TrackerDiscoveryError` with `kind() == TrackerDiscoveryErrorKind::InnerClockFailure`, `clock_operation() == Some(operation)`, and `inner_clock_error() == Some(&source)`.
//!
//! Branches (`TrackerDiscoveryError::disposition`):
//! - `BRANCH-TRACKER-ERROR-DISPOSITION-VALUE-REFUSAL`: Condition: `self.repr` is `ProtocolResponse`, `TargetRefusal`, or `InnerClockFailure { source, .. }` where `source.disposition() == ClockDisposition::ValueRefusal`.
//!   Decision: exhaustive `match` on `&*self.repr` projects protocol refusals, target refusals, and value-refusal inner clock errors onto `DiscoveryDisposition::ValueRefusal`.
//!   Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `DiscoveryDisposition::ValueRefusal` from [`discovery_port::error`].
//! - `BRANCH-TRACKER-ERROR-DISPOSITION-PRE-EFFECT`: Condition: `self.repr` is `SocketTransport`, `CallDeadlineExceeded`, or `InnerClockFailure { source, .. }` where `source.disposition()` is `ClockDisposition::PreEffectFailure`, `ClockDisposition::SettledPostEffectFailure`, or `ClockDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` on `&*self.repr` projects socket faults, call deadlines, and non-value-refusal inner clock faults onto `DiscoveryDisposition::PreEffectFailure` because `TRACKER_EFFECT_POSTURE` (`ReadOnlyNonIrreversible`) performs zero irreversible effects.
//!   Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `DiscoveryDisposition::PreEffectFailure` from [`discovery_port::error`].
//!
//! Branches (`TrackerDiscoveryError` inspection accessors: `kind`, `scheme`, `socket_stage`, `protocol_refusal_reason`, `target_refusal_reason`, `endpoint_index`, `status_code`, `deadline_millis`, `clock_operation`, and `inner_clock_error`):
//! - `BRANCH-TRACKER-ERROR-INSPECT-PRESENT`: Condition: an accessor is queried on a `TrackerDiscoveryError` variant carrying that field (`scheme` and `endpoint_index` on `SocketTransport`/`ProtocolResponse`/`CallDeadlineExceeded`; `socket_stage` on `SocketTransport`; `protocol_refusal_reason` and `Some(code)` `status_code` on `ProtocolResponse`; `target_refusal_reason` on `TargetRefusal`; `deadline_millis` on `CallDeadlineExceeded`; `clock_operation` and `inner_clock_error` on `InnerClockFailure`).
//!   Decision: exhaustive `match` on `&*self.repr` returns the variant's `TrackerDiscoveryErrorKind` or `Some(field)` without cloning heap allocations.
//!   Dependency: none.
//!   Outcome: returns the exact `TrackerDiscoveryErrorKind` or `Some(value)` referencing or copying the carried field.
//! - `BRANCH-TRACKER-ERROR-INSPECT-ABSENT`: Condition: an optional accessor is queried on a `TrackerDiscoveryError` variant that does not carry that field (or `status_code` is `None` on `ProtocolResponse`).
//!   Decision: exhaustive `match` on `&*self.repr` reports absence cleanly.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`TrackerDiscoveryError::into_discovery_error`):
//! - `BRANCH-TRACKER-ERROR-INTO-DISCOVERY-VALUE-REFUSAL`: Condition: `self.disposition() == DiscoveryDisposition::ValueRefusal` (`ProtocolResponse`, `TargetRefusal`, or value-refusal `InnerClockFailure`).
//!   Decision: computes `disposition = self.disposition()`, boxes `self` unchanged as `OpaqueDiscoveryMemberSource`, and delegates to `DiscoveryError::from_member_source` with `member: TRACKER_DISCOVERY_IDENTIFIER` (`DiscoveryIdentifier::Tracker` from [`crate::declaration`] and [`discovery_port::declaration`]).
//!   Dependency: `TrackerDiscoveryError::disposition`, `Box::new`, and `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!   Outcome: returns pointer-sized `DiscoveryError` with `disposition() == DiscoveryDisposition::ValueRefusal`, `member() == Some(DiscoveryIdentifier::Tracker)`, `downcast_member_source::<TrackerDiscoveryError>()` returning `Some(&TrackerDiscoveryError)`, and inner `ClockError` recoverable via `std::error::Error::source` when present.
//! - `BRANCH-TRACKER-ERROR-INTO-DISCOVERY-PRE-EFFECT`: Condition: `self.disposition() == DiscoveryDisposition::PreEffectFailure` (`SocketTransport`, `CallDeadlineExceeded`, or non-value-refusal `InnerClockFailure`).
//!   Decision: computes `disposition = self.disposition()`, boxes `self` unchanged as `OpaqueDiscoveryMemberSource`, and delegates to `DiscoveryError::from_member_source` with `member: TRACKER_DISCOVERY_IDENTIFIER` (`DiscoveryIdentifier::Tracker` from [`crate::declaration`] and [`discovery_port::declaration`]).
//!   Dependency: `TrackerDiscoveryError::disposition`, `Box::new`, and `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!   Outcome: returns pointer-sized `DiscoveryError` with `disposition() == DiscoveryDisposition::PreEffectFailure`, `member() == Some(DiscoveryIdentifier::Tracker)`, `downcast_member_source::<TrackerDiscoveryError>()` returning `Some(&TrackerDiscoveryError)`, and inner `ClockError` recoverable via `std::error::Error::source` when present.
//!
//! Branches (`PartialEq::eq` on `TrackerDiscoveryError`):
//! - `BRANCH-TRACKER-ERROR-EQ-MATCHING-VARIANT`: Condition: `self.repr` and `other.repr` share the same `TrackerDiscoveryErrorRepr` variant.
//!   Decision: dereferences both `Box<TrackerDiscoveryErrorRepr>` values and compares all variant fields structurally, delegating `InnerClockFailure` source comparison to `ClockError::eq` from [`clock_port::error`] (which stops at the opaque `ClockError` member-source boundary).
//!   Dependency: `ClockError::eq` on `InnerClockFailure`.
//!   Outcome: returns `true` when all compared fields match and `false` otherwise.
//! - `BRANCH-TRACKER-ERROR-EQ-MISMATCHED-VARIANT`: Condition: `self.repr` and `other.repr` hold different `TrackerDiscoveryErrorRepr` variants.
//!   Decision: exhaustive `match` on `(&*self.repr, &*other.repr)` rejects cross-variant equality.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`std::fmt::Display::fmt` on `TrackerDiscoveryError`):
//! - `BRANCH-TRACKER-ERROR-DISPLAY-NON-CLOCK`: Condition: `self` is formatted via `Display::fmt` and `self.repr` is `SocketTransport`, `ProtocolResponse`, `TargetRefusal`, or `CallDeadlineExceeded`.
//!   Decision: exhaustive `match` renders secret-free diagnostics-only text using canonical identifier `.name()` spellings (`kind().name()`, `scheme.name()`, `stage.name()`, `reason.name()`) and numeric metadata (`endpoint_index`, optional `status_code`, `deadline_millis`) with zero `Debug` output, zero raw endpoint URLs/credentials, and zero untrusted tracker payload bytes.
//!   Dependency: identifier `name()` accessors and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes canonical secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-TRACKER-ERROR-DISPLAY-INNER-CLOCK`: Condition: `self` is formatted via `Display::fmt` and `self.repr` is `InnerClockFailure { operation, source }`.
//!   Decision: renders `kind().name()`, `operation.name()` from [`clock_port::declaration`], and `source`'s secret-free `Display` output from [`clock_port::error`] with zero `Debug` formatting or raw secrets.
//!   Dependency: `TrackerDiscoveryErrorKind::name`, `ClockOperationKind::name`, `ClockError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes canonical secret-free diagnostic text including the inner `ClockError` summary and returns `std::fmt::Result`.
//!
//! Branches (`std::error::Error::source` on `TrackerDiscoveryError`):
//! - `BRANCH-TRACKER-ERROR-SOURCE-INNER-CLOCK`: Condition: `std::error::Error::source(&self)` is called when `self.repr` is `InnerClockFailure { source, .. }`.
//!   Decision: borrows the uniquely owned `ClockError` unchanged as `&(dyn std::error::Error + 'static)` so callers can traverse the standard error chain and recover `&ClockError` via `downcast_ref::<ClockError>()`.
//!   Dependency: none.
//!   Outcome: returns `Some(source)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-TRACKER-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source(&self)` is called when `self.repr` is `SocketTransport`, `ProtocolResponse`, `TargetRefusal`, or `CallDeadlineExceeded`.
//!   Decision: reports no underlying `std::error::Error` cause because OS, socket, HTTP, and bencode vendor faults are confined locally into closed identifiers.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_traits;

pub use self::interface::{
    TrackerCallDeadlineErrorParams, TrackerDiscoveryError, TrackerDiscoveryErrorKind,
    TrackerInnerClockErrorParams, TrackerProtocolRefusalReason, TrackerProtocolResponseErrorParams,
    TrackerProtocolScheme, TrackerSocketStage, TrackerSocketTransportErrorParams,
    TrackerTargetRefusalErrorParams, TrackerTargetRefusalReason,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    TrackerCallDeadlineErrorParamsOverrides, TrackerInnerClockErrorParamsOverrides,
    TrackerProtocolResponseErrorParamsOverrides, TrackerSocketTransportErrorParamsOverrides,
    TrackerTargetRefusalErrorParamsOverrides, build_tracker_call_deadline_error,
    build_tracker_call_deadline_error_params, build_tracker_discovery_error,
    build_tracker_inner_clock_error, build_tracker_inner_clock_error_params,
    build_tracker_inner_clock_member_error, build_tracker_protocol_response_error,
    build_tracker_protocol_response_error_params, build_tracker_socket_transport_error,
    build_tracker_socket_transport_error_params, build_tracker_target_refusal_error,
    build_tracker_target_refusal_error_params,
};

use std::error::Error;
use std::fmt::{Display, Formatter};

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockDisposition, ClockError};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
};

use crate::declaration::TRACKER_DISCOVERY_IDENTIFIER;

use self::interface::TrackerDiscoveryErrorRepr;

impl TrackerDiscoveryError {
    /// Constructs a local socket transport failure confined inside `adapter-discovery-tracker`.
    #[must_use]
    pub fn socket_transport(params: TrackerSocketTransportErrorParams) -> Self {
        Self {
            repr: Box::new(TrackerDiscoveryErrorRepr::SocketTransport {
                scheme: params.scheme,
                stage: params.stage,
                endpoint_index: params.endpoint_index,
            }),
        }
    }

    /// Constructs an untrusted HTTP/UDP tracker protocol or response refusal.
    #[must_use]
    pub fn protocol_response(params: TrackerProtocolResponseErrorParams) -> Self {
        Self {
            repr: Box::new(TrackerDiscoveryErrorRepr::ProtocolResponse {
                scheme: params.scheme,
                reason: params.reason,
                endpoint_index: params.endpoint_index,
                status_code: params.status_code,
            }),
        }
    }

    /// Constructs a query-form, output-codec, infohash, or endpoint-availability target refusal.
    #[must_use]
    pub fn target_refusal(params: TrackerTargetRefusalErrorParams) -> Self {
        Self {
            repr: Box::new(TrackerDiscoveryErrorRepr::TargetRefusal {
                reason: params.reason,
            }),
        }
    }

    /// Constructs a call-deadline expiry failure for a tracker announce attempt.
    #[must_use]
    pub fn call_deadline_exceeded(params: TrackerCallDeadlineErrorParams) -> Self {
        Self {
            repr: Box::new(TrackerDiscoveryErrorRepr::CallDeadlineExceeded {
                scheme: params.scheme,
                endpoint_index: params.endpoint_index,
                deadline_millis: params.deadline_millis,
            }),
        }
    }

    /// Constructs an inner `clock-port` failure preserving `params.source` unchanged.
    #[must_use]
    pub fn inner_clock_failure(params: TrackerInnerClockErrorParams) -> Self {
        Self {
            repr: Box::new(TrackerDiscoveryErrorRepr::InnerClockFailure {
                operation: params.operation,
                source: params.source,
            }),
        }
    }

    /// Returns this error's closed [`TrackerDiscoveryErrorKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> TrackerDiscoveryErrorKind {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::SocketTransport { .. } => {
                TrackerDiscoveryErrorKind::SocketTransport
            }
            TrackerDiscoveryErrorRepr::ProtocolResponse { .. } => {
                TrackerDiscoveryErrorKind::ProtocolResponse
            }
            TrackerDiscoveryErrorRepr::TargetRefusal { .. } => {
                TrackerDiscoveryErrorKind::TargetRefusal
            }
            TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. } => {
                TrackerDiscoveryErrorKind::CallDeadlineExceeded
            }
            TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => {
                TrackerDiscoveryErrorKind::InnerClockFailure
            }
        }
    }

    /// Projects this error onto its concrete-independent [`DiscoveryDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> DiscoveryDisposition {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. } => DiscoveryDisposition::ValueRefusal,
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. } => {
                DiscoveryDisposition::PreEffectFailure
            }
            TrackerDiscoveryErrorRepr::InnerClockFailure { source, .. } => {
                match source.disposition() {
                    ClockDisposition::ValueRefusal => DiscoveryDisposition::ValueRefusal,
                    ClockDisposition::PreEffectFailure
                    | ClockDisposition::SettledPostEffectFailure
                    | ClockDisposition::AmbiguousInFlightFailure => {
                        DiscoveryDisposition::PreEffectFailure
                    }
                }
            }
        }
    }

    /// Returns the tracker transport scheme when carried by this variant.
    #[must_use]
    pub const fn scheme(&self) -> Option<TrackerProtocolScheme> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::SocketTransport { scheme, .. }
            | TrackerDiscoveryErrorRepr::ProtocolResponse { scheme, .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { scheme, .. } => Some(*scheme),
            TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => None,
        }
    }

    /// Returns the local socket lifecycle stage on `SocketTransport` errors.
    #[must_use]
    pub const fn socket_stage(&self) -> Option<TrackerSocketStage> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::SocketTransport { stage, .. } => Some(*stage),
            TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. }
            | TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => None,
        }
    }

    /// Returns the protocol/response refusal reason on `ProtocolResponse` errors.
    #[must_use]
    pub const fn protocol_refusal_reason(&self) -> Option<TrackerProtocolRefusalReason> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::ProtocolResponse { reason, .. } => Some(*reason),
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. }
            | TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => None,
        }
    }

    /// Returns the query/target refusal reason on `TargetRefusal` errors.
    #[must_use]
    pub const fn target_refusal_reason(&self) -> Option<TrackerTargetRefusalReason> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::TargetRefusal { reason } => Some(*reason),
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. }
            | TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => None,
        }
    }

    /// Returns the zero-based admitted tracker endpoint index when carried by this variant.
    #[must_use]
    pub const fn endpoint_index(&self) -> Option<usize> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::SocketTransport { endpoint_index, .. }
            | TrackerDiscoveryErrorRepr::ProtocolResponse { endpoint_index, .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { endpoint_index, .. } => {
                Some(*endpoint_index)
            }
            TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => None,
        }
    }

    /// Returns the optional HTTP status code on `ProtocolResponse` errors.
    #[must_use]
    pub const fn status_code(&self) -> Option<u16> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::ProtocolResponse { status_code, .. } => *status_code,
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. }
            | TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => None,
        }
    }

    /// Returns the elapsed call deadline in milliseconds on `CallDeadlineExceeded` errors.
    #[must_use]
    pub const fn deadline_millis(&self) -> Option<u64> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::CallDeadlineExceeded {
                deadline_millis, ..
            } => Some(*deadline_millis),
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::InnerClockFailure { .. } => None,
        }
    }

    /// Returns the active [`ClockOperationKind`] on `InnerClockFailure` errors.
    #[must_use]
    pub const fn clock_operation(&self) -> Option<ClockOperationKind> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::InnerClockFailure { operation, .. } => Some(*operation),
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. } => None,
        }
    }

    /// Borrows the preserved inner [`ClockError`] on `InnerClockFailure` errors.
    #[must_use]
    pub const fn inner_clock_error(&self) -> Option<&ClockError> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::InnerClockFailure { source, .. } => Some(source),
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. } => None,
        }
    }

    /// Moves `self` unchanged into a pointer-sized [`DiscoveryError`] attributed to
    /// [`TRACKER_DISCOVERY_IDENTIFIER`].
    #[must_use]
    pub fn into_discovery_error(self) -> DiscoveryError {
        let disposition = self.disposition();
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition,
            member: TRACKER_DISCOVERY_IDENTIFIER,
            source: Box::new(self),
        })
    }
}

impl PartialEq for TrackerDiscoveryError {
    fn eq(&self, other: &Self) -> bool {
        match (&*self.repr, &*other.repr) {
            (
                TrackerDiscoveryErrorRepr::SocketTransport {
                    scheme: lhs_scheme,
                    stage: lhs_stage,
                    endpoint_index: lhs_index,
                },
                TrackerDiscoveryErrorRepr::SocketTransport {
                    scheme: rhs_scheme,
                    stage: rhs_stage,
                    endpoint_index: rhs_index,
                },
            ) => lhs_scheme == rhs_scheme && lhs_stage == rhs_stage && lhs_index == rhs_index,
            (
                TrackerDiscoveryErrorRepr::ProtocolResponse {
                    scheme: lhs_scheme,
                    reason: lhs_reason,
                    endpoint_index: lhs_index,
                    status_code: lhs_status,
                },
                TrackerDiscoveryErrorRepr::ProtocolResponse {
                    scheme: rhs_scheme,
                    reason: rhs_reason,
                    endpoint_index: rhs_index,
                    status_code: rhs_status,
                },
            ) => {
                lhs_scheme == rhs_scheme
                    && lhs_reason == rhs_reason
                    && lhs_index == rhs_index
                    && lhs_status == rhs_status
            }
            (
                TrackerDiscoveryErrorRepr::TargetRefusal { reason: lhs_reason },
                TrackerDiscoveryErrorRepr::TargetRefusal { reason: rhs_reason },
            ) => lhs_reason == rhs_reason,
            (
                TrackerDiscoveryErrorRepr::CallDeadlineExceeded {
                    scheme: lhs_scheme,
                    endpoint_index: lhs_index,
                    deadline_millis: lhs_deadline,
                },
                TrackerDiscoveryErrorRepr::CallDeadlineExceeded {
                    scheme: rhs_scheme,
                    endpoint_index: rhs_index,
                    deadline_millis: rhs_deadline,
                },
            ) => lhs_scheme == rhs_scheme && lhs_index == rhs_index && lhs_deadline == rhs_deadline,
            (
                TrackerDiscoveryErrorRepr::InnerClockFailure {
                    operation: lhs_op,
                    source: lhs_source,
                },
                TrackerDiscoveryErrorRepr::InnerClockFailure {
                    operation: rhs_op,
                    source: rhs_source,
                },
            ) => lhs_op == rhs_op && lhs_source == rhs_source,
            (
                TrackerDiscoveryErrorRepr::SocketTransport { .. },
                TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
                | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
                | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. }
                | TrackerDiscoveryErrorRepr::InnerClockFailure { .. },
            )
            | (
                TrackerDiscoveryErrorRepr::ProtocolResponse { .. },
                TrackerDiscoveryErrorRepr::SocketTransport { .. }
                | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
                | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. }
                | TrackerDiscoveryErrorRepr::InnerClockFailure { .. },
            )
            | (
                TrackerDiscoveryErrorRepr::TargetRefusal { .. },
                TrackerDiscoveryErrorRepr::SocketTransport { .. }
                | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
                | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. }
                | TrackerDiscoveryErrorRepr::InnerClockFailure { .. },
            )
            | (
                TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. },
                TrackerDiscoveryErrorRepr::SocketTransport { .. }
                | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
                | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
                | TrackerDiscoveryErrorRepr::InnerClockFailure { .. },
            )
            | (
                TrackerDiscoveryErrorRepr::InnerClockFailure { .. },
                TrackerDiscoveryErrorRepr::SocketTransport { .. }
                | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
                | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
                | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. },
            ) => false,
        }
    }
}

impl Eq for TrackerDiscoveryError {}

impl Display for TrackerDiscoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::SocketTransport {
                scheme,
                stage,
                endpoint_index,
            } => write!(
                f,
                "tracker discovery {}: scheme={} stage={} endpoint_index={}",
                self.kind().name(),
                scheme.name(),
                stage.name(),
                endpoint_index
            ),
            TrackerDiscoveryErrorRepr::ProtocolResponse {
                scheme,
                reason,
                endpoint_index,
                status_code,
            } => match status_code {
                Some(code) => write!(
                    f,
                    "tracker discovery {}: scheme={} reason={} endpoint_index={} status_code={}",
                    self.kind().name(),
                    scheme.name(),
                    reason.name(),
                    endpoint_index,
                    code
                ),
                None => write!(
                    f,
                    "tracker discovery {}: scheme={} reason={} endpoint_index={}",
                    self.kind().name(),
                    scheme.name(),
                    reason.name(),
                    endpoint_index
                ),
            },
            TrackerDiscoveryErrorRepr::TargetRefusal { reason } => write!(
                f,
                "tracker discovery {}: reason={}",
                self.kind().name(),
                reason.name()
            ),
            TrackerDiscoveryErrorRepr::CallDeadlineExceeded {
                scheme,
                endpoint_index,
                deadline_millis,
            } => write!(
                f,
                "tracker discovery {}: scheme={} endpoint_index={} deadline_millis={}",
                self.kind().name(),
                scheme.name(),
                endpoint_index,
                deadline_millis
            ),
            TrackerDiscoveryErrorRepr::InnerClockFailure { operation, source } => write!(
                f,
                "tracker discovery {}: operation={} source={}",
                self.kind().name(),
                operation.name(),
                source
            ),
        }
    }
}

impl Error for TrackerDiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.repr {
            TrackerDiscoveryErrorRepr::InnerClockFailure { source, .. } => Some(source),
            TrackerDiscoveryErrorRepr::SocketTransport { .. }
            | TrackerDiscoveryErrorRepr::ProtocolResponse { .. }
            | TrackerDiscoveryErrorRepr::TargetRefusal { .. }
            | TrackerDiscoveryErrorRepr::CallDeadlineExceeded { .. } => None,
        }
    }
}
