//! Thread-safe uniquely owned `PexDiscoveryError` over [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! This folder owns the closed failure-classification identifiers, safe recovery-action identifiers, parameter structs, uniquely owned pointer-sized `PexDiscoveryError`, and `test-support` builders for `adapter-discovery-pex`.
//! Confining OS socket, runtime, and untrusted BEP-11 `ut_pex` framing faults behind closed copyable enums prevents `std::io::Error`, `tokio` handles, raw socket addresses, or unvalidated wire bytes from leaking across the adapter boundary, while preserving inner `ClockError` causes from [`clock_port::error`] unchanged via `std::error::Error::source` for typed reference downcasting and mapping every PEX failure deterministically into `DiscoveryError` (`DiscoveryDisposition::PreEffectFailure` or `DiscoveryDisposition::ValueRefusal`) via `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!
//! Requirements:
//! - `SW-02@v2`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types:
//! - Closed copyable identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), all omitting `std::fmt::Display` and omitting production `Default` derives so boundary rendering routes exclusively through exhaustive `pub const fn name(self) -> &'static str` and every enum exposes `pub const ALL: [Self; N]` in strictly ascending `Ord` declaration order:
//!   - `PexDiscoveryErrorKind` (`ALL` of `5` variants): `SocketTransport` (`"socket_transport"`), `ProtocolFraming` (`"protocol_framing"`), `UnsupportedTarget` (`"unsupported_target"`), `CallDeadlineExceeded` (`"call_deadline_exceeded"`), and `InnerClock` (`"inner_clock"`).
//!   - `PexSocketOperationKind` (`ALL` of `5` variants): `Bind` (`"bind"`), `Connect` (`"connect"`), `Send` (`"send"`), `Receive` (`"receive"`), and `SetSocketOption` (`"set_socket_option"`).
//!   - `PexSocketFailureClass` (`ALL` of `8` variants): `PermissionDenied` (`"permission_denied"`), `AddressInUse` (`"address_in_use"`), `AddressUnavailable` (`"address_unavailable"`), `NetworkUnreachable` (`"network_unreachable"`), `ConnectionRefusedOrReset` (`"connection_refused_or_reset"`), `TimedOut` (`"timed_out"`), `RuntimeUnavailable` (`"runtime_unavailable"`), and `OtherIo` (`"other_io"`).
//!   - `PexProtocolRefusalReason` (`ALL` of `5` variants): `FrameExceedsMaxByteLength` (`"frame_exceeds_max_byte_length"`), `MalformedBencode` (`"malformed_bencode"`), `InvalidExtensionHeader` (`"invalid_extension_header"`), `MalformedCompactPeerList` (`"malformed_compact_peer_list"`), and `CandidateBatchExceedsLimit` (`"candidate_batch_exceeds_limit"`).
//!   - `PexTargetRefusalReason` (`ALL` of `3` variants): `UnsupportedLocatorKind` (`"unsupported_locator_kind"`), `MissingInfohash` (`"missing_infohash"`), and `NoAdmittedSeedPeers` (`"no_admitted_seed_peers"`).
//!   - `PexRecoveryAction` (`ALL` of `4` variants): `RetryWithinBackoffCeiling` (`"retry_within_backoff_ceiling"`), `IsolatePeerAndContinueDiscovery` (`"isolate_peer_and_continue_discovery"`), `CheckLocatorCompatibilityAndSettings` (`"check_locator_compatibility_and_settings"`), and `InspectClockServiceAndRetry` (`"inspect_clock_service_and_retry"`).
//!     Rationale: binding every failure to closed capability and safe recovery-action identifiers satisfies `XA-04@v4` without exposing raw OS errors, peer IP literals, wire bytes, secrets, or insecure bypass suggestions, and omitting `Display` on identifier enums prevents accidental formatting drift outside `name()`.
//! - Constructor parameter structs (all omitting production `Default` derives):
//!   - `PexSocketTransportErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub operation: PexSocketOperationKind, pub failure_class: PexSocketFailureClass }`.
//!   - `PexProtocolFramingErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub reason: PexProtocolRefusalReason, pub observed_byte_length: Option<usize> }`.
//!   - `PexUnsupportedTargetErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub reason: PexTargetRefusalReason }`.
//!   - `PexCallDeadlineExceededErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub deadline_millis: u64 }`.
//!   - `PexInnerClockErrorParams` (`Debug`, `PartialEq`, `Eq`, `!Clone`): `{ pub operation: ClockOperationKind, pub source: ClockError }` pairing `ClockOperationKind` from [`clock_port::declaration`] with uniquely owned `ClockError` from [`clock_port::error`].
//! - Uniquely owned pointer-sized thread-safe `PexDiscoveryError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, explicitly `!Clone`, zero `Default`, zero `Arc`, zero `Rc`, zero `unsafe`, zero raw secrets):
//!   - Stores its private `PexDiscoveryErrorRepr` enum behind `Box` indirection (`repr: Box<PexDiscoveryErrorRepr>`) so `std::mem::size_of::<PexDiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes), keeping every `Result<_, PexDiscoveryError>` signature compact while maintaining unique ownership.
//!   - Total constructors: `PexDiscoveryError::socket_transport(PexSocketTransportErrorParams) -> Self`, `PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams) -> Self`, `PexDiscoveryError::unsupported_target(PexUnsupportedTargetErrorParams) -> Self`, `PexDiscoveryError::call_deadline_exceeded(PexCallDeadlineExceededErrorParams) -> Self`, and `PexDiscoveryError::inner_clock(PexInnerClockErrorParams) -> Self`.
//!   - Inspection and family-mapping methods:
//!     - `pub const fn member(&self) -> DiscoveryIdentifier` returning `PEX_DISCOVERY_IDENTIFIER` (`DiscoveryIdentifier::Pex`) from [`crate::declaration`] and [`discovery_port::declaration`].
//!     - `pub fn kind(&self) -> PexDiscoveryErrorKind`, `pub fn discovery_disposition(&self) -> DiscoveryDisposition`, and `pub fn recovery_action(&self) -> PexRecoveryAction`.
//!     - Variant-specific accessors: `socket_operation(&self) -> Option<PexSocketOperationKind>`, `socket_failure_class(&self) -> Option<PexSocketFailureClass>`, `protocol_refusal_reason(&self) -> Option<PexProtocolRefusalReason>`, `observed_byte_length(&self) -> Option<usize>`, `target_refusal_reason(&self) -> Option<PexTargetRefusalReason>`, `deadline_millis(&self) -> Option<u64>`, `inner_clock_operation(&self) -> Option<ClockOperationKind>`, and `inner_clock_error(&self) -> Option<&ClockError>`.
//!     - `pub fn into_discovery_error(self) -> DiscoveryError` moving `self` into `DiscoveryError::from_member_source` with `DiscoveryMemberSourceErrorParams { disposition: self.discovery_disposition(), member: PEX_DISCOVERY_IDENTIFIER, source: Box::new(self) }` over [`discovery_port::error`] and [`crate::declaration`].
//!   - Trait contracts:
//!     - `PartialEq` and `Eq` compare the boxed `PexDiscoveryErrorRepr` structurally (including outer `ClockError` equality on `InnerClock`).
//!     - Secret-free diagnostics-only `std::fmt::Display` renders `PEX_DISCOVERY_IDENTIFIER.name()`, `kind().name()`, `discovery_disposition().name()`, `recovery_action().name()`, and variant-specific closed identifier spellings, numeric bounds, or inner `ClockError` `Display` text with zero `Debug` formatting, zero wire bytes, and zero raw secrets.
//!     - `std::error::Error::source` returns `Some(source)` on `InnerClock` so callers recover `&ClockError` via `(dyn std::error::Error + 'static)::downcast_ref::<ClockError>`, and returns `None` on all local PEX variants.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `PexSocketTransportErrorParams`, `PexProtocolFramingErrorParams`, `PexUnsupportedTargetErrorParams`, `PexCallDeadlineExceededErrorParams`, and `PexInnerClockErrorParams` (defaulting `source` via `build_clock_error` from [`clock_port::error`]).
//!   - Variant builders `build_pex_socket_transport_error`, `build_pex_protocol_framing_error`, `build_pex_unsupported_target_error`, `build_pex_call_deadline_exceeded_error`, `build_pex_inner_clock_error`, and default `build_pex_discovery_error` constructing real `PexDiscoveryError` values for adapter and contract tests.
//!
//! Branches (canonical `Ord` and `ALL` ordering across `PexDiscoveryErrorKind`, `PexSocketOperationKind`, `PexSocketFailureClass`, `PexProtocolRefusalReason`, `PexTargetRefusalReason`, and `PexRecoveryAction`):
//! - `BRANCH-PEX-ERROR-CLOSED-SET-ORDER`: Condition: closed-set variants from any owned identifier enum's `ALL` slice are compared via `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed identifier enum strictly in ascending declaration order matching its `ALL` constant.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL` identically.
//!
//! Branches (`name` on `PexDiscoveryErrorKind`, `PexSocketOperationKind`, `PexSocketFailureClass`, `PexProtocolRefusalReason`, `PexTargetRefusalReason`, and `PexRecoveryAction`):
//! - `BRANCH-PEX-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling with zero wildcard arm.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct non-empty canonical `&'static str` spelling.
//!
//! Branches (`PexDiscoveryError::socket_transport`, `PexDiscoveryError::protocol_framing`, `PexDiscoveryError::unsupported_target`, `PexDiscoveryError::call_deadline_exceeded`, and `PexDiscoveryError::inner_clock`):
//! - `BRANCH-PEX-ERROR-CONSTRUCT-SOCKET-TRANSPORT`: Condition: caller supplies `params: PexSocketTransportErrorParams { operation, failure_class }`.
//!   Decision: boxes `PexDiscoveryErrorRepr::SocketTransport { operation, failure_class }` inside `repr: Box<PexDiscoveryErrorRepr>` so `std::mem::size_of::<PexDiscoveryError>() == std::mem::size_of::<usize>()`.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `PexDiscoveryError` with `kind() == PexDiscoveryErrorKind::SocketTransport`, `socket_operation() == Some(operation)`, and `socket_failure_class() == Some(failure_class)`.
//! - `BRANCH-PEX-ERROR-CONSTRUCT-PROTOCOL-FRAMING`: Condition: caller supplies `params: PexProtocolFramingErrorParams { reason, observed_byte_length }`.
//!   Decision: boxes `PexDiscoveryErrorRepr::ProtocolFraming { reason, observed_byte_length }` inside `repr: Box<PexDiscoveryErrorRepr>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `PexDiscoveryError` with `kind() == PexDiscoveryErrorKind::ProtocolFraming`, `protocol_refusal_reason() == Some(reason)`, and `observed_byte_length() == params.observed_byte_length`.
//! - `BRANCH-PEX-ERROR-CONSTRUCT-UNSUPPORTED-TARGET`: Condition: caller supplies `params: PexUnsupportedTargetErrorParams { reason }`.
//!   Decision: boxes `PexDiscoveryErrorRepr::UnsupportedTarget { reason }` inside `repr: Box<PexDiscoveryErrorRepr>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `PexDiscoveryError` with `kind() == PexDiscoveryErrorKind::UnsupportedTarget` and `target_refusal_reason() == Some(reason)`.
//! - `BRANCH-PEX-ERROR-CONSTRUCT-CALL-DEADLINE-EXCEEDED`: Condition: caller supplies `params: PexCallDeadlineExceededErrorParams { deadline_millis }`.
//!   Decision: boxes `PexDiscoveryErrorRepr::CallDeadlineExceeded { deadline_millis }` inside `repr: Box<PexDiscoveryErrorRepr>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `PexDiscoveryError` with `kind() == PexDiscoveryErrorKind::CallDeadlineExceeded` and `deadline_millis() == Some(deadline_millis)`.
//! - `BRANCH-PEX-ERROR-CONSTRUCT-INNER-CLOCK`: Condition: caller supplies `params: PexInnerClockErrorParams { operation, source }` carrying `ClockOperationKind` from [`clock_port::declaration`] and `ClockError` from [`clock_port::error`].
//!   Decision: moves `source` unchanged into `Box::new(PexDiscoveryErrorRepr::InnerClock { operation, source })` without lossy string conversion or reference sharing (`Arc` or `Rc`).
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `PexDiscoveryError` with `kind() == PexDiscoveryErrorKind::InnerClock`, `inner_clock_operation() == Some(operation)`, and `inner_clock_error() == Some(&source)`.
//!
//! Branches (`PexDiscoveryError::member` and `PexDiscoveryError::kind`):
//! - `BRANCH-PEX-ERROR-INSPECT-MEMBER-AND-KIND`: Condition: any `PexDiscoveryError` instance is inspected via `member(&self)` or `kind(&self)`.
//!   Decision: `member` returns `PEX_DISCOVERY_IDENTIFIER` (`DiscoveryIdentifier::Pex`) from [`crate::declaration`], and `kind` performs an exhaustive `match` over `self.repr.as_ref()` returning the corresponding `PexDiscoveryErrorKind`.
//!   Dependency: `PEX_DISCOVERY_IDENTIFIER` from [`crate::declaration`].
//!   Outcome: `member()` returns `DiscoveryIdentifier::Pex` and `kind()` returns the exact `PexDiscoveryErrorKind` matching the constructed variant.
//!
//! Branches (`PexDiscoveryError::discovery_disposition`):
//! - `BRANCH-PEX-ERROR-DISPOSITION-VALUE-REFUSAL`: Condition: `self.repr` is `ProtocolFraming`, `UnsupportedTarget`, or `InnerClock { source, .. }` whose `source.disposition() == ClockDisposition::ValueRefusal`.
//!   Decision: exhaustive `match` classifies untrusted wire/target refusals and inner clock value refusals as `DiscoveryDisposition::ValueRefusal` so no irreversible effect is implied and `discovery-port` isolates PEX non-authoritatively under `SW-02@v2`.
//!   Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `DiscoveryDisposition::ValueRefusal`.
//! - `BRANCH-PEX-ERROR-DISPOSITION-PRE-EFFECT-FAILURE`: Condition: `self.repr` is `SocketTransport`, `CallDeadlineExceeded`, or `InnerClock { source, .. }` whose `source.disposition()` is `ClockDisposition::PreEffectFailure`, `ClockDisposition::SettledPostEffectFailure`, or `ClockDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies local socket faults, call-deadline expiry, and non-value inner clock faults as `DiscoveryDisposition::PreEffectFailure` because `PEX_EFFECT_POSTURE` in [`crate::declaration`] is `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero irreversible effects, allowing `discovery-port` to isolate PEX non-authoritatively under `SW-02@v2`.
//!   Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `DiscoveryDisposition::PreEffectFailure`.
//!
//! Branches (`PexDiscoveryError::recovery_action`):
//! - `BRANCH-PEX-ERROR-RECOVERY-RETRY-BACKOFF`: Condition: `self.repr` is `SocketTransport` or `CallDeadlineExceeded`.
//!   Decision: exhaustive `match` selects `PexRecoveryAction::RetryWithinBackoffCeiling` for transient socket or call-deadline failures while sibling discovery sources remain active.
//!   Dependency: none.
//!   Outcome: returns `PexRecoveryAction::RetryWithinBackoffCeiling`.
//! - `BRANCH-PEX-ERROR-RECOVERY-ISOLATE-PEER`: Condition: `self.repr` is `ProtocolFraming`.
//!   Decision: exhaustive `match` selects `PexRecoveryAction::IsolatePeerAndContinueDiscovery` so malformed untrusted BEP-11 frames are discarded without relaxing validation.
//!   Dependency: none.
//!   Outcome: returns `PexRecoveryAction::IsolatePeerAndContinueDiscovery`.
//! - `BRANCH-PEX-ERROR-RECOVERY-CHECK-LOCATOR`: Condition: `self.repr` is `UnsupportedTarget`.
//!   Decision: exhaustive `match` selects `PexRecoveryAction::CheckLocatorCompatibilityAndSettings` so callers inspect locator form compatibility without bypassing declaration admission.
//!   Dependency: none.
//!   Outcome: returns `PexRecoveryAction::CheckLocatorCompatibilityAndSettings`.
//! - `BRANCH-PEX-ERROR-RECOVERY-INSPECT-CLOCK`: Condition: `self.repr` is `InnerClock`.
//!   Decision: exhaustive `match` selects `PexRecoveryAction::InspectClockServiceAndRetry` to direct callers to the inner `clock-port` dependency.
//!   Dependency: none.
//!   Outcome: returns `PexRecoveryAction::InspectClockServiceAndRetry`.
//!
//! Branches (variant-specific accessors `socket_operation`, `socket_failure_class`, `protocol_refusal_reason`, `observed_byte_length`, `target_refusal_reason`, `deadline_millis`, `inner_clock_operation`, and `inner_clock_error`):
//! - `BRANCH-PEX-ERROR-VARIANT-ACCESSOR-PRESENT`: Condition: an accessor is called on its owning `PexDiscoveryErrorRepr` variant (with `observed_byte_length` returning the stored `Option<usize>` on `ProtocolFraming`).
//!   Decision: exhaustive `match` extracts the variant's typed field by copy or shared reference.
//!   Dependency: none.
//!   Outcome: returns `Some(value)` (or `observed_byte_length` on `ProtocolFraming`).
//! - `BRANCH-PEX-ERROR-VARIANT-ACCESSOR-ABSENT`: Condition: a variant-specific accessor is called on any non-matching `PexDiscoveryErrorRepr` variant.
//!   Decision: exhaustive `match` reports absence of the unrelated variant's field.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`PexDiscoveryError::into_discovery_error`):
//! - `BRANCH-PEX-ERROR-INTO-DISCOVERY-ERROR-VALUE-REFUSAL`: Condition: `self.discovery_disposition() == DiscoveryDisposition::ValueRefusal` (`ProtocolFraming`, `UnsupportedTarget`, or `InnerClock` with `ClockDisposition::ValueRefusal`).
//!   Decision: computes `disposition` via `self.discovery_disposition()` and wraps `self` unchanged inside `DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams { disposition: DiscoveryDisposition::ValueRefusal, member: PEX_DISCOVERY_IDENTIFIER, source: Box::new(self) })` from [`discovery_port::error`].
//!   Dependency: `PexDiscoveryError::discovery_disposition`, `PEX_DISCOVERY_IDENTIFIER` from [`crate::declaration`], `DiscoveryError::from_member_source` from [`discovery_port::error`], and `Box::new`.
//!   Outcome: returns `DiscoveryError` with `disposition() == DiscoveryDisposition::ValueRefusal`, `member() == Some(DiscoveryIdentifier::Pex)`, `cause_kind() == DiscoveryErrorCauseKind::OpaqueMemberSource`, and `downcast_member_source::<PexDiscoveryError>()` recovering `Some(&PexDiscoveryError)` (preserving any inner `ClockError` via `Error::source`).
//! - `BRANCH-PEX-ERROR-INTO-DISCOVERY-ERROR-PRE-EFFECT-FAILURE`: Condition: `self.discovery_disposition() == DiscoveryDisposition::PreEffectFailure` (`SocketTransport`, `CallDeadlineExceeded`, or `InnerClock` with non-`ValueRefusal` `ClockDisposition`).
//!   Decision: computes `disposition` via `self.discovery_disposition()` and wraps `self` unchanged inside `DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams { disposition: DiscoveryDisposition::PreEffectFailure, member: PEX_DISCOVERY_IDENTIFIER, source: Box::new(self) })` from [`discovery_port::error`].
//!   Dependency: `PexDiscoveryError::discovery_disposition`, `PEX_DISCOVERY_IDENTIFIER` from [`crate::declaration`], `DiscoveryError::from_member_source` from [`discovery_port::error`], and `Box::new`.
//!   Outcome: returns `DiscoveryError` with `disposition() == DiscoveryDisposition::PreEffectFailure`, `member() == Some(DiscoveryIdentifier::Pex)`, `cause_kind() == DiscoveryErrorCauseKind::OpaqueMemberSource`, and `downcast_member_source::<PexDiscoveryError>()` recovering `Some(&PexDiscoveryError)` (preserving any inner `ClockError` via `Error::source`).
//!
//! Branches (`PartialEq::eq` on `PexDiscoveryError`):
//! - `BRANCH-PEX-ERROR-PARTIAL-EQ-MATCH`: Condition: two `PexDiscoveryError` values hold the same `PexDiscoveryErrorRepr` variant with equal carried fields (including outer-equal `ClockError` on `InnerClock`).
//!   Decision: delegates structural comparison to `self.repr == other.repr`.
//!   Dependency: `ClockError::eq` from [`clock_port::error`] on `InnerClock`.
//!   Outcome: returns `true`.
//! - `BRANCH-PEX-ERROR-PARTIAL-EQ-MISMATCH`: Condition: two `PexDiscoveryError` values hold different `PexDiscoveryErrorRepr` variants or unequal carried fields.
//!   Decision: delegates structural comparison to `self.repr == other.repr`.
//!   Dependency: `ClockError::eq` from [`clock_port::error`] on `InnerClock`.
//!   Outcome: returns `false`.
//!
//! Branches (`std::fmt::Display::fmt` on `PexDiscoveryError`):
//! - `BRANCH-PEX-ERROR-DISPLAY-LOCAL-VARIANT`: Condition: `self.repr` is `SocketTransport`, `ProtocolFraming`, `UnsupportedTarget`, or `CallDeadlineExceeded`.
//!   Decision: exhaustive `match` writes secret-free diagnostics-only text rendering `PEX_DISCOVERY_IDENTIFIER.name()`, `self.kind().name()`, `self.discovery_disposition().name()`, `self.recovery_action().name()`, and the variant's closed identifier spellings and optional numeric byte-length or deadline fields with zero `Debug` formatting, zero wire bytes, and zero secrets (`XA-04@v4`).
//!   Dependency: `DiscoveryIdentifier::name`, `DiscoveryDisposition::name`, owned identifier `name()` accessors, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes canonical secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-PEX-ERROR-DISPLAY-INNER-CLOCK`: Condition: `self.repr` is `InnerClock { operation, source }`.
//!   Decision: writes secret-free diagnostics-only text rendering `PEX_DISCOVERY_IDENTIFIER.name()`, `self.kind().name()`, `self.discovery_disposition().name()`, `self.recovery_action().name()`, `operation.name()` from [`clock_port::declaration`], and `source`'s secret-free `Display` output with zero `Debug` formatting and zero secrets (`XA-04@v4`).
//!   Dependency: `DiscoveryIdentifier::name`, `DiscoveryDisposition::name`, `PexDiscoveryErrorKind::name`, `PexRecoveryAction::name`, `ClockOperationKind::name`, `ClockError` `Display`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes canonical secret-free diagnostic text including inner clock context and returns `std::fmt::Result`.
//!
//! Branches (`std::error::Error::source` on `PexDiscoveryError`):
//! - `BRANCH-PEX-ERROR-SOURCE-INNER-CLOCK`: Condition: `self.repr` is `InnerClock { source, .. }`.
//!   Decision: exposes the uniquely owned `ClockError` as `&(dyn std::error::Error + 'static)` unchanged so callers recover `&ClockError` via standard `downcast_ref::<ClockError>`.
//!   Dependency: none.
//!   Outcome: returns `Some(source)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-PEX-ERROR-SOURCE-LOCAL-NONE`: Condition: `self.repr` is `SocketTransport`, `ProtocolFraming`, `UnsupportedTarget`, or `CallDeadlineExceeded`.
//!   Decision: confirms no underlying `std::error::Error` source is exposed across the adapter boundary because OS and runtime faults are confined locally.
//!   Dependency: none.
//!   Outcome: returns `None`.
