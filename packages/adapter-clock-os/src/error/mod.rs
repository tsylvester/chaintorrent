//! Uniquely owned thread-safe `OsClockError` confining operating-system clock, timer, and operational call-deadline failures over [`crate::declaration`], [`clock_port::declaration`], and [`clock_port::error`].
//!
//! This adapter error folder depends exclusively on [`crate::declaration`], [`clock_port::declaration`], and [`clock_port::error`] with zero process-boundary I/O, runtime-timer, vendor, or sibling-adapter dependencies, owning the concrete `adapter-clock-os` member error surface, its total mapping onto `ClockError` from [`clock_port::error`], and package-internal confinement of operating-system syscall diagnostics:
//! - Closed-set identifier types (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, omitting `std::fmt::Display`, and routing structured instrumentation and boundary diagnostics through exhaustive `name(self) -> &'static str`:
//!   - Operating-system clock domain `OsClockDomain` enumerating `Wall` (`"wall"`), `Monotonic` (`"monotonic"`), and `RetryTimer` (`"retry_timer"`), with `ALL: [Self; 3] = [Self::Wall, Self::Monotonic, Self::RetryTimer]` and `OsClockDomain::name(self) -> &'static str`.
//!     Rationale: separates calendar wall-clock queries, monotonic elapsed-tick queries, and cancel-safe `XA-10` retry-backoff timer waits behind a closed repo-owned identifier without leaking platform `clockid_t` constants or runtime timer API types.
//!   - Failure classification `OsClockFailureKind` enumerating `AuthorityScopeExceeded` (`"authority_scope_exceeded"`), `UnacceptedRequestForm` (`"unaccepted_request_form"`), `ClockDeclaration` (`"clock_declaration"`), `CallDeadlineExceeded` (`"call_deadline_exceeded"`), `OperationCancelled` (`"operation_cancelled"`), `WallClockBeforeUnixEpoch` (`"wall_clock_before_unix_epoch"`), `ReadingOutOfRange` (`"reading_out_of_range"`), and `TimerUnavailable` (`"timer_unavailable"`), with `ALL: [Self; 8]`, `OsClockFailureKind::name(self) -> &'static str`, and total disposition mapping `OsClockFailureKind::disposition(self) -> ClockDisposition` (from [`clock_port::error`]) classifying `AuthorityScopeExceeded`, `UnacceptedRequestForm`, and `ClockDeclaration` as `ClockDisposition::ValueRefusal` and `CallDeadlineExceeded`, `OperationCancelled`, `WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, and `TimerUnavailable` as `ClockDisposition::PreEffectFailure`.
//!     Rationale: `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` in [`crate::declaration`] is `false`, so every post-admission `adapter-clock-os` failure classifies strictly as `ClockDisposition::ValueRefusal` (post-admission authority, request-form, or codec/validation rejection) or `ClockDisposition::PreEffectFailure` (operational deadline expiry, cancellation, or confined OS clock/timer fault), never `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//! - Closed public failure detail `OsClockErrorDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, secret-free, heap-free, exposing zero OS or runtime error types), paired with `OsClockErrorDetail::kind(self) -> OsClockFailureKind`:
//!   - `AuthorityScopeExceeded { granted_scope: ClockAuthorityScope, requested_operation: ClockOperationKind }` — adapter invocation requested an operation from [`clock_port::declaration`] not permitted by the holder's admitted `ClockAuthorityScope`;
//!   - `UnacceptedRequestForm { rejected_form: ClockRequestForm }` — received `ClockRequestForm` from [`clock_port::declaration`] is absent from the adapter's static `OsClockDeclaration`;
//!   - `ClockDeclaration(ClockDeclarationError)` — receipt decode, `XA-06` freshness evaluation, `XA-10` retry-backoff computation, or timestamp encoding raised `ClockDeclarationError` from [`clock_port::declaration`], carried unchanged and surfaced via `std::error::Error::source`;
//!   - `CallDeadlineExceeded { operation: ClockOperationKind, deadline_millis: u64 }` — the adapter's admitted operational call deadline elapsed before `operation` completed;
//!   - `OperationCancelled { operation: ClockOperationKind }` — the cancel-safe `IClockPort` invocation was cancelled before completion with zero side effects;
//!   - `WallClockBeforeUnixEpoch { operation: ClockOperationKind }` — OS wall-clock query returned a time preceding the Unix epoch or below `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS` (`1_u64` from [`crate::declaration`]);
//!   - `ReadingOutOfRange { domain: OsClockDomain, operation: ClockOperationKind }` — OS wall-clock or monotonic reading exceeded `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` (`9_223_372_036_854_775_807_u64` from [`crate::declaration`]) or overflowed checked millisecond conversion;
//!   - `TimerUnavailable { domain: OsClockDomain, operation: ClockOperationKind }` — OS clock query or async timer subsystem failed with a confined OS or runtime error.
//! - Package-internal OS syscall diagnostic enum `pub(crate) enum OsClockSyscallDiagnostic` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, secret-free, heap-free, `Send + Sync + 'static`, omitted from the public surface):
//!   - `SystemTimeUnderflow { underflow_millis: u64 }` — saturating millisecond delta captured from `std::time::SystemTimeError::duration()` via `u64::try_from(...).unwrap_or(u64::MAX)`;
//!   - `OsIo { raw_os_error: Option<i32> }` — raw platform error number captured from `std::io::Error::raw_os_error()`.
//!   - Rationale: confines non-`PartialEq`, non-`Copy` OS/stdlib handles (`std::io::Error`, `std::time::SystemTimeError`) and raw platform error numbers inside `adapter-clock-os` as a disjoint closed sum so impossible simultaneous `raw_os_error` and `underflow_millis` combinations are unrepresentable while OS syscall diagnostics remain available to package-internal instrumentation without crossing the public error boundary or weakening `OsClockError` equality.
//! - Package-internal OS constructor-parameter structs (`Clone`, `Copy`, `Debug`, omitted from the public surface):
//!   - `pub(crate) struct OsClockSystemTimeErrorParams<'a>` holding `pub(crate) operation: ClockOperationKind` and `pub(crate) source: &'a std::time::SystemTimeError`;
//!   - `pub(crate) struct OsClockIoErrorParams<'a>` holding `pub(crate) domain: OsClockDomain`, `pub(crate) operation: ClockOperationKind`, and `pub(crate) source: &'a std::io::Error`.
//! - Public constructor parameters `OsClockErrorConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding `pub detail: OsClockErrorDetail`) and uniquely owned thread-safe member error `OsClockError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, heap-free, secret-free, zero `Arc`/`Rc`, zero single-use input recovery slots, and zero inner family error variants):
//!   - Rationale: `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` and `OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS` in [`crate::declaration`] are both `false` and `ClockRequestProduct`/`ClockTimestampProduct` are multi-use non-secret boundary products, so `OsClockError` carries zero single-use recovery slots, zero secret wrappers, and zero inner family error arms.
//!   - Holds private `detail: OsClockErrorDetail` and private `syscall_diagnostic: Option<OsClockSyscallDiagnostic>`.
//!   - Constructed publicly via total producer `OsClockError::new(params: OsClockErrorConstructorParams) -> OsClockError` (setting `syscall_diagnostic: None`) and `From<ClockDeclarationError> for OsClockError` (wrapping `ClockDeclarationError` unchanged in `OsClockErrorDetail::ClockDeclaration`), and package-internally via total producers `pub(crate) fn from_system_time_error(params: OsClockSystemTimeErrorParams<'_>) -> OsClockError` and `pub(crate) fn from_os_io_error(params: OsClockIoErrorParams<'_>) -> OsClockError`.
//!   - Exposes `OsClockError::member_identifier(&self) -> ClockIdentifier` (returning `OS_CLOCK_IDENTIFIER` from [`crate::declaration`]), `OsClockError::detail(&self) -> OsClockErrorDetail`, `OsClockError::kind(&self) -> OsClockFailureKind`, `OsClockError::disposition(&self) -> ClockDisposition`, `OsClockError::operation(&self) -> Option<ClockOperationKind>`, package-internal `pub(crate) fn syscall_diagnostic(&self) -> Option<OsClockSyscallDiagnostic>`, and total family-error mapping `OsClockError::into_clock_error(self) -> ClockError` plus `From<OsClockError> for ClockError` (boxing `self` unchanged via `ClockErrorCause::from_member_error` and `ClockError::new` from [`clock_port::error`] so `ClockError::downcast_member_source::<OsClockError>` recovers `&self` intact).
//!   - Implements `PartialEq` and `Eq` over `self.detail == other.detail` (excluding private `syscall_diagnostic` so member-error equality holds identically whether or not an internal OS diagnostic was captured), custom `std::fmt::Debug` omitting private `syscall_diagnostic`, secret-free diagnostics-only `std::fmt::Display` rendering `OS_CLOCK_IDENTIFIER.name()`, `self.disposition().name()`, `self.kind().name()`, closed identifiers via `name()`, `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS` / `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` bounds from [`crate::declaration`], and `ClockDeclarationError::fmt` (omitting private `syscall_diagnostic` and never used for admission, comparison, keying, or persistence), and `std::error::Error::source` exposing `Some(source)` solely for `OsClockErrorDetail::ClockDeclaration(source)` and `None` for all local OS/operational failures.
//! - `#[cfg(any(test, feature = "test-support"))]` builders:
//!   - `OsClockErrorConstructorParamsOverrides` (`Default`, `Debug`, holding `pub detail: Option<OsClockErrorDetail>`), `build_os_clock_error_constructor_params(overrides: OsClockErrorConstructorParamsOverrides) -> OsClockErrorConstructorParams` (defaulting `detail` to `OsClockErrorDetail::WallClockBeforeUnixEpoch { operation: ClockOperationKind::WallClockSample }`), and `build_os_clock_error(overrides: OsClockErrorConstructorParamsOverrides) -> OsClockError` constructing a real `OsClockError` via `OsClockError::new(build_os_clock_error_constructor_params(overrides))`.
//!   - Unit-test-only (`#[cfg(test)]`) `OsClockSystemTimeErrorParamsOverrides` (`Default`, `Debug`, holding `pub(crate) operation: Option<ClockOperationKind>`), `build_os_clock_system_time_error_params<'a>(source: &'a std::time::SystemTimeError, overrides: OsClockSystemTimeErrorParamsOverrides) -> OsClockSystemTimeErrorParams<'a>` (defaulting `operation` to `ClockOperationKind::WallClockSample`), `OsClockIoErrorParamsOverrides` (`Default`, `Debug`, holding `pub(crate) domain: Option<OsClockDomain>` and `pub(crate) operation: Option<ClockOperationKind>`), and `build_os_clock_io_error_params<'a>(source: &'a std::io::Error, overrides: OsClockIoErrorParamsOverrides) -> OsClockIoErrorParams<'a>` (defaulting `domain` to `OsClockDomain::RetryTimer` and `operation` to `ClockOperationKind::RetryBackoffWait`) for crate-internal diagnostic confinement tests.
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//!
//! Requirements:
//! - `XA-06`
//! - `XA-10`
//!
//! Branches (`OsClockDomain::name`):
//! - `BRANCH-OS-CLOCK-DOMAIN-SPELLING`: Condition: `self` is any closed `OsClockDomain` variant (`Wall`, `Monotonic`, or `RetryTimer`).
//!   Decision: exhaustive `match` maps `Wall` to `"wall"`, `Monotonic` to `"monotonic"`, and `RetryTimer` to `"retry_timer"`. Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`OsClockFailureKind::name`):
//! - `BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING`: Condition: `self` is any closed `OsClockFailureKind` variant (`AuthorityScopeExceeded`, `UnacceptedRequestForm`, `ClockDeclaration`, `CallDeadlineExceeded`, `OperationCancelled`, `WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, or `TimerUnavailable`).
//!   Decision: exhaustive `match` maps each variant to `"authority_scope_exceeded"`, `"unaccepted_request_form"`, `"clock_declaration"`, `"call_deadline_exceeded"`, `"operation_cancelled"`, `"wall_clock_before_unix_epoch"`, `"reading_out_of_range"`, or `"timer_unavailable"`. Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`OsClockFailureKind::disposition`):
//! - `BRANCH-OS-CLOCK-FAILURE-KIND-VALUE-REFUSAL`: Condition: `self` is `AuthorityScopeExceeded`, `UnacceptedRequestForm`, or `ClockDeclaration`.
//!   Decision: exhaustive `match` classifies post-admission authority, request-form, and product-codec/validation rejections as concrete-independent `ValueRefusal`. Dependency: none.
//!   Outcome: returns `ClockDisposition::ValueRefusal`.
//! - `BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT`: Condition: `self` is `CallDeadlineExceeded`, `OperationCancelled`, `WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, or `TimerUnavailable`.
//!   Decision: exhaustive `match` classifies operational call-deadline expiry, cancellation, and confined OS clock/timer faults as `PreEffectFailure` with zero irreversible effect. Dependency: none.
//!   Outcome: returns `ClockDisposition::PreEffectFailure`.
//!
//! Branches (`OsClockErrorDetail::kind`):
//! - `BRANCH-OS-CLOCK-ERROR-DETAIL-KIND`: Condition: `self` is any closed `OsClockErrorDetail` variant.
//!   Decision: exhaustive `match` maps `AuthorityScopeExceeded { .. }`, `UnacceptedRequestForm { .. }`, `ClockDeclaration(_)`, `CallDeadlineExceeded { .. }`, `OperationCancelled { .. }`, `WallClockBeforeUnixEpoch { .. }`, `ReadingOutOfRange { .. }`, and `TimerUnavailable { .. }` to their matching `OsClockFailureKind` variants. Dependency: none.
//!   Outcome: returns the corresponding `OsClockFailureKind`.
//!
//! Branches (`OsClockError::new`):
//! - `BRANCH-OS-CLOCK-ERROR-NEW`: Condition: caller supplies `params: OsClockErrorConstructorParams` carrying `detail: OsClockErrorDetail`.
//!   Decision: stores `params.detail` in private `detail` and sets private `syscall_diagnostic` to `None`. Dependency: none.
//!   Outcome: returns uniquely owned `OsClockError` (`Send + Sync + 'static`, `Copy`, zero `Arc` or `Rc`).
//!
//! Branches (`OsClockError::from_system_time_error`):
//! - `BRANCH-OS-CLOCK-ERROR-FROM-SYSTEM-TIME-UNDERFLOW`: Condition: crate-internal caller supplies `params: OsClockSystemTimeErrorParams<'_>` carrying `operation: ClockOperationKind` and `source: &std::time::SystemTimeError`.
//!   Decision: converts `params.source.duration().as_millis()` into `u64` via saturating `u64::try_from(...).unwrap_or(u64::MAX)` (zero narrowing cast) and confines the result inside private `OsClockSyscallDiagnostic::SystemTimeUnderflow { underflow_millis }` without exposing `SystemTimeError` publicly. Dependency: `std::time::SystemTimeError::duration` and `u64::try_from`.
//!   Outcome: returns `OsClockError` with `detail == OsClockErrorDetail::WallClockBeforeUnixEpoch { operation: params.operation }`, `disposition() == ClockDisposition::PreEffectFailure`, and `syscall_diagnostic() == Some(OsClockSyscallDiagnostic::SystemTimeUnderflow { underflow_millis })`.
//!
//! Branches (`OsClockError::from_os_io_error`):
//! - `BRANCH-OS-CLOCK-ERROR-FROM-OS-IO-ERROR`: Condition: crate-internal caller supplies `params: OsClockIoErrorParams<'_>` carrying `domain: OsClockDomain`, `operation: ClockOperationKind`, and `source: &std::io::Error`.
//!   Decision: extracts `params.source.raw_os_error()` and confines it inside private `OsClockSyscallDiagnostic::OsIo { raw_os_error }` without storing or exposing `std::io::Error`. Dependency: `std::io::Error::raw_os_error`.
//!   Outcome: returns `OsClockError` with `detail == OsClockErrorDetail::TimerUnavailable { domain: params.domain, operation: params.operation }`, `disposition() == ClockDisposition::PreEffectFailure`, and `syscall_diagnostic() == Some(OsClockSyscallDiagnostic::OsIo { raw_os_error })`.
//!
//! Branches (`OsClockError::member_identifier`):
//! - `BRANCH-OS-CLOCK-ERROR-MEMBER-IDENTIFIER`: Condition: `OsClockError` borrowed by shared reference.
//!   Decision: returns `OS_CLOCK_IDENTIFIER` (`ClockIdentifier::OsClock`) from [`crate::declaration`]. Dependency: none.
//!   Outcome: returns `ClockIdentifier::OsClock`.
//!
//! Branches (`OsClockError::detail`):
//! - `BRANCH-OS-CLOCK-ERROR-INSPECT-DETAIL`: Condition: `OsClockError` borrowed by shared reference.
//!   Decision: reads private `detail` by copy. Dependency: none.
//!   Outcome: returns `OsClockErrorDetail`.
//!
//! Branches (`OsClockError::kind`):
//! - `BRANCH-OS-CLOCK-ERROR-INSPECT-KIND`: Condition: `OsClockError` borrowed by shared reference.
//!   Decision: delegates to `self.detail.kind()`. Dependency: `OsClockErrorDetail::kind`.
//!   Outcome: returns `OsClockFailureKind`.
//!
//! Branches (`OsClockError::disposition`):
//! - `BRANCH-OS-CLOCK-ERROR-INSPECT-DISPOSITION`: Condition: `OsClockError` borrowed by shared reference.
//!   Decision: delegates to `self.detail.kind().disposition()`. Dependency: `OsClockErrorDetail::kind` and `OsClockFailureKind::disposition`.
//!   Outcome: returns `ClockDisposition::ValueRefusal` or `ClockDisposition::PreEffectFailure`.
//!
//! Branches (`OsClockError::operation`):
//! - `BRANCH-OS-CLOCK-ERROR-OPERATION-SOME`: Condition: `self.detail` is `AuthorityScopeExceeded`, `UnacceptedRequestForm`, `CallDeadlineExceeded`, `OperationCancelled`, `WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, or `TimerUnavailable`.
//!   Decision: exhaustive `match` extracts the operation directly (or via `rejected_form.operation_kind()` for `UnacceptedRequestForm`). Dependency: `ClockRequestForm::operation_kind`.
//!   Outcome: returns `Some(ClockOperationKind)`.
//! - `BRANCH-OS-CLOCK-ERROR-OPERATION-NONE`: Condition: `self.detail` is `OsClockErrorDetail::ClockDeclaration(_)`.
//!   Decision: reports no single operation when failure originated inside [`clock_port::declaration`] codec or validation. Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`OsClockError::syscall_diagnostic`):
//! - `BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-SOME`: Condition: crate-internal caller inspects an `OsClockError` constructed with a confined internal OS diagnostic.
//!   Decision: reads private `syscall_diagnostic` by copy. Dependency: none.
//!   Outcome: returns `Some(OsClockSyscallDiagnostic)`.
//! - `BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-NONE`: Condition: crate-internal caller inspects an `OsClockError` constructed without an internal OS diagnostic (`OsClockError::new` or `From<ClockDeclarationError>`).
//!   Decision: reads private `syscall_diagnostic` by copy. Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`OsClockError::into_clock_error`):
//! - `BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR`: Condition: caller converts `self: OsClockError` by value onto [`clock_port::error`].
//!   Decision: captures `disposition = self.disposition()`, boxes `self` unchanged via `ClockErrorCause::from_member_error(self)`, and constructs `ClockError` via `ClockError::new`. Dependency: `OsClockError::disposition`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: returns `ClockError` whose `disposition()` matches `self.disposition()`, `refusal_detail()` is `None`, and `downcast_member_source::<OsClockError>()` recovers `&self` unchanged.
//!
//! Branches (`OsClockError::from` for `From<ClockDeclarationError>`):
//! - `BRANCH-OS-CLOCK-ERROR-FROM-CLOCK-DECLARATION`: Condition: caller converts `source: ClockDeclarationError` from [`clock_port::declaration`] into `OsClockError`.
//!   Decision: wraps `source` unchanged inside `OsClockErrorDetail::ClockDeclaration(source)` via `OsClockError::new`. Dependency: `OsClockError::new`.
//!   Outcome: returns `OsClockError` with `disposition() == ClockDisposition::ValueRefusal` and `std::error::Error::source()` returning `Some(&source)`.
//!
//! Branches (`ClockError::from` for `From<OsClockError>`):
//! - `BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR`: Condition: caller converts `error: OsClockError` into `ClockError` via `From<OsClockError>`.
//!   Decision: delegates directly to `error.into_clock_error()`. Dependency: `OsClockError::into_clock_error`.
//!   Outcome: returns `ClockError` carrying `error` unchanged as its opaque member source.
//!
//! Branches (`OsClockError::eq` for `PartialEq`):
//! - `BRANCH-OS-CLOCK-ERROR-EQ`: Condition: two `OsClockError` values compared via `PartialEq`.
//!   Decision: compares `self.detail == other.detail`, excluding private `syscall_diagnostic` so outer member equality holds identically whether or not an internal OS diagnostic was captured. Dependency: `OsClockErrorDetail::eq`.
//!   Outcome: returns `true` when `self.detail == other.detail` and `false` otherwise.
//!
//! Branches (`OsClockError::fmt` for `std::fmt::Debug`):
//! - `BRANCH-OS-CLOCK-ERROR-DEBUG`: Condition: `OsClockError` formatted via `std::fmt::Debug`.
//!   Decision: formats struct `OsClockError` with `disposition`, `kind`, and `detail` while omitting private `syscall_diagnostic` so internal OS errno and underflow diagnostics never cross the public surface. Dependency: `OsClockError::disposition`, `OsClockError::kind`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes the confined debug representation and returns `std::fmt::Result`.
//!
//! Branches (`OsClockError::fmt` for `std::fmt::Display`):
//! - `BRANCH-OS-CLOCK-ERROR-DISPLAY`: Condition: any `OsClockError` formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` over `self.detail` writes secret-free diagnostics-only failure context rendering `OS_CLOCK_IDENTIFIER.name()`, `self.disposition().name()`, `self.kind().name()`, closed identifiers via `ClockAuthorityScope::name`, `ClockOperationKind::name`, and `OsClockDomain::name`, `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS` / `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` bounds from [`crate::declaration`], and `ClockDeclarationError::fmt`, while omitting private `syscall_diagnostic` (never used for admission, comparison, keying, or persistence). Dependency: `ClockIdentifier::name`, `ClockDisposition::name`, `OsClockFailureKind::name`, `ClockAuthorityScope::name`, `ClockOperationKind::name`, `OsClockDomain::name`, `ClockRequestForm::operation_kind`, `ClockDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`OsClockError::source` for `std::error::Error`):
//! - `BRANCH-OS-CLOCK-ERROR-SOURCE-CLOCK-DECLARATION`: Condition: `self.detail` is `OsClockErrorDetail::ClockDeclaration(source)`.
//!   Decision: exposes the carried `ClockDeclarationError` unchanged by reference. Dependency: none.
//!   Outcome: returns `Some(source)`.
//! - `BRANCH-OS-CLOCK-ERROR-SOURCE-NONE`: Condition: `self.detail` is any variant other than `OsClockErrorDetail::ClockDeclaration`.
//!   Decision: exhaustive `match` over all local operational and confined OS failure variants reports no underlying public error cause, keeping raw OS errors internal. Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `OsClockDomain` and `OsClockFailureKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `OsClockDomain` or `OsClockFailureKind` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice. Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_accessors_and_conversions;
#[cfg(test)]
mod test_diagnostics_and_traits;

use std::error::Error;
use std::fmt;

use clock_port::declaration::{ClockDeclarationError, ClockIdentifier, ClockOperationKind};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};

use crate::declaration::{
    OS_CLOCK_IDENTIFIER, OS_CLOCK_MAX_REPRESENTABLE_MILLIS, OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS,
};

pub use self::interface::{
    OsClockDomain, OsClockError, OsClockErrorConstructorParams, OsClockErrorDetail,
    OsClockFailureKind,
};
pub(crate) use self::interface::{
    OsClockIoErrorParams, OsClockSyscallDiagnostic, OsClockSystemTimeErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    OsClockErrorConstructorParamsOverrides, build_os_clock_error,
    build_os_clock_error_constructor_params,
};

impl OsClockDomain {
    /// Complete ordered array of all three closed [`OsClockDomain`] variants.
    pub const ALL: [Self; 3] = [Self::Wall, Self::Monotonic, Self::RetryTimer];

    /// Returns the canonical snake-case spelling for this operating-system clock domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Wall => "wall",
            Self::Monotonic => "monotonic",
            Self::RetryTimer => "retry_timer",
        }
    }
}

impl OsClockFailureKind {
    /// Complete ordered array of all eight closed [`OsClockFailureKind`] variants.
    pub const ALL: [Self; 8] = [
        Self::AuthorityScopeExceeded,
        Self::UnacceptedRequestForm,
        Self::ClockDeclaration,
        Self::CallDeadlineExceeded,
        Self::OperationCancelled,
        Self::WallClockBeforeUnixEpoch,
        Self::ReadingOutOfRange,
        Self::TimerUnavailable,
    ];

    /// Returns the canonical snake-case spelling for this adapter failure classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuthorityScopeExceeded => "authority_scope_exceeded",
            Self::UnacceptedRequestForm => "unaccepted_request_form",
            Self::ClockDeclaration => "clock_declaration",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::OperationCancelled => "operation_cancelled",
            Self::WallClockBeforeUnixEpoch => "wall_clock_before_unix_epoch",
            Self::ReadingOutOfRange => "reading_out_of_range",
            Self::TimerUnavailable => "timer_unavailable",
        }
    }

    /// Maps this closed adapter failure kind totally onto its concrete-independent [`ClockDisposition`].
    #[must_use]
    pub const fn disposition(self) -> ClockDisposition {
        match self {
            Self::AuthorityScopeExceeded | Self::UnacceptedRequestForm | Self::ClockDeclaration => {
                ClockDisposition::ValueRefusal
            }
            Self::CallDeadlineExceeded
            | Self::OperationCancelled
            | Self::WallClockBeforeUnixEpoch
            | Self::ReadingOutOfRange
            | Self::TimerUnavailable => ClockDisposition::PreEffectFailure,
        }
    }
}

impl OsClockErrorDetail {
    /// Classifies this public failure detail into its copyable [`OsClockFailureKind`].
    #[must_use]
    pub const fn kind(self) -> OsClockFailureKind {
        match self {
            Self::AuthorityScopeExceeded { .. } => OsClockFailureKind::AuthorityScopeExceeded,
            Self::UnacceptedRequestForm { .. } => OsClockFailureKind::UnacceptedRequestForm,
            Self::ClockDeclaration(_) => OsClockFailureKind::ClockDeclaration,
            Self::CallDeadlineExceeded { .. } => OsClockFailureKind::CallDeadlineExceeded,
            Self::OperationCancelled { .. } => OsClockFailureKind::OperationCancelled,
            Self::WallClockBeforeUnixEpoch { .. } => OsClockFailureKind::WallClockBeforeUnixEpoch,
            Self::ReadingOutOfRange { .. } => OsClockFailureKind::ReadingOutOfRange,
            Self::TimerUnavailable { .. } => OsClockFailureKind::TimerUnavailable,
        }
    }
}

impl OsClockError {
    /// Constructs a uniquely owned thread-safe [`OsClockError`] from [`OsClockErrorConstructorParams`] with zero internal OS syscall diagnostic.
    #[must_use]
    pub const fn new(params: OsClockErrorConstructorParams) -> Self {
        Self {
            detail: params.detail,
            syscall_diagnostic: None,
        }
    }

    /// Constructs a pre-effect [`OsClockError`] confining a pre-epoch [`std::time::SystemTimeError`] underflow duration internally without exposing the stdlib type publicly.
    #[must_use]
    pub(crate) fn from_system_time_error(params: OsClockSystemTimeErrorParams<'_>) -> Self {
        let underflow_millis =
            u64::try_from(params.source.duration().as_millis()).unwrap_or(u64::MAX);
        Self {
            detail: OsClockErrorDetail::WallClockBeforeUnixEpoch {
                operation: params.operation,
            },
            syscall_diagnostic: Some(OsClockSyscallDiagnostic::SystemTimeUnderflow {
                underflow_millis,
            }),
        }
    }

    /// Constructs a pre-effect [`OsClockError`] confining a [`std::io::Error`] raw platform errno internally without storing or exposing `std::io::Error`.
    #[must_use]
    pub(crate) fn from_os_io_error(params: OsClockIoErrorParams<'_>) -> Self {
        let raw_os_error = params.source.raw_os_error();
        Self {
            detail: OsClockErrorDetail::TimerUnavailable {
                domain: params.domain,
                operation: params.operation,
            },
            syscall_diagnostic: Some(OsClockSyscallDiagnostic::OsIo { raw_os_error }),
        }
    }

    /// Returns the fixed `adapter-clock-os` member identifier ([`OS_CLOCK_IDENTIFIER`], `ClockIdentifier::OsClock`).
    #[must_use]
    pub const fn member_identifier(&self) -> ClockIdentifier {
        OS_CLOCK_IDENTIFIER
    }

    /// Returns a copy of this error's closed public [`OsClockErrorDetail`].
    #[must_use]
    pub const fn detail(&self) -> OsClockErrorDetail {
        self.detail
    }

    /// Classifies this error into its copyable [`OsClockFailureKind`].
    #[must_use]
    pub const fn kind(&self) -> OsClockFailureKind {
        self.detail.kind()
    }

    /// Maps this error onto its concrete-independent [`ClockDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ClockDisposition {
        self.detail.kind().disposition()
    }

    /// Extracts the [`ClockOperationKind`] associated with this error, or `None` when the failure originated inside [`clock_port::declaration`].
    #[must_use]
    pub const fn operation(&self) -> Option<ClockOperationKind> {
        match self.detail {
            OsClockErrorDetail::AuthorityScopeExceeded {
                requested_operation,
                ..
            } => Some(requested_operation),
            OsClockErrorDetail::UnacceptedRequestForm { rejected_form } => {
                Some(rejected_form.operation_kind())
            }
            OsClockErrorDetail::ClockDeclaration(_) => None,
            OsClockErrorDetail::CallDeadlineExceeded { operation, .. }
            | OsClockErrorDetail::OperationCancelled { operation }
            | OsClockErrorDetail::WallClockBeforeUnixEpoch { operation }
            | OsClockErrorDetail::ReadingOutOfRange { operation, .. }
            | OsClockErrorDetail::TimerUnavailable { operation, .. } => Some(operation),
        }
    }

    /// Returns the confined crate-internal [`OsClockSyscallDiagnostic`] when captured for internal instrumentation.
    #[must_use]
    pub(crate) const fn syscall_diagnostic(&self) -> Option<OsClockSyscallDiagnostic> {
        self.syscall_diagnostic
    }

    /// Converts this adapter error by value onto [`clock_port::error::ClockError`], preserving `self` unchanged as its opaque member source.
    #[must_use]
    pub fn into_clock_error(self) -> ClockError {
        let disposition = self.disposition();
        ClockError::new(ClockErrorConstructorParams {
            disposition,
            cause: ClockErrorCause::from_member_error(self),
        })
    }
}

impl From<ClockDeclarationError> for OsClockError {
    fn from(source: ClockDeclarationError) -> Self {
        Self::new(OsClockErrorConstructorParams {
            detail: OsClockErrorDetail::ClockDeclaration(source),
        })
    }
}

impl From<OsClockError> for ClockError {
    fn from(error: OsClockError) -> Self {
        error.into_clock_error()
    }
}

impl PartialEq for OsClockError {
    fn eq(&self, other: &Self) -> bool {
        self.detail == other.detail
    }
}

impl Eq for OsClockError {}

impl fmt::Debug for OsClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsClockError")
            .field("disposition", &self.disposition())
            .field("kind", &self.kind())
            .field("detail", &self.detail)
            .finish()
    }
}

impl fmt::Display for OsClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = OS_CLOCK_IDENTIFIER.name();
        let disposition = self.disposition().name();
        let kind = self.kind().name();
        match self.detail {
            OsClockErrorDetail::AuthorityScopeExceeded {
                granted_scope,
                requested_operation,
            } => write!(
                f,
                "{member} error ({disposition}, {kind}): granted_scope={} does not permit operation={}",
                granted_scope.name(),
                requested_operation.name()
            ),
            OsClockErrorDetail::UnacceptedRequestForm { rejected_form } => write!(
                f,
                "{member} error ({disposition}, {kind}): operation={} request form is not accepted",
                rejected_form.operation_kind().name()
            ),
            OsClockErrorDetail::ClockDeclaration(source) => {
                write!(f, "{member} error ({disposition}, {kind}): {source}")
            }
            OsClockErrorDetail::CallDeadlineExceeded {
                operation,
                deadline_millis,
            } => write!(
                f,
                "{member} error ({disposition}, {kind}): operation={} exceeded deadline_millis={deadline_millis}",
                operation.name()
            ),
            OsClockErrorDetail::OperationCancelled { operation } => write!(
                f,
                "{member} error ({disposition}, {kind}): operation={} cancelled before completion",
                operation.name()
            ),
            OsClockErrorDetail::WallClockBeforeUnixEpoch { operation } => write!(
                f,
                "{member} error ({disposition}, {kind}): operation={} returned wall clock below min_unix_millis={OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS}",
                operation.name()
            ),
            OsClockErrorDetail::ReadingOutOfRange { domain, operation } => write!(
                f,
                "{member} error ({disposition}, {kind}): domain={} operation={} exceeded max_representable_millis={OS_CLOCK_MAX_REPRESENTABLE_MILLIS}",
                domain.name(),
                operation.name()
            ),
            OsClockErrorDetail::TimerUnavailable { domain, operation } => write!(
                f,
                "{member} error ({disposition}, {kind}): domain={} operation={} timer subsystem unavailable",
                domain.name(),
                operation.name()
            ),
        }
    }
}

impl Error for OsClockError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.detail {
            OsClockErrorDetail::ClockDeclaration(source) => Some(source),
            OsClockErrorDetail::AuthorityScopeExceeded { .. }
            | OsClockErrorDetail::UnacceptedRequestForm { .. }
            | OsClockErrorDetail::CallDeadlineExceeded { .. }
            | OsClockErrorDetail::OperationCancelled { .. }
            | OsClockErrorDetail::WallClockBeforeUnixEpoch { .. }
            | OsClockErrorDetail::ReadingOutOfRange { .. }
            | OsClockErrorDetail::TimerUnavailable { .. } => None,
        }
    }
}
