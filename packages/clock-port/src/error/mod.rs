//! `ClockDisposition`, `ClockRefusalDetail`, and thread-safe `ClockError` carrying opaque member sources over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`].
//!
//! This family error folder depends exclusively on [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`] with zero concrete, adapter, or vendor dependencies, zero telemetry reporting, and zero `tracing` or `telemetry-capture` dependencies (adapters alone report telemetry), owning the concrete-independent failure classifications, closed family-level refusal details, uniquely owned thread-safe `ClockError`, and `test-support` builders for `clock-port`:
//! - Named opaque member-source aliases:
//!   - `OpaqueClockMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`) and `BorrowedClockMemberError<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`), confining member errors behind uniquely owned thread-safe trait objects with zero `Arc`, zero `Rc`, zero `Box<dyn Any>`, and zero `unsafe`.
//! - Closed concrete-independent identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), all omitting `std::fmt::Display` so boundary rendering routes exclusively through exhaustive `name(self) -> &'static str` while `Debug` and `ClockError`'s `Display` remain strictly diagnostics-only:
//!   - Failure disposition `ClockDisposition` enumerating `ValueRefusal` (`"value_refusal"`), `PreEffectFailure` (`"pre_effect_failure"`), `SettledPostEffectFailure` (`"settled_post_effect_failure"`), and `AmbiguousInFlightFailure` (`"ambiguous_in_flight_failure"`), exposing `ClockDisposition::name(self) -> &'static str`.
//!     Rationale: preserves the uniform four-disposition family failure surface across all `*-port` packages while classifying post-admission `clock-port` form, authority-scope, or payload rejections as `ValueRefusal`, OS clock/pre-epoch/out-of-range faults on direct reads as `PreEffectFailure` (never `CallDeadlineExceeded` or `TimerUnavailable` on direct time reads), and elapsed operational deadlines or timer unavailability on deadlined retry waits as `PreEffectFailure`.
//!   - Boundary product-slot identifier `ClockProductSlot` enumerating `RequestInput` and `TimestampOutput`, exposing `ClockProductSlot::name(self) -> &'static str` returning `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`) and `CLOCK_TIMESTAMP_OUTPUT_SLOT` (`"clock_timestamp"`) from [`crate::declaration`].
//!     Rationale: represents the closed two-slot boundary surface of `clock-port` as a narrow identifier rather than arbitrary text so unrepresentable slot names cannot enter `ClockRefusalDetail` while keeping [`crate::declaration`] the single source of truth for slot spellings.
//!   - Refusal classification identifier `ClockRefusalKind` enumerating `ReceiptFormRefusal` (`"receipt_form_refusal"`), `UnselectedIdentifier` (`"unselected_identifier"`), `ReplayedFailure` (`"replayed_failure"`), `LiveLeaseConflict` (`"live_lease_conflict"`), `KeyPayloadMismatch` (`"key_payload_mismatch"`), and `AlreadyClaimedSingleUseOutput` (`"already_claimed_single_use_output"`), exposing `ClockRefusalKind::name(self) -> &'static str`.
//!     Rationale: provides a copyable closed identifier for structured refusal classification and adapter diagnostics without parsing `Debug` or `Display` diagnostics or cloning heap-allocated outcome payloads.
//! - Closed family-level refusal detail `ClockRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying failure causes where no live concrete or adapter member error exists and exposing `ClockRefusalDetail::kind(&self) -> ClockRefusalKind`:
//!   - `ReceiptFormRefusal { expected_slot: ClockProductSlot }` — received input product form, required authority scope, invocation envelope, or emitted timestamp product form on `expected_slot` failed family receipt acceptance before decode;
//!   - `UnselectedIdentifier { identifier: ClockIdentifier }` — requested `ClockIdentifier` from [`crate::declaration`] is absent from the family call's wired port table;
//!   - `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` — retry against a settled failure record carrying the additive-versioned data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] (holding zero stored errors, zero error codes, and zero raw secrets);
//!   - `LiveLeaseConflict` — retry encountered an unsettled live in-flight lease grant;
//!   - `KeyPayloadMismatch` — retry reused an existing key with a divergent `InputFingerprint`;
//!   - `AlreadyClaimedSingleUseOutput` — duplicate claim against an already-delivered single-use settled output slot.
//! - Closed family-level cause `ClockErrorCause` (`Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, uniquely owned with zero `Arc` or `Rc`):
//!   - `MemberSource(OpaqueClockMemberError)` — carries an `IClockPort` member's own typed error unchanged inside a uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>`;
//!   - `RefusalDetail(ClockRefusalDetail)` — carries the closed family-level `ClockRefusalDetail` where no live member error exists;
//!   - Exposes `ClockErrorCause::from_member_error<E: std::error::Error + Send + Sync + 'static>(source: E) -> ClockErrorCause` and implements outer `PartialEq` and `Eq` comparing `RefusalDetail` structurally, treating two `MemberSource` arms as outer-equal at the opaque source boundary, and returning `false` across mismatched arms.
//! - Sole constructor-parameter struct `ClockErrorConstructorParams` (`Debug`, `PartialEq`, `Eq`) holding `pub disposition: ClockDisposition` and `pub cause: ClockErrorCause`, paired with the sole `clock-port` family error `ClockError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, omitting `Clone` and prohibiting `Arc` or `Rc`):
//!   - Holds private `disposition: ClockDisposition` and private `cause: ClockErrorCause`, constructed exclusively via `ClockError::new(params: ClockErrorConstructorParams) -> ClockError`.
//!     Rationale: because `ClockDisposition` and `ClockErrorCause` are closed enums whose product admits zero invalid states, `ClockError::new` is the sole, total producer taking `ClockErrorConstructorParams`, enabling `IClockPort` implementations and `clock-port` family-call production code to construct `ClockError` on failure paths without prohibited `unwrap` or `expect` calls or unreachable `Result` arms.
//!   - Carries zero single-use input recovery slots and zero secret wrappers.
//!     Rationale: `ClockRequestProduct` and `ClockTimestampProduct` in [`crate::declaration`] are multi-use public non-secret boundary products and `ClockDeclaration::performs_irreversible_effect` is `false`, so `clock-port` never takes custody of single-use wrappers or secret material.
//!   - Exposes `ClockError::disposition(&self) -> ClockDisposition`, `ClockError::refusal_detail(&self) -> Option<&ClockRefusalDetail>`, `ClockError::member_source(&self) -> Option<BorrowedClockMemberError<'_>>`, and reference-only concrete member recovery `ClockError::downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>` via standard `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref::<E>`.
//!   - Implements outer `PartialEq` and `Eq` over `disposition` and `cause`, secret-free diagnostics-only `std::fmt::Display` rendering closed identifiers via `name()` and omitting raw outcome-record payload bytes, and `std::error::Error::source` exposing the boxed member error when `cause` is `ClockErrorCause::MemberSource`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and synthetic member-source fixture:
//!   - `ClockErrorConstructorParamsOverrides` (`Default`, `Debug`, holding `pub disposition: Option<ClockDisposition>` and `pub cause: Option<ClockErrorCause>`), `build_clock_error_constructor_params(overrides: ClockErrorConstructorParamsOverrides) -> ClockErrorConstructorParams` (defaulting to `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`), and `build_clock_error(overrides: ClockErrorConstructorParamsOverrides) -> ClockError` constructing a real `ClockError` via `ClockError::new(build_clock_error_constructor_params(overrides))`.
//!   - Thread-safe test-support member error fixture `SyntheticClockMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding `pub operation: ClockOperationKind` from [`crate::declaration`] and `pub diagnostic_code: u32`), paired with `SyntheticClockMemberErrorOverrides` (`Default`, `Debug`, holding `pub operation: Option<ClockOperationKind>` and `pub diagnostic_code: Option<u32>`) and `build_synthetic_clock_member_error(overrides: SyntheticClockMemberErrorOverrides) -> SyntheticClockMemberError` for exercising opaque `MemberSource` outer equality and typed `downcast_member_source` assertions without concrete or adapter package dependencies.
//!
//! Requirements:
//! - `XA-06@v3`
//! - `XA-10@v3`
//!
//! Coupled: clock-port/{declaration,error,port,acceptance,call,port_substitute}
//!
//! Branches (`ClockDisposition::name`):
//! - `BRANCH-CLOCK-DISPOSITION-SPELLING`: Condition: `self` is any closed `ClockDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`). Decision: exhaustive `match` maps each variant to `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, or `"ambiguous_in_flight_failure"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ClockProductSlot::name`):
//! - `BRANCH-CLOCK-PRODUCT-SLOT-SPELLING`: Condition: `self` is any closed `ClockProductSlot` variant (`RequestInput` or `TimestampOutput`). Decision: exhaustive `match` maps `RequestInput` to `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`) and `TimestampOutput` to `CLOCK_TIMESTAMP_OUTPUT_SLOT` (`"clock_timestamp"`). Dependency: none. Outcome: returns the slot's canonical `&'static str` spelling from [`crate::declaration`].
//!
//! Branches (`ClockRefusalKind::name`):
//! - `BRANCH-CLOCK-REFUSAL-KIND-SPELLING`: Condition: `self` is any closed `ClockRefusalKind` variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`). Decision: exhaustive `match` maps each variant to `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, or `"already_claimed_single_use_output"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ClockRefusalDetail::kind`):
//! - `BRANCH-CLOCK-REFUSAL-DETAIL-KIND`: Condition: `self` is any closed `ClockRefusalDetail` variant. Decision: exhaustive `match` classifies `ReceiptFormRefusal { .. }` as `ClockRefusalKind::ReceiptFormRefusal`, `UnselectedIdentifier { .. }` as `ClockRefusalKind::UnselectedIdentifier`, `ReplayedFailure { .. }` as `ClockRefusalKind::ReplayedFailure`, `LiveLeaseConflict` as `ClockRefusalKind::LiveLeaseConflict`, `KeyPayloadMismatch` as `ClockRefusalKind::KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput` as `ClockRefusalKind::AlreadyClaimedSingleUseOutput`. Dependency: none. Outcome: returns the corresponding `ClockRefusalKind`.
//!
//! Branches (`ClockErrorCause::from_member_error`):
//! - `BRANCH-CLOCK-CAUSE-FROM-MEMBER-ERROR`: Condition: caller supplies any concrete or adapter member error `source: E` where `E: std::error::Error + Send + Sync + 'static`. Decision: boxes `source` unchanged into a uniquely owned `OpaqueClockMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`) without lossy string conversion or reference sharing (`Arc` or `Rc`). Dependency: `Box::new`. Outcome: returns `ClockErrorCause::MemberSource` carrying the boxed opaque member error.
//!
//! Branches (`ClockErrorCause::eq` for `PartialEq`):
//! - `BRANCH-CLOCK-CAUSE-EQ-BOTH-MEMBER-SOURCES`: Condition: `(self, other)` matches `(ClockErrorCause::MemberSource(_), ClockErrorCause::MemberSource(_))`. Decision: treats opaque member-error boxes as outer-equal so family-error outer equality stops at the opaque source boundary while member-error equality is asserted separately after reference downcasting. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-CLOCK-CAUSE-EQ-BOTH-REFUSAL-DETAILS`: Condition: `(self, other)` matches `(ClockErrorCause::RefusalDetail(left), ClockErrorCause::RefusalDetail(right))`. Decision: compares the two `ClockRefusalDetail` values by structural equality (`left == right`). Dependency: `ClockRefusalDetail::eq`. Outcome: returns `true` when `left == right` and `false` otherwise.
//! - `BRANCH-CLOCK-CAUSE-EQ-VARIANT-MISMATCH`: Condition: `(self, other)` pairs `ClockErrorCause::MemberSource(_)` with `ClockErrorCause::RefusalDetail(_)` in either order. Decision: distinguishes member-sourced errors from family-level refusal details. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`ClockError::new`):
//! - `BRANCH-CLOCK-ERROR-NEW`: Condition: caller supplies `params: ClockErrorConstructorParams` carrying `disposition: ClockDisposition` and `cause: ClockErrorCause`. Decision: moves `params.disposition` and uniquely owned `params.cause` into private fields of `ClockError`. Dependency: none. Outcome: returns `ClockError` (`Send + Sync + 'static`, zero `Arc` or `Rc`).
//!
//! Branches (`ClockError::disposition`):
//! - `BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION`: Condition: `ClockError` borrowed by shared reference. Decision: reads private `disposition` by copy. Dependency: none. Outcome: returns `ClockDisposition`.
//!
//! Branches (`ClockError::refusal_detail`):
//! - `BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-SOME`: Condition: `self.cause` matches `ClockErrorCause::RefusalDetail(detail)`. Decision: borrows the private `ClockRefusalDetail` in place. Dependency: none. Outcome: returns `Some(&ClockRefusalDetail)`.
//! - `BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-NONE`: Condition: `self.cause` matches `ClockErrorCause::MemberSource(_)`. Decision: reports no family-level refusal detail is present on a member-sourced error. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`ClockError::member_source`):
//! - `BRANCH-CLOCK-ERROR-MEMBER-SOURCE-SOME`: Condition: `self.cause` matches `ClockErrorCause::MemberSource(source)`. Decision: borrows the uniquely owned `OpaqueClockMemberError` as `BorrowedClockMemberError<'_>` (`&(dyn std::error::Error + Send + Sync + 'static)`). Dependency: `AsRef::as_ref`. Outcome: returns `Some(BorrowedClockMemberError<'_>)`.
//! - `BRANCH-CLOCK-ERROR-MEMBER-SOURCE-NONE`: Condition: `self.cause` matches `ClockErrorCause::RefusalDetail(_)`. Decision: reports no opaque member error source is present on a family-level refusal error. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`ClockError::downcast_member_source`):
//! - `BRANCH-CLOCK-ERROR-DOWNCAST-MATCH`: Condition: `self.cause` matches `ClockErrorCause::MemberSource(source)` and `source`'s concrete dynamic error type is `E` (`E: std::error::Error + 'static`). Decision: delegates to `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref::<E>` without `Box<dyn Any>` or `unsafe`. Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`. Outcome: returns `Some(&E)` referencing the unchanged member error.
//! - `BRANCH-CLOCK-ERROR-DOWNCAST-TYPE-MISMATCH`: Condition: `self.cause` matches `ClockErrorCause::MemberSource(source)` and `source`'s concrete dynamic error type differs from `E`. Decision: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref::<E>` rejects the mismatched concrete target type. Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`. Outcome: returns `None`.
//! - `BRANCH-CLOCK-ERROR-DOWNCAST-REFUSAL-NONE`: Condition: `self.cause` matches `ClockErrorCause::RefusalDetail(_)`. Decision: skips downcasting because the error carries a family-level refusal detail rather than a member error source. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`ClockError::eq` for `PartialEq`):
//! - `BRANCH-CLOCK-ERROR-EQ-DISPOSITION-MISMATCH`: Condition: `self.disposition != other.disposition`. Decision: rejects outer equality when failure dispositions differ regardless of cause. Dependency: `ClockDisposition::eq`. Outcome: returns `false`.
//! - `BRANCH-CLOCK-ERROR-EQ-CAUSE-EVALUATED`: Condition: `self.disposition == other.disposition`. Decision: delegates remaining outer equality comparison to `self.cause == other.cause`, comparing `ClockRefusalDetail` structurally and stopping at the opaque member-source boundary. Dependency: `ClockDisposition::eq` and `ClockErrorCause::eq`. Outcome: returns `self.cause == other.cause`.
//!
//! Branches (`ClockError::fmt` for `std::fmt::Display`):
//! - `BRANCH-CLOCK-ERROR-DISPLAY-MEMBER-SOURCE`: Condition: `self` formatted via `std::fmt::Display` with `self.cause` matching `ClockErrorCause::MemberSource(source)`. Decision: writes secret-free diagnostics-only failure context rendering `self.disposition.name()` alongside `source`'s `Display` output (never used for admission, comparison, keying, or persistence). Dependency: `ClockDisposition::name`, `std::fmt::Display::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//! - `BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL`: Condition: `self` formatted via `std::fmt::Display` with `self.cause` matching `ClockErrorCause::RefusalDetail(detail)`.
//!   Decision: exhaustive `match` over `detail` formats secret-free diagnostics-only failure context rendering `self.disposition.name()`, `detail.kind().name()`, and any variant-carried identifiers or envelope metadata (`expected_slot.name()`, `identifier.name()`, or `outcome.record_version().name()`, `outcome.outcome_kind().name()`, `outcome.fencing_token()`, and `outcome.settled_at_unix_millis()`, omitting raw outcome payload bytes).
//!   Dependency: `ClockDisposition::name`, `ClockRefusalDetail::kind`, `ClockRefusalKind::name`, `ClockProductSlot::name`, `ClockIdentifier::name`, `SettlementOutcomeEnvelope::record_version`, `SettlementOutcomeRecordVersion::name`, `SettlementOutcomeEnvelope::outcome_kind`, `SettlementOutcomeKind::name`, `SettlementOutcomeEnvelope::fencing_token`, `FencingToken::fmt`, `SettlementOutcomeEnvelope::settled_at_unix_millis`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`ClockError::source` for `std::error::Error`):
//! - `BRANCH-CLOCK-ERROR-SOURCE-MEMBER`: Condition: `self` inspected via `std::error::Error::source` with `self.cause` matching `ClockErrorCause::MemberSource(source)`. Decision: exposes the boxed member error as `&(dyn std::error::Error + 'static)` for standard error-chain traversal and downcasting. Dependency: `AsRef::as_ref`. Outcome: returns `Some(source)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-CLOCK-ERROR-SOURCE-REFUSAL-NONE`: Condition: `self` inspected via `std::error::Error::source` with `self.cause` matching `ClockErrorCause::RefusalDetail(_)`. Decision: reports no underlying error cause on a family-level refusal detail. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `ClockDisposition`, `ClockProductSlot`, and `ClockRefusalKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `ClockDisposition`, `ClockProductSlot`, or `ClockRefusalKind` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice. Dependency: none. Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_equality_and_display;

use std::error::Error;
use std::fmt;

use crate::declaration::{CLOCK_REQUEST_INPUT_SLOT, CLOCK_TIMESTAMP_OUTPUT_SLOT};

pub use self::interface::{
    BorrowedClockMemberError, ClockDisposition, ClockError, ClockErrorCause,
    ClockErrorConstructorParams, ClockProductSlot, ClockRefusalDetail, ClockRefusalKind,
    OpaqueClockMemberError,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ClockErrorConstructorParamsOverrides, SyntheticClockMemberError,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_clock_error_constructor_params,
    build_synthetic_clock_member_error,
};

impl ClockDisposition {
    /// Complete ordered array of all four closed [`ClockDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the canonical snake-case spelling for this concrete-independent failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }
}

impl ClockProductSlot {
    /// Complete ordered array of both closed [`ClockProductSlot`] variants.
    pub const ALL: [Self; 2] = [Self::RequestInput, Self::TimestampOutput];

    /// Returns the canonical boundary slot spelling from [`crate::declaration`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RequestInput => CLOCK_REQUEST_INPUT_SLOT,
            Self::TimestampOutput => CLOCK_TIMESTAMP_OUTPUT_SLOT,
        }
    }
}

impl ClockRefusalKind {
    /// Complete ordered array of all six closed [`ClockRefusalKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Returns the canonical snake-case spelling for this family-level refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }
}

impl ClockRefusalDetail {
    /// Classifies this refusal detail into its copyable [`ClockRefusalKind`] identifier.
    #[must_use]
    pub const fn kind(&self) -> ClockRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => ClockRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => ClockRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => ClockRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => ClockRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => ClockRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => ClockRefusalKind::AlreadyClaimedSingleUseOutput,
        }
    }
}

impl ClockErrorCause {
    /// Boxes a concrete or adapter member error unchanged into a uniquely owned thread-safe [`OpaqueClockMemberError`].
    #[must_use]
    pub fn from_member_error<E: Error + Send + Sync + 'static>(source: E) -> Self {
        Self::MemberSource(Box::new(source))
    }
}

impl PartialEq for ClockErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for ClockErrorCause {}

impl ClockError {
    /// Constructs a uniquely owned thread-safe [`ClockError`] from [`ClockErrorConstructorParams`].
    #[must_use]
    pub fn new(params: ClockErrorConstructorParams) -> Self {
        Self {
            disposition: params.disposition,
            cause: params.cause,
        }
    }

    /// Returns this error's concrete-independent [`ClockDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ClockDisposition {
        self.disposition
    }

    /// Borrows the closed family-level [`ClockRefusalDetail`] when this error carries a refusal detail rather than a member error source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&ClockRefusalDetail> {
        match &self.cause {
            ClockErrorCause::RefusalDetail(detail) => Some(detail),
            ClockErrorCause::MemberSource(_) => None,
        }
    }

    /// Borrows the uniquely owned opaque member error as [`BorrowedClockMemberError`] when present.
    #[must_use]
    pub fn member_source(&self) -> Option<BorrowedClockMemberError<'_>> {
        match &self.cause {
            ClockErrorCause::MemberSource(source) => Some(source.as_ref()),
            ClockErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers a concrete or adapter member error by shared reference via standard `(dyn Error + Send + Sync + 'static)::downcast_ref`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            ClockErrorCause::MemberSource(source) => source.as_ref().downcast_ref::<E>(),
            ClockErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for ClockError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition != other.disposition {
            return false;
        }
        self.cause == other.cause
    }
}

impl Eq for ClockError {}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let disposition = self.disposition.name();
        match &self.cause {
            ClockErrorCause::MemberSource(source) => {
                write!(f, "clock error ({disposition}): {source}")
            }
            ClockErrorCause::RefusalDetail(detail) => {
                let refusal_kind = detail.kind().name();
                match detail {
                    ClockRefusalDetail::ReceiptFormRefusal { expected_slot } => write!(
                        f,
                        "clock error ({disposition}, {refusal_kind}): expected_slot={}",
                        expected_slot.name()
                    ),
                    ClockRefusalDetail::UnselectedIdentifier { identifier } => write!(
                        f,
                        "clock error ({disposition}, {refusal_kind}): identifier={}",
                        identifier.name()
                    ),
                    ClockRefusalDetail::ReplayedFailure { outcome } => write!(
                        f,
                        "clock error ({disposition}, {refusal_kind}): record_version={}, outcome_kind={}, fencing_token={}, settled_at_unix_millis={}",
                        outcome.record_version().name(),
                        outcome.outcome_kind().name(),
                        outcome.fencing_token(),
                        outcome.settled_at_unix_millis()
                    ),
                    ClockRefusalDetail::LiveLeaseConflict
                    | ClockRefusalDetail::KeyPayloadMismatch
                    | ClockRefusalDetail::AlreadyClaimedSingleUseOutput => {
                        write!(f, "clock error ({disposition}, {refusal_kind})")
                    }
                }
            }
        }
    }
}

impl Error for ClockError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            ClockErrorCause::MemberSource(source) => {
                let borrowed: &(dyn Error + 'static) = source.as_ref();
                Some(borrowed)
            }
            ClockErrorCause::RefusalDetail(_) => None,
        }
    }
}
