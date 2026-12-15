//! Concrete-independent operating-system entropy failure dispositions, family refusal details, and thread-safe family errors carrying opaque member sources over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`].
//!
//! This folder of `entropy-port` depends exclusively on [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`] and owns the concrete-independent error surface shared by `entropy-port` ports, family call dispatch, stateful substitutes, and OS entropy adapters:
//! - Concrete-independent failure disposition `EntropyDisposition` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`, with total snake-case spelling `EntropyDisposition::name` (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`) and pre-effect classification `EntropyDisposition::is_pre_effect`.
//! - Closed boundary-slot identifier `EntropySlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `Request` and `RandomBytes`, mapping via `EntropySlot::name` to `REQUEST_SLOT_NAME` (`"request"`) and `RANDOM_BYTES_SLOT_NAME` (`"random_bytes"`) from [`crate::declaration`] so slot refusals carry a typed identifier rather than free text.
//! - Closed cause-arm identifier `EntropyCauseKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `MemberSource` and `RefusalDetail` with total snake-case spelling `EntropyCauseKind::name` (`"member_source"`, `"refusal_detail"`).
//! - Family-level refusal detail `EntropyRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) where no live member error exists: `ReceiptFormRefusal { expected_slot: EntropySlot }`, `UnselectedIdentifier { identifier: EntropyIdentifier }` (over `EntropyIdentifier` from [`crate::declaration`]), `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` (carrying the data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] with zero stored error objects or error codes), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`, plus `EntropyRefusalDetail::kind_name`.
//! - Named opaque member-source alias `OpaqueEntropyMemberError = Box<dyn std::error::Error + Send + Sync + 'static>` and closed cause union `EntropyErrorCause` (`Debug`) pairing `MemberSource(OpaqueEntropyMemberError)` and `RefusalDetail(EntropyRefusalDetail)` with `EntropyErrorCause::member_source`, `EntropyErrorCause::refusal_detail`, and `EntropyErrorCause::cause_kind` (zero concrete-specific variants, zero `Box<dyn Any>`, zero `Arc` or `Rc`, and zero `as` casts).
//! - Uniquely owned, thread-safe family error `EntropyError` (`Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, never `Clone` and never shared via `Arc` or `Rc`; carrying zero single-use wrappers because `EntropyInput` in [`crate::declaration`] holds only multi-use `EntropyRequestProduct`, while memory-only secret output material in [`boundary_wrappers::secret_wrapper`] zeroizes on drop and never enters `EntropyError`):
//!   - Constructed from typed parameter structs via `EntropyError::new(params: EntropyErrorConstructorParams) -> Self`, `EntropyError::from_member_source<E>(params: EntropyMemberSourceParams<E>) -> Self` (`E: std::error::Error + Send + Sync + 'static`), and `EntropyError::from_refusal_detail(params: EntropyRefusalParams) -> Self`.
//!   - Exposes `disposition`, `cause_kind`, `has_member_source`, `refusal_detail`, `member_source`, and typed reference recovery `downcast_member_source<E>(&self) -> Option<&E>` (`E: std::error::Error + 'static`), implements outer `PartialEq` and `Eq` over `disposition`, cause arm, and `EntropyRefusalDetail` while excluding opaque member sources, and renders secret-free diagnostics in `Debug` and `Display`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders `EntropyErrorConstructorParamsOverrides`, `build_entropy_error_constructor_params`, `build_entropy_error`, `EntropyRefusalParamsOverrides`, `build_entropy_refusal_params`, `EntropyMemberSourceParamsOverrides`, and `build_entropy_member_source_params` (taking handed `source: E` ahead of `overrides`).
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`EntropyDisposition::name`):
//! - `BRANCH-DISPOSITION-SPELLING`: Condition: `self` is any closed `EntropyDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`). Decision: exhaustive `match` maps each variant to `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, or `"ambiguous_in_flight_failure"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`EntropyDisposition::is_pre_effect`):
//! - `BRANCH-DISPOSITION-PRE-EFFECT-TRUE`: Condition: `self` is `EntropyDisposition::ValueRefusal` or `EntropyDisposition::PreEffectFailure`. Decision: exhaustive `match` classifies failure dispositions where no irreversible effect entered in-flight store custody or settled. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-PRE-EFFECT-FALSE`: Condition: `self` is `EntropyDisposition::SettledPostEffectFailure` or `EntropyDisposition::AmbiguousInFlightFailure`. Decision: exhaustive `match` classifies post-effect settled or unsettled in-flight dispositions. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`EntropyDisposition::fmt` for `std::fmt::Display`):
//! - `BRANCH-DISPOSITION-DISPLAY`: Condition: `EntropyDisposition` formatted through `std::fmt::Display`. Decision: writes the canonical disposition spelling returned by `self.name()`. Dependency: `EntropyDisposition::name` and `std::fmt::Formatter::write_str`. Outcome: writes the secret-free disposition spelling and returns `std::fmt::Result`.
//!
//! Branches (`EntropySlot::name`):
//! - `BRANCH-SLOT-SPELLING`: Condition: `self` is any closed `EntropySlot` variant (`Request` or `RandomBytes`). Decision: exhaustive `match` maps `EntropySlot::Request` to `REQUEST_SLOT_NAME` (`"request"`) and `EntropySlot::RandomBytes` to `RANDOM_BYTES_SLOT_NAME` (`"random_bytes"`). Dependency: none. Outcome: returns the slot's canonical `&'static str` boundary spelling.
//!
//! Branches (`EntropySlot::fmt` for `std::fmt::Display`):
//! - `BRANCH-SLOT-DISPLAY`: Condition: `EntropySlot` formatted through `std::fmt::Display`. Decision: writes the canonical slot spelling returned by `self.name()`. Dependency: `EntropySlot::name` and `std::fmt::Formatter::write_str`. Outcome: writes `"request"` or `"random_bytes"` and returns `std::fmt::Result`.
//!
//! Branches (`EntropyCauseKind::name`):
//! - `BRANCH-CAUSE-KIND-SPELLING`: Condition: `self` is any closed `EntropyCauseKind` variant (`MemberSource` or `RefusalDetail`). Decision: exhaustive `match` maps `MemberSource` to `"member_source"` and `RefusalDetail` to `"refusal_detail"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`EntropyCauseKind::fmt` for `std::fmt::Display`):
//! - `BRANCH-CAUSE-KIND-DISPLAY`: Condition: `EntropyCauseKind` formatted through `std::fmt::Display`. Decision: writes the canonical cause-kind spelling returned by `self.name()`. Dependency: `EntropyCauseKind::name` and `std::fmt::Formatter::write_str`. Outcome: writes `"member_source"` or `"refusal_detail"` and returns `std::fmt::Result`.
//!
//! Branches (`EntropyRefusalDetail::kind_name`):
//! - `BRANCH-REFUSAL-DETAIL-KIND-SPELLING`: Condition: `self` is any closed `EntropyRefusalDetail` variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`). Decision: exhaustive `match` maps each variant to `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, or `"already_claimed_single_use_output"`. Dependency: none. Outcome: returns the refusal detail's canonical `&'static str` kind spelling.
//!
//! Branches (`EntropyRefusalDetail::fmt` for `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DETAIL-DISPLAY`: Condition: any `EntropyRefusalDetail` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret refusal facts from `EntropySlot::name` for `ReceiptFormRefusal`, `EntropyIdentifier::name` for `UnselectedIdentifier`, `SettlementOutcomeKind::name`, `FencingToken::fmt`, and `SettlementOutcomeEnvelope::settled_at_unix_millis` for `ReplayedFailure` (without reconstructing a member error or emitting raw payload bytes), or fixed secret-free diagnostics for `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!   Dependency: `EntropySlot::name`, `EntropyIdentifier::name`, `SettlementOutcomeEnvelope::outcome_kind`, `SettlementOutcomeKind::name`, `SettlementOutcomeEnvelope::fencing_token`, `FencingToken::fmt`, `SettlementOutcomeEnvelope::settled_at_unix_millis`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free refusal diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`EntropyErrorCause::member_source` and `EntropyErrorCause::refusal_detail`):
//! - `BRANCH-CAUSE-WRAP-MEMBER-SOURCE`: Condition: concrete or adapter member error `source: E` (`E: std::error::Error + Send + Sync + 'static`) passed by value to `EntropyErrorCause::member_source`. Decision: boxes `source` into uniquely owned `OpaqueEntropyMemberError` via implicit unsized coercion without reference-sharing (`Arc` or `Rc`) or `as` casts. Dependency: `Box::new`. Outcome: returns `EntropyErrorCause::MemberSource` owning the boxed member error.
//! - `BRANCH-CAUSE-WRAP-REFUSAL-DETAIL`: Condition: `detail: EntropyRefusalDetail` passed by value to `EntropyErrorCause::refusal_detail`. Decision: wraps `detail` directly into `EntropyErrorCause::RefusalDetail`. Dependency: none. Outcome: returns `EntropyErrorCause::RefusalDetail(detail)`.
//!
//! Branches (`EntropyErrorCause::cause_kind`):
//! - `BRANCH-CAUSE-CLASSIFY-MEMBER-SOURCE`: Condition: `self` matches `EntropyErrorCause::MemberSource(_)`. Decision: classifies the cause arm as an opaque member error source without downcasting. Dependency: none. Outcome: returns `EntropyCauseKind::MemberSource`.
//! - `BRANCH-CAUSE-CLASSIFY-REFUSAL-DETAIL`: Condition: `self` matches `EntropyErrorCause::RefusalDetail(_)`. Decision: classifies the cause arm as a closed family-level refusal detail. Dependency: none. Outcome: returns `EntropyCauseKind::RefusalDetail`.
//!
//! Branches (`EntropyError::new`, `EntropyError::from_member_source`, and `EntropyError::from_refusal_detail`):
//! - `BRANCH-ERROR-NEW-FROM-PARAMS`: Condition: `params: EntropyErrorConstructorParams` passed by value with `disposition` and `cause`. Decision: moves `params.disposition` and uniquely owned `params.cause` into private `EntropyError` custody. Dependency: none. Outcome: returns `EntropyError` pairing `disposition` and `cause`.
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE`: Condition: `params: EntropyMemberSourceParams<E>` (`E: std::error::Error + Send + Sync + 'static`) passed by value. Decision: boxes `params.source` via `EntropyErrorCause::member_source` and constructs `EntropyError` via `EntropyError::new`. Dependency: `EntropyErrorCause::member_source` and `EntropyError::new`. Outcome: returns `EntropyError` carrying `params.disposition` and the uniquely owned opaque member source.
//! - `BRANCH-ERROR-FROM-REFUSAL-DETAIL`: Condition: `params: EntropyRefusalParams` passed by value. Decision: wraps `params.detail` via `EntropyErrorCause::refusal_detail` and constructs `EntropyError` via `EntropyError::new`. Dependency: `EntropyErrorCause::refusal_detail` and `EntropyError::new`. Outcome: returns `EntropyError` carrying `params.disposition` and the family-level `EntropyRefusalDetail`.
//!
//! Branches (`EntropyError::disposition` and `EntropyError::cause_kind`):
//! - `BRANCH-ERROR-INSPECT-DISPOSITION`: Condition: `EntropyError` borrowed by shared reference. Decision: reads private `disposition` by copy. Dependency: none. Outcome: returns `EntropyDisposition`.
//! - `BRANCH-ERROR-INSPECT-CAUSE-KIND`: Condition: `EntropyError` borrowed by shared reference. Decision: delegates arm classification to `EntropyErrorCause::cause_kind` over `&self.cause`. Dependency: `EntropyErrorCause::cause_kind`. Outcome: returns `EntropyCauseKind::MemberSource` or `EntropyCauseKind::RefusalDetail`.
//!
//! Branches (`EntropyError::has_member_source` and `EntropyError::refusal_detail`):
//! - `BRANCH-ERROR-INSPECT-HAS-MEMBER-SOURCE-TRUE`: Condition: `self.cause` matches `EntropyErrorCause::MemberSource(_)`. Decision: identifies an attached opaque member source and reports no family-level refusal detail. Dependency: none. Outcome: `has_member_source` returns `true` and `refusal_detail` returns `None`.
//! - `BRANCH-ERROR-INSPECT-HAS-REFUSAL-DETAIL`: Condition: `self.cause` matches `EntropyErrorCause::RefusalDetail(detail)`. Decision: borrows the attached `EntropyRefusalDetail` in place and reports no opaque member source. Dependency: none. Outcome: `has_member_source` returns `false` and `refusal_detail` returns `Some(&EntropyRefusalDetail)`.
//!
//! Branches (`EntropyError::member_source` and `EntropyError::downcast_member_source`):
//! - `BRANCH-ERROR-RECOVER-MEMBER-SOURCE-TYPE-MATCH`: Condition: `self.cause` matches `EntropyErrorCause::MemberSource(source)` and the boxed runtime error type equals `E` (`E: std::error::Error + 'static`).
//!   Decision: `member_source` borrows `&**source` as `&(dyn std::error::Error + Send + Sync + 'static)` and `downcast_member_source::<E>` downcasts `&**source` by reference via `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref::<E>`.
//!   Dependency: `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref`. Outcome: `member_source` returns `Some(&(dyn std::error::Error + Send + Sync + 'static))` and `downcast_member_source::<E>` returns `Some(&E)`.
//! - `BRANCH-ERROR-RECOVER-MEMBER-SOURCE-TYPE-MISMATCH`: Condition: `self.cause` matches `EntropyErrorCause::MemberSource(source)` and the boxed runtime error type differs from `E`.
//!   Decision: `member_source` borrows `&**source`, while `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref::<E>` rejects the mismatched concrete error type without altering the stored source.
//!   Dependency: `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref`. Outcome: `member_source` returns `Some(&(dyn std::error::Error + Send + Sync + 'static))` and `downcast_member_source::<E>` returns `None`.
//! - `BRANCH-ERROR-RECOVER-NO-MEMBER-SOURCE`: Condition: `self.cause` matches `EntropyErrorCause::RefusalDetail(_)`. Decision: identifies no live member error source prior to downcasting. Dependency: none. Outcome: `member_source` returns `None` and `downcast_member_source::<E>` returns `None`.
//!
//! Branches (`EntropyError::eq` for `PartialEq`):
//! - `BRANCH-ERROR-EQ-DISPOSITION-MISMATCH`: Condition: `self.disposition != other.disposition`. Decision: rejects outer equality when failure dispositions differ regardless of cause arm. Dependency: `PartialEq::eq` on `EntropyDisposition`. Outcome: returns `false`.
//! - `BRANCH-ERROR-EQ-CAUSE-ARM-MISMATCH`: Condition: `self.disposition == other.disposition` and one operand carries `EntropyErrorCause::MemberSource(_)` while the other operand carries `EntropyErrorCause::RefusalDetail(_)`. Decision: rejects outer equality between an opaque member-source failure and a family-level refusal detail. Dependency: none. Outcome: returns `false`.
//! - `BRANCH-ERROR-EQ-BOTH-MEMBER-SOURCES`: Condition: `self.disposition == other.disposition` and both operands carry `EntropyErrorCause::MemberSource(_)`. Decision: evaluates outer equality over `disposition` and cause arm while excluding opaque member sources (which callers recover and assert by reference via `downcast_member_source`). Dependency: none. Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-REFUSAL-DETAIL-MATCH`: Condition: `self.disposition == other.disposition`, both operands carry `EntropyErrorCause::RefusalDetail`, and `self_detail == other_detail`. Decision: compares the family-level `EntropyRefusalDetail` payloads structurally. Dependency: `PartialEq::eq` on `EntropyRefusalDetail`. Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-REFUSAL-DETAIL-MISMATCH`: Condition: `self.disposition == other.disposition`, both operands carry `EntropyErrorCause::RefusalDetail`, and `self_detail != other_detail`. Decision: detects structural inequality between the family-level `EntropyRefusalDetail` payloads. Dependency: `PartialEq::eq` on `EntropyRefusalDetail`. Outcome: returns `false`.
//!
//! Branches (`EntropyError::fmt` for `std::fmt::Debug` and `std::fmt::Display`):
//! - `BRANCH-ERROR-FORMAT-MEMBER-SOURCE`: Condition: `EntropyError` carrying `EntropyErrorCause::MemberSource(source)` formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Debug` emits struct fields `disposition`, `cause_kind` (`EntropyCauseKind::MemberSource`), and `source` via `Formatter::debug_struct`; `Display` writes `entropy error (<disposition>): <source>` using `self.disposition.name()` and `source`'s `Display` output (preserving form-descriptor-only rendering of any [`boundary_wrappers::secret_wrapper`] `SecretWrapper` or [`crate::declaration`] `EntropyDrawProduct`).
//!   Dependency: `EntropyDisposition::name`, `EntropyError::cause_kind`, `std::fmt::Formatter::debug_struct`, and `std::fmt::Formatter::write_fmt`. Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-FORMAT-REFUSAL-DETAIL`: Condition: `EntropyError` carrying `EntropyErrorCause::RefusalDetail(detail)` formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Debug` emits struct fields `disposition`, `cause_kind` (`EntropyCauseKind::RefusalDetail`), and `detail` via `Formatter::debug_struct`; `Display` writes `entropy error (<disposition>): <detail>` using `self.disposition.name()` and `EntropyRefusalDetail::fmt`.
//!   Dependency: `EntropyDisposition::name`, `EntropyError::cause_kind`, `EntropyRefusalDetail::fmt`, `std::fmt::Formatter::debug_struct`, and `std::fmt::Formatter::write_fmt`. Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`EntropyError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-STD-SOURCE-MEMBER`: Condition: `std::error::Error::source` called on `EntropyError` carrying `EntropyErrorCause::MemberSource(source)`. Decision: borrows `&**source` as `&(dyn std::error::Error + 'static)` via implicit unsized coercion for standard error-chain traversal and downcasting without `as` casts. Dependency: none. Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-ERROR-STD-SOURCE-REFUSAL-DETAIL`: Condition: `std::error::Error::source` called on `EntropyError` carrying `EntropyErrorCause::RefusalDetail(_)`. Decision: reports no lower `std::error::Error` source so data-only `SettlementOutcomeEnvelope` values in `ReplayedFailure` are never treated as errors. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `EntropyDisposition`, `EntropySlot`, and `EntropyCauseKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `EntropyDisposition`, `EntropySlot`, or `EntropyCauseKind` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice. Dependency: none. Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;

pub use self::interface::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyErrorCause,
    EntropyErrorConstructorParams, EntropyMemberSourceParams, EntropyRefusalDetail,
    EntropyRefusalParams, EntropySlot, OpaqueEntropyMemberError,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EntropyErrorConstructorParamsOverrides, EntropyMemberSourceParamsOverrides,
    EntropyRefusalParamsOverrides, build_entropy_error, build_entropy_error_constructor_params,
    build_entropy_member_source_params, build_entropy_refusal_params,
};

use crate::declaration::{RANDOM_BYTES_SLOT_NAME, REQUEST_SLOT_NAME};

impl EntropyDisposition {
    /// Complete ordered array of all four closed [`EntropyDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` when no irreversible effect entered in-flight store custody or settled.
    #[must_use]
    pub const fn is_pre_effect(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl std::fmt::Display for EntropyDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl EntropySlot {
    /// Complete ordered array of both closed [`EntropySlot`] variants.
    pub const ALL: [Self; 2] = [Self::Request, Self::RandomBytes];

    /// Returns the total canonical boundary slot spelling for this slot identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Request => REQUEST_SLOT_NAME,
            Self::RandomBytes => RANDOM_BYTES_SLOT_NAME,
        }
    }
}

impl std::fmt::Display for EntropySlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl EntropyCauseKind {
    /// Complete ordered array of both closed [`EntropyCauseKind`] variants.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Returns the total canonical snake-case spelling for this cause-arm identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }
}

impl std::fmt::Display for EntropyCauseKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl EntropyRefusalDetail {
    /// Returns the total canonical snake-case kind spelling for this family refusal detail.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal { .. } => "receipt_form_refusal",
            Self::UnselectedIdentifier { .. } => "unselected_identifier",
            Self::ReplayedFailure { .. } => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }
}

impl std::fmt::Display for EntropyRefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(
                    f,
                    "entropy receipt form refusal on slot {}",
                    expected_slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "unselected entropy member identifier {}",
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => {
                write!(
                    f,
                    "replayed entropy settlement failure (kind={}, token={}, settled_at_unix_millis={})",
                    outcome.outcome_kind().name(),
                    outcome.fencing_token(),
                    outcome.settled_at_unix_millis()
                )
            }
            Self::LiveLeaseConflict => f.write_str("live lease conflict for entropy execution"),
            Self::KeyPayloadMismatch => {
                f.write_str("idempotency key payload fingerprint mismatch for entropy execution")
            }
            Self::AlreadyClaimedSingleUseOutput => {
                f.write_str("single-use entropy output slot already claimed")
            }
        }
    }
}

impl EntropyErrorCause {
    /// Boxes `source` into uniquely owned [`OpaqueEntropyMemberError`] custody via implicit unsized coercion.
    #[must_use]
    pub fn member_source<E>(source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let boxed: OpaqueEntropyMemberError = Box::new(source);
        Self::MemberSource(boxed)
    }

    /// Wraps `detail` directly as [`EntropyErrorCause::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(detail: EntropyRefusalDetail) -> Self {
        Self::RefusalDetail(detail)
    }

    /// Classifies this cause arm without downcasting any opaque member source.
    #[must_use]
    pub const fn cause_kind(&self) -> EntropyCauseKind {
        match self {
            Self::MemberSource(_) => EntropyCauseKind::MemberSource,
            Self::RefusalDetail(_) => EntropyCauseKind::RefusalDetail,
        }
    }
}

impl EntropyError {
    /// Constructs an [`EntropyError`] moving `params.disposition` and `params.cause` into private custody.
    #[must_use]
    pub fn new(params: EntropyErrorConstructorParams) -> Self {
        Self {
            disposition: params.disposition,
            cause: params.cause,
        }
    }

    /// Boxes `params.source` as an opaque member error and constructs an [`EntropyError`].
    #[must_use]
    pub fn from_member_source<E>(params: EntropyMemberSourceParams<E>) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::new(EntropyErrorConstructorParams {
            disposition: params.disposition,
            cause: EntropyErrorCause::member_source(params.source),
        })
    }

    /// Wraps `params.detail` as a family refusal detail and constructs an [`EntropyError`].
    #[must_use]
    pub fn from_refusal_detail(params: EntropyRefusalParams) -> Self {
        Self::new(EntropyErrorConstructorParams {
            disposition: params.disposition,
            cause: EntropyErrorCause::refusal_detail(params.detail),
        })
    }

    /// Returns this error's concrete-independent [`EntropyDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> EntropyDisposition {
        self.disposition
    }

    /// Classifies which cause arm this error carries.
    #[must_use]
    pub const fn cause_kind(&self) -> EntropyCauseKind {
        self.cause.cause_kind()
    }

    /// Returns `true` when this error carries an opaque member error source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match &self.cause {
            EntropyErrorCause::MemberSource(_) => true,
            EntropyErrorCause::RefusalDetail(_) => false,
        }
    }

    /// Borrows the family-level [`EntropyRefusalDetail`] when no opaque member source is attached.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&EntropyRefusalDetail> {
        match &self.cause {
            EntropyErrorCause::MemberSource(_) => None,
            EntropyErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the attached opaque member error source when present.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match &self.cause {
            EntropyErrorCause::MemberSource(source) => Some(&**source),
            EntropyErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the attached opaque member error source by reference to concrete error type `E`.
    #[must_use]
    pub fn downcast_member_source<E>(&self) -> Option<&E>
    where
        E: std::error::Error + 'static,
    {
        match &self.cause {
            EntropyErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
            EntropyErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for EntropyError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition != other.disposition {
            return false;
        }
        match (&self.cause, &other.cause) {
            (EntropyErrorCause::MemberSource(_), EntropyErrorCause::MemberSource(_)) => true,
            (
                EntropyErrorCause::RefusalDetail(self_detail),
                EntropyErrorCause::RefusalDetail(other_detail),
            ) => self_detail == other_detail,
            (EntropyErrorCause::MemberSource(_), EntropyErrorCause::RefusalDetail(_))
            | (EntropyErrorCause::RefusalDetail(_), EntropyErrorCause::MemberSource(_)) => false,
        }
    }
}

impl Eq for EntropyError {}

impl std::fmt::Debug for EntropyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("EntropyError");
        debug
            .field("disposition", &self.disposition)
            .field("cause_kind", &self.cause_kind());
        match &self.cause {
            EntropyErrorCause::MemberSource(source) => debug.field("source", source).finish(),
            EntropyErrorCause::RefusalDetail(detail) => debug.field("detail", detail).finish(),
        }
    }
}

impl std::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.cause {
            EntropyErrorCause::MemberSource(source) => {
                write!(f, "entropy error ({}): {source}", self.disposition.name())
            }
            EntropyErrorCause::RefusalDetail(detail) => {
                write!(f, "entropy error ({}): {detail}", self.disposition.name())
            }
        }
    }
}

impl std::error::Error for EntropyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            EntropyErrorCause::MemberSource(source) => Some(&**source),
            EntropyErrorCause::RefusalDetail(_) => None,
        }
    }
}
