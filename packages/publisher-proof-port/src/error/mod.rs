//! Concrete-independent failure dispositions, refusal details, safe recovery actions, and uniquely owned thread-safe `PublisherProofError` over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port error folder sits in `publisher-proof-port` with zero process-boundary dependencies and zero concrete, adapter, or vendor runtime dependencies.
//! It owns the single family error surface shared by every `publisher-proof-port` member (`provenance`, `maintainer_oauth`), pairing a concrete-independent `PublisherProofDisposition` with either a uniquely owned opaque member source (`Box<dyn std::error::Error + Send + Sync + 'static>`, zero `Arc`/`Rc`, recoverable by reference only by code naming the member error type) or a closed `PublisherProofRefusalDetail` classifying receipt-form, selection, proof-strength (`PC-01`, `PC-03`), authority-posture (`PC-01`, `PC-02`), verdict-form, declaration, lease/key, and replayed-failure refusals, together with a typed safe `PublisherProofRecoveryAction` identifier and secret-free diagnostics (`XA-04`).
//! Because `publisher-proof-port` is a non-irreversible verification family (`PublisherProofFinalityMode::NonIrreversible`, `PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry`) whose sole input slot (`PublisherProofInputSlot::Evidence`) carries cloneable secret-wrapped `PublisherProofEvidenceProduct` rather than a move-only single-use wrapper, `PublisherProofError` carries zero single-use recovery slot, zero secret wrappers, and zero raw secret bytes.
//!
//! Requirements:
//! - `PC-01`
//! - `PC-02`
//! - `PC-03`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Named opaque-source aliases preventing inline nested generics in signatures:
//!   - `OpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>` (uniquely owned, thread-safe opaque concrete/adapter member error).
//!   - `OpaqueMemberErrorRef<'a> = &'a (dyn std::error::Error + Send + Sync + 'static)` (shared borrow returned for reference inspection and standard downcasting).
//! - Closed parameterless disposition, recovery-action, and cause-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` order (`0_u8` reserved so zero-initialized memory never aliases a valid variant), total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8`:
//!   - `PublisherProofDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL = [Self::ValueRefusal, Self::PreEffectFailure, Self::SettledPostEffectFailure, Self::AmbiguousInFlightFailure]`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; wire codes `1_u8..=4_u8`):
//!     Exposes `const fn allows_safe_retry(self) -> bool` returning `true` solely for `PreEffectFailure` and `false` for `ValueRefusal`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`.
//!   - `PublisherProofRecoveryAction` (`ReauthenticateAndResubmitProof`, `ProvideStrongerProvenanceProof`, `CorrectAuthorityPosture`, `ReconcilePlanAndFormContract`, `RetrySafelyWithBackoff`, `InspectSettledOutcomeAndEscalate`; `ALL`; spellings `"reauthenticate_and_resubmit_proof"`, `"provide_stronger_provenance_proof"`, `"correct_authority_posture"`, `"reconcile_plan_and_form_contract"`, `"retry_safely_with_backoff"`, `"inspect_settled_outcome_and_escalate"`; wire codes `1_u8..=6_u8`):
//!     Provides typed non-bypass recovery identifiers carried through control surfaces and rendered solely at output and instrumentation boundaries (`XA-04`).
//!   - `PublisherProofErrorCauseKind` (`MemberSource`, `RefusalDetail`; `ALL = [Self::MemberSource, Self::RefusalDetail]`; spellings `"member_source"`, `"refusal_detail"`; wire codes `1_u8`, `2_u8`) distinguishing an opaque concrete/adapter source from a closed family-level refusal detail without exposing private cause storage.
//! - Closed family-level refusal detail `PublisherProofRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`; zero raw secret bytes, zero stored error strings/codes in outcome records, and zero shared prefix or suffix across variants):
//!   - `ReceiptFormRefusal { expected_slot: PublisherProofInputSlot, expected_form: PublisherProofEvidenceFormDescriptor, actual_form: PublisherProofEvidenceFormDescriptor }` over [`crate::declaration`]: received evidence form descriptor disagrees with the accepted input slot form.
//!   - `UnselectedIdentifier { identifier: PublisherProofIdentifier }` over [`crate::declaration`]: requested member identifier is absent from `deps` or unselected by the admitted plan.
//!   - `ReplayedFailure { outcome: ObservedSettlementOutcome }` over [`boundary_wrappers::idempotency_primitives`]: data-only settled-failure observation replayed from durable idempotency custody without reconstructing any member error.
//!   - `LiveLeaseConflict`: an in-flight lease already holds custody for the stage key.
//!   - `KeyPayloadMismatch`: a reused stage idempotency key disagrees with the recorded input fingerprint.
//!   - `AlreadyClaimedSingleUseOutput`: a settled single-use output was already claimed under the stage key.
//!   - `Declaration(PublisherProofDeclarationError)` over [`crate::declaration`]: receipt-decode, verdict-encode, or declaration-invariant error propagated unchanged from `crate::declaration`.
//!   - `InsufficientProofStrength { minimum_proof_class: ClaimProofClassIdentifier, presented_proof_class: ClaimProofClassIdentifier }` over [`protocol_products::intent_and_voucher_forms`]: presented proof class ranks below the plan's minimum required strength class (`PC-01`, `PC-03`).
//!   - `ProvenanceRequired { availability: PackageProvenanceAvailability, presented_identifier: PublisherProofIdentifier }` over [`crate::declaration`]: weaker maintainer-OAuth fallback presented for a package where Sigstore provenance is available (`PC-01`, `PC-03`).
//!   - `AuthorityPostureMismatch { purpose: PublisherProofPurpose, expected_posture: DeploymentAuthorityPosture, actual_posture: DeploymentAuthorityPosture }` over [`crate::declaration`] and [`protocol_products::compatibility_suite`]: authority posture conflicts with proof purpose, preventing `FirstFinderEscrow` records from conferring `ExplicitPublisher` rights and vice versa (`PC-01`, `PC-02`).
//!   - `EmittedVerdictFormMismatch { expected_form: PublisherProofVerdictFormDescriptor, actual_form: PublisherProofVerdictFormDescriptor }` over [`crate::declaration`]: port returned a verdict product whose form descriptor disagrees with the accepted evidence form's `emitted_verdict_form()`.
//!   - Exposes `fn recovery_action(&self) -> PublisherProofRecoveryAction` and secret-free `std::fmt::Display` rendering canonical identifier spellings and form descriptor variant names without using `Debug` text as names (`XA-04`).
//! - Constructor parameter structs (zero production `Default`, explicit `Option` nullability declared in the struct definition):
//!   - `PublisherProofMemberSourceErrorParams { pub disposition: PublisherProofDisposition, pub member_identifier: PublisherProofIdentifier, pub source: OpaqueMemberError }` (`Debug`, `Send + Sync + 'static`): requires an explicit `PublisherProofIdentifier` because every concrete or adapter member error originates from an identified family member.
//!   - `PublisherProofRefusalErrorParams { pub disposition: PublisherProofDisposition, pub member_identifier: Option<PublisherProofIdentifier>, pub detail: PublisherProofRefusalDetail }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): declares `Option<PublisherProofIdentifier>` because family-level refusals may occur either with or without an active selected member.
//! - Uniquely owned thread-safe family error `PublisherProofError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; omits `Clone` and `Copy` because `OpaqueMemberError` is uniquely owned; holds zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Holds private `disposition: PublisherProofDisposition`, private `member_identifier: Option<PublisherProofIdentifier>`, and private closed cause storage (`MemberSource(OpaqueMemberError)` or `RefusalDetail(PublisherProofRefusalDetail)`).
//!   - Constructors: `PublisherProofError::from_member_source(params: PublisherProofMemberSourceErrorParams) -> Self` and `PublisherProofError::from_refusal_detail(params: PublisherProofRefusalErrorParams) -> Self`.
//!   - Accessors and recovery: `const fn disposition(&self) -> PublisherProofDisposition`, `const fn member_identifier(&self) -> Option<PublisherProofIdentifier>`, `fn cause_kind(&self) -> PublisherProofErrorCauseKind`, `fn refusal_detail(&self) -> Option<&PublisherProofRefusalDetail>`, `fn member_source(&self) -> Option<OpaqueMemberErrorRef<'_>>`, `fn downcast_member_source_ref<E>(&self) -> Option<&E> where E: std::error::Error + Send + Sync + 'static`, and `fn recovery_action(&self) -> PublisherProofRecoveryAction`.
//!   - Equality (`PartialEq`, `Eq`): compares `disposition`, `member_identifier`, and `cause_kind`; for `RefusalDetail` compares the carried `PublisherProofRefusalDetail` values for exact equality; for `MemberSource` stops at the opaque source boundary (returning `true` when outer fields match) so tests assert outer equality and separately recover each opaque source by reference via `downcast_member_source_ref` or `std::error::Error::source` to compare member errors.
//!   - Diagnostics and source chain (`Display`, `Debug`, `std::error::Error::source`): renders capability `"publisher_proof"`, optional `PublisherProofIdentifier::name()`, `PublisherProofDisposition::name()`, refusal detail or opaque member source, and `PublisherProofRecoveryAction::name()` with zero secret bytes and zero bypass suggestions (`XA-04`); `std::error::Error::source` returns `Some(source.as_ref())` on `MemberSource`, `Some(inner)` on `RefusalDetail(PublisherProofRefusalDetail::Declaration(inner))`, and `None` on all other refusal details.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned secret-free sample member error `SamplePublisherProofMemberError { pub detail_code: u16 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`) for testing opaque-source boxing and downcasting without depending on any concrete or adapter package.
//!   - Owned-object `<Type>Overrides` (`Default`) and `build_<type>` builders for every owned struct (zero enum builders on sum enums): `SamplePublisherProofMemberErrorOverrides` (`build_sample_publisher_proof_member_error`), `PublisherProofMemberSourceErrorParamsOverrides` (`build_publisher_proof_member_source_error_params`, `build_publisher_proof_member_source_error`), and `PublisherProofRefusalErrorParamsOverrides` (`member_identifier: Option<Option<PublisherProofIdentifier>>`, `build_publisher_proof_refusal_error_params`, `build_publisher_proof_refusal_error`).
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `PublisherProofDisposition`, `PublisherProofRecoveryAction`, and `PublisherProofErrorCauseKind` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` and nonzero `wire_code` order (`1_u8..=N_u8`). Dependency: `Ord::cmp`. Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes.
//!
//! Branches (`PublisherProofDisposition`, `PublisherProofRecoveryAction`, and `PublisherProofErrorCauseKind` spellings, wire codes, and retry policy):
//! - `BRANCH-DISPOSITION-SPELLING-AND-CODE`: Condition: any closed `PublisherProofDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`1_u8..=4_u8`). Dependency: none. Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-DISPOSITION-SAFE-RETRY-ADMITTED`: Condition: `PublisherProofDisposition::allows_safe_retry(self)` is called on `PublisherProofDisposition::PreEffectFailure`. Decision: exhaustive `match` admits safe retry because no irreversible effect entered custody. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-SAFE-RETRY-REFUSED`: Condition: `PublisherProofDisposition::allows_safe_retry(self)` is called on `ValueRefusal`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`. Decision: exhaustive `match` refuses blind retry for definitive value/policy refusals, settled post-effect failures, and unsettled in-flight ambiguity. Dependency: none. Outcome: returns `false`.
//! - `BRANCH-RECOVERY-ACTION-SPELLING-AND-CODE`: Condition: any closed `PublisherProofRecoveryAction` variant is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` maps each of the six variants to its distinct static lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`1_u8..=6_u8`). Dependency: none. Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-CAUSE-KIND-SPELLING-AND-CODE`: Condition: `PublisherProofErrorCauseKind::MemberSource` or `PublisherProofErrorCauseKind::RefusalDetail` is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` maps `MemberSource` to `"member_source"` / `1_u8` and `RefusalDetail` to `"refusal_detail"` / `2_u8`. Dependency: none. Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`PublisherProofRefusalDetail::recovery_action` and `std::fmt::Display`):
//! - `BRANCH-REFUSAL-RECOVERY-STRONGER-PROVENANCE`: Condition: `self` is `InsufficientProofStrength { .. }` or `ProvenanceRequired { .. }`. Decision: exhaustive `match` directs callers to supply Sigstore provenance proof where provenance applies rather than weakening policy (`PC-01`, `PC-03`, `XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::ProvideStrongerProvenanceProof`.
//! - `BRANCH-REFUSAL-RECOVERY-AUTHORITY-POSTURE`: Condition: `self` is `AuthorityPostureMismatch { .. }`. Decision: exhaustive `match` directs callers to align explicit-publisher versus First Finder escrow authority posture (`PC-01`, `PC-02`, `XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::CorrectAuthorityPosture`.
//! - `BRANCH-REFUSAL-RECOVERY-PLAN-AND-FORM`: Condition: `self` is `ReceiptFormRefusal { .. }`, `UnselectedIdentifier { .. }`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, or `EmittedVerdictFormMismatch { .. }`. Decision: exhaustive `match` directs callers to reconcile plan admission, selected member identifier, and slot/verdict form descriptors (`XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::ReconcilePlanAndFormContract`.
//! - `BRANCH-REFUSAL-RECOVERY-RESUBMIT-PROOF`: Condition: `self` is `Declaration(_)`. Decision: exhaustive `match` directs callers to re-encode or resubmit valid proof evidence without bypassing declaration conformance checks (`XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::ReauthenticateAndResubmitProof`.
//! - `BRANCH-REFUSAL-RECOVERY-SAFE-RETRY`: Condition: `self` is `LiveLeaseConflict`. Decision: exhaustive `match` directs callers to retry after backoff once the active lease settles or lapses (`XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::RetrySafelyWithBackoff`.
//! - `BRANCH-REFUSAL-RECOVERY-SETTLED-OUTCOME`: Condition: `self` is `ReplayedFailure { .. }`. Decision: exhaustive `match` directs callers to inspect the recorded data-only `ObservedSettlementOutcome` or escalate rather than re-running or fabricating proof (`XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate`.
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `PublisherProofRefusalDetail` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` renders canonical identifier spellings (`PublisherProofInputSlot::name`, `PublisherProofIdentifier::name`, `PublisherProofPurpose::name`, `PackageProvenanceAvailability::name`, `ClaimProofClassIdentifier::name`, `DeploymentAuthorityPosture::name`), form descriptor `variant_name`s, `ObservedSettlementOutcome` metadata (`record_version`, `fencing_token`, `fact_kind`), or `PublisherProofDeclarationError::fmt` with zero raw secret bytes and zero `Debug`-as-name output (`XA-04`).
//!   Dependency: identifier `name()` and form descriptor `variant_name()` methods from [`crate::declaration`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`], `ObservedSettlementOutcome` accessors from [`boundary_wrappers::idempotency_primitives`], and `PublisherProofDeclarationError::fmt`. Outcome: writes a secret-free diagnostic description and returns `std::fmt::Result`.
//!
//! Branches (`PublisherProofError::from_member_source`, `from_refusal_detail`, accessors, `downcast_member_source_ref`, and `recovery_action`):
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE`: Condition: `PublisherProofError::from_member_source(params)` is called with `PublisherProofMemberSourceErrorParams`. Decision: moves `params.source` unchanged into private `MemberSource` storage, preserving `params.disposition` and recording `Some(params.member_identifier)`. Dependency: none. Outcome: returns uniquely owned `PublisherProofError`.
//! - `BRANCH-ERROR-FROM-REFUSAL-DETAIL`: Condition: `PublisherProofError::from_refusal_detail(params)` is called with `PublisherProofRefusalErrorParams`. Decision: moves `params.detail` unchanged into private `RefusalDetail` storage, preserving `params.disposition` and `params.member_identifier`. Dependency: none. Outcome: returns uniquely owned `PublisherProofError`.
//! - `BRANCH-ERROR-ACCESSORS-MEMBER-SOURCE`: Condition: `disposition`, `member_identifier`, `cause_kind`, `member_source`, or `refusal_detail` is called on a `PublisherProofError` holding `MemberSource(source)`. Decision: returns the stored disposition, `Some(member_identifier)`, `PublisherProofErrorCauseKind::MemberSource`, `Some(source.as_ref())`, and `None` for `refusal_detail`. Dependency: none. Outcome: exposes outer metadata and opaque source borrow without exposing private storage.
//! - `BRANCH-ERROR-ACCESSORS-REFUSAL-DETAIL`: Condition: `disposition`, `member_identifier`, `cause_kind`, `member_source`, or `refusal_detail` is called on a `PublisherProofError` holding `RefusalDetail(detail)`. Decision: returns the stored disposition, `self.member_identifier`, `PublisherProofErrorCauseKind::RefusalDetail`, `None` for `member_source`, and `Some(&detail)` for `refusal_detail`. Dependency: none. Outcome: exposes outer metadata and closed refusal detail borrow without fabricating a member source.
//! - `BRANCH-ERROR-DOWNCAST-MATCH`: Condition: `downcast_member_source_ref::<E>(&self)` is called on a `PublisherProofError` holding `MemberSource(source)` whose concrete boxed type equals `E`. Decision: invokes `source.downcast_ref::<E>()`. Dependency: `std::error::Error::downcast_ref`. Outcome: returns `Some(&E)`.
//! - `BRANCH-ERROR-DOWNCAST-MISMATCH-OR-REFUSAL`: Condition: `downcast_member_source_ref::<E>(&self)` is called when `self` holds `MemberSource` of a different concrete type or holds `RefusalDetail(_)`. Decision: returns `None` without panicking or converting the error. Dependency: `std::error::Error::downcast_ref`. Outcome: returns `None`.
//! - `BRANCH-ERROR-RECOVERY-MEMBER-VALUE-REFUSAL`: Condition: `recovery_action(&self)` is called on `MemberSource(_)` with `PublisherProofDisposition::ValueRefusal`. Decision: exhaustive `match` directs re-authentication and resubmission of valid proof evidence (`XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::ReauthenticateAndResubmitProof`.
//! - `BRANCH-ERROR-RECOVERY-MEMBER-PRE-EFFECT`: Condition: `recovery_action(&self)` is called on `MemberSource(_)` with `PublisherProofDisposition::PreEffectFailure`. Decision: exhaustive `match` directs safe bounded retry with backoff (`XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::RetrySafelyWithBackoff`.
//! - `BRANCH-ERROR-RECOVERY-MEMBER-POST-OR-AMBIGUOUS`: Condition: `recovery_action(&self)` is called on `MemberSource(_)` with `PublisherProofDisposition::SettledPostEffectFailure` or `PublisherProofDisposition::AmbiguousInFlightFailure`. Decision: exhaustive `match` directs settled-outcome inspection and escalation rather than unsafe retry (`XA-04`). Dependency: none. Outcome: returns `PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate`.
//! - `BRANCH-ERROR-RECOVERY-DELEGATE-REFUSAL`: Condition: `recovery_action(&self)` is called on `RefusalDetail(detail)`. Decision: delegates to `detail.recovery_action()`. Dependency: `PublisherProofRefusalDetail::recovery_action`. Outcome: returns the refusal detail's `PublisherProofRecoveryAction`.
//!
//! Branches (`PublisherProofError` `PartialEq`, `std::error::Error::source`, `std::fmt::Display`, and `std::fmt::Debug`):
//! - `BRANCH-ERROR-EQ-OUTER-MISMATCH`: Condition: `PartialEq::eq(&self, other)` compares two `PublisherProofError` values whose `disposition`, `member_identifier`, or `cause_kind` differs. Decision: compares `self.disposition == other.disposition` and `self.member_identifier == other.member_identifier` and matches `(&self.cause, &other.cause)`, rejecting mismatched outer fields or mixed `MemberSource` / `RefusalDetail` causes. Dependency: `PublisherProofDisposition::eq` and `Option<PublisherProofIdentifier>::eq`. Outcome: returns `false`.
//! - `BRANCH-ERROR-EQ-MEMBER-SOURCES`: Condition: `PartialEq::eq(&self, other)` compares two `PublisherProofError` values with equal `disposition` and `member_identifier` that both hold `MemberSource(_)`. Decision: equality holds over all owned non-opaque fields and stops at the opaque source boundary so callers assert outer equality and recover each member source by reference for concrete equality. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-REFUSAL-DETAILS`: Condition: `PartialEq::eq(&self, other)` compares two `PublisherProofError` values with equal `disposition` and `member_identifier` that both hold `RefusalDetail(lhs)` and `RefusalDetail(rhs)`. Decision: compares `lhs == rhs` across every carried field. Dependency: `PublisherProofRefusalDetail::eq`. Outcome: returns `true` when details match and `false` otherwise.
//! - `BRANCH-ERROR-SOURCE-MEMBER`: Condition: `std::error::Error::source(&self)` is called on `MemberSource(source)`. Decision: surfaces the uniquely owned opaque member source unchanged for standard `Error::source` traversal and downcasting. Dependency: none. Outcome: returns `Some(source.as_ref())`.
//! - `BRANCH-ERROR-SOURCE-DECLARATION`: Condition: `std::error::Error::source(&self)` is called on `RefusalDetail(PublisherProofRefusalDetail::Declaration(inner))`. Decision: surfaces the wrapped `PublisherProofDeclarationError` unchanged as the underlying callee error source. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source(&self)` is called on any other `RefusalDetail(_)` variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `InsufficientProofStrength`, `ProvenanceRequired`, `AuthorityPostureMismatch`, or `EmittedVerdictFormMismatch`). Decision: identifies zero underlying callee error source. Dependency: none. Outcome: returns `None`.
//! - `BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: `PublisherProofError` is formatted via `std::fmt::Display` or `std::fmt::Debug`. Decision: renders capability `"publisher_proof"`, optional `PublisherProofIdentifier::name()`, `PublisherProofDisposition::name()`, `PublisherProofRefusalDetail::fmt` or opaque member source `fmt`, and `PublisherProofRecoveryAction::name()` with zero raw OAuth token bytes, zero secret material, and zero bypass suggestions (`XA-04`). Dependency: `PublisherProofIdentifier::name` from [`crate::declaration`], `PublisherProofDisposition::name`, `PublisherProofRecoveryAction::name`, `PublisherProofRefusalDetail::fmt`, and `std::fmt::Display::fmt` / `std::fmt::Debug::fmt` on the opaque member source. Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_error_traits;

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::PublisherProofIdentifier;

use self::interface::PublisherProofErrorCause;

pub use self::interface::{
    OpaqueMemberError, OpaqueMemberErrorRef, PublisherProofDisposition, PublisherProofError,
    PublisherProofErrorCauseKind, PublisherProofMemberSourceErrorParams,
    PublisherProofRecoveryAction, PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherProofMemberSourceErrorParamsOverrides, PublisherProofRefusalErrorParamsOverrides,
    SamplePublisherProofMemberError, SamplePublisherProofMemberErrorOverrides,
    build_publisher_proof_member_source_error, build_publisher_proof_member_source_error_params,
    build_publisher_proof_refusal_error, build_publisher_proof_refusal_error_params,
    build_sample_publisher_proof_member_error,
};

impl PublisherProofDisposition {
    /// Complete strictly ascending array of all four closed [`PublisherProofDisposition`] variants in canonical `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=4_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Returns `true` solely for [`Self::PreEffectFailure`] and `false` for all other dispositions.
    #[must_use]
    pub const fn allows_safe_retry(self) -> bool {
        match self {
            Self::PreEffectFailure => true,
            Self::ValueRefusal
            | Self::SettledPostEffectFailure
            | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl PublisherProofRecoveryAction {
    /// Complete strictly ascending array of all six closed [`PublisherProofRecoveryAction`] variants in canonical `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::ReauthenticateAndResubmitProof,
        Self::ProvideStrongerProvenanceProof,
        Self::CorrectAuthorityPosture,
        Self::ReconcilePlanAndFormContract,
        Self::RetrySafelyWithBackoff,
        Self::InspectSettledOutcomeAndEscalate,
    ];

    /// Total canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReauthenticateAndResubmitProof => "reauthenticate_and_resubmit_proof",
            Self::ProvideStrongerProvenanceProof => "provide_stronger_provenance_proof",
            Self::CorrectAuthorityPosture => "correct_authority_posture",
            Self::ReconcilePlanAndFormContract => "reconcile_plan_and_form_contract",
            Self::RetrySafelyWithBackoff => "retry_safely_with_backoff",
            Self::InspectSettledOutcomeAndEscalate => "inspect_settled_outcome_and_escalate",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=6_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReauthenticateAndResubmitProof => 1_u8,
            Self::ProvideStrongerProvenanceProof => 2_u8,
            Self::CorrectAuthorityPosture => 3_u8,
            Self::ReconcilePlanAndFormContract => 4_u8,
            Self::RetrySafelyWithBackoff => 5_u8,
            Self::InspectSettledOutcomeAndEscalate => 6_u8,
        }
    }
}

impl PublisherProofErrorCauseKind {
    /// Complete strictly ascending array of both closed [`PublisherProofErrorCauseKind`] variants in canonical `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Total canonical lowercase snake-case spelling for this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8`, `2_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberSource => 1_u8,
            Self::RefusalDetail => 2_u8,
        }
    }
}

impl PublisherProofRefusalDetail {
    /// Classifies this refusal detail into its non-bypass safe [`PublisherProofRecoveryAction`] (`PC-01`, `PC-02`, `PC-03`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> PublisherProofRecoveryAction {
        match self {
            Self::InsufficientProofStrength { .. } | Self::ProvenanceRequired { .. } => {
                PublisherProofRecoveryAction::ProvideStrongerProvenanceProof
            }
            Self::AuthorityPostureMismatch { .. } => {
                PublisherProofRecoveryAction::CorrectAuthorityPosture
            }
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput
            | Self::EmittedVerdictFormMismatch { .. } => {
                PublisherProofRecoveryAction::ReconcilePlanAndFormContract
            }
            Self::Declaration(_) => PublisherProofRecoveryAction::ReauthenticateAndResubmitProof,
            Self::LiveLeaseConflict => PublisherProofRecoveryAction::RetrySafelyWithBackoff,
            Self::ReplayedFailure { .. } => {
                PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate
            }
        }
    }
}

impl Display for PublisherProofRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal {
                expected_slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "receipt_form_refusal(expected_slot={}, expected_form={}, actual_form={})",
                expected_slot.name(),
                expected_form.variant_name(),
                actual_form.variant_name(),
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed_failure(record_version={}, fencing_token={}, fact_kind={})",
                outcome.record_version().name(),
                outcome.fencing_token(),
                outcome.observation().fact_kind().name(),
            ),
            Self::LiveLeaseConflict => write!(f, "live_lease_conflict"),
            Self::KeyPayloadMismatch => write!(f, "key_payload_mismatch"),
            Self::AlreadyClaimedSingleUseOutput => write!(f, "already_claimed_single_use_output"),
            Self::Declaration(inner) => write!(f, "declaration({inner})"),
            Self::InsufficientProofStrength {
                minimum_proof_class,
                presented_proof_class,
            } => write!(
                f,
                "insufficient_proof_strength(minimum_proof_class={}, presented_proof_class={})",
                minimum_proof_class.name(),
                presented_proof_class.name(),
            ),
            Self::ProvenanceRequired {
                availability,
                presented_identifier,
            } => write!(
                f,
                "provenance_required(availability={}, presented_identifier={})",
                availability.name(),
                presented_identifier.name(),
            ),
            Self::AuthorityPostureMismatch {
                purpose,
                expected_posture,
                actual_posture,
            } => write!(
                f,
                "authority_posture_mismatch(purpose={}, expected_posture={}, actual_posture={})",
                purpose.name(),
                expected_posture.name(),
                actual_posture.name(),
            ),
            Self::EmittedVerdictFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "emitted_verdict_form_mismatch(expected_form={}, actual_form={})",
                expected_form.variant_name(),
                actual_form.variant_name(),
            ),
        }
    }
}

impl PublisherProofError {
    /// Constructs a uniquely owned [`PublisherProofError`] carrying an opaque member error and its owning [`PublisherProofIdentifier`].
    #[must_use]
    pub fn from_member_source(params: PublisherProofMemberSourceErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            member_identifier: Some(params.member_identifier),
            cause: PublisherProofErrorCause::MemberSource(params.source),
        }
    }

    /// Constructs a uniquely owned [`PublisherProofError`] carrying a closed [`PublisherProofRefusalDetail`] and optional [`PublisherProofIdentifier`].
    #[must_use]
    pub fn from_refusal_detail(params: PublisherProofRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            member_identifier: params.member_identifier,
            cause: PublisherProofErrorCause::RefusalDetail(params.detail),
        }
    }

    /// Returns the concrete-independent [`PublisherProofDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> PublisherProofDisposition {
        self.disposition
    }

    /// Returns the optional [`PublisherProofIdentifier`] associated with this error.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<PublisherProofIdentifier> {
        self.member_identifier
    }

    /// Returns the closed [`PublisherProofErrorCauseKind`] without exposing private cause storage.
    #[must_use]
    pub const fn cause_kind(&self) -> PublisherProofErrorCauseKind {
        match &self.cause {
            PublisherProofErrorCause::MemberSource(_) => PublisherProofErrorCauseKind::MemberSource,
            PublisherProofErrorCause::RefusalDetail(_) => {
                PublisherProofErrorCauseKind::RefusalDetail
            }
        }
    }

    /// Borrows the closed [`PublisherProofRefusalDetail`] when `self` holds a family-level refusal.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&PublisherProofRefusalDetail> {
        match &self.cause {
            PublisherProofErrorCause::MemberSource(_) => None,
            PublisherProofErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the uniquely owned opaque member error when `self` holds a member source.
    #[must_use]
    pub fn member_source(&self) -> Option<OpaqueMemberErrorRef<'_>> {
        match &self.cause {
            PublisherProofErrorCause::MemberSource(source) => Some(source.as_ref()),
            PublisherProofErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque member error by shared reference when `self` holds a member source whose concrete type equals `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E>(&self) -> Option<&E>
    where
        E: Error + Send + Sync + 'static,
    {
        match &self.cause {
            PublisherProofErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
            PublisherProofErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Classifies this error into its non-bypass safe [`PublisherProofRecoveryAction`] (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> PublisherProofRecoveryAction {
        match &self.cause {
            PublisherProofErrorCause::MemberSource(_) => match self.disposition {
                PublisherProofDisposition::ValueRefusal => {
                    PublisherProofRecoveryAction::ReauthenticateAndResubmitProof
                }
                PublisherProofDisposition::PreEffectFailure => {
                    PublisherProofRecoveryAction::RetrySafelyWithBackoff
                }
                PublisherProofDisposition::SettledPostEffectFailure
                | PublisherProofDisposition::AmbiguousInFlightFailure => {
                    PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate
                }
            },
            PublisherProofErrorCause::RefusalDetail(detail) => detail.recovery_action(),
        }
    }
}

impl PartialEq for PublisherProofError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition != other.disposition
            || self.member_identifier != other.member_identifier
        {
            return false;
        }
        match (&self.cause, &other.cause) {
            (
                PublisherProofErrorCause::MemberSource(_),
                PublisherProofErrorCause::MemberSource(_),
            ) => true,
            (
                PublisherProofErrorCause::RefusalDetail(lhs),
                PublisherProofErrorCause::RefusalDetail(rhs),
            ) => lhs == rhs,
            (
                PublisherProofErrorCause::MemberSource(_),
                PublisherProofErrorCause::RefusalDetail(_),
            )
            | (
                PublisherProofErrorCause::RefusalDetail(_),
                PublisherProofErrorCause::MemberSource(_),
            ) => false,
        }
    }
}

impl Eq for PublisherProofError {}

impl Display for PublisherProofError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_name = match self.member_identifier {
            Some(identifier) => identifier.name(),
            None => "none",
        };
        write!(
            f,
            "publisher_proof error (member={member_name}, disposition={}, cause_kind={}): ",
            self.disposition.name(),
            self.cause_kind().name(),
        )?;
        match &self.cause {
            PublisherProofErrorCause::MemberSource(source) => write!(f, "{source}")?,
            PublisherProofErrorCause::RefusalDetail(detail) => write!(f, "{detail}")?,
        }
        write!(f, " [recovery_action={}]", self.recovery_action().name())
    }
}

impl Debug for PublisherProofError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("PublisherProofError");
        builder
            .field("capability", &"publisher_proof")
            .field(
                "member_identifier",
                &self.member_identifier.map(PublisherProofIdentifier::name),
            )
            .field("disposition", &self.disposition.name())
            .field("cause_kind", &self.cause_kind().name());
        match &self.cause {
            PublisherProofErrorCause::MemberSource(source) => {
                builder.field("member_source", source);
            }
            PublisherProofErrorCause::RefusalDetail(detail) => {
                let detail_text = detail.to_string();
                builder.field("refusal_detail", &detail_text);
            }
        }
        builder
            .field("recovery_action", &self.recovery_action().name())
            .finish()
    }
}

impl Error for PublisherProofError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            PublisherProofErrorCause::MemberSource(source) => Some(source.as_ref()),
            PublisherProofErrorCause::RefusalDetail(detail) => match detail {
                PublisherProofRefusalDetail::Declaration(inner) => Some(inner),
                PublisherProofRefusalDetail::ReceiptFormRefusal { .. }
                | PublisherProofRefusalDetail::UnselectedIdentifier { .. }
                | PublisherProofRefusalDetail::ReplayedFailure { .. }
                | PublisherProofRefusalDetail::LiveLeaseConflict
                | PublisherProofRefusalDetail::KeyPayloadMismatch
                | PublisherProofRefusalDetail::AlreadyClaimedSingleUseOutput
                | PublisherProofRefusalDetail::InsufficientProofStrength { .. }
                | PublisherProofRefusalDetail::ProvenanceRequired { .. }
                | PublisherProofRefusalDetail::AuthorityPostureMismatch { .. }
                | PublisherProofRefusalDetail::EmittedVerdictFormMismatch { .. } => None,
            },
        }
    }
}
