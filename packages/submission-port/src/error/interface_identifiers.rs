//! Closed-set identifiers, compile-time narrowed subsets, and boundary admission return aliases for [`super`].

use super::interface_error::SubmissionErrorConstructionReason;

/// Closed identifier typing unknown-spelling boundary refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionErrorDomain {
    /// Domain of [`SubmissionErrorDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`SubmissionDisposition`] (`"disposition"`).
    Disposition,
    /// Domain of [`SubmissionErrorCauseKind`] (`"cause_kind"`).
    CauseKind,
    /// Domain of [`SubmissionRecoveryAction`] (`"recovery_action"`).
    RecoveryAction,
}

/// Two-arm boundary admission return type for [`SubmissionErrorDomain`].
pub type SubmissionErrorDomainAdmissionReturn =
    Result<SubmissionErrorDomain, SubmissionErrorConstructionReason>;

/// Concrete-independent failure disposition paired with every [`super::SubmissionError`] (`XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, X33, BRANCH-DISPOSITION-RECOVERY-AND-RECONCILIATION, BRANCH-IDENTIFIER-FROM-NAME-VALID, BRANCH-IDENTIFIER-FROM-NAME-UNKNOWN
/// // Contract: SubmissionDisposition permits single-use intent recovery on pre-effect dispositions, requires reconciliation solely on AmbiguousInFlightFailure, and admits canonical snake-case names fail-closed.
/// // Arrange: all four closed SubmissionDisposition variants plus an unrecognized name "retry_now".
/// // Act: query permits_single_use_recovery, requires_reconciliation, and try_from_name across valid and invalid inputs.
/// // Assert: pre-effect dispositions allow single-use recovery, AmbiguousInFlightFailure requires reconciliation, canonical names round-trip, and "retry_now" fails with UnknownIdentifierName.
/// use submission_port::error::{
///     SubmissionDisposition, SubmissionErrorConstructionReason, SubmissionErrorDomain,
/// };
///
/// // Arrange
/// let all = SubmissionDisposition::ALL;
///
/// // Act
/// let recoverable: Vec<bool> = all.iter().map(|d| d.permits_single_use_recovery()).collect();
/// let reconcile: Vec<bool> = all.iter().map(|d| d.requires_reconciliation()).collect();
/// let admitted = SubmissionDisposition::try_from_name("ambiguous_in_flight_failure");
/// let refused = SubmissionDisposition::try_from_name("retry_now");
///
/// // Assert
/// assert_eq!(recoverable, vec![true, true, false, false]);
/// assert_eq!(reconcile, vec![false, false, false, true]);
/// assert_eq!(admitted, Ok(SubmissionDisposition::AmbiguousInFlightFailure));
/// assert_eq!(
///     refused,
///     Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
///         domain: SubmissionErrorDomain::Disposition,
///         unrecognized_name: "retry_now".to_owned(),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionDisposition {
    /// Payload, policy, or service refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled on durable or on-chain state (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`SubmissionDisposition`].
pub type SubmissionDispositionAdmissionReturn =
    Result<SubmissionDisposition, SubmissionErrorConstructionReason>;

/// Closed two-arm discriminator classifying the cause carried inside [`super::SubmissionError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionErrorCauseKind {
    /// Uniquely owned opaque adapter or concrete error recoverable by typed downcasting (`"member_source"`).
    MemberSource,
    /// Closed family-level [`super::SubmissionRefusalDetail`] with no live member error (`"refusal_detail"`).
    RefusalDetail,
}

/// Two-arm boundary admission return type for [`SubmissionErrorCauseKind`].
pub type SubmissionErrorCauseKindAdmissionReturn =
    Result<SubmissionErrorCauseKind, SubmissionErrorConstructionReason>;

/// Closed actionable `XA-04` recovery classification free of insecure bypasses (`RO-01`, `RO-02`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionRecoveryAction {
    /// Correct the refused input or policy parameter and retry (`"correct_input_and_retry"`).
    CorrectInputAndRetry,
    /// Fund and route the nonzero paid or paid-escrow intent directly via `self_funded` (`"fund_self_funded_route"`).
    FundSelfFundedRoute,
    /// Queue the zero-priced free-path intent until sponsorship budget or quota returns (`"queue_until_sponsorship_returns"`).
    QueueUntilSponsorshipReturns,
    /// Reconcile the unsettled in-flight submission against chain state before retrying (`"reconcile_in_flight_submission"`).
    ReconcileInFlightSubmission,
    /// Issue a fresh idempotency key for a distinct request payload or already-claimed single-use output (`"use_fresh_idempotency_key"`).
    UseFreshIdempotencyKey,
    /// Await resolution or lapse of the active lease holder before reconciling (`"await_active_lease_resolution"`).
    AwaitActiveLeaseResolution,
    /// Inspect the settled external-service observation record (`"inspect_observed_settlement"`).
    InspectObservedSettlement,
    /// Inspect structured diagnostics from the opaque member error source (`"inspect_member_diagnostics"`).
    InspectMemberDiagnostics,
}

/// Two-arm boundary admission return type for [`SubmissionRecoveryAction`].
pub type SubmissionRecoveryActionAdmissionReturn =
    Result<SubmissionRecoveryAction, SubmissionErrorConstructionReason>;

/// Compile-time narrowed subset of [`SubmissionDisposition`] admitting move-only single-use intent recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectSubmissionDisposition {
    /// Narrowed [`SubmissionDisposition::ValueRefusal`] (`"value_refusal"`).
    ValueRefusal,
    /// Narrowed [`SubmissionDisposition::PreEffectFailure`] (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Compile-time narrowed [`SubmissionRecoveryAction`] subset admitted for [`SubmissionDisposition::ValueRefusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueRefusalRecoveryAction {
    /// Narrowed [`SubmissionRecoveryAction::CorrectInputAndRetry`].
    CorrectInputAndRetry,
    /// Narrowed [`SubmissionRecoveryAction::FundSelfFundedRoute`].
    FundSelfFundedRoute,
    /// Narrowed [`SubmissionRecoveryAction::QueueUntilSponsorshipReturns`].
    QueueUntilSponsorshipReturns,
    /// Narrowed [`SubmissionRecoveryAction::UseFreshIdempotencyKey`].
    UseFreshIdempotencyKey,
    /// Narrowed [`SubmissionRecoveryAction::InspectMemberDiagnostics`].
    InspectMemberDiagnostics,
}

/// Compile-time narrowed [`SubmissionRecoveryAction`] subset admitted for [`SubmissionDisposition::PreEffectFailure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectRecoveryAction {
    /// Narrowed [`SubmissionRecoveryAction::CorrectInputAndRetry`].
    CorrectInputAndRetry,
    /// Narrowed [`SubmissionRecoveryAction::FundSelfFundedRoute`].
    FundSelfFundedRoute,
    /// Narrowed [`SubmissionRecoveryAction::QueueUntilSponsorshipReturns`].
    QueueUntilSponsorshipReturns,
    /// Narrowed [`SubmissionRecoveryAction::UseFreshIdempotencyKey`].
    UseFreshIdempotencyKey,
    /// Narrowed [`SubmissionRecoveryAction::AwaitActiveLeaseResolution`].
    AwaitActiveLeaseResolution,
    /// Narrowed [`SubmissionRecoveryAction::InspectMemberDiagnostics`].
    InspectMemberDiagnostics,
}

/// Compile-time narrowed [`SubmissionRecoveryAction`] subset admitted for [`SubmissionDisposition::SettledPostEffectFailure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettledPostEffectRecoveryAction {
    /// Narrowed [`SubmissionRecoveryAction::UseFreshIdempotencyKey`].
    UseFreshIdempotencyKey,
    /// Narrowed [`SubmissionRecoveryAction::InspectObservedSettlement`].
    InspectObservedSettlement,
    /// Narrowed [`SubmissionRecoveryAction::InspectMemberDiagnostics`].
    InspectMemberDiagnostics,
}

/// Compile-time narrowed [`SubmissionRecoveryAction`] subset admitted for [`SubmissionDisposition::AmbiguousInFlightFailure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AmbiguousInFlightRecoveryAction {
    /// Narrowed [`SubmissionRecoveryAction::ReconcileInFlightSubmission`].
    ReconcileInFlightSubmission,
    /// Narrowed [`SubmissionRecoveryAction::AwaitActiveLeaseResolution`].
    AwaitActiveLeaseResolution,
    /// Narrowed [`SubmissionRecoveryAction::InspectMemberDiagnostics`].
    InspectMemberDiagnostics,
}

/// Compile-time attribution narrowing making contradictory `UnselectedIdentifier` route context unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnselectedIdentifierAttribution {
    /// Omit outer route attribution (`None`, `"unattributed"`).
    Unattributed,
    /// Attribute outer route context identically to the unselected identifier (`Some(identifier)`, `"matched"`).
    Matched,
}

/// Compile-time narrowed [`crate::declaration::SubmissionFundingMode`] restricted to [`crate::declaration::SubmissionFundingMode::Sponsored`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SponsoredSubmissionFundingMode {
    /// Narrowed [`crate::declaration::SubmissionFundingMode::Sponsored`] (`"sponsored"`).
    Sponsored,
}

/// Compile-time narrowed [`crate::declaration::SubmissionPaymentClassForm`] restricted to nonzero paid classes (`RO-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonzeroPaidPaymentClassForm {
    /// Narrowed [`crate::declaration::SubmissionPaymentClassForm::NonzeroPaidNative`] (`"nonzero_paid_native"`).
    Native,
    /// Narrowed [`crate::declaration::SubmissionPaymentClassForm::NonzeroPaidContractAsset`] (`"nonzero_paid_contract_asset"`).
    ContractAsset,
    /// Narrowed [`crate::declaration::SubmissionPaymentClassForm::NonzeroPaidDigest`] (`"nonzero_paid_digest"`).
    Digest,
}

/// Compile-time narrowed [`protocol_products::intent_and_voucher_forms::IntentActionKind`] restricted to unsponsorable paid-escrow [`protocol_products::intent_and_voucher_forms::IntentActionKind::Lock`] (`RO-02`, `LC07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnsponsorableIntentAction {
    /// Narrowed [`protocol_products::intent_and_voucher_forms::IntentActionKind::Lock`] (`"lock"`).
    Lock,
}

/// Compile-time narrowed [`protocol_products::key_commitment::ReplayKeyingModeIdentifier`] excluding [`protocol_products::key_commitment::ReplayKeyingModeIdentifier::IntentCounter`] (`X33`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonIntentCounterReplayMode {
    /// Narrowed [`protocol_products::key_commitment::ReplayKeyingModeIdentifier::VoucherIdentifier`] (`"voucher_identifier"`).
    VoucherIdentifier,
    /// Narrowed [`protocol_products::key_commitment::ReplayKeyingModeIdentifier::RotationCounter`] (`"rotation_counter"`).
    RotationCounter,
}
