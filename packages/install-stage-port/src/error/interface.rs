//! Public concrete-independent failure dispositions, safe recovery actions, family refusal details, move-only single-use onboarding input recovery containers, constructor parameter structs, and uniquely owned thread-safe [`InstallStageError`] for [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageIdentifier, InstallStageInputSlot,
};

/// Closed concrete-independent failure disposition classifying `install-stage-port` failures and gating move recovery of unconsumed single-use onboarding inputs (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-11, SI-15, IC-04, IC-07, XA-04, BRANCH-DISPOSITION-NAME, BRANCH-DISPOSITION-PERMITS-RECOVERY, BRANCH-DISPOSITION-FORBIDS-RECOVERY
/// // Contract: InstallStageDisposition exposes canonical snake-case names and permits single-use input recovery solely on ValueRefusal and PreEffectFailure.
/// // Arrange: PreEffectFailure and SettledPostEffectFailure dispositions.
/// // Act: inspect name() and permits_single_use_recovery() on both dispositions.
/// // Assert: PreEffectFailure reports "pre_effect_failure" and permits recovery, while SettledPostEffectFailure reports "settled_post_effect_failure" and forbids recovery.
/// use install_stage_port::error::InstallStageDisposition;
///
/// // Arrange
/// let pre_effect = InstallStageDisposition::PreEffectFailure;
/// let settled = InstallStageDisposition::SettledPostEffectFailure;
///
/// // Act
/// let pre_name = pre_effect.name();
/// let pre_permits = pre_effect.permits_single_use_recovery();
/// let settled_name = settled.name();
/// let settled_permits = settled.permits_single_use_recovery();
///
/// // Assert
/// assert_eq!(pre_name, "pre_effect_failure");
/// assert!(pre_permits);
/// assert_eq!(settled_name, "settled_post_effect_failure");
/// assert!(!settled_permits);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageDisposition {
    /// Payload, consent, composition, or outside-service refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible installation effect enters durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an irreversible installation stage effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible installation stage effect is in flight and unsettled under a durable lease (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Closed concrete-independent safe recovery action providing actionable `XA-04` guidance with zero insecure bypass suggestions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageRecoveryAction {
    /// Correct plan parameters, declarations, consent, or input slot forms before retrying (`"correct_plan_or_inputs"`).
    CorrectPlanOrInputs,
    /// Retry the installation operation using the recovered unconsumed single-use inputs (`"retry_with_recovered_inputs"`).
    RetryWithRecoveredInputs,
    /// Wait for the active durable lease to settle or invoke reconciliation after lease expiry (`"wait_or_reconcile_active_lease"`).
    WaitOrReconcileActiveLease,
    /// Inspect the settled external-service outcome or run idempotent compensation (`"inspect_settled_outcome_or_compensate"`).
    InspectSettledOutcomeOrCompensate,
    /// Inspect the prior committed output record because the single-use output was already claimed (`"inspect_prior_claimed_output"`).
    InspectPriorClaimedOutput,
}

/// Closed concrete-independent family-level refusal detail enumerating refusals where no live concrete member error exists (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-10, IC-05, XA-04, BRANCH-REFUSAL-DETAIL-NAME, BRANCH-REFUSAL-DETAIL-DISPLAY
/// // Contract: InstallStageRefusalDetail exposes canonical snake-case names and renders typed non-secret context via Display.
/// // Arrange: a ReceiptFormRefusal carrying InstallStageInputSlot::CompositionPlan.
/// // Act: read name() and format via Display.
/// // Assert: name() equals "receipt_form_refusal" and Display includes both "receipt_form_refusal" and "composition_plan".
/// use install_stage_port::declaration::InstallStageInputSlot;
/// use install_stage_port::error::InstallStageRefusalDetail;
///
/// // Arrange
/// let detail = InstallStageRefusalDetail::ReceiptFormRefusal {
///     expected_slot: InstallStageInputSlot::CompositionPlan,
/// };
///
/// // Act
/// let name = detail.name();
/// let rendered = detail.to_string();
///
/// // Assert
/// assert_eq!(name, "receipt_form_refusal");
/// assert!(rendered.contains("receipt_form_refusal"));
/// assert!(rendered.contains("composition_plan"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallStageRefusalDetail {
    /// Receipt acceptance refused a received input slot form before decode (`"receipt_form_refusal"`).
    ReceiptFormRefusal {
        /// Typed closed input slot whose receipt form failed admission.
        expected_slot: InstallStageInputSlot,
    },
    /// Family dispatch received an unselected `install-stage-port` member identifier (`"unselected_identifier"`).
    UnselectedIdentifier {
        /// Typed closed member identifier that was not selected for dispatch.
        identifier: InstallStageIdentifier,
    },
    /// Replayed data-only settled failure outcome record from durable store custody (`"replayed_failure"`).
    ReplayedFailure {
        /// Additive-versioned, strictly data-only external-service settlement observation carrying zero error objects or codes.
        outcome: ObservedSettlementOutcome,
    },
    /// Active unsettled durable lease conflicts with the attempted fresh call, resumption, or reconciliation (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// `StageIdempotencyKey` was reused with a divergent `InputFingerprint` (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Committed single-use output was claimed more than once under the same idempotency key (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
}

/// Move-only pairing of one declared [`InstallStageInputSlot`] and its unconsumed [`SingleUseWrapper`] (`SI-11`, `IC-04`, `XA-04`).
pub struct UnconsumedInstallStageInputEntry {
    /// Declared input slot owning `input`.
    pub slot: InstallStageInputSlot,
    /// Unconsumed move-only single-use onboarding input returned intact without copying raw secret bytes.
    pub input: SingleUseWrapper,
}

/// Move-only canonical map of unconsumed single-use onboarding inputs keyed by [`InstallStageInputSlot`] (`SI-11`, `IC-04`, `XA-04`).
pub struct UnconsumedInstallStageInputs {
    pub(super) entries: BTreeMap<InstallStageInputSlot, SingleUseWrapper>,
}

/// Named constructor parameters for [`UnconsumedInstallStageInputs::from_entries`].
pub struct UnconsumedInstallStageInputsParams {
    /// Canonical map moving at most one [`SingleUseWrapper`] per declared [`InstallStageInputSlot`].
    pub entries: BTreeMap<InstallStageInputSlot, SingleUseWrapper>,
}

/// Named constructor parameters for [`InstallStageError::value_refusal_member`] and [`InstallStageError::pre_effect_member`].
pub struct InstallStageMemberRecoveryErrorParams {
    /// Uniquely owned opaque concrete member error carried intact for reference downcasting.
    pub member_source: Box<dyn Error + Send + Sync + 'static>,
    /// Optional installation lifecycle operation during which the failure occurred.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable recovery checkpoint reached when the failure occurred.
    pub checkpoint: Option<InstallCheckpointKind>,
    /// Unconsumed single-use onboarding inputs returned intact by move.
    pub unconsumed_inputs: UnconsumedInstallStageInputs,
}

/// Named constructor parameters for [`InstallStageError::settled_post_effect_member`] and [`InstallStageError::ambiguous_in_flight_member`].
pub struct InstallStagePostEffectMemberErrorParams {
    /// Uniquely owned opaque concrete member error carried intact for reference downcasting.
    pub member_source: Box<dyn Error + Send + Sync + 'static>,
    /// Optional installation lifecycle operation during which the failure occurred.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable recovery checkpoint reached when the failure occurred.
    pub checkpoint: Option<InstallCheckpointKind>,
}

/// Named constructor parameters for [`InstallStageError::receipt_form_refusal`].
pub struct InstallStageReceiptFormRefusalParams {
    /// Typed closed input slot whose receipt form failed acceptance before decode.
    pub expected_slot: InstallStageInputSlot,
    /// Optional installation lifecycle operation during which receipt refusal occurred.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable recovery checkpoint reached when receipt refusal occurred.
    pub checkpoint: Option<InstallCheckpointKind>,
    /// Unconsumed single-use onboarding inputs returned intact by move.
    pub unconsumed_inputs: UnconsumedInstallStageInputs,
}

/// Named constructor parameters for [`InstallStageError::unselected_identifier`].
pub struct InstallStageUnselectedIdentifierParams {
    /// Typed closed member identifier refused by family call dispatch.
    pub identifier: InstallStageIdentifier,
    /// Optional installation lifecycle operation during which dispatch refusal occurred.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable recovery checkpoint reached when dispatch refusal occurred.
    pub checkpoint: Option<InstallCheckpointKind>,
    /// Unconsumed single-use onboarding inputs returned intact by move.
    pub unconsumed_inputs: UnconsumedInstallStageInputs,
}

/// Named constructor parameters for [`InstallStageError::key_payload_mismatch`] and [`InstallStageError::live_lease_conflict_pre_effect`].
pub struct InstallStagePreEffectRefusalParams {
    /// Optional installation lifecycle operation during which the pre-effect refusal occurred.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable recovery checkpoint reached when the pre-effect refusal occurred.
    pub checkpoint: Option<InstallCheckpointKind>,
    /// Unconsumed single-use onboarding inputs returned intact by move.
    pub unconsumed_inputs: UnconsumedInstallStageInputs,
}

/// Named stage-context constructor parameters for [`InstallStageError::live_lease_conflict_in_flight`] and [`InstallStageError::already_claimed_single_use_output`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageContextParams {
    /// Optional installation lifecycle operation context.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable recovery checkpoint context.
    pub checkpoint: Option<InstallCheckpointKind>,
}

/// Named constructor parameters for [`InstallStageError::replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallStageReplayedFailureParams {
    /// Data-only settled external-service observation replayed from durable store custody.
    pub outcome: ObservedSettlementOutcome,
    /// Optional installation lifecycle operation context.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable recovery checkpoint context.
    pub checkpoint: Option<InstallCheckpointKind>,
}

pub(super) enum InstallStageErrorCause {
    MemberSource(Box<dyn Error + Send + Sync + 'static>),
    RefusalDetail(InstallStageRefusalDetail),
}

/// Uniquely owned, thread-safe, move-only family error for `install-stage-port` pairing concrete-independent disposition, optional operation and checkpoint context, closed family cause or opaque member source, and pre-effect single-use input recovery (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-01, SI-11, IC-01, IC-04, IC-05, IC-08, XA-04, BRANCH-ERROR-PRE-EFFECT-MEMBER, BRANCH-ERROR-CAUSE-MEMBER-SOURCE, BRANCH-ERROR-SAFE-RECOVERY-ACTION, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS
/// // Contract: InstallStageError::pre_effect_member carries an opaque concrete member error recoverable by reference downcast, recommends RetryWithRecoveredInputs, and moves unconsumed inputs out via into_unconsumed_inputs.
/// // Arrange: a local concrete member error alongside CleanInstall context and empty unconsumed inputs.
/// // Act: construct InstallStageError::pre_effect_member, downcast the opaque source, read safe_recovery_action(), and extract unconsumed inputs.
/// // Assert: disposition is PreEffectFailure, downcast recovers the exact concrete error, safe_recovery_action() is RetryWithRecoveredInputs, and extracted inputs are empty.
/// use std::error::Error;
/// use std::fmt::{self, Display, Formatter};
/// use install_stage_port::declaration::{InstallCheckpointKind, InstallOperationKind};
/// use install_stage_port::error::{
///     InstallStageDisposition, InstallStageError, InstallStageMemberRecoveryErrorParams,
///     InstallStageRecoveryAction, UnconsumedInstallStageInputs,
/// };
///
/// #[derive(Clone, Debug, PartialEq, Eq)]
/// struct ExampleCoordinatorError;
/// impl Display for ExampleCoordinatorError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         f.write_str("example coordinator pre-effect error")
///     }
/// }
/// impl Error for ExampleCoordinatorError {}
///
/// // Arrange
/// let params = InstallStageMemberRecoveryErrorParams {
///     member_source: Box::new(ExampleCoordinatorError),
///     operation: Some(InstallOperationKind::CleanInstall),
///     checkpoint: Some(InstallCheckpointKind::PlatformDetected),
///     unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
/// };
///
/// // Act
/// let error = InstallStageError::pre_effect_member(params);
/// let recovered_source = error
///     .downcast_member_source_ref::<ExampleCoordinatorError>()
///     .cloned();
/// let action = error.safe_recovery_action();
/// let disposition = error.disposition();
/// let inputs = error.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(disposition, InstallStageDisposition::PreEffectFailure);
/// assert_eq!(recovered_source, Some(ExampleCoordinatorError));
/// assert_eq!(action, InstallStageRecoveryAction::RetryWithRecoveredInputs);
/// assert!(inputs.is_empty());
/// ```
pub struct InstallStageError {
    pub(super) disposition: InstallStageDisposition,
    pub(super) operation: Option<InstallOperationKind>,
    pub(super) checkpoint: Option<InstallCheckpointKind>,
    pub(super) cause: InstallStageErrorCause,
    pub(super) unconsumed_inputs: UnconsumedInstallStageInputs,
}
