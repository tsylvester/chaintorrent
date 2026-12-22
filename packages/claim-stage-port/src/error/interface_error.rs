//! Infallible constructor parameter structs, private closed two-arm cause, and uniquely owned thread-safe [`ClaimStageError`] for [`super`].

use super::interface_identifiers::{
    ClaimStageDisposition, ClaimStageFailedCapability, ClaimStagePostEffectMemberOutcome,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectRecoveryAction,
    ClaimStagePreEffectRefusalDetail, ClaimStageRecoveryAction, ClaimStageRefusalDetail,
    ClaimStageSettledOrInFlightRefusalDetail,
};
use super::interface_inputs::ClaimStageUnconsumedInputs;

/// Move-only constructor parameters for infallible [`ClaimStageError::pre_effect_refusal`].
pub struct ClaimStagePreEffectRefusalParams {
    /// Narrowed pre-effect refusal detail fixing disposition, capability, and recovery action.
    pub detail: ClaimStagePreEffectRefusalDetail,
    /// Unconsumed single-use inputs retained by move for consuming recovery via [`ClaimStageError::into_unconsumed_inputs`].
    pub unconsumed_inputs: ClaimStageUnconsumedInputs,
}

/// Constructor parameters for infallible [`ClaimStageError::settled_or_in_flight_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageSettledOrInFlightRefusalParams {
    /// Narrowed settled or in-flight refusal detail fixing disposition and recovery action.
    pub detail: ClaimStageSettledOrInFlightRefusalDetail,
    /// Concrete-independent claim-stage capability associated with the settled or in-flight refusal.
    pub failed_capability: ClaimStageFailedCapability,
}

/// Move-only constructor parameters for infallible [`ClaimStageError::from_pre_effect_member_source`].
pub struct ClaimStagePreEffectMemberErrorParams {
    /// Narrowed pre-effect disposition widened infallibly onto [`ClaimStageDisposition`].
    pub disposition: ClaimStagePreEffectDisposition,
    /// Concrete-independent claim-stage capability that failed.
    pub failed_capability: ClaimStageFailedCapability,
    /// Narrowed pre-effect safe recovery action widened infallibly onto [`ClaimStageRecoveryAction`].
    pub recovery_action: ClaimStagePreEffectRecoveryAction,
    /// Uniquely owned thread-safe opaque concrete member error preserved intact for [`std::error::Error::source`] downcasting.
    pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>,
    /// Unconsumed single-use inputs retained by move for consuming recovery.
    pub unconsumed_inputs: ClaimStageUnconsumedInputs,
}

/// Move-only constructor parameters for infallible [`ClaimStageError::from_post_effect_member_source`].
pub struct ClaimStagePostEffectMemberErrorParams {
    /// Narrowed post-effect member outcome fixing disposition and recovery action.
    pub outcome: ClaimStagePostEffectMemberOutcome,
    /// Concrete-independent claim-stage capability that failed.
    pub failed_capability: ClaimStageFailedCapability,
    /// Uniquely owned thread-safe opaque concrete member error preserved intact for [`std::error::Error::source`] downcasting.
    pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

pub(super) enum ClaimStageErrorCause {
    RefusalDetail(ClaimStageRefusalDetail),
    MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>),
}

/// Uniquely owned (`!Clone`, `!Copy`, zero `Arc`/`Rc`), thread-safe (`Send + Sync + 'static`), concrete-independent family error for `claim-stage-port` carrying either a closed [`ClaimStageRefusalDetail`] or an opaque member error source and returning unconsumed single-use inputs by move on pre-effect refusal (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, XA-04, X33, BRANCH-ERROR-PRE-EFFECT-RECEIPT-FORM-REFUSAL, BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
/// // Contract: ClaimStageError::pre_effect_refusal(ReceiptFormRefusal) assigns ValueRefusal, maps operation to failed_capability, sets FixPlanOrReceiptForm, exposes refusal_detail with source() == None, formats secret-free diagnostics, and returns unconsumed inputs by move.
/// // Arrange: ClaimStagePreEffectRefusalParams for ClaimEscrow Voucher receipt refusal with ClaimStageUnconsumedInputs::None.
/// // Act: construct ClaimStageError::pre_effect_refusal, inspect metadata, format Display/Debug, and consume via into_unconsumed_inputs.
/// // Assert: disposition is ValueRefusal, failed_capability is EscrowClaimSettlement, recovery_action is FixPlanOrReceiptForm, source is None, Display and Debug include closed spellings and form metadata, and into_unconsumed_inputs returns None.
/// use std::error::Error;
/// use claim_stage_port::declaration::{ClaimStageInputSlot, ClaimStageOperation};
/// use claim_stage_port::error::{
///     ClaimStageDisposition, ClaimStageError, ClaimStageFailedCapability,
///     ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
///     ClaimStageRecoveryAction, ClaimStageRefusalDetail, ClaimStageRefusalDetailKind,
///     ClaimStageSlot, ClaimStageUnconsumedInputForm, ClaimStageUnconsumedInputs,
/// };
///
/// // Arrange
/// let params = ClaimStagePreEffectRefusalParams {
///     detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
///         operation: ClaimStageOperation::ClaimEscrow,
///         expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
///     },
///     unconsumed_inputs: ClaimStageUnconsumedInputs::None,
/// };
///
/// // Act
/// let error = ClaimStageError::pre_effect_refusal(params);
/// let rendered = error.to_string();
/// let debug_rendered = format!("{error:?}");
/// let expected_detail = ClaimStageRefusalDetail::ReceiptFormRefusal {
///     operation: ClaimStageOperation::ClaimEscrow,
///     expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
/// };
///
/// // Assert
/// assert_eq!(error.disposition(), ClaimStageDisposition::ValueRefusal);
/// assert_eq!(error.failed_capability(), ClaimStageFailedCapability::EscrowClaimSettlement);
/// assert_eq!(error.recovery_action(), ClaimStageRecoveryAction::FixPlanOrReceiptForm);
/// assert_eq!(error.refusal_detail(), Some(&expected_detail));
/// assert_eq!(expected_detail.kind(), ClaimStageRefusalDetailKind::ReceiptFormRefusal);
/// assert!(!error.has_member_source());
/// assert!(error.source().is_none());
/// assert!(!error.has_unconsumed_inputs());
/// assert_eq!(error.unconsumed_input_form(), ClaimStageUnconsumedInputForm::None);
/// assert!(rendered.contains("value_refusal"));
/// assert!(rendered.contains("escrow_claim_settlement"));
/// assert!(rendered.contains("fix_plan_or_receipt_form"));
/// assert!(debug_rendered.contains("ClaimStageError"));
/// assert!(debug_rendered.contains("ReceiptFormRefusal"));
/// assert!(matches!(error.into_unconsumed_inputs(), ClaimStageUnconsumedInputs::None));
/// ```
pub struct ClaimStageError {
    pub(super) disposition: ClaimStageDisposition,
    pub(super) failed_capability: ClaimStageFailedCapability,
    pub(super) recovery_action: ClaimStageRecoveryAction,
    pub(super) cause: ClaimStageErrorCause,
    pub(super) unconsumed_inputs: ClaimStageUnconsumedInputs,
}
