//! Pre-effect single-use input recovery bundle, constructor parameter structs, and thread-safe concrete-independent [`DeliveryStageError`] for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    SingleUseCredentialProduct,
};
use protocol_products::envelope_and_pop_forms::{WrapCoinsFormDescriptor, WrapCoinsProduct};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, SignedIntentFormDescriptor,
    SignedIntentProduct,
};

use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputSlot,
};

use super::interface::{
    DeliveryStageCapabilityIdentifier, DeliveryStageDisposition, DeliveryStageRecoveryAction,
    DeliveryStageRefusalDetail, PreEffectDeliveryDisposition, ReplayedFailureDisposition,
};

/// Secret-free closed form descriptors projected from [`DeliveryStageRecoveredInputs`] for production outer equality and instrumentation (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageRecoveredInputForms {
    /// Form descriptor of the recovered single-use issuance secret, if present.
    pub issuance_secret: Option<IssuanceSecretFormDescriptor>,
    /// Form descriptor of the recovered single-use holder credential, if present.
    pub holder_credential: Option<CredentialProductFormDescriptor>,
    /// Form descriptor of the recovered single-use reissue witness, if present.
    pub reissue_witness: Option<ReissueWitnessFormDescriptor>,
    /// Form descriptor of the recovered single-use wrap coins, if present.
    pub wrap_coins: Option<WrapCoinsFormDescriptor>,
    /// Form descriptor of the recovered single-use signed intent, if present.
    pub signed_intent: Option<SignedIntentFormDescriptor>,
    /// Form descriptor of the recovered single-use claim voucher, if present.
    pub claim_voucher: Option<ClaimVoucherFormDescriptor>,
}

/// Move-only parameter bundle constructing or extracted from [`DeliveryStageRecoveredInputs`] across all six single-use delivery input slots (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`).
pub struct DeliveryStageRecoveredInputsParams {
    /// Unconsumed single-use issuance secret product, if supplied.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Unconsumed single-use holder credential product, if supplied.
    pub holder_credential: Option<SingleUseCredentialProduct>,
    /// Unconsumed single-use reissue witness product, if supplied.
    pub reissue_witness: Option<ReissueWitnessProduct>,
    /// Unconsumed single-use wrap coins product, if supplied.
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Unconsumed single-use signed intent product, if supplied.
    pub signed_intent: Option<SignedIntentProduct>,
    /// Unconsumed single-use claim voucher product, if supplied.
    pub claim_voucher: Option<ClaimVoucherProduct>,
}

/// Move-only container holding unconsumed single-use delivery inputs returned by move on pre-effect refusal (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`, `XA-04`).
pub struct DeliveryStageRecoveredInputs {
    pub(super) issuance_secret: Option<IssuanceSecretProduct>,
    pub(super) holder_credential: Option<SingleUseCredentialProduct>,
    pub(super) reissue_witness: Option<ReissueWitnessProduct>,
    pub(super) wrap_coins: Option<WrapCoinsProduct>,
    pub(super) signed_intent: Option<SignedIntentProduct>,
    pub(super) claim_voucher: Option<ClaimVoucherProduct>,
}

/// Parameters for [`DeliveryStageError::from_receipt_form_refusal`] (`CD-01` to `CD-06`).
#[derive(Debug)]
pub struct ReceiptFormRefusalErrorParams {
    /// Delivery operation kind whose input or form receipt failed acceptance.
    pub operation_kind: DeliveryStageOperationKind,
    /// Named input slot expected to match the accepted form.
    pub expected_slot: DeliveryStageInputSlot,
    /// Rejected delivery form descriptor, when a specific form was supplied.
    pub rejected_form: Option<DeliveryStageFormDescriptor>,
    /// Unconsumed move-only single-use inputs returned by move on pre-effect refusal.
    pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
}

/// Parameters for [`DeliveryStageError::from_entitlement_scope_grant_refusal`] (`CD-08`).
#[derive(Debug)]
pub struct EntitlementScopeGrantRefusalErrorParams {
    /// Entitlement-scoped [`CredentialForm`] refused for holder-assisted grant authorship.
    pub credential_form: CredentialForm,
    /// Unconsumed move-only single-use inputs returned by move on pre-effect refusal.
    pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
}

/// Parameters for [`DeliveryStageError::from_unselected_identifier`].
#[derive(Debug)]
pub struct UnselectedIdentifierErrorParams {
    /// Delivery operation kind attempted against the unselected member identifier.
    pub operation_kind: DeliveryStageOperationKind,
    /// Closed [`DeliveryStageIdentifier`] absent from `DeliveryStageCallDeps`.
    pub identifier: DeliveryStageIdentifier,
    /// Unconsumed move-only single-use inputs returned by move on pre-effect refusal.
    pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
}

/// Parameters for [`DeliveryStageError::from_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedFailureErrorParams {
    /// Narrowed disposition (`ValueRefusal` or `SettledPostEffectFailure`) for the replayed failure.
    pub disposition: ReplayedFailureDisposition,
    /// Delivery operation kind whose settled failure is being replayed.
    pub operation_kind: DeliveryStageOperationKind,
    /// Narrowed data-only [`ObservedSettlementOutcome`] recorded in durable idempotency custody.
    pub outcome: ObservedSettlementOutcome,
}

/// Parameters for [`DeliveryStageError::from_live_lease_conflict`].
#[derive(Debug)]
pub struct LiveLeaseConflictErrorParams {
    /// Delivery operation kind blocked by an active non-lapsed lease.
    pub operation_kind: DeliveryStageOperationKind,
    /// Unconsumed move-only single-use inputs returned by move on pre-effect refusal.
    pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
}

/// Parameters for [`DeliveryStageError::from_key_payload_mismatch`].
#[derive(Debug)]
pub struct KeyPayloadMismatchErrorParams {
    /// Delivery operation kind whose reused idempotency key carried a mismatched payload fingerprint.
    pub operation_kind: DeliveryStageOperationKind,
    /// Unconsumed move-only single-use inputs returned by move on pre-effect refusal.
    pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
}

/// Parameters for [`DeliveryStageError::from_already_claimed_single_use_output`] (`CD-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlreadyClaimedSingleUseOutputErrorParams {
    /// Delivery operation kind whose claim-once single-use output was already delivered.
    pub operation_kind: DeliveryStageOperationKind,
    /// Single-use output slot already claimed by an earlier caller.
    pub output_slot: DeliveryStageOutputSlot,
}

/// Parameters for [`DeliveryStageError::from_pre_effect_member_source`] (`CD-01` to `CD-06`, `XA-04`).
#[derive(Debug)]
pub struct PreEffectMemberErrorParams {
    /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: PreEffectDeliveryDisposition,
    /// Delivery operation kind that failed prior to irreversible effect custody.
    pub operation_kind: DeliveryStageOperationKind,
    /// Closed `XA-04` capability identifier naming the failed capability.
    pub failed_capability: DeliveryStageCapabilityIdentifier,
    /// Closed `XA-04` safe recovery action for the caller or operator.
    pub recovery_action: DeliveryStageRecoveryAction,
    /// Uniquely owned opaque concrete member error carried unchanged across the port boundary.
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
    /// Unconsumed move-only single-use inputs returned by move on pre-effect refusal.
    pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
}

/// Parameters for [`DeliveryStageError::from_settled_post_effect_member_source`] (`CD-01` to `CD-06`, `XA-04`).
#[derive(Debug)]
pub struct SettledPostEffectMemberErrorParams {
    /// Delivery operation kind that failed after an irreversible effect settled.
    pub operation_kind: DeliveryStageOperationKind,
    /// Closed `XA-04` capability identifier naming the failed capability.
    pub failed_capability: DeliveryStageCapabilityIdentifier,
    /// Closed `XA-04` safe recovery action for the caller or operator.
    pub recovery_action: DeliveryStageRecoveryAction,
    /// Uniquely owned opaque concrete member error carried unchanged across the port boundary.
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Parameters for [`DeliveryStageError::from_ambiguous_in_flight_member_source`] (`CD-01` to `CD-06`, `XA-04`).
#[derive(Debug)]
pub struct AmbiguousInFlightMemberErrorParams {
    /// Delivery operation kind that failed while an irreversible effect was in flight under lease custody.
    pub operation_kind: DeliveryStageOperationKind,
    /// Closed `XA-04` capability identifier naming the failed capability.
    pub failed_capability: DeliveryStageCapabilityIdentifier,
    /// Uniquely owned opaque concrete member error carried unchanged across the port boundary.
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

pub(super) enum DeliveryStageErrorCause {
    RefusalDetail(DeliveryStageRefusalDetail),
    MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>),
}

pub(super) struct DeliveryStageErrorState {
    pub(super) disposition: DeliveryStageDisposition,
    pub(super) operation_kind: DeliveryStageOperationKind,
    pub(super) failed_capability: DeliveryStageCapabilityIdentifier,
    pub(super) recovery_action: DeliveryStageRecoveryAction,
    pub(super) cause: DeliveryStageErrorCause,
    pub(super) unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
}

/// Thread-safe, pointer-sized, concrete-independent family error for `delivery-stage-port` (`CD-01` to `CD-06`, `CD-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-ERROR-ENTITLEMENT-SCOPE-GRANT-REFUSAL, BRANCH-ERROR-ALREADY-CLAIMED-OUTPUT, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-SECRET-FREE-DISPLAY-AND-DEBUG
/// // Contract: DeliveryStageError enforces CD-08 entitlement-scope grant refusal and CD-06 already-claimed output refusal with closed XA-04 capability/recovery metadata, outer equality, and secret-free Display and Debug.
/// // Arrange: EntitlementScopeGrantRefusalErrorParams and AlreadyClaimedSingleUseOutputErrorParams.
/// // Act: construct both DeliveryStageError values and format Display and Debug for both.
/// // Assert: grant refusal sets ValueRefusal, AssetScopeGrant, ReceiptAcceptance, UseIssuerMintOrAssetScopeSuite, and EntitlementScopeGrant with recovery action in Display and Debug; already-claimed sets SettledPostEffectFailure, InspectSettledOutcomeWithoutReplay, and no unconsumed inputs with refusal kind in Display and Debug; the two errors compare unequal.
/// use delivery_stage_port::declaration::{DeliveryStageOperationKind, DeliveryStageOutputSlot};
/// use delivery_stage_port::error::{
///     AlreadyClaimedSingleUseOutputErrorParams, DeliveryStageCapabilityIdentifier,
///     DeliveryStageDisposition, DeliveryStageError, DeliveryStageRecoveryAction,
///     DeliveryStageRefusalKind, EntitlementScopeGrantRefusalErrorParams,
/// };
/// use protocol_products::credential_forms::CredentialForm;
///
/// // Arrange
/// let grant_params = EntitlementScopeGrantRefusalErrorParams {
///     credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
///     unconsumed_inputs: None,
/// };
/// let claimed_params = AlreadyClaimedSingleUseOutputErrorParams {
///     operation_kind: DeliveryStageOperationKind::ClaimLineage,
///     output_slot: DeliveryStageOutputSlot::HandedOverIssuanceSecret,
/// };
///
/// // Act
/// let grant_err = DeliveryStageError::from_entitlement_scope_grant_refusal(grant_params);
/// let claimed_err = DeliveryStageError::from_already_claimed_single_use_output(claimed_params);
/// let grant_display = format!("{grant_err}");
/// let grant_debug = format!("{grant_err:?}");
/// let claimed_display = format!("{claimed_err}");
/// let claimed_debug = format!("{claimed_err:?}");
///
/// // Assert
/// assert_eq!(grant_err.disposition(), DeliveryStageDisposition::ValueRefusal);
/// assert_eq!(grant_err.operation_kind(), DeliveryStageOperationKind::AssetScopeGrant);
/// assert_eq!(
///     grant_err.failed_capability(),
///     DeliveryStageCapabilityIdentifier::ReceiptAcceptance
/// );
/// assert_eq!(
///     grant_err.recovery_action(),
///     DeliveryStageRecoveryAction::UseIssuerMintOrAssetScopeSuite
/// );
/// assert_eq!(
///     grant_err.refusal_kind(),
///     Some(DeliveryStageRefusalKind::EntitlementScopeGrant)
/// );
/// assert!(grant_display.contains("use_issuer_mint_or_asset_scope_suite"));
/// assert!(grant_debug.contains("use_issuer_mint_or_asset_scope_suite"));
/// assert_eq!(
///     claimed_err.disposition(),
///     DeliveryStageDisposition::SettledPostEffectFailure
/// );
/// assert_eq!(
///     claimed_err.recovery_action(),
///     DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay
/// );
/// assert!(!claimed_err.has_unconsumed_inputs());
/// assert!(claimed_display.contains("already_claimed_single_use_output"));
/// assert!(claimed_debug.contains("already_claimed_single_use_output"));
/// assert_ne!(grant_err, claimed_err);
/// ```
pub struct DeliveryStageError {
    pub(super) state: Box<DeliveryStageErrorState>,
}
