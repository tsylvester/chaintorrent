//! Closed bounded payment input/output form descriptors, plan parameters, member declarations, and validation return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, PaymentAssetId,
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use super::interface::{
    ExpiryRefundTrigger, PaymentCrashRepetitionPolicy, PaymentFinalityMode, PaymentFundingMode,
    PaymentIdentifier, PaymentLockLifecycleState, PaymentOperationKind,
};
use super::interface_error::PaymentDeclarationError;

/// Closed bounded input form descriptor for `payment-port` settlement operations (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, BS28, BRANCH-INPUT-FORM-VALIDATE-VALID, BRANCH-INPUT-FORM-EXPECTED-OUTPUT-FORM, BRANCH-OUTPUT-FORM-VALIDATE-VALID
/// // Contract: valid LockCreation input form passes validate_form and derives a valid Compensable ProvisionalLocked output form carrying SettlementOutcomeRecordVersion::V1.
/// // Arrange: Eip155 Native LockCreation input form descriptor at SettlementTierIdentifier::Soft.
/// // Act: validate input form, derive expected_output_form(V1), and validate output form.
/// // Assert: both validate_form calls succeed, resulting_state is ProvisionalLocked, and finality_mode is Compensable.
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use payment_port::declaration::{
///     PaymentDeclarationError, PaymentFinalityMode, PaymentIdentifier, PaymentInputFormDescriptor,
///     PaymentLockLifecycleState,
/// };
/// use protocol_products::deployment_identity::{
///     EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, SignedIntentFormDescriptor,
/// };
///
/// // Arrange
/// let input_form = PaymentInputFormDescriptor::LockCreation {
///     payment_identifier: PaymentIdentifier::Native,
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
///
/// // Act
/// input_form.validate_form()?;
/// let output_form = input_form.expected_output_form(SettlementOutcomeRecordVersion::V1);
/// output_form.validate_form()?;
///
/// // Assert
/// assert_eq!(output_form.resulting_state(), PaymentLockLifecycleState::ProvisionalLocked);
/// assert_eq!(output_form.finality_mode(), PaymentFinalityMode::Compensable);
/// # Ok::<(), PaymentDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentInputFormDescriptor {
    /// Provisional payment lock creation input form (`PaymentOperationKind::CreateLock`, `Compensable`).
    LockCreation {
        payment_identifier: PaymentIdentifier,
        chain_namespace: Caip2ChainNamespace,
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        payment_asset_form: PaymentAssetIdFormDescriptor,
        signed_intent_form: SignedIntentFormDescriptor,
        minimum_settlement_tier: SettlementTierIdentifier,
    },
    /// Delivery-gated settlement release input form (`PaymentOperationKind::ReleaseOnDelivery`, `Terminal`).
    DeliveryRelease {
        payment_identifier: PaymentIdentifier,
        chain_namespace: Caip2ChainNamespace,
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        payment_asset_form: PaymentAssetIdFormDescriptor,
        signed_intent_form: SignedIntentFormDescriptor,
        delivery_statement_form: DeliveryStatementFormDescriptor,
        delivery_proof_form: DeliveryProofFormDescriptor,
        minimum_settlement_tier: SettlementTierIdentifier,
    },
    /// Lapsed or `B_freeze` expiry auto-refund input form (`PaymentOperationKind::RefundOnExpiry`, `Terminal`).
    ExpiryRefund {
        payment_identifier: PaymentIdentifier,
        chain_namespace: Caip2ChainNamespace,
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        payment_asset_form: PaymentAssetIdFormDescriptor,
        signed_intent_form: SignedIntentFormDescriptor,
        refund_trigger: ExpiryRefundTrigger,
        minimum_settlement_tier: SettlementTierIdentifier,
    },
}

/// Two-arm validation return type for [`PaymentInputFormDescriptor::validate_form`].
pub type PaymentInputFormValidationReturn = Result<(), PaymentDeclarationError>;

/// Closed bounded output form descriptor inheriting every closed input-form field alongside settlement state, finality, and outcome-record version (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentOutputFormDescriptor {
    /// Provisional payment lock receipt output form (`ProvisionalLocked`, `Compensable`).
    LockedFunds {
        payment_identifier: PaymentIdentifier,
        chain_namespace: Caip2ChainNamespace,
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        payment_asset_form: PaymentAssetIdFormDescriptor,
        minimum_settlement_tier: SettlementTierIdentifier,
        resulting_state: PaymentLockLifecycleState,
        finality_mode: PaymentFinalityMode,
        outcome_record_version: SettlementOutcomeRecordVersion,
    },
    /// Delivery-gated settlement release receipt output form (`ReleasedToSeller`, `Terminal`).
    ReleasedSettlement {
        payment_identifier: PaymentIdentifier,
        chain_namespace: Caip2ChainNamespace,
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        payment_asset_form: PaymentAssetIdFormDescriptor,
        delivery_statement_form: DeliveryStatementFormDescriptor,
        delivery_proof_form: DeliveryProofFormDescriptor,
        minimum_settlement_tier: SettlementTierIdentifier,
        resulting_state: PaymentLockLifecycleState,
        finality_mode: PaymentFinalityMode,
        outcome_record_version: SettlementOutcomeRecordVersion,
    },
    /// Lapsed or `B_freeze` expiry auto-refund receipt output form (`RefundedToBuyer`, `Terminal`).
    RefundedLock {
        payment_identifier: PaymentIdentifier,
        chain_namespace: Caip2ChainNamespace,
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        payment_asset_form: PaymentAssetIdFormDescriptor,
        refund_trigger: ExpiryRefundTrigger,
        minimum_settlement_tier: SettlementTierIdentifier,
        resulting_state: PaymentLockLifecycleState,
        finality_mode: PaymentFinalityMode,
        outcome_record_version: SettlementOutcomeRecordVersion,
    },
}

/// Two-arm validation return type for [`PaymentOutputFormDescriptor::validate_form`].
pub type PaymentOutputFormValidationReturn = Result<(), PaymentDeclarationError>;

/// Stage-level payment settlement plan parameters validated prior to fold admission (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentPlanParams {
    pub member_id: PaymentIdentifier,
    pub operation_kind: PaymentOperationKind,
    pub funding_mode: PaymentFundingMode,
    pub chain_id: Caip2ChainId,
    pub payment_asset_id: PaymentAssetId,
    pub minimum_settlement_tier: SettlementTierIdentifier,
    pub max_lock_expiry_window_seconds: u64,
    pub call_deadline_millis: u64,
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Two-arm validation return type for [`PaymentPlanParams::validate`].
pub type PaymentPlanParamsValidationReturn = Result<(), PaymentDeclarationError>;

/// Static or service-read member declaration describing a `payment-port` member's supported namespaces, forms, admitted `CAIP-19` assets, finality modes, crash policies, and bounds (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentMemberDeclaration {
    pub member_id: PaymentIdentifier,
    pub supported_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    pub accepted_input_forms: BTreeSet<PaymentInputFormDescriptor>,
    pub emitted_output_forms: BTreeSet<PaymentOutputFormDescriptor>,
    pub admitted_payment_assets: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], PaymentAssetId>,
    pub finality_by_operation: BTreeMap<PaymentOperationKind, PaymentFinalityMode>,
    pub crash_repetition_by_operation: BTreeMap<PaymentOperationKind, PaymentCrashRepetitionPolicy>,
    pub performs_irreversible_effect: bool,
    pub can_raise_post_admission_refusal: bool,
    pub refusal_can_follow_own_effect: bool,
    pub supported_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    pub max_lock_expiry_window_seconds: u64,
    pub max_call_deadline_millis: u64,
}

/// Two-arm validation return type for [`PaymentMemberDeclaration::validate`].
pub type PaymentMemberDeclarationValidationReturn = Result<(), PaymentDeclarationError>;
