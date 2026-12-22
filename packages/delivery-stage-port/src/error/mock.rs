//! Reusable `test-support` `<Type>Overrides` and `build_<type>` owned-object builders for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, SingleUseCredentialProduct,
    build_issuance_secret_product, build_reissue_witness_product,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentProduct, build_signed_intent_product,
};

use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputSlot,
    MintDeliveryFormConstructorParamsOverrides, build_mint_delivery_form,
};

use super::interface::{
    AlreadyClaimedSingleUseOutputErrorParams, AmbiguousInFlightMemberErrorParams,
    DeliveryStageCapabilityIdentifier, DeliveryStageError, DeliveryStageRecoveredInputForms,
    DeliveryStageRecoveredInputs, DeliveryStageRecoveredInputsParams, DeliveryStageRecoveryAction,
    EntitlementScopeGrantRefusalErrorParams, KeyPayloadMismatchErrorParams,
    LiveLeaseConflictErrorParams, PreEffectDeliveryDisposition, PreEffectMemberErrorParams,
    ReceiptFormRefusalErrorParams, ReplayedFailureDisposition, ReplayedFailureErrorParams,
    SettledPostEffectMemberErrorParams, UnselectedIdentifierErrorParams,
};

/// Optional field overrides for [`build_delivery_stage_recovered_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageRecoveredInputFormsOverrides {
    /// Optional replacement issuance-secret form descriptor (`Some(None)` clears default).
    pub issuance_secret: Option<Option<IssuanceSecretFormDescriptor>>,
    /// Optional replacement holder-credential form descriptor (`Some(None)` clears default).
    pub holder_credential: Option<Option<CredentialProductFormDescriptor>>,
    /// Optional replacement reissue-witness form descriptor (`Some(None)` clears default).
    pub reissue_witness: Option<Option<ReissueWitnessFormDescriptor>>,
    /// Optional replacement wrap-coins form descriptor (`Some(None)` clears default).
    pub wrap_coins: Option<Option<WrapCoinsFormDescriptor>>,
    /// Optional replacement signed-intent form descriptor (`Some(None)` clears default).
    pub signed_intent: Option<Option<SignedIntentFormDescriptor>>,
    /// Optional replacement claim-voucher form descriptor (`Some(None)` clears default).
    pub claim_voucher: Option<Option<ClaimVoucherFormDescriptor>>,
}

/// Builds a valid [`DeliveryStageRecoveredInputForms`] matching [`build_delivery_stage_recovered_inputs`] defaults.
#[must_use]
pub fn build_delivery_stage_recovered_input_forms(
    overrides: DeliveryStageRecoveredInputFormsOverrides,
) -> DeliveryStageRecoveredInputForms {
    DeliveryStageRecoveredInputForms {
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or(Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset)),
        holder_credential: overrides.holder_credential.unwrap_or(None),
        reissue_witness: overrides.reissue_witness.unwrap_or(Some(
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
        )),
        wrap_coins: overrides.wrap_coins.unwrap_or(Some(
            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        )),
        signed_intent: overrides
            .signed_intent
            .unwrap_or(Some(SignedIntentFormDescriptor::EvmEip712)),
        claim_voucher: overrides.claim_voucher.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_delivery_stage_recovered_inputs_params`] and [`build_delivery_stage_recovered_inputs`].
#[derive(Debug, Default)]
pub struct DeliveryStageRecoveredInputsParamsOverrides {
    /// Optional replacement issuance-secret product (`Some(None)` clears default).
    pub issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement holder-credential product (`Some(None)` clears default).
    pub holder_credential: Option<Option<SingleUseCredentialProduct>>,
    /// Optional replacement reissue-witness product (`Some(None)` clears default).
    pub reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement wrap-coins product (`Some(None)` clears default).
    pub wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement signed-intent product (`Some(None)` clears default).
    pub signed_intent: Option<Option<SignedIntentProduct>>,
    /// Optional replacement claim-voucher product (`Some(None)` clears default).
    pub claim_voucher: Option<Option<ClaimVoucherProduct>>,
}

/// Alias for [`DeliveryStageRecoveredInputsParamsOverrides`].
pub type DeliveryStageRecoveredInputsOverrides = DeliveryStageRecoveredInputsParamsOverrides;

/// Builds valid [`DeliveryStageRecoveredInputsParams`] populated with default mint single-use products (`issuance_secret`, `reissue_witness`, `wrap_coins`, `signed_intent`).
#[must_use]
pub fn build_delivery_stage_recovered_inputs_params(
    overrides: DeliveryStageRecoveredInputsParamsOverrides,
) -> DeliveryStageRecoveredInputsParams {
    DeliveryStageRecoveredInputsParams {
        issuance_secret: overrides.issuance_secret.unwrap_or_else(|| {
            Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides::default(),
            ))
        }),
        holder_credential: overrides.holder_credential.unwrap_or(None),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides::default(),
            ))
        }),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides::default(),
            ))
        }),
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        }),
        claim_voucher: overrides.claim_voucher.unwrap_or(None),
    }
}

/// Builds a valid [`DeliveryStageRecoveredInputs`] via [`DeliveryStageRecoveredInputs::from_params`].
#[must_use]
pub fn build_delivery_stage_recovered_inputs(
    overrides: DeliveryStageRecoveredInputsOverrides,
) -> DeliveryStageRecoveredInputs {
    DeliveryStageRecoveredInputs::from_params(build_delivery_stage_recovered_inputs_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_receipt_form_refusal_error_params`] and [`build_delivery_stage_error`].
#[derive(Debug, Default)]
pub struct ReceiptFormRefusalErrorParamsOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement expected input slot.
    pub expected_slot: Option<DeliveryStageInputSlot>,
    /// Optional replacement rejected delivery form (`Some(None)` clears default).
    pub rejected_form: Option<Option<DeliveryStageFormDescriptor>>,
    /// Optional replacement unconsumed single-use inputs (`Some(None)` clears default).
    pub unconsumed_inputs: Option<Option<DeliveryStageRecoveredInputs>>,
}

/// Builds valid [`ReceiptFormRefusalErrorParams`].
#[must_use]
pub fn build_receipt_form_refusal_error_params(
    overrides: ReceiptFormRefusalErrorParamsOverrides,
) -> ReceiptFormRefusalErrorParams {
    ReceiptFormRefusalErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        expected_slot: overrides
            .expected_slot
            .unwrap_or(DeliveryStageInputSlot::ParameterSet),
        rejected_form: overrides.rejected_form.unwrap_or_else(|| {
            Some(DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
                MintDeliveryFormConstructorParamsOverrides::default(),
            )))
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_entitlement_scope_grant_refusal_error_params`].
#[derive(Debug, Default)]
pub struct EntitlementScopeGrantRefusalErrorParamsOverrides {
    /// Optional replacement entitlement-scoped [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement unconsumed single-use inputs (`Some(None)` clears default).
    pub unconsumed_inputs: Option<Option<DeliveryStageRecoveredInputs>>,
}

/// Builds valid [`EntitlementScopeGrantRefusalErrorParams`].
#[must_use]
pub fn build_entitlement_scope_grant_refusal_error_params(
    overrides: EntitlementScopeGrantRefusalErrorParamsOverrides,
) -> EntitlementScopeGrantRefusalErrorParams {
    EntitlementScopeGrantRefusalErrorParams {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::BonehBoyenBls12_381Entitlement),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_unselected_identifier_error_params`].
#[derive(Debug, Default)]
pub struct UnselectedIdentifierErrorParamsOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement unselected member identifier.
    pub identifier: Option<DeliveryStageIdentifier>,
    /// Optional replacement unconsumed single-use inputs (`Some(None)` clears default).
    pub unconsumed_inputs: Option<Option<DeliveryStageRecoveredInputs>>,
}

/// Builds valid [`UnselectedIdentifierErrorParams`].
#[must_use]
pub fn build_unselected_identifier_error_params(
    overrides: UnselectedIdentifierErrorParamsOverrides,
) -> UnselectedIdentifierErrorParams {
    UnselectedIdentifierErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        identifier: overrides
            .identifier
            .unwrap_or(DeliveryStageIdentifier::SettlementDelivery),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_replayed_failure_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayedFailureErrorParamsOverrides {
    /// Optional replacement replayed-failure disposition.
    pub disposition: Option<ReplayedFailureDisposition>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`ReplayedFailureErrorParams`].
#[must_use]
pub fn build_replayed_failure_error_params(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> ReplayedFailureErrorParams {
    ReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ReplayedFailureDisposition::ValueRefusal),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_live_lease_conflict_error_params`].
#[derive(Debug, Default)]
pub struct LiveLeaseConflictErrorParamsOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement unconsumed single-use inputs (`Some(None)` clears default).
    pub unconsumed_inputs: Option<Option<DeliveryStageRecoveredInputs>>,
}

/// Builds valid [`LiveLeaseConflictErrorParams`].
#[must_use]
pub fn build_live_lease_conflict_error_params(
    overrides: LiveLeaseConflictErrorParamsOverrides,
) -> LiveLeaseConflictErrorParams {
    LiveLeaseConflictErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_key_payload_mismatch_error_params`].
#[derive(Debug, Default)]
pub struct KeyPayloadMismatchErrorParamsOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement unconsumed single-use inputs (`Some(None)` clears default).
    pub unconsumed_inputs: Option<Option<DeliveryStageRecoveredInputs>>,
}

/// Builds valid [`KeyPayloadMismatchErrorParams`].
#[must_use]
pub fn build_key_payload_mismatch_error_params(
    overrides: KeyPayloadMismatchErrorParamsOverrides,
) -> KeyPayloadMismatchErrorParams {
    KeyPayloadMismatchErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_already_claimed_single_use_output_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlreadyClaimedSingleUseOutputErrorParamsOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement already-claimed output slot.
    pub output_slot: Option<DeliveryStageOutputSlot>,
}

/// Builds valid [`AlreadyClaimedSingleUseOutputErrorParams`].
#[must_use]
pub fn build_already_claimed_single_use_output_error_params(
    overrides: AlreadyClaimedSingleUseOutputErrorParamsOverrides,
) -> AlreadyClaimedSingleUseOutputErrorParams {
    AlreadyClaimedSingleUseOutputErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::ClaimLineage),
        output_slot: overrides
            .output_slot
            .unwrap_or(DeliveryStageOutputSlot::HandedOverIssuanceSecret),
    }
}

/// Optional field overrides for [`build_pre_effect_member_error_params`] and [`build_delivery_stage_member_error`].
#[derive(Debug, Default)]
pub struct PreEffectMemberErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectDeliveryDisposition>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<DeliveryStageCapabilityIdentifier>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<DeliveryStageRecoveryAction>,
    /// Optional replacement unconsumed single-use inputs (`Some(None)` clears default).
    pub unconsumed_inputs: Option<Option<DeliveryStageRecoveredInputs>>,
}

/// Builds valid [`PreEffectMemberErrorParams`] taking handed opaque member `source` ahead of `overrides`.
#[must_use]
pub fn build_pre_effect_member_error_params(
    source: Box<dyn std::error::Error + Send + Sync + 'static>,
    overrides: PreEffectMemberErrorParamsOverrides,
) -> PreEffectMemberErrorParams {
    PreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectDeliveryDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(DeliveryStageCapabilityIdentifier::CredentialKem),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement),
        source,
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_settled_post_effect_member_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SettledPostEffectMemberErrorParamsOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<DeliveryStageCapabilityIdentifier>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<DeliveryStageRecoveryAction>,
}

/// Builds valid [`SettledPostEffectMemberErrorParams`] taking handed opaque member `source` ahead of `overrides`.
#[must_use]
pub fn build_settled_post_effect_member_error_params(
    source: Box<dyn std::error::Error + Send + Sync + 'static>,
    overrides: SettledPostEffectMemberErrorParamsOverrides,
) -> SettledPostEffectMemberErrorParams {
    SettledPostEffectMemberErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::ResaleTransfer),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(DeliveryStageCapabilityIdentifier::LedgerChain),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay),
        source,
    }
}

/// Optional field overrides for [`build_ambiguous_in_flight_member_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AmbiguousInFlightMemberErrorParamsOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<DeliveryStageCapabilityIdentifier>,
}

/// Builds valid [`AmbiguousInFlightMemberErrorParams`] taking handed opaque member `source` ahead of `overrides`.
#[must_use]
pub fn build_ambiguous_in_flight_member_error_params(
    source: Box<dyn std::error::Error + Send + Sync + 'static>,
    overrides: AmbiguousInFlightMemberErrorParamsOverrides,
) -> AmbiguousInFlightMemberErrorParams {
    AmbiguousInFlightMemberErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::ResaleTransfer),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(DeliveryStageCapabilityIdentifier::PaymentSettlement),
        source,
    }
}

/// Builds a valid family-refusal [`DeliveryStageError`] via [`DeliveryStageError::from_receipt_form_refusal`].
#[must_use]
pub fn build_delivery_stage_error(
    overrides: ReceiptFormRefusalErrorParamsOverrides,
) -> DeliveryStageError {
    DeliveryStageError::from_receipt_form_refusal(build_receipt_form_refusal_error_params(
        overrides,
    ))
}

/// Builds a valid opaque-member-source [`DeliveryStageError`] via [`DeliveryStageError::from_pre_effect_member_source`] taking handed `source` ahead of `overrides`.
#[must_use]
pub fn build_delivery_stage_member_error(
    source: Box<dyn std::error::Error + Send + Sync + 'static>,
    overrides: PreEffectMemberErrorParamsOverrides,
) -> DeliveryStageError {
    DeliveryStageError::from_pre_effect_member_source(build_pre_effect_member_error_params(
        source, overrides,
    ))
}
