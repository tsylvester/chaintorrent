//! Reusable `test-support` `<Type>Overrides` and `build_<type>` owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ArchiveEnvelopePickupForm, ArchiveEnvelopePickupFormConstructorParams, ArchiveRecoveryChannel,
    AssetScopeGrantForm, AssetScopeGrantFormConstructorParams, ClaimLineageForm,
    ClaimLineageFormConstructorParams, ClaimLineageMode, DeliveryStageInputSlot,
    DeliveryStageOutputInheritance, DeliveryStageOutputSlot, DeliveryStageSlotRelation,
    MintDeliveryForm, MintDeliveryFormConstructorParams, ResaleTransferForm,
    ResaleTransferFormConstructorParams,
};
pub use super::mock_declarations::{
    DeliveryStageFinalityDeclarationConstructorParamsOverrides,
    DeliveryStageFinalityDeclarationOverrides,
    DeliveryStageMemberDeclarationConstructorParamsOverrides,
    DeliveryStageMemberDeclarationOverrides, build_delivery_stage_finality_declaration,
    build_delivery_stage_finality_declaration_constructor_params,
    build_delivery_stage_member_declaration,
    build_delivery_stage_member_declaration_constructor_params,
};

/// Optional field overrides for [`build_delivery_stage_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageOutputInheritanceOverrides {
    /// Optional replacement emitted output slot.
    pub output_slot: Option<DeliveryStageOutputSlot>,
    /// Optional replacement source input slot.
    pub source_input_slot: Option<DeliveryStageInputSlot>,
    /// Optional replacement cross-slot relation.
    pub relation: Option<DeliveryStageSlotRelation>,
}

/// Builds a valid [`DeliveryStageOutputInheritance`] linking `WrapCoins` to `DeliveredEnvelope` via `WrapCoinsMatchesEnvelopeAndScope`.
#[must_use]
pub fn build_delivery_stage_output_inheritance(
    overrides: DeliveryStageOutputInheritanceOverrides,
) -> DeliveryStageOutputInheritance {
    DeliveryStageOutputInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(DeliveryStageOutputSlot::DeliveredEnvelope),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(DeliveryStageInputSlot::WrapCoins),
        relation: overrides
            .relation
            .unwrap_or(DeliveryStageSlotRelation::WrapCoinsMatchesEnvelopeAndScope),
    }
}

/// Optional field overrides for [`build_mint_delivery_form_constructor_params`] and [`build_mint_delivery_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MintDeliveryFormConstructorParamsOverrides {
    /// Optional replacement delivery-statement form descriptor.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement settlement chain-forms profile.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement deployment hash-card form descriptor.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement pricing flag.
    pub is_priced: Option<bool>,
}

/// Alias for [`MintDeliveryFormConstructorParamsOverrides`].
pub type MintDeliveryFormOverrides = MintDeliveryFormConstructorParamsOverrides;

/// Builds a valid [`MintDeliveryFormConstructorParams`] (`UnchainedLnp22Cat5RegimeBAsset` on `ChainPq`, priced, `Hard` tier).
#[must_use]
pub fn build_mint_delivery_form_constructor_params(
    overrides: MintDeliveryFormConstructorParamsOverrides,
) -> MintDeliveryFormConstructorParams {
    MintDeliveryFormConstructorParams {
        statement_form: overrides
            .statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        is_priced: overrides.is_priced.unwrap_or(true),
    }
}

/// Builds a valid [`MintDeliveryForm`] via [`MintDeliveryForm::try_new`].
#[must_use]
pub fn build_mint_delivery_form(overrides: MintDeliveryFormOverrides) -> MintDeliveryForm {
    MintDeliveryForm::try_new(build_mint_delivery_form_constructor_params(overrides))
        .expect("default or caller-overridden MintDeliveryFormConstructorParams must be valid")
}

/// Optional field overrides for [`build_resale_transfer_form_constructor_params`] and [`build_resale_transfer_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResaleTransferFormConstructorParamsOverrides {
    /// Optional replacement delivery-statement form descriptor.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement settlement chain-forms profile.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement payment-asset form descriptor.
    pub payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement pricing flag.
    pub is_priced: Option<bool>,
}

/// Alias for [`ResaleTransferFormConstructorParamsOverrides`].
pub type ResaleTransferFormOverrides = ResaleTransferFormConstructorParamsOverrides;

/// Builds a valid [`ResaleTransferFormConstructorParams`] (`UnchainedLnp22Cat5RegimeBAsset` on `ChainPq`, `Caip19Native`, priced, `Hard` tier).
#[must_use]
pub fn build_resale_transfer_form_constructor_params(
    overrides: ResaleTransferFormConstructorParamsOverrides,
) -> ResaleTransferFormConstructorParams {
    ResaleTransferFormConstructorParams {
        statement_form: overrides
            .statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        payment_asset_form: overrides
            .payment_asset_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Caip19Native),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        is_priced: overrides.is_priced.unwrap_or(true),
    }
}

/// Builds a valid [`ResaleTransferForm`] via [`ResaleTransferForm::try_new`].
#[must_use]
pub fn build_resale_transfer_form(overrides: ResaleTransferFormOverrides) -> ResaleTransferForm {
    ResaleTransferForm::try_new(build_resale_transfer_form_constructor_params(overrides))
        .expect("default or caller-overridden ResaleTransferFormConstructorParams must be valid")
}

/// Optional field overrides for [`build_asset_scope_grant_form_constructor_params`] and [`build_asset_scope_grant_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AssetScopeGrantFormConstructorParamsOverrides {
    /// Optional replacement delivery-statement form descriptor.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement settlement chain-forms profile.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement deployment hash-card form descriptor.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
}

/// Alias for [`AssetScopeGrantFormConstructorParamsOverrides`].
pub type AssetScopeGrantFormOverrides = AssetScopeGrantFormConstructorParamsOverrides;

/// Builds a valid [`AssetScopeGrantFormConstructorParams`] (`UnchainedLnp22Cat5RegimeBAsset` on `ChainPq`, `FirstFinderEscrowPublic`, `Soft` tier).
#[must_use]
pub fn build_asset_scope_grant_form_constructor_params(
    overrides: AssetScopeGrantFormConstructorParamsOverrides,
) -> AssetScopeGrantFormConstructorParams {
    AssetScopeGrantFormConstructorParams {
        statement_form: overrides
            .statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Builds a valid [`AssetScopeGrantForm`] via [`AssetScopeGrantForm::try_new`].
#[must_use]
pub fn build_asset_scope_grant_form(
    overrides: AssetScopeGrantFormOverrides,
) -> AssetScopeGrantForm {
    AssetScopeGrantForm::try_new(build_asset_scope_grant_form_constructor_params(overrides))
        .expect("default or caller-overridden AssetScopeGrantFormConstructorParams must be valid")
}

/// Optional field overrides for [`build_archive_envelope_pickup_form_constructor_params`] and [`build_archive_envelope_pickup_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArchiveEnvelopePickupFormConstructorParamsOverrides {
    /// Optional replacement archive recovery channel.
    pub recovery_channel: Option<ArchiveRecoveryChannel>,
    /// Optional replacement recipient envelope form descriptor.
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement interval-index form descriptor.
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
}

/// Alias for [`ArchiveEnvelopePickupFormConstructorParamsOverrides`].
pub type ArchiveEnvelopePickupFormOverrides = ArchiveEnvelopePickupFormConstructorParamsOverrides;

/// Builds a valid [`ArchiveEnvelopePickupFormConstructorParams`] (`ChainPqEnvelopeRoot`, `C12MpCat5AssetMlwe`, `UnconstrainedU64`, `Hard` tier).
#[must_use]
pub fn build_archive_envelope_pickup_form_constructor_params(
    overrides: ArchiveEnvelopePickupFormConstructorParamsOverrides,
) -> ArchiveEnvelopePickupFormConstructorParams {
    ArchiveEnvelopePickupFormConstructorParams {
        recovery_channel: overrides
            .recovery_channel
            .unwrap_or(ArchiveRecoveryChannel::ChainPqEnvelopeRoot),
        envelope_form: overrides
            .envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        interval_form: overrides
            .interval_form
            .unwrap_or(IntervalIndexFormDescriptor::UnconstrainedU64),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
    }
}

/// Builds a valid [`ArchiveEnvelopePickupForm`] via [`ArchiveEnvelopePickupForm::try_new`].
#[must_use]
pub fn build_archive_envelope_pickup_form(
    overrides: ArchiveEnvelopePickupFormOverrides,
) -> ArchiveEnvelopePickupForm {
    ArchiveEnvelopePickupForm::try_new(build_archive_envelope_pickup_form_constructor_params(
        overrides,
    ))
    .expect("default or caller-overridden ArchiveEnvelopePickupFormConstructorParams must be valid")
}

/// Optional field overrides for [`build_claim_lineage_form_constructor_params`] and [`build_claim_lineage_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimLineageFormConstructorParamsOverrides {
    /// Optional replacement claim-lineage mode.
    pub lineage_mode: Option<ClaimLineageMode>,
    /// Optional replacement settlement chain-forms profile.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement claim-voucher form descriptor.
    pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement source parameter-set form descriptor.
    pub source_parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement claimant parameter-set form descriptor.
    pub claimant_parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement sidecar commitment scheme.
    pub sidecar_commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement `Option<DeliveryStatementFormDescriptor>` (`Some(None)` explicitly clears it).
    pub replacement_statement_form: Option<Option<DeliveryStatementFormDescriptor>>,
}

/// Alias for [`ClaimLineageFormConstructorParamsOverrides`].
pub type ClaimLineageFormOverrides = ClaimLineageFormConstructorParamsOverrides;

/// Builds a valid [`ClaimLineageFormConstructorParams`] (`VoluntaryReplacement` on `ChainPq` with `C12MpCat5Asset`, `CtMerkle512_4kV1`, and `UnchainedLnp22Cat5RegimeBAsset`).
#[must_use]
pub fn build_claim_lineage_form_constructor_params(
    overrides: ClaimLineageFormConstructorParamsOverrides,
) -> ClaimLineageFormConstructorParams {
    ClaimLineageFormConstructorParams {
        lineage_mode: overrides
            .lineage_mode
            .unwrap_or(ClaimLineageMode::VoluntaryReplacement),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        claim_voucher_form: overrides
            .claim_voucher_form
            .unwrap_or(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        source_parameter_set_form: overrides
            .source_parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        claimant_parameter_set_form: overrides
            .claimant_parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        sidecar_commitment_scheme: overrides
            .sidecar_commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        replacement_statement_form: overrides.replacement_statement_form.unwrap_or(Some(
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        )),
    }
}

/// Builds a valid [`ClaimLineageForm`] via [`ClaimLineageForm::try_new`].
#[must_use]
pub fn build_claim_lineage_form(overrides: ClaimLineageFormOverrides) -> ClaimLineageForm {
    ClaimLineageForm::try_new(build_claim_lineage_form_constructor_params(overrides))
        .expect("default or caller-overridden ClaimLineageFormConstructorParams must be valid")
}
