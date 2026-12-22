//! Reusable `test-support` builders for [`DeliveryStageFinalityDeclaration`] and [`DeliveryStageMemberDeclaration`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use super::interface::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
    DeliveryStageFinalityDeclarationConstructorParams, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInnerFamilyRole,
    DeliveryStageInputSlot, DeliveryStageMemberDeclaration,
    DeliveryStageMemberDeclarationConstructorParams, DeliveryStageOperationKind,
    DeliveryStageOutputInheritance, DeliveryStageOutputSlot, DeliveryStageRefusalCapability,
    DeliveryStageSlotRelation,
};
use super::mock::{
    build_archive_envelope_pickup_form, build_asset_scope_grant_form, build_claim_lineage_form,
    build_delivery_stage_output_inheritance, build_mint_delivery_form, build_resale_transfer_form,
};

/// Optional field overrides for [`build_delivery_stage_finality_declaration_constructor_params`] and [`build_delivery_stage_finality_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageFinalityDeclarationConstructorParamsOverrides {
    /// Optional replacement finality mode.
    pub finality_mode: Option<DeliveryStageFinalityMode>,
    /// Optional replacement crash-repetition behavior.
    pub crash_repetition: Option<DeliveryStageCrashRepetitionBehavior>,
    /// Optional replacement refusal capability.
    pub refusal_capability: Option<DeliveryStageRefusalCapability>,
    /// Optional replacement idempotent finalizer flag.
    pub declares_idempotent_finalizer: Option<bool>,
    /// Optional replacement idempotent compensation flag.
    pub declares_idempotent_compensation: Option<bool>,
    /// Optional replacement primary execution scope kind.
    pub execution_scope_kind: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement outcome record schema version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Alias for [`DeliveryStageFinalityDeclarationConstructorParamsOverrides`].
pub type DeliveryStageFinalityDeclarationOverrides =
    DeliveryStageFinalityDeclarationConstructorParamsOverrides;

/// Builds a valid [`DeliveryStageFinalityDeclarationConstructorParams`] (`Terminal`, `SingleShotAtomicSettlement`, `PreEffectOnly`, `StageExecution`, `V1`).
#[must_use]
pub fn build_delivery_stage_finality_declaration_constructor_params(
    overrides: DeliveryStageFinalityDeclarationConstructorParamsOverrides,
) -> DeliveryStageFinalityDeclarationConstructorParams {
    DeliveryStageFinalityDeclarationConstructorParams {
        finality_mode: overrides
            .finality_mode
            .unwrap_or(DeliveryStageFinalityMode::Terminal),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement),
        refusal_capability: overrides
            .refusal_capability
            .unwrap_or(DeliveryStageRefusalCapability::PreEffectOnly),
        declares_idempotent_finalizer: overrides.declares_idempotent_finalizer.unwrap_or(false),
        declares_idempotent_compensation: overrides
            .declares_idempotent_compensation
            .unwrap_or(false),
        execution_scope_kind: overrides
            .execution_scope_kind
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Builds a valid [`DeliveryStageFinalityDeclaration`] via [`DeliveryStageFinalityDeclaration::try_new`].
#[must_use]
pub fn build_delivery_stage_finality_declaration(
    overrides: DeliveryStageFinalityDeclarationOverrides,
) -> DeliveryStageFinalityDeclaration {
    DeliveryStageFinalityDeclaration::try_new(
        build_delivery_stage_finality_declaration_constructor_params(overrides),
    )
    .expect(
        "default or caller-overridden DeliveryStageFinalityDeclarationConstructorParams must be valid",
    )
}

/// Optional field overrides for [`build_delivery_stage_member_declaration_constructor_params`] and [`build_delivery_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement closed family member identifier.
    pub member_id: Option<DeliveryStageIdentifier>,
    /// Optional replacement accepted form set.
    pub accepted_forms: Option<BTreeSet<DeliveryStageFormDescriptor>>,
    /// Optional replacement per-operation input slot map.
    pub accepted_input_slots:
        Option<BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageInputSlot>>>,
    /// Optional replacement per-operation output slot map.
    pub emitted_output_slots:
        Option<BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageOutputSlot>>>,
    /// Optional replacement cross-slot relation set.
    pub slot_relations: Option<BTreeSet<DeliveryStageSlotRelation>>,
    /// Optional replacement output-inheritance set.
    pub output_inheritances: Option<BTreeSet<DeliveryStageOutputInheritance>>,
    /// Optional replacement per-operation finality declaration map.
    pub finality_by_operation:
        Option<BTreeMap<DeliveryStageOperationKind, DeliveryStageFinalityDeclaration>>,
    /// Optional replacement inner capability-family role set.
    pub inner_family_roles: Option<BTreeSet<DeliveryStageInnerFamilyRole>>,
    /// Optional replacement admitted release-form set.
    pub admitted_release_forms: Option<BTreeSet<ReleaseCompatibilitySetFormDescriptor>>,
}

/// Alias for [`DeliveryStageMemberDeclarationConstructorParamsOverrides`].
pub type DeliveryStageMemberDeclarationOverrides =
    DeliveryStageMemberDeclarationConstructorParamsOverrides;

fn default_member_accepted_forms() -> BTreeSet<DeliveryStageFormDescriptor> {
    BTreeSet::from([
        DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default())),
        DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(Default::default())),
        DeliveryStageFormDescriptor::AssetScopeGrant(build_asset_scope_grant_form(
            Default::default(),
        )),
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(build_archive_envelope_pickup_form(
            Default::default(),
        )),
        DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(Default::default())),
    ])
}

fn default_member_input_slots()
-> BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageInputSlot>> {
    BTreeMap::from([
        (
            DeliveryStageOperationKind::Mint,
            BTreeSet::from([
                DeliveryStageInputSlot::DeploymentHashCard,
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::IssuanceSecret,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlot::PaymentAsset,
            ]),
        ),
        (
            DeliveryStageOperationKind::ResaleTransfer,
            BTreeSet::from([
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::HolderCredential,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlot::PaymentAsset,
                DeliveryStageInputSlot::TargetInterval,
            ]),
        ),
        (
            DeliveryStageOperationKind::AssetScopeGrant,
            BTreeSet::from([
                DeliveryStageInputSlot::DeploymentHashCard,
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::HolderCredential,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlot::SignedIntent,
            ]),
        ),
        (
            DeliveryStageOperationKind::ArchiveEnvelopePickup,
            BTreeSet::from([
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::TargetInterval,
            ]),
        ),
        (
            DeliveryStageOperationKind::ClaimLineage,
            BTreeSet::from([
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::IssuanceSecret,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlot::ClaimVoucher,
                DeliveryStageInputSlot::TargetInterval,
            ]),
        ),
    ])
}

fn default_member_output_slots()
-> BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageOutputSlot>> {
    BTreeMap::from([
        (
            DeliveryStageOperationKind::Mint,
            BTreeSet::from([
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlot::SettledInterval,
                DeliveryStageOutputSlot::SettledPaymentAsset,
            ]),
        ),
        (
            DeliveryStageOperationKind::ResaleTransfer,
            BTreeSet::from([
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlot::SettledInterval,
                DeliveryStageOutputSlot::SettledPaymentAsset,
            ]),
        ),
        (
            DeliveryStageOperationKind::AssetScopeGrant,
            BTreeSet::from([
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlot::SettledInterval,
            ]),
        ),
        (
            DeliveryStageOperationKind::ArchiveEnvelopePickup,
            BTreeSet::from([
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlot::SettledInterval,
            ]),
        ),
        (
            DeliveryStageOperationKind::ClaimLineage,
            BTreeSet::from([
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlot::SettledInterval,
            ]),
        ),
    ])
}

fn default_member_finality_by_operation()
-> BTreeMap<DeliveryStageOperationKind, DeliveryStageFinalityDeclaration> {
    let terminal = build_delivery_stage_finality_declaration(Default::default());
    let resumable = build_delivery_stage_finality_declaration(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Resumable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease),
            refusal_capability: Some(DeliveryStageRefusalCapability::PreEffectOnly),
            declares_idempotent_finalizer: Some(false),
            declares_idempotent_compensation: Some(false),
            ..Default::default()
        },
    );
    BTreeMap::from([
        (DeliveryStageOperationKind::Mint, terminal),
        (DeliveryStageOperationKind::ResaleTransfer, terminal),
        (DeliveryStageOperationKind::AssetScopeGrant, terminal),
        (DeliveryStageOperationKind::ArchiveEnvelopePickup, resumable),
        (DeliveryStageOperationKind::ClaimLineage, terminal),
    ])
}

/// Builds a valid [`DeliveryStageMemberDeclarationConstructorParams`] covering all five operation kinds on `ChainPq`.
#[must_use]
pub fn build_delivery_stage_member_declaration_constructor_params(
    overrides: DeliveryStageMemberDeclarationConstructorParamsOverrides,
) -> DeliveryStageMemberDeclarationConstructorParams {
    DeliveryStageMemberDeclarationConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(DeliveryStageIdentifier::SettlementDelivery),
        accepted_forms: overrides
            .accepted_forms
            .unwrap_or_else(default_member_accepted_forms),
        accepted_input_slots: overrides
            .accepted_input_slots
            .unwrap_or_else(default_member_input_slots),
        emitted_output_slots: overrides
            .emitted_output_slots
            .unwrap_or_else(default_member_output_slots),
        slot_relations: overrides.slot_relations.unwrap_or_else(|| {
            BTreeSet::from([
                DeliveryStageSlotRelation::ParameterSetMatchesHashCardSuite,
                DeliveryStageSlotRelation::WrapCoinsMatchesEnvelopeAndScope,
                DeliveryStageSlotRelation::StatementBindsVerifierAndPurpose,
                DeliveryStageSlotRelation::GrantRequiresAssetIdentityScope,
                DeliveryStageSlotRelation::SignedIntentBindsChainAndReplayMode,
                DeliveryStageSlotRelation::PaymentAssetMatchesPricedLock,
                DeliveryStageSlotRelation::DeliveryOnlyOwnershipTransition,
                DeliveryStageSlotRelation::ArchiveChannelMatchesChainForms,
                DeliveryStageSlotRelation::ClaimVoucherMatchesClaimLineageSet,
            ])
        }),
        output_inheritances: overrides.output_inheritances.unwrap_or_else(|| {
            BTreeSet::from([build_delivery_stage_output_inheritance(Default::default())])
        }),
        finality_by_operation: overrides
            .finality_by_operation
            .unwrap_or_else(default_member_finality_by_operation),
        inner_family_roles: overrides
            .inner_family_roles
            .unwrap_or_else(|| BTreeSet::from(DeliveryStageInnerFamilyRole::ALL)),
        admitted_release_forms: overrides.admitted_release_forms.unwrap_or_else(|| {
            BTreeSet::from([
                ReleaseCompatibilitySetFormDescriptor::DualStage,
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ])
        }),
    }
}

/// Builds a valid [`DeliveryStageMemberDeclaration`] via [`DeliveryStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_delivery_stage_member_declaration(
    overrides: DeliveryStageMemberDeclarationOverrides,
) -> DeliveryStageMemberDeclaration {
    DeliveryStageMemberDeclaration::try_new(
        build_delivery_stage_member_declaration_constructor_params(overrides),
    )
    .expect(
        "default or caller-overridden DeliveryStageMemberDeclarationConstructorParams must be valid",
    )
}
