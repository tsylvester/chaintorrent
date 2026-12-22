//! Reusable `test-support` `<Type>Overrides`, `build_<type>` owned-object builders, and production-typed function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    DeliveryStageFinalityDeclaration, DeliveryStageFormDescriptor, DeliveryStageIdentifier,
    DeliveryStageInnerFamilyRole, DeliveryStageInputSlot, DeliveryStageMemberDeclaration,
    DeliveryStageOperationKind, DeliveryStageOutputInheritance, DeliveryStageOutputSlot,
    build_delivery_stage_finality_declaration, build_delivery_stage_output_inheritance,
    build_mint_delivery_form,
};

use super::interface::{
    DeliveryStageAcceptanceReturn, DeliveryStageFinalityOrderingContext, DeliveryStageInputForms,
    DeliveryStageInputSlotForm, DeliveryStageOutputForms, DeliveryStageOutputSlotForm,
    DeliveryStagePlanParams,
};

/// Optional field overrides for [`build_delivery_stage_finality_ordering_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageFinalityOrderingContextOverrides {
    /// Optional replacement downstream/concurrent refusal-capable stage flag.
    pub has_downstream_or_concurrent_refusal_capable_stage: Option<bool>,
    /// Optional replacement upstream/concurrent non-compensable stage flag.
    pub has_non_compensable_upstream_or_concurrent_irreversible_stage: Option<bool>,
    /// Optional replacement plan finalizer wiring flag.
    pub finalizer_wired_in_plan: Option<bool>,
    /// Optional replacement plan compensation wiring flag.
    pub compensation_wired_in_plan: Option<bool>,
    /// Optional replacement primary execution idempotency scope kind.
    pub execution_scope_kind: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement `LC-11` delivery-only ownership guard flag.
    pub enforces_delivery_only_ownership_guard: Option<bool>,
}

/// Builds a valid [`DeliveryStageFinalityOrderingContext`] matching the default `Terminal` `Mint` declaration (`StageExecution`, `enforces_delivery_only_ownership_guard = true`).
#[must_use]
pub fn build_delivery_stage_finality_ordering_context(
    overrides: DeliveryStageFinalityOrderingContextOverrides,
) -> DeliveryStageFinalityOrderingContext {
    DeliveryStageFinalityOrderingContext {
        has_downstream_or_concurrent_refusal_capable_stage: overrides
            .has_downstream_or_concurrent_refusal_capable_stage
            .unwrap_or(false),
        has_non_compensable_upstream_or_concurrent_irreversible_stage: overrides
            .has_non_compensable_upstream_or_concurrent_irreversible_stage
            .unwrap_or(false),
        finalizer_wired_in_plan: overrides.finalizer_wired_in_plan.unwrap_or(false),
        compensation_wired_in_plan: overrides.compensation_wired_in_plan.unwrap_or(false),
        execution_scope_kind: overrides
            .execution_scope_kind
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        enforces_delivery_only_ownership_guard: overrides
            .enforces_delivery_only_ownership_guard
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_delivery_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStagePlanParamsOverrides {
    /// Optional replacement selected delivery-stage form descriptor.
    pub selected_form: Option<DeliveryStageFormDescriptor>,
    /// Optional replacement release compatibility-set form descriptor.
    pub release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement compatibility-statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement wired inner capability-family role set.
    pub wired_inner_family_roles: Option<BTreeSet<DeliveryStageInnerFamilyRole>>,
    /// Optional replacement expected verifier form binding.
    pub expected_verifier_form: Option<Option<VerifierForm>>,
    /// Optional replacement finality-ordering context.
    pub finality_ordering: Option<DeliveryStageFinalityOrderingContext>,
}

/// Builds a valid [`DeliveryStagePlanParams`] for the default priced `ChainPq` `Mint` form (`PostQuantumOnly`, `PurePostQuantumLattice`, `Lnp22VeCat5RegimeB`).
#[must_use]
pub fn build_delivery_stage_plan_params(
    overrides: DeliveryStagePlanParamsOverrides,
) -> DeliveryStagePlanParams {
    let default_mint = build_mint_delivery_form(Default::default());
    DeliveryStagePlanParams {
        selected_form: overrides
            .selected_form
            .unwrap_or(DeliveryStageFormDescriptor::Mint(default_mint)),
        release_form: overrides
            .release_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        wired_inner_family_roles: overrides
            .wired_inner_family_roles
            .unwrap_or_else(|| BTreeSet::from(DeliveryStageInnerFamilyRole::ALL)),
        expected_verifier_form: overrides
            .expected_verifier_form
            .unwrap_or(Some(default_mint.verifier_form())),
        finality_ordering: overrides
            .finality_ordering
            .unwrap_or_else(|| build_delivery_stage_finality_ordering_context(Default::default())),
    }
}

/// Optional field overrides for [`build_delivery_stage_input_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageInputFormsOverrides {
    /// Optional replacement ordered input-slot form map.
    pub slots: Option<BTreeMap<DeliveryStageInputSlot, DeliveryStageInputSlotForm>>,
}

/// Builds a valid [`DeliveryStageInputForms`] matching the default priced `ChainPq` `Mint` form (`Caip19Native`).
#[must_use]
pub fn build_delivery_stage_input_forms(
    overrides: DeliveryStageInputFormsOverrides,
) -> DeliveryStageInputForms {
    let slots = overrides.slots.unwrap_or_else(|| {
        let mint = build_mint_delivery_form(Default::default());
        let scope = mint.identity_scope().to_single_use_scope();
        BTreeMap::from([
            (
                DeliveryStageInputSlot::DeploymentHashCard,
                DeliveryStageInputSlotForm::DeploymentHashCard(mint.hash_card_form()),
            ),
            (
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlotForm::ParameterSet(mint.parameter_set_form()),
            ),
            (
                DeliveryStageInputSlot::IssuanceSecret,
                DeliveryStageInputSlotForm::IssuanceSecret {
                    form: mint.issuance_secret_form(),
                    single_use_scope: scope,
                    custody_class: SecretCustodyClass::CustodyProtected,
                    material_kind: SecretMaterialKind::IssuanceSecret,
                },
            ),
            (
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlotForm::ReissueWitness {
                    form: mint.reissue_witness_form(),
                    single_use_scope: scope,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
            ),
            (
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                    mint.statement_form().recipient_public_key_form(),
                ),
            ),
            (
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlotForm::WrapCoins {
                    form: mint.wrap_coins_form(),
                    single_use_scope: scope,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
            ),
            (
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlotForm::DeliveryStatement(mint.statement_form()),
            ),
            (
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlotForm::SignedIntent {
                    form: mint.signed_intent_form(),
                    single_use_scope: SingleUseScope::Unscoped,
                    payload_kind: SingleUsePayloadKind::Public,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                },
            ),
            (
                DeliveryStageInputSlot::PaymentAsset,
                DeliveryStageInputSlotForm::PaymentAsset(
                    PaymentAssetIdFormDescriptor::Caip19Native,
                ),
            ),
        ])
    });
    DeliveryStageInputForms { slots }
}

/// Optional field overrides for [`build_delivery_stage_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageOutputFormsOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<DeliveryStageIdentifier>,
    /// Optional replacement admitted delivery-stage form descriptor.
    pub admitted_form: Option<DeliveryStageFormDescriptor>,
    /// Optional replacement admitted compatibility-statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement admitted release compatibility-set form descriptor.
    pub release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement admitted delivery-stage operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement static finality declaration.
    pub finality: Option<DeliveryStageFinalityDeclaration>,
    /// Optional replacement verified verifier form.
    pub verified_verifier_form: Option<Option<VerifierForm>>,
    /// Optional replacement principal-identifier form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement entitlement-identifier form descriptor.
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement post-quantum anchor commitment form descriptor.
    pub pq_anchor_form: Option<Option<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement single-use commit mode.
    pub single_use_commit_mode: Option<Option<SingleUseCommitMode>>,
    /// Optional replacement consumed single-use input-slot set.
    pub consumed_single_use_input_slots: Option<BTreeSet<DeliveryStageInputSlot>>,
    /// Optional replacement emitted output-slot form map.
    pub output_slots: Option<BTreeMap<DeliveryStageOutputSlot, DeliveryStageOutputSlotForm>>,
    /// Optional replacement emitted output-slot custody-mode map.
    pub output_custody_modes: Option<BTreeMap<DeliveryStageOutputSlot, OutputSlotCustodyMode>>,
    /// Optional replacement provenance-filtered output inheritances.
    pub output_inheritances: Option<BTreeSet<DeliveryStageOutputInheritance>>,
}

/// Builds a valid [`DeliveryStageOutputForms`] matching the admitted output of the default priced `ChainPq` `Mint` fixture.
#[must_use]
pub fn build_delivery_stage_output_forms(
    overrides: DeliveryStageOutputFormsOverrides,
) -> DeliveryStageOutputForms {
    let mint = build_mint_delivery_form(Default::default());
    DeliveryStageOutputForms {
        member_id: overrides
            .member_id
            .unwrap_or(DeliveryStageIdentifier::SettlementDelivery),
        admitted_form: overrides
            .admitted_form
            .unwrap_or(DeliveryStageFormDescriptor::Mint(mint)),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        release_form: overrides
            .release_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        finality: overrides
            .finality
            .unwrap_or_else(|| build_delivery_stage_finality_declaration(Default::default())),
        verified_verifier_form: overrides
            .verified_verifier_form
            .unwrap_or(Some(mint.verifier_form())),
        principal_form: overrides
            .principal_form
            .unwrap_or(mint.chain_forms().principal_form()),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or(mint.chain_forms().entitlement_form()),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(Some(mint.pq_anchor_form())),
        single_use_commit_mode: overrides
            .single_use_commit_mode
            .unwrap_or(Some(mint.single_use_commit_mode())),
        consumed_single_use_input_slots: overrides.consumed_single_use_input_slots.unwrap_or_else(
            || {
                BTreeSet::from([
                    DeliveryStageInputSlot::IssuanceSecret,
                    DeliveryStageInputSlot::ReissueWitness,
                    DeliveryStageInputSlot::WrapCoins,
                    DeliveryStageInputSlot::SignedIntent,
                ])
            },
        ),
        output_slots: overrides.output_slots.unwrap_or_else(|| {
            BTreeMap::from([
                (
                    DeliveryStageOutputSlot::DeliveredEnvelope,
                    DeliveryStageOutputSlotForm::DeliveredEnvelope(mint.envelope_form()),
                ),
                (
                    DeliveryStageOutputSlot::DeliveryStatement,
                    DeliveryStageOutputSlotForm::DeliveryStatement(mint.statement_form()),
                ),
                (
                    DeliveryStageOutputSlot::DeliveryProof,
                    DeliveryStageOutputSlotForm::DeliveryProof(mint.proof_form()),
                ),
                (
                    DeliveryStageOutputSlot::SettledInterval,
                    DeliveryStageOutputSlotForm::SettledInterval(
                        IntervalIndexFormDescriptor::GenesisZero,
                    ),
                ),
                (
                    DeliveryStageOutputSlot::SettledPaymentAsset,
                    DeliveryStageOutputSlotForm::SettledPaymentAsset(
                        PaymentAssetIdFormDescriptor::Caip19Native,
                    ),
                ),
            ])
        }),
        output_custody_modes: overrides.output_custody_modes.unwrap_or_else(|| {
            BTreeMap::from([
                (
                    DeliveryStageOutputSlot::DeliveredEnvelope,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
                (
                    DeliveryStageOutputSlot::DeliveryStatement,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
                (
                    DeliveryStageOutputSlot::DeliveryProof,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
                (
                    DeliveryStageOutputSlot::SettledInterval,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
                (
                    DeliveryStageOutputSlot::SettledPaymentAsset,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
            ])
        }),
        output_inheritances: overrides.output_inheritances.unwrap_or_else(|| {
            BTreeSet::from([build_delivery_stage_output_inheritance(Default::default())])
        }),
    }
}

/// Production-typed function mock matching [`super::DeliveryStageAcceptanceFn`], returning `Ok(build_delivery_stage_output_forms(Default::default()))`.
pub fn mock_admit_delivery_stage_composition(
    _declaration: &DeliveryStageMemberDeclaration,
    _params: DeliveryStagePlanParams,
    _input_forms: DeliveryStageInputForms,
) -> DeliveryStageAcceptanceReturn {
    Ok(build_delivery_stage_output_forms(Default::default()))
}
