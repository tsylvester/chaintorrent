//! Unit tests for `ReplacementDelivery` and member-table accepted/emitted refusal checks in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageMemberDeclarationOverrides,
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
    ClaimStagePlanParametersOverrides, ParameterSetLifecycleAction, SidecarMutationPolicy,
    build_claim_stage_member_declaration, build_claim_stage_plan_parameters,
};

use super::admit_claim_stage_composition;
use super::interface::ClaimStageCompositionRefusal;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageInputFormsOverrides,
    build_claim_stage_acceptance_plan_params, build_claim_stage_input_forms,
};

/// Covers: IC-05, CD-06, BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED, BRANCH-ADMIT-INPUT-FORM-NOT-ACCEPTED, BRANCH-ADMIT-OUTPUT-FORM-NOT-EMITTED
/// Contract: ReplaceCredential refuses all nine ordered ReplacementDelivery invariants (including statements whose credential form matches but disallow Replacement); member-table verification refuses any valid input form absent from declaration.accepted_input_forms() and any computed output form absent from declaration.emitted_output_forms().
/// Arrange: ReplaceCredential inputs mutating each of the nine ReplacementDelivery checks (plus an AlternativeDDualEntitlement transfer statement), and ClaimEscrow declarations missing an accepted input descriptor or an emitted output descriptor.
/// Act: call admit_claim_stage_composition for each case.
/// Assert: returns exact whole-error ReplacementDelivery and member-table refusal variants.
#[test]
fn refuses_all_nine_replacement_delivery_invariants_and_member_table_mismatches() {
    // Arrange
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let decl_replace = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::ReplaceCredential),
        ..Default::default()
    });
    let plan_replace =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::ReplaceCredential),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            wired_inner_capabilities: Some(decl_replace.inner_capabilities().clone()),
            ..Default::default()
        });
    let plan_replace_dual =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::ReplaceCredential),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            wired_inner_capabilities: Some(decl_replace.inner_capabilities().clone()),
            ..Default::default()
        });
    let base_replace_slots = BTreeMap::from([
        (
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                action_kind: IntentActionKind::Replace,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        ),
        (
            ClaimStageInputSlot::EscrowHashCard,
            ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Public,
            },
        ),
        (
            ClaimStageInputSlot::ClaimantParameterSet,
            ClaimStageInputFormDescriptor::ClaimantParameterSet {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
            },
        ),
    ]);

    let replacement_cases = [
        (
            "invalid_delivery_purpose",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Mint,
            },
            ClaimStageCompositionRefusal::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Mint,
            },
        ),
        (
            "invalid_interval_form",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::GenesisZero,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::InvalidReplacementIntervalForm {
                actual_form: IntervalIndexFormDescriptor::GenesisZero,
            },
        ),
        (
            "entitlement_form_mismatch",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::ReplacementEntitlementFormMismatch {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            },
        ),
        (
            "credential_form_mismatch",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat3Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::ReplacementCredentialFormMismatch {
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "statement_credential_form_mismatch",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::ReplacementStatementFormMismatch {
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_statement_form:
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
            },
        ),
        (
            "proof_form_mismatch",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::ReplacementProofFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            },
        ),
        (
            "envelope_form_mismatch",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::ReplacementEnvelopeFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            },
        ),
        (
            "wrap_coins_form_mismatch",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::ReplacementWrapCoinsFormMismatch {
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                expected_wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                actual_wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
        ),
        (
            "witness_form_mismatch",
            "BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED",
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                purpose: DeliveryPurpose::Replacement,
            },
            ClaimStageCompositionRefusal::ReplacementWitnessFormMismatch {
                expected_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                actual_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            },
        ),
    ];

    let mut transfer_statement_slots = base_replace_slots.clone();
    transfer_statement_slots.insert(
        ClaimStageInputSlot::ClaimantParameterSet,
        ClaimStageInputFormDescriptor::ClaimantParameterSet {
            parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
        },
    );
    transfer_statement_slots.insert(
        ClaimStageInputSlot::ReplacementDelivery,
        ClaimStageInputFormDescriptor::ReplacementDelivery {
            statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            proof_form: DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            envelope_form: EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
            wrap_coins_form: WrapCoinsFormDescriptor::AlternativeDDualEntitlement,
            witness_form: ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint,
            credential_form: CredentialProductFormDescriptor::AlternativeDDualEntitlement,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            purpose: DeliveryPurpose::Replacement,
        },
    );
    let transfer_statement_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(transfer_statement_slots),
    });

    let decl_claim =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_claim = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );
    let mut unaccepted_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    let unaccepted_param_set = ClaimStageInputFormDescriptor::ClaimantParameterSet {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
        digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
    };
    unaccepted_slots.insert(
        ClaimStageInputSlot::ClaimantParameterSet,
        unaccepted_param_set,
    );
    let unaccepted_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(unaccepted_slots),
    });

    let mut accepted_cat3 = decl_claim.accepted_input_forms().clone();
    accepted_cat3
        .entry(ClaimStageInputSlot::ClaimantParameterSet)
        .or_default()
        .insert(unaccepted_param_set);
    let decl_missing_output =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            accepted_input_forms: Some(accepted_cat3),
            ..Default::default()
        });
    let mut cat3_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    cat3_slots.insert(
        ClaimStageInputSlot::ClaimantParameterSet,
        unaccepted_param_set,
    );
    let cat3_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(cat3_slots),
    });

    // Act
    for (case_name, branch_tag, replacement_desc, expected_err) in replacement_cases {
        let mut slots = base_replace_slots.clone();
        slots.insert(ClaimStageInputSlot::ReplacementDelivery, replacement_desc);
        let result = admit_claim_stage_composition(
            &decl_replace,
            &plan_replace,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }

    let transfer_statement_result = admit_claim_stage_composition(
        &decl_replace,
        &plan_replace_dual,
        &transfer_statement_inputs,
    );
    let unaccepted_result =
        admit_claim_stage_composition(&decl_claim, &plan_claim, &unaccepted_inputs);
    let missing_output_result =
        admit_claim_stage_composition(&decl_missing_output, &plan_claim, &cat3_inputs);

    // Assert
    assert_eq!(
        transfer_statement_result,
        Err(
            ClaimStageCompositionRefusal::ReplacementStatementFormMismatch {
                expected_credential_form: CredentialForm::AlternativeDDualEntitlement,
                actual_statement_form:
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            }
        )
    );
    assert_eq!(
        unaccepted_result,
        Err(
            ClaimStageCompositionRefusal::InputFormNotAcceptedByDeclaration {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                actual_form: unaccepted_param_set,
            }
        )
    );
    assert_eq!(
        missing_output_result,
        Err(
            ClaimStageCompositionRefusal::OutputFormNotEmittedByDeclaration {
                slot: ClaimStageOutputSlot::AuthorityReceipt,
                computed_form: ClaimStageOutputFormDescriptor::AuthorityReceipt {
                    voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                    execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    outcome_record_version: SettlementOutcomeRecordVersion::V1,
                },
            }
        )
    );
} // refuses_all_nine_replacement_delivery_invariants_and_member_table_mismatches
