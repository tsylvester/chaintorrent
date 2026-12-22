//! Unit tests for admitted `AddSidecar` and `RetireParameterSet` output-form computation in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ClaimStageInheritedProperty, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageMemberDeclarationOverrides, ClaimStageOperation, ClaimStageOutputFormDescriptor,
    ClaimStageOutputInheritanceOverrides, ClaimStageOutputSlot, ClaimStagePlanParametersOverrides,
    ParameterSetLifecycleAction, SidecarMutationPolicy, build_claim_stage_member_declaration,
    build_claim_stage_output_inheritance, build_claim_stage_plan_parameters,
};

use super::admit_claim_stage_composition;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageInputFormsOverrides,
    ClaimStageOutputFormsOverrides, build_claim_stage_acceptance_plan_params,
    build_claim_stage_input_forms, build_claim_stage_output_forms,
};

/// Covers: IC-05, PC-05, CD-06, LC-09, X33, BRANCH-ADMIT-ADD-SIDECAR, BRANCH-ADMIT-RETIRE-PARAMETER-SET
/// Contract: admit_claim_stage_composition computes AddedSidecar with AppendForNewlyLiveSet on AddSidecar and RetiredParameterSet with RetireWhenZeroLiveEntitlements on RetireParameterSet, consuming only Intent as single-use.
/// Arrange: canonical declarations, plan params, and aligned input bundles for AddSidecar and RetireParameterSet.
/// Act: call admit_claim_stage_composition for both operations.
/// Assert: returned ClaimStageOutputForms match exact output slots, custody modes, consumed single-use set {Intent}, and independently stated active inheritances.
#[test]
fn admits_add_sidecar_and_retire_parameter_set() {
    // Arrange
    let decl_add = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::AddSidecar),
        ..Default::default()
    });
    let plan_add =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::AddSidecar),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            wired_inner_capabilities: Some(decl_add.inner_capabilities().clone()),
            ..Default::default()
        });
    let sidecar_locator = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let inputs_add = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(BTreeMap::from([
            (
                ClaimStageInputSlot::Intent,
                ClaimStageInputFormDescriptor::Intent {
                    intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    caip2_namespace: Caip2ChainNamespace::ChainPq,
                    action_kind: IntentActionKind::AddSidecar,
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
                    geometry_form: PieceGeometryForm::EvmAbi {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        extent_width: ExtentWireWidth::TwoFiftySix,
                    },
                    plaintext_disclosure: PlaintextRootDisclosureMode::Public,
                },
            ),
            (
                ClaimStageInputSlot::SidecarBundle,
                ClaimStageInputFormDescriptor::SidecarBundle {
                    sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                    capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                    sidecar_root_form: MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    sidecar_locator_form: sidecar_locator,
                    mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                },
            ),
        ])),
    });

    let decl_retire = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::RetireParameterSet),
        ..Default::default()
    });
    let plan_retire =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::RetireParameterSet),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
                    parameter_set_lifecycle_action: Some(
                        ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                    ),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            wired_inner_capabilities: Some(decl_retire.inner_capabilities().clone()),
            ..Default::default()
        });
    let inputs_retire = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(BTreeMap::from([
            (
                ClaimStageInputSlot::Intent,
                ClaimStageInputFormDescriptor::Intent {
                    intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    caip2_namespace: Caip2ChainNamespace::ChainPq,
                    action_kind: IntentActionKind::RetireParameterSet,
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
                    geometry_form: PieceGeometryForm::EvmAbi {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        extent_width: ExtentWireWidth::TwoFiftySix,
                    },
                    plaintext_disclosure: PlaintextRootDisclosureMode::Public,
                },
            ),
        ])),
    });

    // Act
    let add_result = admit_claim_stage_composition(&decl_add, &plan_add, &inputs_add);
    let retire_result = admit_claim_stage_composition(&decl_retire, &plan_retire, &inputs_retire);

    // Assert
    assert_eq!(
        add_result,
        Ok(build_claim_stage_output_forms(
            ClaimStageOutputFormsOverrides {
                operation: Some(ClaimStageOperation::AddSidecar),
                consumed_single_use_input_slots: Some(BTreeSet::from([
                    ClaimStageInputSlot::Intent
                ])),
                output_slots: Some(BTreeMap::from([(
                    ClaimStageOutputSlot::AddedSidecar,
                    ClaimStageOutputFormDescriptor::AddedSidecar {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        sidecar_root_form: MerkleRootForm::Sidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        sidecar_locator_form: sidecar_locator,
                        mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                    },
                )])),
                output_custody_modes: Some(BTreeMap::from([(
                    ClaimStageOutputSlot::AddedSidecar,
                    OutputSlotCustodyMode::PublicMultiUse,
                )])),
                output_inheritances: Some(BTreeSet::from([
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::AddedSidecar),
                        source_input_slot: Some(ClaimStageInputSlot::Intent),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::ChainAndPrincipalForm,
                        ),
                    }),
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::AddedSidecar),
                        source_input_slot: Some(ClaimStageInputSlot::EscrowHashCard),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::UnchangedCiphertextRoot,
                        ),
                    }),
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::AddedSidecar),
                        source_input_slot: Some(ClaimStageInputSlot::SidecarBundle),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::LiveParameterSetCoverage,
                        ),
                    }),
                ])),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        retire_result,
        Ok(build_claim_stage_output_forms(
            ClaimStageOutputFormsOverrides {
                operation: Some(ClaimStageOperation::RetireParameterSet),
                consumed_single_use_input_slots: Some(BTreeSet::from([
                    ClaimStageInputSlot::Intent
                ])),
                output_slots: Some(BTreeMap::from([(
                    ClaimStageOutputSlot::RetiredParameterSet,
                    ClaimStageOutputFormDescriptor::RetiredParameterSet {
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        lifecycle_action:
                            ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        outcome_record_version: SettlementOutcomeRecordVersion::V1,
                    },
                )])),
                output_custody_modes: Some(BTreeMap::from([(
                    ClaimStageOutputSlot::RetiredParameterSet,
                    OutputSlotCustodyMode::PublicMultiUse,
                )])),
                output_inheritances: Some(BTreeSet::from([
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::RetiredParameterSet),
                        source_input_slot: Some(ClaimStageInputSlot::Intent),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::ChainAndPrincipalForm,
                        ),
                    }),
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::RetiredParameterSet),
                        source_input_slot: Some(ClaimStageInputSlot::EscrowHashCard),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::EscrowCredentialContinuity,
                        ),
                    }),
                ])),
                ..Default::default()
            }
        ))
    );
} // admits_add_sidecar_and_retire_parameter_set
