//! Unit tests for input-slot key alignment, missing/unexpected slot checks, shared `Intent` checks, and shared `EscrowHashCard` checks in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageMemberDeclarationOverrides,
    ClaimStageOperation, ClaimStagePlanParametersOverrides, IssuanceHandoverPolicy,
    ParameterSetLifecycleAction, SidecarMutationPolicy, build_claim_stage_member_declaration,
    build_claim_stage_plan_parameters,
};

use super::admit_claim_stage_composition;
use super::interface::ClaimStageCompositionRefusal;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageInputFormsOverrides,
    build_claim_stage_acceptance_plan_params, build_claim_stage_input_forms,
};

/// Covers: IC-05, PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, BRANCH-ADMIT-INPUT-SLOT-KEY-MISMATCH, BRANCH-ADMIT-MISSING-INPUT-SLOT, BRANCH-ADMIT-UNEXPECTED-INPUT-SLOT
/// Contract: admit_claim_stage_composition refuses mismatched map keys before missing-slot checks, refuses earliest missing required slot in ascending Ord order, and refuses extraneous or handover-when-disabled slots.
/// Arrange: ClaimEscrow and RetireParameterSet declarations with misaligned key, omitted required slots (including handover enabled), and extraneous handover-when-disabled and cross-operation slots.
/// Act: invoke admit_claim_stage_composition for each slot-bundle error case.
/// Assert: returns exact InputSlotKeyMismatch, MissingRequiredInputSlot, and UnexpectedInputSlot errors.
#[test]
fn refuses_input_slot_key_mismatch_missing_slot_and_unexpected_slot() {
    // Arrange
    let decl_claim =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_claim = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );

    let mut bad_key_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    bad_key_slots.insert(
        ClaimStageInputSlot::Intent,
        ClaimStageInputFormDescriptor::ClaimantPqAnchor {
            pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            signer_scheme: SignatureSchemeId::MlDsa87,
        },
    );
    let bad_key_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(bad_key_slots),
    });

    let mut missing_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    missing_slots.remove(&ClaimStageInputSlot::ClaimantPqAnchor);
    missing_slots.remove(&ClaimStageInputSlot::EscrowHashCard);
    let missing_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(missing_slots),
    });

    let plan_handover =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let default_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());

    let mut unexpected_handover_slots = default_inputs.slots.clone();
    unexpected_handover_slots.insert(
        ClaimStageInputSlot::HandoverSecret,
        ClaimStageInputFormDescriptor::HandoverSecret {
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            secret_material_kind: SecretMaterialKind::IssuanceSecret,
            secret_custody_class: SecretCustodyClass::CustodyProtected,
            single_use_scope: SingleUseScope::AssetScope,
            handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        },
    );
    let unexpected_handover_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(unexpected_handover_slots),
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
                    ..Default::default()
                },
            )),
            wired_inner_capabilities: Some(decl_retire.inner_capabilities().clone()),
            ..Default::default()
        });
    let mut extra_retire_slots = BTreeMap::new();
    extra_retire_slots.insert(
        ClaimStageInputSlot::Intent,
        default_inputs.slots[&ClaimStageInputSlot::Intent],
    );
    extra_retire_slots.insert(
        ClaimStageInputSlot::EscrowHashCard,
        default_inputs.slots[&ClaimStageInputSlot::EscrowHashCard],
    );
    extra_retire_slots.insert(
        ClaimStageInputSlot::ClaimantPqAnchor,
        default_inputs.slots[&ClaimStageInputSlot::ClaimantPqAnchor],
    );
    let extra_retire_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(extra_retire_slots),
    });

    // Act
    let bad_key_result = admit_claim_stage_composition(&decl_claim, &plan_claim, &bad_key_inputs);
    let missing_result = admit_claim_stage_composition(&decl_claim, &plan_claim, &missing_inputs);
    let missing_handover_result =
        admit_claim_stage_composition(&decl_claim, &plan_handover, &default_inputs);
    let unexpected_handover_result =
        admit_claim_stage_composition(&decl_claim, &plan_claim, &unexpected_handover_inputs);
    let extra_retire_result =
        admit_claim_stage_composition(&decl_retire, &plan_retire, &extra_retire_inputs);

    // Assert
    assert_eq!(
        bad_key_result,
        Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::Intent,
            descriptor_slot: ClaimStageInputSlot::ClaimantPqAnchor,
        })
    );
    assert_eq!(
        missing_result,
        Err(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::ClaimantPqAnchor,
        })
    );
    assert_eq!(
        missing_handover_result,
        Err(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::HandoverSecret,
        })
    );
    assert_eq!(
        unexpected_handover_result,
        Err(ClaimStageCompositionRefusal::UnexpectedInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::HandoverSecret,
        })
    );
    assert_eq!(
        extra_retire_result,
        Err(ClaimStageCompositionRefusal::UnexpectedInputSlot {
            operation: ClaimStageOperation::RetireParameterSet,
            slot: ClaimStageInputSlot::ClaimantPqAnchor,
        })
    );
} // refuses_input_slot_key_mismatch_missing_slot_and_unexpected_slot

/// Covers: IC-05, PC-03, X33, BRANCH-ADMIT-INTENT-REFUSED
/// Contract: admit_claim_stage_composition checks Intent replay_mode, single_use_material_kind, caip2_namespace, intent_form.caip2_namespace(), and action_kind in exact order.
/// Arrange: ClaimEscrow inputs overriding the Intent slot with each of the five refusal conditions.
/// Act: call admit_claim_stage_composition for each malformed Intent descriptor.
/// Assert: returns exact InvalidReplayKeyingMode, InvalidSingleUseMaterialKind, IntentChainNamespaceMismatch (for both field and form disagreement), and IntentActionMismatch errors.
#[test]
fn refuses_invalid_intent_replay_single_use_namespace_and_action() {
    // Arrange
    let decl =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );

    let intent_cases = [
        (
            "intent_invalid_replay_mode",
            "BRANCH-ADMIT-INTENT-REFUSED",
            ClaimStageInputFormDescriptor::Intent {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                action_kind: IntentActionKind::ClaimEscrow,
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
            ClaimStageCompositionRefusal::InvalidReplayKeyingMode {
                slot: ClaimStageInputSlot::Intent,
                expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
        ),
        (
            "intent_invalid_single_use_kind",
            "BRANCH-ADMIT-INTENT-REFUSED",
            ClaimStageInputFormDescriptor::Intent {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                action_kind: IntentActionKind::ClaimEscrow,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
            ClaimStageCompositionRefusal::InvalidSingleUseMaterialKind {
                slot: ClaimStageInputSlot::Intent,
                expected_kind: PublicSingleUseMaterialKind::SignedIntent,
                actual_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
        ),
        (
            "intent_field_namespace_mismatch",
            "BRANCH-ADMIT-INTENT-REFUSED",
            ClaimStageInputFormDescriptor::Intent {
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                action_kind: IntentActionKind::ClaimEscrow,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
            ClaimStageCompositionRefusal::IntentChainNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::ChainPq,
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                actual_namespace: Caip2ChainNamespace::Eip155,
            },
        ),
        (
            "intent_form_namespace_mismatch",
            "BRANCH-ADMIT-INTENT-REFUSED",
            ClaimStageInputFormDescriptor::Intent {
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                action_kind: IntentActionKind::ClaimEscrow,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
            ClaimStageCompositionRefusal::IntentChainNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::ChainPq,
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                actual_namespace: Caip2ChainNamespace::Eip155,
            },
        ),
        (
            "intent_action_mismatch",
            "BRANCH-ADMIT-INTENT-REFUSED",
            ClaimStageInputFormDescriptor::Intent {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                action_kind: IntentActionKind::AddSidecar,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
            ClaimStageCompositionRefusal::IntentActionMismatch {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_action: IntentActionKind::ClaimEscrow,
                actual_action: IntentActionKind::AddSidecar,
            },
        ),
    ];

    // Act
    for (case_name, branch_tag, intent_desc, expected_err) in intent_cases {
        let mut slots =
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
        slots.insert(ClaimStageInputSlot::Intent, intent_desc);
        let result = admit_claim_stage_composition(
            &decl,
            &plan,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }
} // refuses_invalid_intent_replay_single_use_namespace_and_action

/// Covers: IC-05, PC-03, PC-04, PC-05, CD-06, LC-09, BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED
/// Contract: admit_claim_stage_composition evaluates EscrowHashCard posture parity, disclosure admission, FirstFinderEscrow requirement on ClaimEscrow, chain-forms parity, release compatibility-set statement admission, ChainPq classical exclusion, and confidential disclosure ChainPq-lattice restriction in exact order.
/// Arrange: ClaimEscrow (ChainPq) and RetireParameterSet (Eip155/DualStage) plans with EscrowHashCard descriptors triggering each of the seven ordered refusals.
/// Act: invoke admit_claim_stage_composition for each case.
/// Assert: returns exact whole-error EscrowHashCard refusal variants.
#[test]
fn refuses_all_seven_escrow_hash_card_invariants_in_order() {
    // Arrange
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let decl_claim =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_claim_pq = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );
    let plan_claim_dual_pq =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            ..Default::default()
        });

    let claim_cases = [
        (
            "hash_card_posture_mismatch",
            "BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED",
            &plan_claim_pq,
            ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Public,
            },
            ClaimStageCompositionRefusal::EscrowHashCardPostureMismatch {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
        ),
        (
            "hash_card_disclosure_disallowed_by_form",
            "BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED",
            &plan_claim_pq,
            ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Keyed,
            },
            ClaimStageCompositionRefusal::EscrowHashCardDisclosureDisallowed {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
        ),
        (
            "claim_escrow_requires_first_finder_card",
            "BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED",
            &plan_claim_pq,
            ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form:
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Public,
            },
            ClaimStageCompositionRefusal::ClaimEscrowRequiresFirstFinderEscrowCard {
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
        ),
        (
            "hash_card_chain_forms_mismatch",
            "BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED",
            &plan_claim_pq,
            ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Public,
            },
            ClaimStageCompositionRefusal::EscrowHashCardChainMismatch {
                plan_namespace: Caip2ChainNamespace::ChainPq,
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        ),
        (
            "release_form_disallows_classical_statement",
            "BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED",
            &plan_claim_pq,
            ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Public,
            },
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
        (
            "chain_pq_disallows_classical_statement",
            "BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED",
            &plan_claim_dual_pq,
            ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Public,
            },
            ClaimStageCompositionRefusal::ChainFormsDisallowsStatementForm {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
    ];

    let decl_retire = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::RetireParameterSet),
        ..Default::default()
    });
    let plan_retire_evm =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::RetireParameterSet),
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
                    parameter_set_lifecycle_action: Some(
                        ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                    ),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            wired_inner_capabilities: Some(decl_retire.inner_capabilities().clone()),
            ..Default::default()
        });
    let confidential_on_evm = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(BTreeMap::from([
            (
                ClaimStageInputSlot::Intent,
                ClaimStageInputFormDescriptor::Intent {
                    intent_form: SignedIntentFormDescriptor::EvmEip712,
                    caip2_namespace: Caip2ChainNamespace::Eip155,
                    action_kind: IntentActionKind::RetireParameterSet,
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
                },
            ),
            (
                ClaimStageInputSlot::EscrowHashCard,
                ClaimStageInputFormDescriptor::EscrowHashCard {
                    hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    chain_forms: SuiteChainFormsIdentifier::Evm,
                    authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                    geometry_form,
                    plaintext_disclosure: PlaintextRootDisclosureMode::Absent,
                },
            ),
        ])),
    });

    // Act
    for (case_name, branch_tag, plan, escrow_desc, expected_err) in claim_cases {
        let mut slots =
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
        slots.insert(ClaimStageInputSlot::EscrowHashCard, escrow_desc);
        let result = admit_claim_stage_composition(
            &decl_claim,
            plan,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }

    let confidential_evm_result =
        admit_claim_stage_composition(&decl_retire, &plan_retire_evm, &confidential_on_evm);

    // Assert
    assert_eq!(
        confidential_evm_result,
        Err(
            ClaimStageCompositionRefusal::EscrowHashCardDisclosureDisallowed {
                hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                disclosure_mode: PlaintextRootDisclosureMode::Absent,
            }
        )
    );
} // refuses_all_seven_escrow_hash_card_invariants_in_order
