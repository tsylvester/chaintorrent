//! Unit tests for posture, finality, inner-capability, slot-structure, handover-pairing, inheritance, mandatory-relation, and valid construction branches of [`super::ClaimStageMemberDeclaration::try_new`].

use std::collections::{BTreeMap, BTreeSet};

use super::interface::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageDeclarationError,
    ClaimStageFinalityMode, ClaimStageIdentifier, ClaimStageInheritedProperty,
    ClaimStageInnerCapability, ClaimStageInputSlot, ClaimStageMemberDeclaration,
    ClaimStageOperation, ClaimStageOutputInheritance, ClaimStageOutputSlot,
};
use super::mock::{
    ClaimStageMemberDeclarationConstructorParamsOverrides, ClaimStageMemberDeclarationOverrides,
    build_claim_stage_member_declaration, build_claim_stage_member_declaration_constructor_params,
};

/// Covers: PC-03, BRANCH-DECLARATION-NON-IRREVERSIBLE-REFUSED, BRANCH-DECLARATION-POST-EFFECT-REFUSAL-INCONSISTENT, BRANCH-DECLARATION-FINALITY-OR-CRASH-POLICY-EMPTY, BRANCH-DECLARATION-POST-EFFECT-REFUSAL-REQUIRES-COMPENSABLE, BRANCH-DECLARATION-FINALIZER-RETRY-WITHOUT-COMPENSABLE, BRANCH-DECLARATION-MISSING-IDEMPOTENCY-CAPABILITY
/// Contract: ClaimStageMemberDeclaration::try_new refuses non-irreversible declarations, inconsistent post-effect refusal flags, empty finality/crash sets, missing KeyFencedCustodyReplay, non-Compensable finality under post-effect refusal, IdempotentFinalizerRetry without Compensable, and missing IdempotencyStore inner capability.
/// Arrange: valid constructor params mutated independently for each posture, finality, crash-policy, and capability violation.
/// Act: invoke ClaimStageMemberDeclaration::try_new on each mutated fixture.
/// Assert: each invocation fails with its exact ClaimStageDeclarationError variant.
#[test]
fn member_declaration_refuses_invalid_posture_finality_crash_policy_and_capability() {
    // Arrange
    let non_irreversible = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            performs_irreversible_effect: Some(false),
            ..Default::default()
        },
    );
    let post_effect_without_cap = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            can_raise_post_admission_refusal: Some(false),
            refusal_can_follow_own_effect: Some(true),
            ..Default::default()
        },
    );
    let empty_finality = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            admitted_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_crash = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            admitted_crash_repetition_policies: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let missing_custody_replay = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            admitted_crash_repetition_policies: Some(BTreeSet::from([
                ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            ])),
            ..Default::default()
        },
    );
    let post_effect_with_terminal = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            refusal_can_follow_own_effect: Some(true),
            admitted_finality_modes: Some(BTreeSet::from([
                ClaimStageFinalityMode::Compensable,
                ClaimStageFinalityMode::Terminal,
            ])),
            ..Default::default()
        },
    );
    let finalizer_retry_without_compensable =
        build_claim_stage_member_declaration_constructor_params(
            ClaimStageMemberDeclarationConstructorParamsOverrides {
                refusal_can_follow_own_effect: Some(false),
                admitted_finality_modes: Some(BTreeSet::from([ClaimStageFinalityMode::Resumable])),
                admitted_crash_repetition_policies: Some(BTreeSet::from([
                    ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
                    ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                ])),
                ..Default::default()
            },
        );
    let missing_idempotency = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            inner_capabilities: Some(BTreeSet::from([ClaimStageInnerCapability::ChainLedger])),
            ..Default::default()
        },
    );

    // Act
    let non_irreversible_result = ClaimStageMemberDeclaration::try_new(non_irreversible);
    let post_effect_without_cap_result =
        ClaimStageMemberDeclaration::try_new(post_effect_without_cap);
    let empty_finality_result = ClaimStageMemberDeclaration::try_new(empty_finality);
    let empty_crash_result = ClaimStageMemberDeclaration::try_new(empty_crash);
    let missing_custody_replay_result =
        ClaimStageMemberDeclaration::try_new(missing_custody_replay);
    let post_effect_with_terminal_result =
        ClaimStageMemberDeclaration::try_new(post_effect_with_terminal);
    let finalizer_retry_without_compensable_result =
        ClaimStageMemberDeclaration::try_new(finalizer_retry_without_compensable);
    let missing_idempotency_result = ClaimStageMemberDeclaration::try_new(missing_idempotency);

    // Assert
    assert_eq!(
        non_irreversible_result,
        Err(ClaimStageDeclarationError::NonIrreversibleWriteStageRefused)
    );
    assert_eq!(
        post_effect_without_cap_result,
        Err(ClaimStageDeclarationError::PostEffectRefusalWithoutRefusalCapability)
    );
    assert_eq!(
        empty_finality_result,
        Err(ClaimStageDeclarationError::EmptyAdmittedFinalityModes)
    );
    assert_eq!(
        empty_crash_result,
        Err(ClaimStageDeclarationError::EmptyAdmittedCrashRepetitionPolicies)
    );
    assert_eq!(
        missing_custody_replay_result,
        Err(ClaimStageDeclarationError::MissingKeyFencedCustodyReplayPolicy)
    );
    assert_eq!(
        post_effect_with_terminal_result,
        Err(
            ClaimStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                non_compensable_mode: ClaimStageFinalityMode::Terminal,
            }
        )
    );
    assert_eq!(
        finalizer_retry_without_compensable_result,
        Err(ClaimStageDeclarationError::FinalizerRetryWithoutCompensableFinality)
    );
    assert_eq!(
        missing_idempotency_result,
        Err(ClaimStageDeclarationError::MissingIdempotencyStoreInnerCapability)
    );
} // member_declaration_refuses_invalid_posture_finality_crash_policy_and_capability

/// Covers: PC-03, PC-05, CD-06, LC-09, BRANCH-DECLARATION-INPUT-SLOTS-INVALID, BRANCH-DECLARATION-OUTPUT-SLOTS-INVALID
/// Contract: ClaimStageMemberDeclaration::try_new refuses empty input/output maps, empty slot form sets, slot-to-form mismatches, and omitted operation-mandatory input or output slots.
/// Arrange: valid constructor params mutated for empty maps, empty slot sets, mismatched slot keys, and missing mandatory input/output slots.
/// Act: invoke ClaimStageMemberDeclaration::try_new on each malformed slot map.
/// Assert: each fails with its exact Empty*, InputFormSlotMismatch, OutputFormSlotMismatch, or MissingRequired*Slot error.
#[test]
fn member_declaration_refuses_empty_mismatched_and_missing_input_or_output_slots() {
    // Arrange
    let default_params =
        build_claim_stage_member_declaration_constructor_params(Default::default());
    let default_inputs = default_params.accepted_input_forms;
    let default_outputs = default_params.emitted_output_forms;

    let mut empty_input_slot_map = default_inputs.clone();
    empty_input_slot_map.insert(ClaimStageInputSlot::Voucher, BTreeSet::new());
    let empty_input_slot = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(empty_input_slot_map),
            ..Default::default()
        },
    );

    let mut mismatched_input_map = default_inputs.clone();
    let intent_forms = mismatched_input_map[&ClaimStageInputSlot::Intent].clone();
    mismatched_input_map.insert(ClaimStageInputSlot::Voucher, intent_forms);
    let mismatched_input = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(mismatched_input_map),
            ..Default::default()
        },
    );

    let mut missing_input_map = default_inputs;
    missing_input_map.remove(&ClaimStageInputSlot::VerifierKey);
    let missing_input = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(missing_input_map),
            ..Default::default()
        },
    );

    let mut empty_output_slot_map = default_outputs.clone();
    empty_output_slot_map.insert(ClaimStageOutputSlot::AuthorityReceipt, BTreeSet::new());
    let empty_output_slot = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_forms: Some(empty_output_slot_map),
            ..Default::default()
        },
    );

    let mut mismatched_output_map = default_outputs.clone();
    let handover_out = mismatched_output_map[&ClaimStageOutputSlot::HandoverAcceptance].clone();
    mismatched_output_map.insert(ClaimStageOutputSlot::AuthorityReceipt, handover_out);
    let mismatched_output = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_forms: Some(mismatched_output_map),
            ..Default::default()
        },
    );

    let mut missing_output_map = default_outputs;
    missing_output_map.remove(&ClaimStageOutputSlot::AuthorityReceipt);
    let missing_output = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_forms: Some(missing_output_map),
            ..Default::default()
        },
    );

    let empty_inputs = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(BTreeMap::new()),
            ..Default::default()
        },
    );
    let empty_outputs = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_forms: Some(BTreeMap::new()),
            ..Default::default()
        },
    );

    // Act
    let empty_inputs_result = ClaimStageMemberDeclaration::try_new(empty_inputs);
    let empty_input_slot_result = ClaimStageMemberDeclaration::try_new(empty_input_slot);
    let mismatched_input_result = ClaimStageMemberDeclaration::try_new(mismatched_input);
    let missing_input_result = ClaimStageMemberDeclaration::try_new(missing_input);
    let empty_outputs_result = ClaimStageMemberDeclaration::try_new(empty_outputs);
    let empty_output_slot_result = ClaimStageMemberDeclaration::try_new(empty_output_slot);
    let mismatched_output_result = ClaimStageMemberDeclaration::try_new(mismatched_output);
    let missing_output_result = ClaimStageMemberDeclaration::try_new(missing_output);

    // Assert
    assert_eq!(
        empty_inputs_result,
        Err(ClaimStageDeclarationError::EmptyAcceptedInputForms)
    );
    assert_eq!(
        empty_input_slot_result,
        Err(ClaimStageDeclarationError::EmptyInputSlotFormSet {
            slot: ClaimStageInputSlot::Voucher,
        })
    );
    assert_eq!(
        mismatched_input_result,
        Err(ClaimStageDeclarationError::InputFormSlotMismatch {
            expected_slot: ClaimStageInputSlot::Voucher,
            actual_slot: ClaimStageInputSlot::Intent,
        })
    );
    assert_eq!(
        missing_input_result,
        Err(ClaimStageDeclarationError::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::VerifierKey,
        })
    );
    assert_eq!(
        empty_outputs_result,
        Err(ClaimStageDeclarationError::EmptyEmittedOutputForms)
    );
    assert_eq!(
        empty_output_slot_result,
        Err(ClaimStageDeclarationError::EmptyOutputSlotFormSet {
            slot: ClaimStageOutputSlot::AuthorityReceipt,
        })
    );
    assert_eq!(
        mismatched_output_result,
        Err(ClaimStageDeclarationError::OutputFormSlotMismatch {
            expected_slot: ClaimStageOutputSlot::AuthorityReceipt,
            actual_slot: ClaimStageOutputSlot::HandoverAcceptance,
        })
    );
    assert_eq!(
        missing_output_result,
        Err(ClaimStageDeclarationError::MissingRequiredOutputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageOutputSlot::AuthorityReceipt,
        })
    );
} // member_declaration_refuses_empty_mismatched_and_missing_input_or_output_slots

/// Covers: CD-06, PC-03, PC-04, PC-05, PC-06, PC-07, LC-09, X33, BRANCH-DECLARATION-HANDOVER-PAIRING-INVALID, BRANCH-DECLARATION-INHERITANCE-INVALID, BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING
/// Contract: ClaimStageMemberDeclaration::try_new refuses handover slots on non-ClaimEscrow operations, incomplete handover triples on ClaimEscrow, empty or undeclared inheritances, and any omitted operation-mandatory cross-slot relation.
/// Arrange: fixtures with handover slots on AddSidecar, incomplete handover slots on ClaimEscrow, empty/undeclared inheritances, and omitted mandatory cross-slot relations across all five operations.
/// Act: invoke ClaimStageMemberDeclaration::try_new on each fixture.
/// Assert: returns exact HandoverSlotsNotAdmittedForOperation, IncompleteHandoverSlotPairing, EmptyOutputInheritances, UndeclaredInheritanceSlot, and MissingMandatoryCrossSlotRelation errors.
#[test]
fn member_declaration_refuses_handover_pairing_inheritance_and_missing_relation_errors() {
    // Arrange
    let default_claim = build_claim_stage_member_declaration_constructor_params(Default::default());
    let handover_secret_forms =
        default_claim.accepted_input_forms[&ClaimStageInputSlot::HandoverSecret].clone();

    let mut sidecar_inputs = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::AddSidecar),
            ..Default::default()
        },
    )
    .accepted_input_forms;
    sidecar_inputs.insert(ClaimStageInputSlot::HandoverSecret, handover_secret_forms);
    let sidecar_with_handover = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::AddSidecar),
            accepted_input_forms: Some(sidecar_inputs),
            ..Default::default()
        },
    );

    let mut incomplete_handover_inputs = default_claim.accepted_input_forms;
    incomplete_handover_inputs.remove(&ClaimStageInputSlot::HandoverProof);
    let incomplete_handover = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(incomplete_handover_inputs),
            ..Default::default()
        },
    );

    let empty_inheritances = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            output_inheritances: Some(BTreeSet::new()),
            ..Default::default()
        },
    );

    let mut undeclared_inheritances = default_claim.output_inheritances;
    undeclared_inheritances.insert(ClaimStageOutputInheritance {
        output_slot: ClaimStageOutputSlot::AddedSidecar,
        source_input_slot: ClaimStageInputSlot::SidecarBundle,
        preserved_property: ClaimStageInheritedProperty::UnchangedCiphertextRoot,
    });
    let undeclared_inheritance = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            output_inheritances: Some(undeclared_inheritances),
            ..Default::default()
        },
    );

    let mandatory_relation_fixtures: Vec<_> = [
        (
            "claim_escrow_missing_explicit_nonce_anti_replay",
            "BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING",
            ClaimStageOperation::ClaimEscrow,
            ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay,
        ),
        (
            "claim_escrow_missing_first_finder_independent_execution",
            "BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING",
            ClaimStageOperation::ClaimEscrow,
            ClaimStageCrossSlotRelation::FirstFinderIndependentExecution,
        ),
        (
            "claim_escrow_missing_handover_paired_with_proof",
            "BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING",
            ClaimStageOperation::ClaimEscrow,
            ClaimStageCrossSlotRelation::HandoverPairedWithProof,
        ),
        (
            "add_sidecar_missing_zero_reencryption",
            "BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING",
            ClaimStageOperation::AddSidecar,
            ClaimStageCrossSlotRelation::SidecarAdditionZeroReencryption,
        ),
        (
            "publish_successor_missing_covers_all_live_sets",
            "BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING",
            ClaimStageOperation::PublishSuccessor,
            ClaimStageCrossSlotRelation::SuccessorCoversAllLiveSets,
        ),
        (
            "replace_credential_missing_targets_claimant_set",
            "BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING",
            ClaimStageOperation::ReplaceCredential,
            ClaimStageCrossSlotRelation::ReplacementTargetsClaimantSet,
        ),
        (
            "retire_parameter_set_missing_zero_entitlements",
            "BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING",
            ClaimStageOperation::RetireParameterSet,
            ClaimStageCrossSlotRelation::RetirementRequiresZeroEntitlements,
        ),
    ]
    .into_iter()
    .map(|(case_name, branch, operation, relation)| {
        let mut relations = build_claim_stage_member_declaration_constructor_params(
            ClaimStageMemberDeclarationConstructorParamsOverrides {
                operation: Some(operation),
                ..Default::default()
            },
        )
        .required_relations;
        relations.remove(&relation);
        let params = build_claim_stage_member_declaration_constructor_params(
            ClaimStageMemberDeclarationConstructorParamsOverrides {
                operation: Some(operation),
                required_relations: Some(relations),
                ..Default::default()
            },
        );
        (
            case_name,
            branch,
            params,
            ClaimStageDeclarationError::MissingMandatoryCrossSlotRelation {
                operation,
                relation,
            },
        )
    })
    .collect();

    // Act
    let sidecar_with_handover_result = ClaimStageMemberDeclaration::try_new(sidecar_with_handover);
    let incomplete_handover_result = ClaimStageMemberDeclaration::try_new(incomplete_handover);
    let empty_inheritances_result = ClaimStageMemberDeclaration::try_new(empty_inheritances);
    let undeclared_inheritance_result =
        ClaimStageMemberDeclaration::try_new(undeclared_inheritance);
    let relation_results: Vec<_> = mandatory_relation_fixtures
        .into_iter()
        .map(|(case_name, branch, params, expected)| {
            (
                case_name,
                branch,
                ClaimStageMemberDeclaration::try_new(params),
                expected,
            )
        })
        .collect();

    // Assert
    assert_eq!(
        sidecar_with_handover_result,
        Err(
            ClaimStageDeclarationError::HandoverSlotsNotAdmittedForOperation {
                operation: ClaimStageOperation::AddSidecar,
            }
        )
    );
    assert_eq!(
        incomplete_handover_result,
        Err(ClaimStageDeclarationError::IncompleteHandoverSlotPairing)
    );
    assert_eq!(
        empty_inheritances_result,
        Err(ClaimStageDeclarationError::EmptyOutputInheritances)
    );
    assert_eq!(
        undeclared_inheritance_result,
        Err(ClaimStageDeclarationError::UndeclaredInheritanceSlot {
            output_slot: ClaimStageOutputSlot::AddedSidecar,
            source_input_slot: ClaimStageInputSlot::SidecarBundle,
        })
    );

    for (case_name, branch, outcome, expected) in relation_results {
        assert_eq!(outcome, Err(expected), "{case_name} ({branch})");
    }
} // member_declaration_refuses_handover_pairing_inheritance_and_missing_relation_errors

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-DECLARATION-VALID
/// Contract: ClaimStageMemberDeclaration::try_new admits valid declarations both with and without optional CD-06 handover slots on ClaimEscrow and exposes every field via borrow/const fn readers.
/// Arrange: valid ClaimEscrow params without optional handover slots and default built declaration via build_claim_stage_member_declaration.
/// Act: construct both declarations and read all 12 reader methods.
/// Assert: both succeed, no-handover declaration omits handover slots and HandoverPairedWithProof, and all readers return exact values.
#[test]
fn member_declaration_admits_valid_claim_with_and_without_optional_handover() {
    // Arrange
    let default_claim = build_claim_stage_member_declaration_constructor_params(Default::default());
    let mut no_handover_inputs = default_claim.accepted_input_forms;
    no_handover_inputs.remove(&ClaimStageInputSlot::HandoverSecret);
    no_handover_inputs.remove(&ClaimStageInputSlot::HandoverProof);
    let mut no_handover_outputs = default_claim.emitted_output_forms;
    no_handover_outputs.remove(&ClaimStageOutputSlot::HandoverAcceptance);
    let mut no_handover_inheritances = default_claim.output_inheritances;
    no_handover_inheritances
        .retain(|item| item.output_slot != ClaimStageOutputSlot::HandoverAcceptance);
    let mut no_handover_relations = default_claim.required_relations;
    no_handover_relations.remove(&ClaimStageCrossSlotRelation::HandoverPairedWithProof);
    let no_handover_params = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(no_handover_inputs),
            emitted_output_forms: Some(no_handover_outputs),
            output_inheritances: Some(no_handover_inheritances),
            required_relations: Some(no_handover_relations),
            ..Default::default()
        },
    );

    // Act
    let no_handover_result = ClaimStageMemberDeclaration::try_new(no_handover_params);
    let with_handover =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());

    // Assert
    let no_handover = no_handover_result.expect("valid without handover");
    assert_eq!(no_handover.member_id(), ClaimStageIdentifier::EscrowClaim);
    assert_eq!(no_handover.operation(), ClaimStageOperation::ClaimEscrow);
    assert!(
        !no_handover
            .accepted_input_forms()
            .contains_key(&ClaimStageInputSlot::HandoverSecret)
    );
    assert!(
        !no_handover
            .accepted_input_forms()
            .contains_key(&ClaimStageInputSlot::HandoverProof)
    );
    assert!(
        !no_handover
            .emitted_output_forms()
            .contains_key(&ClaimStageOutputSlot::HandoverAcceptance)
    );
    assert!(
        !no_handover
            .required_relations()
            .contains(&ClaimStageCrossSlotRelation::HandoverPairedWithProof)
    );
    assert!(no_handover.performs_irreversible_effect());
    assert!(no_handover.can_raise_post_admission_refusal());
    assert!(no_handover.refusal_can_follow_own_effect());
    assert!(
        with_handover
            .accepted_input_forms()
            .contains_key(&ClaimStageInputSlot::HandoverSecret)
    );
    assert!(
        with_handover
            .emitted_output_forms()
            .contains_key(&ClaimStageOutputSlot::HandoverAcceptance)
    );
    assert!(
        with_handover
            .inner_capabilities()
            .contains(&ClaimStageInnerCapability::IdempotencyStore)
    );
    assert!(
        with_handover
            .admitted_finality_modes()
            .contains(&ClaimStageFinalityMode::Compensable)
    );
    assert!(
        with_handover
            .admitted_crash_repetition_policies()
            .contains(&ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay)
    );
    assert!(!with_handover.output_inheritances().is_empty());
    assert!(
        with_handover
            .required_relations()
            .contains(&ClaimStageCrossSlotRelation::HandoverPairedWithProof)
    );
} // member_declaration_admits_valid_claim_with_and_without_optional_handover
