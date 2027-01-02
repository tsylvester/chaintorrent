//! Unit tests for plan parameters and static member declaration validation in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};

use super::interface::{
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderCrossSlotRelation,
    FirstFinderDeclaredSlotKind, FirstFinderInnerFamilySelection, FirstFinderOutputInheritanceRule,
    FirstFinderStageDeclarationError, FirstFinderStageFinalityMode,
    FirstFinderStageMemberDeclaration, FirstFinderStagePlanParameters, MAX_DECLARED_SLOT_FORMS,
    MAX_FIRST_FINDER_FRAME_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
};
use super::mock::{
    FirstFinderStageMemberDeclarationConstructorParamsOverrides,
    FirstFinderStagePlanParametersConstructorParamsOverrides, ForegroundIngestInputFormOverrides,
    build_first_finder_stage_member_declaration_constructor_params,
    build_first_finder_stage_plan_parameters_constructor_params,
    build_foreground_ingest_input_form,
};

/// Covers: FF-04, FF-07, FF-08, BRANCH-PLAN-PARAMS-STREAMING-BOUNDS-INVALID, BRANCH-PLAN-PARAMS-CHAIN-INTENT-MISMATCH, BRANCH-PLAN-PARAMS-INCOMPLETE-COMPLETION-POLICY, BRANCH-PLAN-PARAMS-VALID
/// Contract: FirstFinderStagePlanParameters::try_new enforces streaming slice/frame ceilings, chain-principal/signed-intent alignment, post-quantum wrap suite compatibility, and mandatory self-grant plus persistent seeding completion flags.
/// Arrange: valid ChainPq and classical Evm params plus failing params for invalid slice/frame bounds, principal mismatch, lattice/Blake3 mismatch, and false completion flags.
/// Act: invoke FirstFinderStagePlanParameters::try_new on valid and failing parameter fixtures.
/// Assert: valid params return Ok matching accessors; invalid cases return exact InvalidStreamingFrameBounds, SignedIntentPrincipalFormMismatch, IncompatiblePlanWrapSuite, and CompletionRequiresSelfGrantAndSeeding errors.
#[test]
fn plan_parameters_validate_bounds_chain_intent_wrap_suite_and_completion_policy() {
    // Arrange
    let pq_valid = build_first_finder_stage_plan_parameters_constructor_params(
        FirstFinderStagePlanParametersConstructorParamsOverrides::default(),
    );
    let classical_valid = build_first_finder_stage_plan_parameters_constructor_params(
        FirstFinderStagePlanParametersConstructorParamsOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        },
    );
    let over_slice = MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES.saturating_add(1);
    let error_cases = [
        (
            "zero_plan_slice_bytes",
            "BRANCH-PLAN-PARAMS-STREAMING-BOUNDS-INVALID",
            build_first_finder_stage_plan_parameters_constructor_params(
                FirstFinderStagePlanParametersConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(0),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: 0,
                max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "over_ceiling_plan_slice_bytes",
            "BRANCH-PLAN-PARAMS-STREAMING-BOUNDS-INVALID",
            build_first_finder_stage_plan_parameters_constructor_params(
                FirstFinderStagePlanParametersConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(over_slice),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: over_slice,
                max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "signed_intent_principal_mismatch",
            "BRANCH-PLAN-PARAMS-CHAIN-INTENT-MISMATCH",
            build_first_finder_stage_plan_parameters_constructor_params(
                FirstFinderStagePlanParametersConstructorParamsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::SignedIntentPrincipalFormMismatch {
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "lattice_with_classical_blake3_wrap_suite",
            "BRANCH-PLAN-PARAMS-CHAIN-INTENT-MISMATCH",
            build_first_finder_stage_plan_parameters_constructor_params(
                FirstFinderStagePlanParametersConstructorParamsOverrides {
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IncompatiblePlanWrapSuite {
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
        ),
        (
            "self_grant_disabled_on_completion",
            "BRANCH-PLAN-PARAMS-INCOMPLETE-COMPLETION-POLICY",
            build_first_finder_stage_plan_parameters_constructor_params(
                FirstFinderStagePlanParametersConstructorParamsOverrides {
                    require_self_grant_on_completion: Some(false),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::CompletionRequiresSelfGrantAndSeeding,
        ),
        (
            "persistent_seeding_disabled_on_completion",
            "BRANCH-PLAN-PARAMS-INCOMPLETE-COMPLETION-POLICY",
            build_first_finder_stage_plan_parameters_constructor_params(
                FirstFinderStagePlanParametersConstructorParamsOverrides {
                    require_persistent_seeding_on_completion: Some(false),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::CompletionRequiresSelfGrantAndSeeding,
        ),
    ];

    // Act
    let pq = FirstFinderStagePlanParameters::try_new(pq_valid);
    let classical = FirstFinderStagePlanParameters::try_new(classical_valid);
    let error_results: Vec<_> = error_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, expected_err)| {
            (
                case_name,
                branch_tag,
                FirstFinderStagePlanParameters::try_new(params),
                expected_err,
            )
        })
        .collect();

    // Assert
    let built_pq = pq.expect("pq plan parameters must succeed");
    assert_eq!(built_pq.origin(), pq_valid.origin);
    assert_eq!(
        built_pq.compatibility_statement_form(),
        pq_valid.compatibility_statement_form
    );
    assert_eq!(
        built_pq.commitment_scheme_id(),
        pq_valid.commitment_scheme_id
    );
    assert_eq!(built_pq.counter_layout(), pq_valid.counter_layout);
    assert_eq!(built_pq.wrap_suite(), pq_valid.wrap_suite);
    assert_eq!(built_pq.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(built_pq.signed_intent_form(), pq_valid.signed_intent_form);
    assert_eq!(built_pq.min_settlement_tier(), pq_valid.min_settlement_tier);
    assert!(built_pq.require_self_grant_on_completion());
    assert!(built_pq.require_persistent_seeding_on_completion());
    assert_eq!(
        built_pq.content_byte_limit_policy(),
        pq_valid.content_byte_limit_policy
    );
    assert_eq!(
        built_pq.max_verified_slice_bytes(),
        pq_valid.max_verified_slice_bytes
    );
    assert_eq!(built_pq.max_frame_bytes(), pq_valid.max_frame_bytes);

    let built_classical = classical.expect("classical plan parameters must succeed");
    assert_eq!(built_classical.origin(), classical_valid.origin);
    assert_eq!(
        built_classical.wrap_suite(),
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical
    );
    assert_eq!(
        built_classical.chain_forms(),
        SuiteChainFormsIdentifier::Evm
    );
    assert_eq!(
        built_classical.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );

    for (case_name, branch_tag, actual, expected_err) in error_results {
        assert_eq!(actual, Err(expected_err), "{case_name} ({branch_tag})");
    }
} // plan_parameters_validate_bounds_chain_intent_wrap_suite_and_completion_policy

/// Covers: FF-01, FF-02, FF-03, FF-05, FF-06, FF-07, BRANCH-MEMBER-DECL-EMPTY-OR-OVERSIZED-SLOT-SET, BRANCH-MEMBER-DECL-STREAMING-BOUNDS-INVALID, BRANCH-MEMBER-DECL-IRREVERSIBLE-OR-FINALITY-VIOLATION, BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATIONS-OR-FAMILIES, BRANCH-MEMBER-DECL-VALID
/// Contract: FirstFinderStageMemberDeclaration::try_new enforces non-empty bounded slot sets, valid streaming slice/frame ceilings, irreversible finality modes across all six phases, refusal consistency, and complete intent actions, cross-slot relations, output inheritance, and inner family selections.
/// Arrange: valid constructor params plus failing params covering empty sets, oversized sets, invalid slice/frame ceilings, finality/refusal violations, and missing required intent/relation/inheritance/family items.
/// Act: invoke FirstFinderStageMemberDeclaration::try_new across every valid and invalid case.
/// Assert: valid params return Ok equal to canonical_bootstrap_declaration() and every invalid case returns its exact FirstFinderStageDeclarationError variant.
#[test]
fn member_declaration_validates_bounds_finality_and_completeness() {
    // Arrange
    let valid_params = build_first_finder_stage_member_declaration_constructor_params(
        FirstFinderStageMemberDeclarationConstructorParamsOverrides::default(),
    );

    let mut oversized_ingest = BTreeSet::new();
    for offset in 0..=MAX_DECLARED_SLOT_FORMS {
        let slice_bytes = 1_usize.saturating_add(offset);
        oversized_ingest.insert(build_foreground_ingest_input_form(
            ForegroundIngestInputFormOverrides {
                max_verified_slice_bytes: Some(slice_bytes),
                ..Default::default()
            },
        ));
    }

    let mut missing_phase_map: BTreeMap<FirstFinderBootstrapPhase, FirstFinderStageFinalityMode> =
        valid_params.phase_finality_modes.clone();
    missing_phase_map.remove(&FirstFinderBootstrapPhase::EscrowRaceRegistration);

    let mut wrong_mode_map = valid_params.phase_finality_modes.clone();
    wrong_mode_map.insert(
        FirstFinderBootstrapPhase::EscrowRaceRegistration,
        FirstFinderStageFinalityMode::Compensable,
    );

    let mut missing_actions = valid_params.admitted_intent_actions.clone();
    missing_actions.remove(&IntentActionKind::RegisterEscrow);

    let mut missing_relations = valid_params.cross_slot_relations.clone();
    missing_relations.remove(&FirstFinderCrossSlotRelation::EscrowCredentialScopeIsAsset);

    let mut missing_inheritance = valid_params.output_inheritance.clone();
    missing_inheritance
        .remove(&FirstFinderOutputInheritanceRule::DeploymentIdFromBootstrapAllocation);

    let mut missing_families = valid_params.inner_family_selections.clone();
    missing_families.remove(&FirstFinderInnerFamilySelection::IdempotencyStore);

    let error_cases = [
        (
            "empty_foreground_ingest_set",
            "BRANCH-MEMBER-DECL-EMPTY-OR-OVERSIZED-SLOT-SET",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    accepted_foreground_ingest_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EmptyDeclaredSlotSet {
                slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
            },
        ),
        (
            "empty_emitted_output_set",
            "BRANCH-MEMBER-DECL-EMPTY-OR-OVERSIZED-SLOT-SET",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    emitted_output_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EmptyDeclaredSlotSet {
                slot_kind: FirstFinderDeclaredSlotKind::EmittedOutput,
            },
        ),
        (
            "empty_admitted_origins_set",
            "BRANCH-MEMBER-DECL-EMPTY-OR-OVERSIZED-SLOT-SET",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    admitted_origins: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EmptyDeclaredSlotSet {
                slot_kind: FirstFinderDeclaredSlotKind::AdmittedOrigins,
            },
        ),
        (
            "oversized_foreground_ingest_set",
            "BRANCH-MEMBER-DECL-EMPTY-OR-OVERSIZED-SLOT-SET",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    accepted_foreground_ingest_forms: Some(oversized_ingest),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::DeclaredSlotSetExceedsMaximum {
                slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
                actual_count: MAX_DECLARED_SLOT_FORMS
                    .checked_add(1)
                    .expect("slot limit + 1 fits usize"),
                max_count: MAX_DECLARED_SLOT_FORMS,
            },
        ),
        (
            "zero_member_slice_bytes",
            "BRANCH-MEMBER-DECL-STREAMING-BOUNDS-INVALID",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(0),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: 0,
                max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "over_ceiling_member_frame_bytes",
            "BRANCH-MEMBER-DECL-STREAMING-BOUNDS-INVALID",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    max_frame_bytes: Some(MAX_FIRST_FINDER_FRAME_BYTES.saturating_add(1)),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES.saturating_add(1),
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "inverted_member_slice_and_frame_bytes",
            "BRANCH-MEMBER-DECL-STREAMING-BOUNDS-INVALID",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(1_024),
                    max_frame_bytes: Some(512),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: 1_024,
                max_frame_bytes: 512,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "non_irreversible_effect_flag",
            "BRANCH-MEMBER-DECL-IRREVERSIBLE-OR-FINALITY-VIOLATION",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    performs_irreversible_side_effect: Some(false),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IrreversibleStageMustDeclareIrreversibleEffect,
        ),
        (
            "incomplete_phase_finality_map",
            "BRANCH-MEMBER-DECL-IRREVERSIBLE-OR-FINALITY-VIOLATION",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    phase_finality_modes: Some(missing_phase_map),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IncompletePhaseFinalityMap {
                missing_phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            },
        ),
        (
            "disallowed_phase_finality_mode",
            "BRANCH-MEMBER-DECL-IRREVERSIBLE-OR-FINALITY-VIOLATION",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    phase_finality_modes: Some(wrong_mode_map),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::DisallowedPhaseFinalityMode {
                phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
                expected_mode: FirstFinderStageFinalityMode::Terminal,
                actual_mode: FirstFinderStageFinalityMode::Compensable,
            },
        ),
        (
            "post_effect_refusal_without_post_admission_refusal",
            "BRANCH-MEMBER-DECL-IRREVERSIBLE-OR-FINALITY-VIOLATION",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    can_raise_post_admission_refusal: Some(false),
                    refusal_can_follow_own_effect: Some(true),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::PostEffectRefusalRequiresPostAdmissionRefusal,
        ),
        (
            "missing_required_intent_action",
            "BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATIONS-OR-FAMILIES",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    admitted_intent_actions: Some(missing_actions),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::MissingRequiredIntentAction {
                missing_action: IntentActionKind::RegisterEscrow,
            },
        ),
        (
            "missing_required_cross_slot_relation",
            "BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATIONS-OR-FAMILIES",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    cross_slot_relations: Some(missing_relations),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::MissingRequiredCrossSlotRelation {
                missing_relation: FirstFinderCrossSlotRelation::EscrowCredentialScopeIsAsset,
            },
        ),
        (
            "missing_required_output_inheritance",
            "BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATIONS-OR-FAMILIES",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    output_inheritance: Some(missing_inheritance),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::MissingRequiredOutputInheritance {
                missing_rule: FirstFinderOutputInheritanceRule::DeploymentIdFromBootstrapAllocation,
            },
        ),
        (
            "missing_required_inner_family",
            "BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATIONS-OR-FAMILIES",
            build_first_finder_stage_member_declaration_constructor_params(
                FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(missing_families),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::MissingRequiredInnerFamily {
                missing_family: FirstFinderInnerFamilySelection::IdempotencyStore,
            },
        ),
    ];

    // Act
    let built = FirstFinderStageMemberDeclaration::try_new(valid_params);
    let error_results: Vec<_> = error_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, expected_err)| {
            (
                case_name,
                branch_tag,
                FirstFinderStageMemberDeclaration::try_new(params),
                expected_err,
            )
        })
        .collect();

    // Assert
    let declaration = built.expect("valid member declaration must succeed");
    assert_eq!(
        declaration,
        FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration()
    );
    for (case_name, branch_tag, actual, expected_err) in error_results {
        assert_eq!(actual, Err(expected_err), "{case_name} ({branch_tag})");
    }
} // member_declaration_validates_bounds_finality_and_completeness
