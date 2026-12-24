//! Unit tests for `BoundedFamilyCyclePath`, `BoundedStageCyclePath`, `ValidatedFoldCompositionRefusalDetail`, and infallible `CompositionRefusal::from_fold_violation`.

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    ErrorPrimitiveValidationError, MAX_CYCLE_PATH_LENGTH, MissingCompensableHandlerKind,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, StageFinalityMode,
};
use super::interface_fold_refusals::{
    BoundedFamilyCyclePath, BoundedStageCyclePath, ValidatedFoldCompositionRefusalDetail,
};
use super::interface_refusals::{CompositionRefusal, CompositionRefusalDetail};
use super::mock::{
    FoldCompositionRefusalParamsOverrides, SampleOpaqueFamilyError,
    SlotNameConstructorParamsOverrides, StageIdConstructorParamsOverrides,
    build_fold_composition_refusal_params, build_slot_name, build_stage_id,
};
use super::mock_fold_refusals::{
    BoundedFamilyCyclePathParamsOverrides, BoundedStageCyclePathParamsOverrides,
    BoundedStageCyclePrefixParamsOverrides, SimpleFamilyCycleParamsOverrides,
    ValidatedFoldCompositionRefusalParamsOverrides, build_bounded_family_cycle_path,
    build_bounded_family_cycle_path_params, build_bounded_stage_cycle_path,
    build_bounded_stage_cycle_path_params, build_bounded_stage_cycle_prefix_params,
    build_simple_family_cycle_params, build_validated_fold_composition_refusal_params,
};

/// Covers: IC-05@v3, SI-10@v2, BRANCH-BOUNDED-FAMILY-CYCLE-EMPTY, BRANCH-BOUNDED-FAMILY-CYCLE-EXCEEDS-MAX, BRANCH-BOUNDED-FAMILY-CYCLE-VALID, BRANCH-BOUNDED-FAMILY-CYCLE-FROM-SIMPLE-AND-ACCESSORS
/// Contract: BoundedFamilyCyclePath::try_new rejects empty and over-ceiling paths, admits 1..=MAX_CYCLE_PATH_LENGTH paths, and from_simple_cycle infallibly constructs deduplicated closed simple cycles preserving first-seen traversal order and exposing as_slice and into_vec.
/// Arrange: empty, oversized (MAX_CYCLE_PATH_LENGTH + 1), boundary-length (1 and MAX_CYCLE_PATH_LENGTH), and simple-cycle parameter cases including empty, duplicate, closing-repeating, and full 46-variant intermediate lists.
/// Act: invoke BoundedFamilyCyclePath::try_new and BoundedFamilyCyclePath::from_simple_cycle across all cases and inspect as_slice and into_vec.
/// Assert: empty returns EmptyCyclePath, oversized returns CyclePathExceedsMaximum, valid paths admit exact slices, and simple cycles stay within 2..=47 preserving first-seen unique intermediates distinct from closing_family.
#[test]
fn bounded_family_cycle_path_validates_bounds_and_builds_simple_cycles() {
    // Arrange
    let oversized_nodes =
        vec![OrchestratorFamilyIdentifier::Chain; MAX_CYCLE_PATH_LENGTH.saturating_add(1)];
    let exact_max_nodes = vec![OrchestratorFamilyIdentifier::Payment; MAX_CYCLE_PATH_LENGTH];
    let single_node = vec![OrchestratorFamilyIdentifier::Storage];
    let all_families = OrchestratorFamilyIdentifier::ALL.to_vec();
    let simple_cases = [
        (
            "empty_intermediates_self_loop",
            OrchestratorFamilyIdentifier::Chain,
            Vec::new(),
            vec![
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Chain,
            ],
        ),
        (
            "unique_intermediates_preserve_traversal_order",
            OrchestratorFamilyIdentifier::Wallet,
            vec![
                OrchestratorFamilyIdentifier::Payment,
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Storage,
            ],
            vec![
                OrchestratorFamilyIdentifier::Wallet,
                OrchestratorFamilyIdentifier::Payment,
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Storage,
                OrchestratorFamilyIdentifier::Wallet,
            ],
        ),
        (
            "duplicates_and_closing_family_deduplicated_in_first_seen_order",
            OrchestratorFamilyIdentifier::Chain,
            vec![
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Transport,
                OrchestratorFamilyIdentifier::Payment,
                OrchestratorFamilyIdentifier::Transport,
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Proof,
            ],
            vec![
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Transport,
                OrchestratorFamilyIdentifier::Payment,
                OrchestratorFamilyIdentifier::Proof,
                OrchestratorFamilyIdentifier::Chain,
            ],
        ),
    ];

    // Act
    let empty_refusal = BoundedFamilyCyclePath::try_new(build_bounded_family_cycle_path_params(
        BoundedFamilyCyclePathParamsOverrides {
            nodes: Some(Vec::new()),
        },
    ));
    let oversized_refusal = BoundedFamilyCyclePath::try_new(
        build_bounded_family_cycle_path_params(BoundedFamilyCyclePathParamsOverrides {
            nodes: Some(oversized_nodes),
        }),
    );
    let single_admitted = BoundedFamilyCyclePath::try_new(build_bounded_family_cycle_path_params(
        BoundedFamilyCyclePathParamsOverrides {
            nodes: Some(single_node.clone()),
        },
    ));
    let max_admitted = BoundedFamilyCyclePath::try_new(build_bounded_family_cycle_path_params(
        BoundedFamilyCyclePathParamsOverrides {
            nodes: Some(exact_max_nodes.clone()),
        },
    ));
    let full_family_cycle = BoundedFamilyCyclePath::from_simple_cycle(
        build_simple_family_cycle_params(SimpleFamilyCycleParamsOverrides {
            closing_family: Some(OrchestratorFamilyIdentifier::Chain),
            intermediate_families: Some(all_families),
        }),
    );
    let built_default = build_bounded_family_cycle_path(Default::default());
    let default_simple = BoundedFamilyCyclePath::from_simple_cycle(
        build_simple_family_cycle_params(Default::default()),
    );

    // Assert
    assert_eq!(
        empty_refusal,
        Err(ErrorPrimitiveValidationError::EmptyCyclePath)
    );
    assert_eq!(
        oversized_refusal,
        Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
            actual_length: MAX_CYCLE_PATH_LENGTH.saturating_add(1),
            max_length: MAX_CYCLE_PATH_LENGTH,
        })
    );
    assert_eq!(
        single_admitted
            .as_ref()
            .map(BoundedFamilyCyclePath::as_slice),
        Ok(single_node.as_slice())
    );
    assert_eq!(
        single_admitted.map(BoundedFamilyCyclePath::into_vec),
        Ok(single_node)
    );
    assert_eq!(
        max_admitted.as_ref().map(BoundedFamilyCyclePath::as_slice),
        Ok(exact_max_nodes.as_slice())
    );
    assert_eq!(
        max_admitted.map(BoundedFamilyCyclePath::into_vec),
        Ok(exact_max_nodes)
    );
    for (case_name, closing_family, intermediate_families, expected) in simple_cases {
        let cycle = BoundedFamilyCyclePath::from_simple_cycle(build_simple_family_cycle_params(
            SimpleFamilyCycleParamsOverrides {
                closing_family: Some(closing_family),
                intermediate_families: Some(intermediate_families),
            },
        ));
        assert_eq!(cycle.as_slice(), expected.as_slice(), "case={case_name}");
        assert_eq!(cycle.into_vec(), expected, "case={case_name}");
    }
    assert_eq!(full_family_cycle.as_slice().len(), 47);
    assert!(full_family_cycle.as_slice().len() <= MAX_CYCLE_PATH_LENGTH);
    assert_eq!(
        full_family_cycle.as_slice().first(),
        Some(&OrchestratorFamilyIdentifier::Chain)
    );
    assert_eq!(
        full_family_cycle.as_slice().last(),
        Some(&OrchestratorFamilyIdentifier::Chain)
    );
    assert_eq!(built_default, default_simple);
} // bounded_family_cycle_path_validates_bounds_and_builds_simple_cycles

/// Covers: IC-05@v3, SI-10@v2, BRANCH-BOUNDED-STAGE-CYCLE-EMPTY, BRANCH-BOUNDED-STAGE-CYCLE-EXCEEDS-MAX, BRANCH-BOUNDED-STAGE-CYCLE-VALID, BRANCH-BOUNDED-STAGE-CYCLE-FROM-PREFIX-AND-ACCESSORS
/// Contract: BoundedStageCyclePath::try_new rejects empty and over-ceiling paths, admits 1..=MAX_CYCLE_PATH_LENGTH paths, and from_cycle_prefix infallibly constructs deduplicated stage cycle prefixes capped at MAX_CYCLE_PATH_LENGTH (64) exposing as_slice and into_vec.
/// Arrange: empty, oversized (MAX_CYCLE_PATH_LENGTH + 1), boundary-length (1 and MAX_CYCLE_PATH_LENGTH), and cycle-prefix parameter cases including empty, duplicate, closing-repeating, and 128-stage intermediate lists.
/// Act: invoke BoundedStageCyclePath::try_new and BoundedStageCyclePath::from_cycle_prefix across all cases and inspect as_slice and into_vec.
/// Assert: empty returns EmptyCyclePath, oversized returns CyclePathExceedsMaximum, valid paths admit exact slices, and oversized prefixes cap at exact length MAX_CYCLE_PATH_LENGTH retaining the first 62 distinct intermediates distinct from closing_stage.
#[test]
fn bounded_stage_cycle_path_validates_bounds_and_caps_cycle_prefixes() {
    // Arrange
    let closing_stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_close".to_owned()),
    });
    let stage_one = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_one".to_owned()),
    });
    let stage_two = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_two".to_owned()),
    });
    let oversized_nodes = vec![closing_stage.clone(); MAX_CYCLE_PATH_LENGTH.saturating_add(1)];
    let exact_max_nodes = vec![stage_one.clone(); MAX_CYCLE_PATH_LENGTH];
    let single_node = vec![stage_two.clone()];
    let distinct_plan_stages: Vec<_> = (0_usize..128)
        .map(|index| {
            build_stage_id(StageIdConstructorParamsOverrides {
                raw: Some(format!("stage_dag_{index}")),
            })
        })
        .collect();
    let mut mixed_oversized_intermediates = vec![
        closing_stage.clone(),
        distinct_plan_stages[0].clone(),
        distinct_plan_stages[0].clone(),
    ];
    mixed_oversized_intermediates.extend(distinct_plan_stages.iter().cloned());
    let mut expected_capped_prefix = vec![closing_stage.clone()];
    expected_capped_prefix.extend(
        distinct_plan_stages
            .iter()
            .take(MAX_CYCLE_PATH_LENGTH.saturating_sub(2))
            .cloned(),
    );
    expected_capped_prefix.push(closing_stage.clone());

    let prefix_cases = [
        (
            "empty_intermediates_self_loop",
            closing_stage.clone(),
            Vec::new(),
            vec![closing_stage.clone(), closing_stage.clone()],
        ),
        (
            "unique_intermediates_preserve_traversal_order",
            closing_stage.clone(),
            vec![stage_two.clone(), stage_one.clone()],
            vec![
                closing_stage.clone(),
                stage_two.clone(),
                stage_one.clone(),
                closing_stage.clone(),
            ],
        ),
        (
            "duplicates_and_closing_stage_deduplicated_in_first_seen_order",
            closing_stage.clone(),
            vec![
                closing_stage.clone(),
                stage_one.clone(),
                stage_two.clone(),
                stage_one.clone(),
                closing_stage.clone(),
            ],
            vec![
                closing_stage.clone(),
                stage_one,
                stage_two,
                closing_stage.clone(),
            ],
        ),
        (
            "oversized_plan_dag_cycle_capped_at_max_length",
            closing_stage,
            mixed_oversized_intermediates,
            expected_capped_prefix,
        ),
    ];

    // Act
    let empty_refusal = BoundedStageCyclePath::try_new(build_bounded_stage_cycle_path_params(
        BoundedStageCyclePathParamsOverrides {
            nodes: Some(Vec::new()),
        },
    ));
    let oversized_refusal = BoundedStageCyclePath::try_new(build_bounded_stage_cycle_path_params(
        BoundedStageCyclePathParamsOverrides {
            nodes: Some(oversized_nodes),
        },
    ));
    let single_admitted = BoundedStageCyclePath::try_new(build_bounded_stage_cycle_path_params(
        BoundedStageCyclePathParamsOverrides {
            nodes: Some(single_node.clone()),
        },
    ));
    let max_admitted = BoundedStageCyclePath::try_new(build_bounded_stage_cycle_path_params(
        BoundedStageCyclePathParamsOverrides {
            nodes: Some(exact_max_nodes.clone()),
        },
    ));
    let built_default = build_bounded_stage_cycle_path(Default::default());
    let default_prefix = BoundedStageCyclePath::from_cycle_prefix(
        build_bounded_stage_cycle_prefix_params(Default::default()),
    );

    // Assert
    assert_eq!(
        empty_refusal,
        Err(ErrorPrimitiveValidationError::EmptyCyclePath)
    );
    assert_eq!(
        oversized_refusal,
        Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
            actual_length: MAX_CYCLE_PATH_LENGTH.saturating_add(1),
            max_length: MAX_CYCLE_PATH_LENGTH,
        })
    );
    assert_eq!(
        single_admitted
            .as_ref()
            .map(BoundedStageCyclePath::as_slice),
        Ok(single_node.as_slice())
    );
    assert_eq!(
        single_admitted.map(BoundedStageCyclePath::into_vec),
        Ok(single_node)
    );
    assert_eq!(
        max_admitted.as_ref().map(BoundedStageCyclePath::as_slice),
        Ok(exact_max_nodes.as_slice())
    );
    assert_eq!(
        max_admitted.map(BoundedStageCyclePath::into_vec),
        Ok(exact_max_nodes)
    );
    for (case_name, closing, intermediates, expected) in prefix_cases {
        let cycle = BoundedStageCyclePath::from_cycle_prefix(
            build_bounded_stage_cycle_prefix_params(BoundedStageCyclePrefixParamsOverrides {
                closing_stage: Some(closing),
                intermediate_stages: Some(intermediates),
            }),
        );
        assert!(cycle.as_slice().len() <= MAX_CYCLE_PATH_LENGTH);
        assert_eq!(cycle.as_slice(), expected.as_slice(), "case={case_name}");
        assert_eq!(cycle.into_vec(), expected, "case={case_name}");
    }
    assert_eq!(built_default, default_prefix);
} // bounded_stage_cycle_path_validates_bounds_and_caps_cycle_prefixes

/// Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-VALIDATED-FOLD-DETAIL-WIDEN, BRANCH-COMP-FOLD-FROM-VALIDATED@v2
/// Contract: ValidatedFoldCompositionRefusalDetail::into_detail widens every one of its 11 closed variants losslessly into CompositionRefusalDetail and CompositionRefusal::from_fold_violation constructs pointer-sized CompositionRefusal infallibly with acceptance_source == None.
/// Arrange: all 11 ValidatedFoldCompositionRefusalDetail variants paired with their expected CompositionRefusalDetail values.
/// Act: widen each variant via into_detail() and construct CompositionRefusal via CompositionRefusal::from_fold_violation(), measuring size_of::<CompositionRefusal>().
/// Assert: size_of::<CompositionRefusal>() equals size_of::<usize>() (< 128 bytes), widened detail matches expected CompositionRefusalDetail exactly, from_fold_violation matches try_from_fold_violation with source() == None, downcast returns None, and recovery_action equals ResolveIncompatibleCompositionAndRetry.
#[test]
fn validated_fold_detail_widens_all_variants_and_constructs_refusal_infallibly() {
    // Arrange
    assert_eq!(
        std::mem::size_of::<CompositionRefusal>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<CompositionRefusal>() < 128);
    let stage_a = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_fold_a".to_owned()),
    });
    let stage_b = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_fold_b".to_owned()),
    });
    let stage_c = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_fold_c".to_owned()),
    });
    let output_slot = build_slot_name(SlotNameConstructorParamsOverrides {
        raw: Some("single_use_out".to_owned()),
    });
    let family_cycle = BoundedFamilyCyclePath::from_simple_cycle(build_simple_family_cycle_params(
        SimpleFamilyCycleParamsOverrides {
            closing_family: Some(OrchestratorFamilyIdentifier::Chain),
            intermediate_families: Some(vec![OrchestratorFamilyIdentifier::Payment]),
        },
    ));
    let stage_cycle = BoundedStageCyclePath::from_cycle_prefix(
        build_bounded_stage_cycle_prefix_params(BoundedStageCyclePrefixParamsOverrides {
            closing_stage: Some(stage_a.clone()),
            intermediate_stages: Some(vec![stage_b.clone()]),
        }),
    );
    let expected_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let actual_secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 16,
    };
    let cases = [
        (
            "declaration_graph_cycle",
            ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: family_cycle.clone(),
            },
            CompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: family_cycle.into_vec(),
            },
        ),
        (
            "plan_dag_cycle",
            ValidatedFoldCompositionRefusalDetail::PlanDagCycle {
                stage_cycle: stage_cycle.clone(),
            },
            CompositionRefusalDetail::PlanDagCycle {
                stage_cycle: stage_cycle.into_vec(),
            },
        ),
        (
            "missing_stage_dependency",
            ValidatedFoldCompositionRefusalDetail::MissingStageDependency {
                stage_id: stage_b.clone(),
                missing_upstream_stage: stage_a.clone(),
            },
            CompositionRefusalDetail::MissingStageDependency {
                stage_id: stage_b.clone(),
                missing_upstream_stage: stage_a.clone(),
            },
        ),
        (
            "missing_member_declaration",
            ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Hashing,
            },
            CompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Hashing,
            },
        ),
        (
            "inner_service_expectation_mismatch",
            ValidatedFoldCompositionRefusalDetail::InnerServiceExpectationMismatch {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::DeliveryStage,
                inner_family: OrchestratorFamilyIdentifier::Chain,
            },
            CompositionRefusalDetail::InnerServiceExpectationMismatch {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::DeliveryStage,
                inner_family: OrchestratorFamilyIdentifier::Chain,
            },
        ),
        (
            "compatibility_suite_mismatch",
            ValidatedFoldCompositionRefusalDetail::CompatibilitySuiteMismatch {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Proof,
            },
            CompositionRefusalDetail::CompatibilitySuiteMismatch {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Proof,
            },
        ),
        (
            "single_use_multiple_consumers",
            ValidatedFoldCompositionRefusalDetail::SingleUseMultipleConsumers {
                producer_stage: stage_a.clone(),
                output_slot: output_slot.clone(),
                existing_consumer_stage: stage_b.clone(),
                conflicting_consumer_stage: stage_c.clone(),
                form_descriptor: SingleUseFormDescriptor::AssetScoped {
                    secret_form: expected_secret_form,
                },
            },
            CompositionRefusalDetail::SingleUseMultipleConsumers {
                producer_stage: stage_a.clone(),
                output_slot,
                existing_consumer_stage: stage_b.clone(),
                conflicting_consumer_stage: stage_c,
                form_descriptor: SingleUseFormDescriptor::AssetScoped {
                    secret_form: expected_secret_form,
                },
            },
        ),
        (
            "secret_form_mismatch",
            ValidatedFoldCompositionRefusalDetail::SecretFormMismatch {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::AtRestCipher,
                expected_form: expected_secret_form,
                actual_form: actual_secret_form,
            },
            CompositionRefusalDetail::SecretFormMismatch {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::AtRestCipher,
                expected_form: expected_secret_form,
                actual_form: actual_secret_form,
            },
        ),
        (
            "unadmitted_crash_repetition",
            ValidatedFoldCompositionRefusalDetail::UnadmittedCrashRepetition {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Payment,
            },
            CompositionRefusalDetail::UnadmittedCrashRepetition {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Payment,
            },
        ),
        (
            "finality_ordering_violation",
            ValidatedFoldCompositionRefusalDetail::FinalityOrderingViolation {
                refusal_stage: stage_b.clone(),
                conflicting_stage: stage_a.clone(),
                conflicting_family: OrchestratorFamilyIdentifier::Submission,
                conflicting_finality: StageFinalityMode::Terminal,
            },
            CompositionRefusalDetail::FinalityOrderingViolation {
                refusal_stage: stage_b,
                conflicting_stage: stage_a.clone(),
                conflicting_family: OrchestratorFamilyIdentifier::Submission,
                conflicting_finality: StageFinalityMode::Terminal,
            },
        ),
        (
            "unwired_compensable_handler",
            ValidatedFoldCompositionRefusalDetail::UnwiredCompensableHandler {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Payment,
                missing_handler: MissingCompensableHandlerKind::CompensationAndFinalizer,
            },
            CompositionRefusalDetail::UnwiredCompensableHandler {
                stage_id: stage_a,
                family: OrchestratorFamilyIdentifier::Payment,
                missing_handler: MissingCompensableHandlerKind::CompensationAndFinalizer,
            },
        ),
    ];

    // Act & Assert
    for (case_name, validated_detail, expected_detail) in cases {
        let widened = validated_detail.clone().into_detail();
        let refusal = CompositionRefusal::from_fold_violation(
            build_validated_fold_composition_refusal_params(
                ValidatedFoldCompositionRefusalParamsOverrides {
                    detail: Some(validated_detail),
                },
            ),
        );
        let equivalent = CompositionRefusal::try_from_fold_violation(
            build_fold_composition_refusal_params(FoldCompositionRefusalParamsOverrides {
                detail: Some(expected_detail.clone()),
            }),
        );

        assert_eq!(widened, expected_detail, "case={case_name}");
        assert_eq!(refusal.detail(), &expected_detail, "case={case_name}");
        assert!(refusal.source().is_none(), "case={case_name}");
        assert_eq!(
            refusal.downcast_acceptance_source_ref::<SampleOpaqueFamilyError>(),
            None,
            "case={case_name}"
        );
        assert_eq!(
            refusal.recovery_action(),
            OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry,
            "case={case_name}"
        );
        assert_eq!(equivalent, Ok(refusal), "case={case_name}");
    }
    let default_refusal = CompositionRefusal::from_fold_violation(
        build_validated_fold_composition_refusal_params(Default::default()),
    );
    assert_eq!(
        default_refusal.detail(),
        &CompositionRefusalDetail::MissingMemberDeclaration {
            stage_id: build_stage_id(Default::default()),
            family: OrchestratorFamilyIdentifier::Chain,
        }
    );
} // validated_fold_detail_widens_all_variants_and_constructs_refusal_infallibly
