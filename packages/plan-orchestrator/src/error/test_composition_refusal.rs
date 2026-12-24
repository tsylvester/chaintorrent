//! Unit tests for `CompositionRefusal` fold admission, family-acceptance construction, attribution, downcasting, equality, and secret-free formatting.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    ErrorPrimitiveValidationError, MAX_CYCLE_PATH_LENGTH, MissingCompensableHandlerKind,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, StageFinalityMode,
};
use super::interface_refusals::{CompositionRefusal, CompositionRefusalDetail};
use super::mock::{
    FamilyAcceptanceRefusalParamsOverrides, FoldCompositionRefusalParamsOverrides,
    SampleOpaqueFamilyError, SampleOpaqueFamilyErrorOverrides, SlotNameConstructorParamsOverrides,
    StageIdConstructorParamsOverrides, build_composition_refusal,
    build_family_acceptance_refusal_params, build_fold_composition_refusal_params,
    build_sample_opaque_family_error, build_slot_name, build_stage_id,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateAcceptanceError {
    tag: u8,
}

impl Display for AlternateAcceptanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate acceptance error ({})", self.tag)
    }
}

impl Error for AlternateAcceptanceError {}

fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}

/// Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-COMP-FOLD-ACCEPTANCE-REJECTED, BRANCH-COMP-FOLD-EMPTY-FAMILY-CYCLE, BRANCH-COMP-FOLD-FAMILY-CYCLE-EXCEEDS-MAX, BRANCH-COMP-FOLD-EMPTY-STAGE-CYCLE, BRANCH-COMP-FOLD-STAGE-CYCLE-EXCEEDS-MAX, BRANCH-COMP-FOLD-ADMITTED@v2
/// Contract: CompositionRefusal::try_from_fold_violation rejects FamilyAcceptance without source as well as empty or oversized family/stage cycle paths, and admits every valid non-acceptance fold refusal detail inside pointer-sized boxed state.
/// Arrange: invalid fold refusal details and all eleven valid fold refusal detail variants.
/// Act: invoke CompositionRefusal::try_from_fold_violation on every invalid and valid case and measure size_of::<CompositionRefusal>().
/// Assert: size_of::<CompositionRefusal>() equals size_of::<usize>() (< 128 bytes), invalid cases return exact ErrorPrimitiveValidationError values, and valid cases return Ok with matching detail, source() == None, ResolveIncompatibleCompositionAndRetry recovery_action, and Display naming resolve_incompatible_composition_and_retry.
#[test]
fn composition_refusal_fold_admission_validates_cycles_and_variants() {
    // Arrange
    assert_thread_safe_error::<CompositionRefusal>();
    assert_eq!(
        std::mem::size_of::<CompositionRefusal>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<CompositionRefusal>() < 128);
    let stage_a = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_a".to_owned()),
    });
    let stage_b = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_b".to_owned()),
    });
    let stage_c = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_c".to_owned()),
    });
    let slot = build_slot_name(SlotNameConstructorParamsOverrides {
        raw: Some("single_use_slot".to_owned()),
    });
    let secret_form_expected = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let secret_form_actual = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 16,
    };
    let oversized_family_cycle =
        vec![OrchestratorFamilyIdentifier::Chain; MAX_CYCLE_PATH_LENGTH.saturating_add(1)];
    let oversized_stage_cycle = vec![stage_a.clone(); MAX_CYCLE_PATH_LENGTH.saturating_add(1)];

    let invalid_cases = [
        (
            "BRANCH-COMP-FOLD-ACCEPTANCE-REJECTED: family_acceptance_without_source",
            CompositionRefusalDetail::FamilyAcceptance {
                stage_id: stage_a.clone(),
                family: OrchestratorFamilyIdentifier::Chain,
            },
            ErrorPrimitiveValidationError::AcceptanceSourceRequired,
        ),
        (
            "BRANCH-COMP-FOLD-EMPTY-FAMILY-CYCLE: empty_family_cycle",
            CompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: Vec::new(),
            },
            ErrorPrimitiveValidationError::EmptyCyclePath,
        ),
        (
            "BRANCH-COMP-FOLD-FAMILY-CYCLE-EXCEEDS-MAX: oversized_family_cycle",
            CompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: oversized_family_cycle,
            },
            ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
                actual_length: MAX_CYCLE_PATH_LENGTH.saturating_add(1),
                max_length: MAX_CYCLE_PATH_LENGTH,
            },
        ),
        (
            "BRANCH-COMP-FOLD-EMPTY-STAGE-CYCLE: empty_stage_cycle",
            CompositionRefusalDetail::PlanDagCycle {
                stage_cycle: Vec::new(),
            },
            ErrorPrimitiveValidationError::EmptyCyclePath,
        ),
        (
            "BRANCH-COMP-FOLD-STAGE-CYCLE-EXCEEDS-MAX: oversized_stage_cycle",
            CompositionRefusalDetail::PlanDagCycle {
                stage_cycle: oversized_stage_cycle,
            },
            ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
                actual_length: MAX_CYCLE_PATH_LENGTH.saturating_add(1),
                max_length: MAX_CYCLE_PATH_LENGTH,
            },
        ),
    ];

    let valid_details = [
        CompositionRefusalDetail::DeclarationGraphCycle {
            family_cycle: vec![
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Payment,
                OrchestratorFamilyIdentifier::Chain,
            ],
        },
        CompositionRefusalDetail::PlanDagCycle {
            stage_cycle: vec![stage_a.clone(), stage_b.clone(), stage_a.clone()],
        },
        CompositionRefusalDetail::MissingStageDependency {
            stage_id: stage_b.clone(),
            missing_upstream_stage: stage_a.clone(),
        },
        CompositionRefusalDetail::MissingMemberDeclaration {
            stage_id: stage_a.clone(),
            family: OrchestratorFamilyIdentifier::Hashing,
        },
        CompositionRefusalDetail::InnerServiceExpectationMismatch {
            stage_id: stage_a.clone(),
            family: OrchestratorFamilyIdentifier::DeliveryStage,
            inner_family: OrchestratorFamilyIdentifier::Chain,
        },
        CompositionRefusalDetail::CompatibilitySuiteMismatch {
            stage_id: stage_a.clone(),
            family: OrchestratorFamilyIdentifier::Proof,
        },
        CompositionRefusalDetail::SingleUseMultipleConsumers {
            producer_stage: stage_a.clone(),
            output_slot: slot,
            existing_consumer_stage: stage_b.clone(),
            conflicting_consumer_stage: stage_c,
            form_descriptor: SingleUseFormDescriptor::AssetScoped {
                secret_form: secret_form_expected,
            },
        },
        CompositionRefusalDetail::SecretFormMismatch {
            stage_id: stage_a.clone(),
            family: OrchestratorFamilyIdentifier::AtRestCipher,
            expected_form: secret_form_expected,
            actual_form: secret_form_actual,
        },
        CompositionRefusalDetail::UnadmittedCrashRepetition {
            stage_id: stage_a.clone(),
            family: OrchestratorFamilyIdentifier::Payment,
        },
        CompositionRefusalDetail::FinalityOrderingViolation {
            refusal_stage: stage_b,
            conflicting_stage: stage_a.clone(),
            conflicting_family: OrchestratorFamilyIdentifier::Submission,
            conflicting_finality: StageFinalityMode::Terminal,
        },
        CompositionRefusalDetail::UnwiredCompensableHandler {
            stage_id: stage_a,
            family: OrchestratorFamilyIdentifier::Payment,
            missing_handler: MissingCompensableHandlerKind::CompensationAndFinalizer,
        },
    ];

    // Act & Assert
    for (case_name, detail, expected) in invalid_cases {
        let refused = CompositionRefusal::try_from_fold_violation(
            build_fold_composition_refusal_params(FoldCompositionRefusalParamsOverrides {
                detail: Some(detail),
            }),
        );
        assert_eq!(refused, Err(expected), "case={case_name}");
    }
    for detail in valid_details {
        let admitted = CompositionRefusal::try_from_fold_violation(
            build_fold_composition_refusal_params(FoldCompositionRefusalParamsOverrides {
                detail: Some(detail.clone()),
            }),
        );
        assert_eq!(
            admitted.as_ref().map(CompositionRefusal::detail),
            Ok(&detail)
        );
        if let Ok(refusal) = admitted {
            assert!(refusal.source().is_none());
            assert_eq!(
                refusal.recovery_action(),
                OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry
            );
            assert!(
                refusal
                    .to_string()
                    .contains("resolve_incompatible_composition_and_retry")
            );
        }
    }
} // composition_refusal_fold_admission_validates_cycles_and_variants

/// Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-COMP-FAMILY-ACCEPTANCE-CONSTRUCTED@v2, BRANCH-COMP-DETAIL-ACCESSOR@v2, BRANCH-COMP-FAILED-FAMILY-SOME, BRANCH-COMP-FAILED-FAMILY-NONE, BRANCH-COMP-FAILED-STAGE-SOME, BRANCH-COMP-FAILED-STAGE-NONE, BRANCH-COMP-RECOVERY-ACTION
/// Contract: CompositionRefusal stays pointer-sized via boxed state, preserves exact failed_family and failed_stage attribution across all variants, and always returns ResolveIncompatibleCompositionAndRetry.
/// Arrange: FamilyAcceptance, DeclarationGraphCycle, PlanDagCycle, SingleUseMultipleConsumers, and FinalityOrderingViolation refusals.
/// Act: measure size_of::<CompositionRefusal>() and inspect detail(), failed_family(), failed_stage(), and recovery_action() on each refusal.
/// Assert: size_of::<CompositionRefusal>() equals size_of::<usize>() (< 128 bytes), and each attribution accessor returns the exact expected Some/None family and stage and ResolveIncompatibleCompositionAndRetry.
#[test]
fn composition_refusal_attribution_and_recovery_action_match_contract() {
    // Arrange
    assert_eq!(
        std::mem::size_of::<CompositionRefusal>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<CompositionRefusal>() < 128);
    let stage_a = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_producer".to_owned()),
    });
    let stage_b = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_refusal".to_owned()),
    });
    let acceptance = CompositionRefusal::from_family_acceptance(
        build_family_acceptance_refusal_params(FamilyAcceptanceRefusalParamsOverrides {
            stage_id: Some(stage_a.clone()),
            family: Some(OrchestratorFamilyIdentifier::Proof),
            acceptance_source: None,
        }),
    );
    let decl_cycle = build_composition_refusal(FoldCompositionRefusalParamsOverrides {
        detail: Some(CompositionRefusalDetail::DeclarationGraphCycle {
            family_cycle: vec![
                OrchestratorFamilyIdentifier::Transport,
                OrchestratorFamilyIdentifier::Transport,
            ],
        }),
    });
    let dag_cycle = build_composition_refusal(FoldCompositionRefusalParamsOverrides {
        detail: Some(CompositionRefusalDetail::PlanDagCycle {
            stage_cycle: vec![stage_a.clone(), stage_a.clone()],
        }),
    });
    let single_use_conflict = build_composition_refusal(FoldCompositionRefusalParamsOverrides {
        detail: Some(CompositionRefusalDetail::SingleUseMultipleConsumers {
            producer_stage: stage_a.clone(),
            output_slot: build_slot_name(Default::default()),
            existing_consumer_stage: stage_b.clone(),
            conflicting_consumer_stage: stage_b.clone(),
            form_descriptor: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: 16,
                },
            },
        }),
    });
    let finality_violation = build_composition_refusal(FoldCompositionRefusalParamsOverrides {
        detail: Some(CompositionRefusalDetail::FinalityOrderingViolation {
            refusal_stage: stage_b.clone(),
            conflicting_stage: stage_a.clone(),
            conflicting_family: OrchestratorFamilyIdentifier::Submission,
            conflicting_finality: StageFinalityMode::Terminal,
        }),
    });

    // Act & Assert
    assert_eq!(
        acceptance.detail(),
        &CompositionRefusalDetail::FamilyAcceptance {
            stage_id: stage_a.clone(),
            family: OrchestratorFamilyIdentifier::Proof,
        }
    );
    assert_eq!(
        acceptance.failed_family(),
        Some(OrchestratorFamilyIdentifier::Proof)
    );
    assert_eq!(acceptance.failed_stage(), Some(&stage_a));
    assert_eq!(
        acceptance.recovery_action(),
        OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry
    );

    assert_eq!(
        decl_cycle.failed_family(),
        Some(OrchestratorFamilyIdentifier::Transport)
    );
    assert_eq!(decl_cycle.failed_stage(), None);

    assert_eq!(dag_cycle.failed_family(), None);
    assert_eq!(dag_cycle.failed_stage(), Some(&stage_a));

    assert_eq!(single_use_conflict.failed_family(), None);
    assert_eq!(single_use_conflict.failed_stage(), Some(&stage_a));

    assert_eq!(
        finality_violation.failed_family(),
        Some(OrchestratorFamilyIdentifier::Submission)
    );
    assert_eq!(finality_violation.failed_stage(), Some(&stage_b));
} // composition_refusal_attribution_and_recovery_action_match_contract

/// Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-COMP-DOWNCAST-MATCH, BRANCH-COMP-DOWNCAST-MISMATCH-OR-ABSENT, BRANCH-COMP-ERROR-SOURCE-SOME, BRANCH-COMP-ERROR-SOURCE-NONE, BRANCH-COMP-OUTER-EQ, BRANCH-COMP-DEBUG-SECRET-FREE, BRANCH-COMP-DISPLAY-SECRET-FREE
/// Contract: CompositionRefusal recovers opaque family acceptance sources via downcast_acceptance_source_ref and Error::source, ignores opaque source contents in outer equality, and emits secret-free Debug/Display output naming form descriptors and recovery action.
/// Arrange: two FamilyAcceptance refusals with different opaque sources and one fold SecretFormMismatch refusal without a source.
/// Act: downcast matching/mismatched/absent sources, inspect Error::source(), compare via PartialEq, and render Debug/Display strings.
/// Assert: matching downcast returns Some(&expected_source), mismatched or absent returns None, Error::source() reflects presence, outer equality ignores opaque source contents, and Debug/Display include descriptors and recovery action.
#[test]
fn composition_refusal_downcast_equality_and_secret_free_formatting() {
    // Arrange
    let expected_source = build_sample_opaque_family_error(SampleOpaqueFamilyErrorOverrides {
        family: Some(OrchestratorFamilyIdentifier::Wallet),
        code: Some(77),
    });
    let acceptance_a = CompositionRefusal::from_family_acceptance(
        build_family_acceptance_refusal_params(FamilyAcceptanceRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Wallet),
            acceptance_source: Some(Box::new(expected_source)),
            ..Default::default()
        }),
    );
    let acceptance_b = CompositionRefusal::from_family_acceptance(
        build_family_acceptance_refusal_params(FamilyAcceptanceRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Wallet),
            acceptance_source: Some(Box::new(AlternateAcceptanceError { tag: 5 })),
            ..Default::default()
        }),
    );
    let secret_mismatch = build_composition_refusal(FoldCompositionRefusalParamsOverrides {
        detail: Some(CompositionRefusalDetail::SecretFormMismatch {
            stage_id: build_stage_id(Default::default()),
            family: OrchestratorFamilyIdentifier::Custody,
            expected_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
            actual_form: SecretFormDescriptor::HolderSeed {
                declared_byte_length: 64,
            },
        }),
    });

    // Act
    let downcast_hit = acceptance_a.downcast_acceptance_source_ref::<SampleOpaqueFamilyError>();
    let downcast_miss = acceptance_a.downcast_acceptance_source_ref::<AlternateAcceptanceError>();
    let downcast_absent =
        secret_mismatch.downcast_acceptance_source_ref::<SampleOpaqueFamilyError>();
    let debug_text = format!("{acceptance_a:?}");
    let acceptance_display = acceptance_a.to_string();
    let mismatch_display = secret_mismatch.to_string();

    // Assert
    assert_eq!(downcast_hit, Some(&expected_source));
    assert_eq!(downcast_miss, None);
    assert_eq!(downcast_absent, None);
    assert!(acceptance_a.source().is_some());
    assert!(secret_mismatch.source().is_none());
    assert_eq!(acceptance_a, acceptance_b);
    assert_ne!(acceptance_a, secret_mismatch);
    assert!(debug_text.contains("CompositionRefusal"));
    assert!(acceptance_display.contains("wallet"));
    assert!(acceptance_display.contains("resolve_incompatible_composition_and_retry"));
    assert!(mismatch_display.contains("wrapping_key:custody_protected:32B"));
    assert!(mismatch_display.contains("holder_seed:custody_protected:64B"));
    assert!(mismatch_display.contains("resolve_incompatible_composition_and_retry"));
} // composition_refusal_downcast_equality_and_secret_free_formatting
