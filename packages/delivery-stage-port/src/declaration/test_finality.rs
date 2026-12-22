//! Unit tests for [`DeliveryStageFinalityDeclaration`] validation and accessors in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};

use super::interface::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageDeclarationError,
    DeliveryStageFinalityDeclaration, DeliveryStageFinalityMode, DeliveryStageRefusalCapability,
};
use super::mock::{
    DeliveryStageFinalityDeclarationConstructorParamsOverrides,
    build_delivery_stage_finality_declaration_constructor_params,
};

/// Covers: LC-05, LC-11, BRANCH-FINALITY-COMPENSABLE-MISSING-HOOKS
/// Contract: DeliveryStageFinalityDeclaration::try_new refuses Compensable when either finalizer or compensation hook is undeclared.
/// Arrange: Compensable parameters missing finalizer vs missing compensation.
/// Act: call DeliveryStageFinalityDeclaration::try_new on both.
/// Assert: both return Err(CompensableFinalityRequiresFinalizerAndCompensation).
#[test]
fn finality_declaration_refuses_compensable_without_both_hooks() {
    // Arrange
    let missing_finalizer = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Compensable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey),
            declares_idempotent_finalizer: Some(false),
            declares_idempotent_compensation: Some(true),
            ..Default::default()
        },
    );
    let missing_compensation = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Compensable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey),
            declares_idempotent_finalizer: Some(true),
            declares_idempotent_compensation: Some(false),
            ..Default::default()
        },
    );

    // Act
    let r1 = DeliveryStageFinalityDeclaration::try_new(missing_finalizer);
    let r2 = DeliveryStageFinalityDeclaration::try_new(missing_compensation);

    // Assert
    assert_eq!(
        r1,
        Err(DeliveryStageDeclarationError::CompensableFinalityRequiresFinalizerAndCompensation)
    );
    assert_eq!(
        r2,
        Err(DeliveryStageDeclarationError::CompensableFinalityRequiresFinalizerAndCompensation)
    );
} // finality_declaration_refuses_compensable_without_both_hooks

/// Covers: LC-05, LC-11, BRANCH-FINALITY-NON-COMPENSABLE-WITH-HOOKS
/// Contract: DeliveryStageFinalityDeclaration::try_new refuses finalizer or compensation hooks on Terminal or Resumable modes.
/// Arrange: Terminal with finalizer=true and Resumable with compensation=true.
/// Act: call DeliveryStageFinalityDeclaration::try_new on both.
/// Assert: returns Err(NonCompensableFinalityForbidsCompensationOrFinalizer { finality_mode }).
#[test]
fn finality_declaration_refuses_hooks_on_terminal_or_resumable() {
    // Arrange
    let terminal_hook = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Terminal),
            declares_idempotent_finalizer: Some(true),
            ..Default::default()
        },
    );
    let resumable_hook = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Resumable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease),
            declares_idempotent_compensation: Some(true),
            ..Default::default()
        },
    );

    // Act
    let term_res = DeliveryStageFinalityDeclaration::try_new(terminal_hook);
    let res_res = DeliveryStageFinalityDeclaration::try_new(resumable_hook);

    // Assert
    assert_eq!(
        term_res,
        Err(
            DeliveryStageDeclarationError::NonCompensableFinalityForbidsCompensationOrFinalizer {
                finality_mode: DeliveryStageFinalityMode::Terminal,
            }
        )
    );
    assert_eq!(
        res_res,
        Err(
            DeliveryStageDeclarationError::NonCompensableFinalityForbidsCompensationOrFinalizer {
                finality_mode: DeliveryStageFinalityMode::Resumable,
            }
        )
    );
} // finality_declaration_refuses_hooks_on_terminal_or_resumable

/// Covers: LC-05, LC-11, BRANCH-FINALITY-POST-EFFECT-REFUSAL-NON-COMPENSABLE
/// Contract: DeliveryStageFinalityDeclaration::try_new refuses MayFollowOwnEffect on Terminal and Resumable modes.
/// Arrange: Terminal and Resumable parameters with DeliveryStageRefusalCapability::MayFollowOwnEffect.
/// Act: call DeliveryStageFinalityDeclaration::try_new on both.
/// Assert: returns Err(PostEffectRefusalRequiresCompensableFinality { finality_mode }).
#[test]
fn finality_declaration_refuses_post_effect_refusal_on_non_compensable() {
    // Arrange
    let term = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Terminal),
            refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
            ..Default::default()
        },
    );
    let res = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Resumable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease),
            refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
            ..Default::default()
        },
    );

    // Act
    let r1 = DeliveryStageFinalityDeclaration::try_new(term);
    let r2 = DeliveryStageFinalityDeclaration::try_new(res);

    // Assert
    assert_eq!(
        r1,
        Err(
            DeliveryStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                finality_mode: DeliveryStageFinalityMode::Terminal,
            }
        )
    );
    assert_eq!(
        r2,
        Err(
            DeliveryStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                finality_mode: DeliveryStageFinalityMode::Resumable,
            }
        )
    );
} // finality_declaration_refuses_post_effect_refusal_on_non_compensable

/// Covers: LC-05, LC-11, BRANCH-FINALITY-INCOMPATIBLE-CRASH-REPETITION
/// Contract: DeliveryStageFinalityDeclaration::try_new refuses Terminal + IdempotentUnderStageKey and Compensable/Resumable + SingleShotAtomicSettlement.
/// Arrange: all three disallowed (finality_mode, crash_repetition) combinations.
/// Act: call DeliveryStageFinalityDeclaration::try_new on each combination.
/// Assert: each returns IncompatibleCrashRepetitionForFinality with exact mode and behavior.
#[test]
fn finality_declaration_refuses_incompatible_crash_repetition() {
    // Arrange
    let cases = [
        (
            build_delivery_stage_finality_declaration_constructor_params(
                DeliveryStageFinalityDeclarationConstructorParamsOverrides {
                    finality_mode: Some(DeliveryStageFinalityMode::Terminal),
                    crash_repetition: Some(
                        DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                    ),
                    ..Default::default()
                },
            ),
            DeliveryStageFinalityMode::Terminal,
            DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
        ),
        (
            build_delivery_stage_finality_declaration_constructor_params(
                DeliveryStageFinalityDeclarationConstructorParamsOverrides {
                    finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                    crash_repetition: Some(
                        DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
                    ),
                    declares_idempotent_finalizer: Some(true),
                    declares_idempotent_compensation: Some(true),
                    ..Default::default()
                },
            ),
            DeliveryStageFinalityMode::Compensable,
            DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
        ),
        (
            build_delivery_stage_finality_declaration_constructor_params(
                DeliveryStageFinalityDeclarationConstructorParamsOverrides {
                    finality_mode: Some(DeliveryStageFinalityMode::Resumable),
                    crash_repetition: Some(
                        DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
                    ),
                    ..Default::default()
                },
            ),
            DeliveryStageFinalityMode::Resumable,
            DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
        ),
    ];

    // Act
    let results = cases.map(|(params, finality_mode, crash_repetition)| {
        (
            DeliveryStageFinalityDeclaration::try_new(params),
            finality_mode,
            crash_repetition,
        )
    });

    // Assert
    for (result, finality_mode, crash_repetition) in results {
        assert_eq!(
            result,
            Err(
                DeliveryStageDeclarationError::IncompatibleCrashRepetitionForFinality {
                    finality_mode,
                    crash_repetition,
                }
            )
        );
    }
} // finality_declaration_refuses_incompatible_crash_repetition

/// Covers: LC-05, LC-11, BRANCH-FINALITY-INVALID-PRIMARY-EXECUTION-SCOPE
/// Contract: DeliveryStageFinalityDeclaration::try_new refuses SagaCompensation and SagaFinalizer child scopes.
/// Arrange: finality params with SagaCompensation and SagaFinalizer execution_scope_kind.
/// Act: call DeliveryStageFinalityDeclaration::try_new on both.
/// Assert: returns Err(InvalidPrimaryExecutionScope { scope_kind }).
#[test]
fn finality_declaration_refuses_child_hook_execution_scopes() {
    // Arrange
    let comp_scope = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            execution_scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..Default::default()
        },
    );
    let fin_scope = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            execution_scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );

    // Act
    let r1 = DeliveryStageFinalityDeclaration::try_new(comp_scope);
    let r2 = DeliveryStageFinalityDeclaration::try_new(fin_scope);

    // Assert
    assert_eq!(
        r1,
        Err(
            DeliveryStageDeclarationError::InvalidPrimaryExecutionScope {
                scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
            }
        )
    );
    assert_eq!(
        r2,
        Err(
            DeliveryStageDeclarationError::InvalidPrimaryExecutionScope {
                scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            }
        )
    );
} // finality_declaration_refuses_child_hook_execution_scopes

/// Covers: LC-05, LC-11, BRANCH-FINALITY-DECLARATION-VALID
/// Contract: DeliveryStageFinalityDeclaration::try_new constructs validated Compensable and Terminal declarations projecting all accessors and marks_effect_provisional_until_finalized.
/// Arrange: valid Compensable (InnerFamilyCall) and Terminal (StageExecution) finality parameters.
/// Act: call DeliveryStageFinalityDeclaration::try_new on both and inspect all accessors.
/// Assert: Compensable marks effects provisional while Terminal does not, and all getters match.
#[test]
fn finality_declaration_valid_projects_accessors_and_provisional_flag() {
    // Arrange
    let comp_params = build_delivery_stage_finality_declaration_constructor_params(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Compensable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease),
            refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
            declares_idempotent_finalizer: Some(true),
            declares_idempotent_compensation: Some(true),
            execution_scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
        },
    );
    let term_params =
        build_delivery_stage_finality_declaration_constructor_params(Default::default());

    // Act
    let comp = DeliveryStageFinalityDeclaration::try_new(comp_params).expect("valid compensable");
    let term = DeliveryStageFinalityDeclaration::try_new(term_params).expect("valid terminal");

    // Assert
    assert_eq!(comp.finality_mode(), DeliveryStageFinalityMode::Compensable);
    assert_eq!(
        comp.crash_repetition(),
        DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease
    );
    assert_eq!(
        comp.refusal_capability(),
        DeliveryStageRefusalCapability::MayFollowOwnEffect
    );
    assert!(comp.declares_idempotent_finalizer());
    assert!(comp.declares_idempotent_compensation());
    assert_eq!(
        comp.execution_scope_kind(),
        ExecutionIdempotencyScopeKind::InnerFamilyCall
    );
    assert_eq!(
        comp.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert!(comp.marks_effect_provisional_until_finalized());
    assert!(!term.marks_effect_provisional_until_finalized());
} // finality_declaration_valid_projects_accessors_and_provisional_flag
