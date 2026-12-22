//! Unit tests for member admission, collaborator-set parity, finality mode, execution scope, and DAG finality-ordering checks in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    InstallOperationKind, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStageInnerFamilyKind, InstallStageMemberDeclarationOverrides,
    InstallStagePlanParamsOverrides, build_install_stage_member_declaration,
    build_install_stage_plan_params,
};

use super::{
    InstallStageAcceptancePlanParamsOverrides, InstallStageCompositionRefusal,
    InstallStageFinalityOrderingContextOverrides, admit_install_stage_composition,
    build_install_stage_acceptance_plan_params, build_install_stage_finality_ordering_context,
    build_install_stage_input_forms,
};

/// Covers: IC-01, IC-05, BRANCH-ACCEPT-OPERATION-NOT-ADMITTED
/// Contract: admit_install_stage_composition refuses any operation absent from declaration.admitted_operations() with OperationNotAdmitted.
/// Arrange: Coordinator declaration admitting only Repair paired with a CleanInstall plan.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(OperationNotAdmitted { member_id: Coordinator, operation: CleanInstall }).
#[test]
fn refuses_operation_not_admitted_by_declaration() {
    // Arrange
    let declaration =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            admitted_operations: Some(BTreeSet::from([InstallOperationKind::Repair])),
            ..Default::default()
        });
    let plan_params = build_install_stage_acceptance_plan_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());

    // Act
    let refusal = admit_install_stage_composition(&declaration, plan_params, input_forms)
        .expect_err("unadmitted operation must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::OperationNotAdmitted {
            member_id: InstallStageIdentifier::Coordinator,
            operation: InstallOperationKind::CleanInstall,
        }
    );
} // refuses_operation_not_admitted_by_declaration

/// Covers: IC-05, SI-10, BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH
/// Contract: admit_install_stage_composition refuses any plan whose wired_inner_families disagrees with declaration.inner_families().
/// Arrange: default declaration paired with wired_inner_families missing InstallStageInnerFamilyKind::Redirect.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(CollaboratorSetMismatch) preserving both declared_families and wired_families.
#[test]
fn refuses_collaborator_set_mismatch_between_declaration_and_plan() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let mut wired: BTreeSet<InstallStageInnerFamilyKind> =
        InstallStageInnerFamilyKind::ALL.into_iter().collect();
    wired.remove(&InstallStageInnerFamilyKind::Redirect);
    let plan_params =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            wired_inner_families: Some(wired.clone()),
            ..Default::default()
        });
    let input_forms = build_install_stage_input_forms(Default::default());

    // Act
    let refusal = admit_install_stage_composition(&declaration, plan_params, input_forms)
        .expect_err("mismatched collaborator set must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::CollaboratorSetMismatch {
            declared_families: declaration.inner_families().clone(),
            wired_families: wired,
        }
    );
} // refuses_collaborator_set_mismatch_between_declaration_and_plan

/// Covers: SI-08, IC-07, BRANCH-ACCEPT-FINALITY-MODE-MISMATCH
/// Contract: admit_install_stage_composition refuses a plan whose finality_mode differs from declaration.finality_mode().
/// Arrange: Compensable declaration paired with a Resumable IdempotentReinstall plan.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(FinalityModeMismatch { declaration_finality: Compensable, plan_finality: Resumable }).
#[test]
fn refuses_finality_mode_mismatch_between_declaration_and_plan() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::IdempotentReinstall),
                    finality_mode: Some(InstallStageFinalityMode::Resumable),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let input_forms = build_install_stage_input_forms(Default::default());

    // Act
    let refusal = admit_install_stage_composition(&declaration, plan_params, input_forms)
        .expect_err("mismatched finality mode must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::FinalityModeMismatch {
            declaration_finality: InstallStageFinalityMode::Compensable,
            plan_finality: InstallStageFinalityMode::Resumable,
        }
    );
} // refuses_finality_mode_mismatch_between_declaration_and_plan

/// Covers: IC-05, IC-07, BRANCH-ACCEPT-DISALLOWED-EXECUTION-SCOPE
/// Contract: admit_install_stage_composition refuses SagaCompensation and SagaFinalizer execution scopes as forward stage compositions.
/// Arrange: default declaration paired with SagaCompensation and SagaFinalizer stage plan parameters.
/// Act: invoke admit_install_stage_composition for each disallowed scope.
/// Assert: each returns Err(DisallowedPrimaryExecutionScope) carrying the offending scope.
#[test]
fn refuses_saga_compensation_and_finalizer_as_primary_execution_scopes() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let cases = [
        ExecutionIdempotencyScopeKind::SagaCompensation,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
    ];

    // Act
    let results: Vec<(
        ExecutionIdempotencyScopeKind,
        InstallStageCompositionRefusal,
    )> = cases
        .into_iter()
        .map(|scope| {
            let plan = build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    stage_params: Some(build_install_stage_plan_params(
                        InstallStagePlanParamsOverrides {
                            idempotency_scope: Some(scope),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let refusal = admit_install_stage_composition(
                &declaration,
                plan,
                build_install_stage_input_forms(Default::default()),
            )
            .expect_err("non-primary execution scope must be refused");
            (scope, refusal)
        })
        .collect();

    // Assert
    for (scope, refusal) in results {
        assert_eq!(
            refusal,
            InstallStageCompositionRefusal::DisallowedPrimaryExecutionScope {
                idempotency_scope: scope,
            }
        );
    }
} // refuses_saga_compensation_and_finalizer_as_primary_execution_scopes

/// Covers: SI-08, IC-05, IC-07, BRANCH-ACCEPT-NON-COMPENSABLE-BEFORE-REFUSAL
/// Contract: admit_install_stage_composition refuses a Resumable stage when has_downstream_or_concurrent_refusal_capable_stage is true.
/// Arrange: Resumable declaration and ResumeInterrupted plan with has_downstream_or_concurrent_refusal_capable_stage = true.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(NonCompensableStageBeforeRefusalCapableStage { operation: ResumeInterrupted, finality_mode: Resumable }).
#[test]
fn refuses_resumable_stage_upstream_or_concurrent_with_refusal_capable_stage() {
    // Arrange
    let declaration =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            admitted_operations: Some(BTreeSet::from([InstallOperationKind::ResumeInterrupted])),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            declares_idempotent_compensation: Some(false),
            declares_idempotent_finalizer: Some(false),
            can_refuse_after_admission: Some(false),
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        });
    let plan_params =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::ResumeInterrupted),
                    finality_mode: Some(InstallStageFinalityMode::Resumable),
                    ..Default::default()
                },
            )),
            finality_ordering: Some(build_install_stage_finality_ordering_context(
                InstallStageFinalityOrderingContextOverrides {
                    has_downstream_or_concurrent_refusal_capable_stage: Some(true),
                    finalizer_wired_in_plan: Some(false),
                    compensation_wired_in_plan: Some(false),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let refusal = admit_install_stage_composition(
        &declaration,
        plan_params,
        build_install_stage_input_forms(Default::default()),
    )
    .expect_err("Resumable stage before refusal-capable stage must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
            operation: InstallOperationKind::ResumeInterrupted,
            finality_mode: InstallStageFinalityMode::Resumable,
        }
    );
} // refuses_resumable_stage_upstream_or_concurrent_with_refusal_capable_stage

/// Covers: SI-08, IC-05, IC-07, BRANCH-ACCEPT-REFUSAL-AFTER-NON-COMPENSABLE
/// Contract: admit_install_stage_composition refuses a post-admission refusal-capable stage when has_non_compensable_upstream_or_concurrent_irreversible_stage is true.
/// Arrange: default refusal-capable declaration paired with has_non_compensable_upstream_or_concurrent_irreversible_stage = true.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(RefusalCapableStageAfterNonCompensableStage { operation: CleanInstall }).
#[test]
fn refuses_refusal_capable_stage_after_non_compensable_irreversible_stage() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            finality_ordering: Some(build_install_stage_finality_ordering_context(
                InstallStageFinalityOrderingContextOverrides {
                    has_non_compensable_upstream_or_concurrent_irreversible_stage: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let refusal = admit_install_stage_composition(
        &declaration,
        plan_params,
        build_install_stage_input_forms(Default::default()),
    )
    .expect_err("refusal-capable stage after non-compensable stage must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
            operation: InstallOperationKind::CleanInstall,
        }
    );
} // refuses_refusal_capable_stage_after_non_compensable_irreversible_stage

/// Covers: SI-08, SI-17, SI-18, IC-07, BRANCH-ACCEPT-COMPENSABLE-WIRING-MISSING
/// Contract: admit_install_stage_composition refuses a Compensable stage whenever either finalizer_wired_in_plan or compensation_wired_in_plan is false.
/// Arrange: default Compensable declaration paired with all three incomplete wiring combinations.
/// Act: invoke admit_install_stage_composition for each combination.
/// Assert: each returns Err(CompensableSagaWiringMissing) recording exact boolean wiring flags.
#[test]
fn refuses_compensable_stage_missing_finalizer_or_compensation_wiring() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let cases = [(false, true), (true, false), (false, false)];

    // Act
    let results: Vec<(bool, bool, InstallStageCompositionRefusal)> = cases
        .into_iter()
        .map(|(finalizer_wired, compensation_wired)| {
            let plan = build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    finality_ordering: Some(build_install_stage_finality_ordering_context(
                        InstallStageFinalityOrderingContextOverrides {
                            finalizer_wired_in_plan: Some(finalizer_wired),
                            compensation_wired_in_plan: Some(compensation_wired),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let refusal = admit_install_stage_composition(
                &declaration,
                plan,
                build_install_stage_input_forms(Default::default()),
            )
            .expect_err("missing compensable saga wiring must be refused");
            (finalizer_wired, compensation_wired, refusal)
        })
        .collect();

    // Assert
    for (finalizer_wired, compensation_wired, refusal) in results {
        assert_eq!(
            refusal,
            InstallStageCompositionRefusal::CompensableSagaWiringMissing {
                operation: InstallOperationKind::CleanInstall,
                finalizer_wired,
                compensation_wired,
            }
        );
    }
} // refuses_compensable_stage_missing_finalizer_or_compensation_wiring

/// Covers: IC-05, IC-07, BRANCH-ACCEPT-UNEXPECTED-RESUMABLE-WIRING
/// Contract: admit_install_stage_composition refuses a Resumable stage whenever either finalizer_wired_in_plan or compensation_wired_in_plan is true.
/// Arrange: Resumable declaration paired with all three non-empty saga wiring combinations.
/// Act: invoke admit_install_stage_composition for each combination.
/// Assert: each returns Err(UnexpectedSagaWiringForResumableStage) recording exact boolean wiring flags.
#[test]
fn refuses_resumable_stage_with_unexpected_saga_wiring() {
    // Arrange
    let declaration =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            admitted_operations: Some(BTreeSet::from([InstallOperationKind::Repair])),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            declares_idempotent_compensation: Some(false),
            declares_idempotent_finalizer: Some(false),
            can_refuse_after_admission: Some(false),
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        });
    let cases = [(true, false), (false, true), (true, true)];

    // Act
    let results: Vec<(bool, bool, InstallStageCompositionRefusal)> = cases
        .into_iter()
        .map(|(finalizer_wired, compensation_wired)| {
            let plan = build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    stage_params: Some(build_install_stage_plan_params(
                        InstallStagePlanParamsOverrides {
                            operation: Some(InstallOperationKind::Repair),
                            finality_mode: Some(InstallStageFinalityMode::Resumable),
                            ..Default::default()
                        },
                    )),
                    finality_ordering: Some(build_install_stage_finality_ordering_context(
                        InstallStageFinalityOrderingContextOverrides {
                            finalizer_wired_in_plan: Some(finalizer_wired),
                            compensation_wired_in_plan: Some(compensation_wired),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let refusal = admit_install_stage_composition(
                &declaration,
                plan,
                build_install_stage_input_forms(Default::default()),
            )
            .expect_err("unexpected saga wiring on Resumable stage must be refused");
            (finalizer_wired, compensation_wired, refusal)
        })
        .collect();

    // Assert
    for (finalizer_wired, compensation_wired, refusal) in results {
        assert_eq!(
            refusal,
            InstallStageCompositionRefusal::UnexpectedSagaWiringForResumableStage {
                operation: InstallOperationKind::Repair,
                finalizer_wired,
                compensation_wired,
            }
        );
    }
} // refuses_resumable_stage_with_unexpected_saga_wiring
