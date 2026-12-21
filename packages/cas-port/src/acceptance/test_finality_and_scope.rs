//! Unit tests for read-only and irreversible finality, saga handler wiring, crash-repetition admission, and execution idempotency scope rules in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    CasAdmittedFinalityMode, CasCohesiveMemberDeclarationParamsOverrides,
    CasCohesiveOperationTableOverrides, CasCompensableRefusalProfile, CasCrashRepetitionBehavior,
    CasFinalityMode, CasInputSlotFormsOverrides, CasMemberDeclaration, CasOperationKind,
    CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile, CasStagePlanParamsOverrides,
    CasValidPrimaryIrreversibleParamsOverrides, build_cas_cohesive_member_declaration_params,
    build_cas_cohesive_operation_table, build_cas_input_slot_forms, build_cas_stage_plan_params,
    build_cas_valid_primary_irreversible_params,
};

use super::accept_cas_forms;
use super::interface::CasCompositionRefusal;
use super::mock::{
    CasAcceptanceParamsOverrides, CasAcceptancePayloadOverrides, build_cas_acceptance_deps,
    build_cas_acceptance_params, build_cas_acceptance_payload,
};

/// Covers: IC-05, PR-05, PR-06, BRANCH-ACCEPT-REFUSE-READ-ONLY-FINALITY
/// Contract: accept_cas_forms refuses any Some(requested_finality) on read-only operations ServeHit and InspectCachePolicy.
/// Arrange: ServeHit and InspectCachePolicy stage plans with requested_finality set to Compensable, Resumable, and Terminal.
/// Act: invoke accept_cas_forms on each read-only operation and finality mode pair.
/// Assert: every call returns Err(ReadOnlyOperationRequestsFinality { operation, requested_finality }).
#[test]
fn accept_cas_forms_refuses_finality_on_read_only_operations() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            target_root_form: Some(None),
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(None),
            single_use_ticket_form: Some(None),
        })),
        ..Default::default()
    });
    let operations = [
        CasOperationKind::ServeHit,
        CasOperationKind::InspectCachePolicy,
    ];

    // Act & Assert
    for operation in operations {
        for finality in CasFinalityMode::ALL {
            // Arrange
            let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(operation),
                    requested_finality: Some(Some(finality)),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            });

            // Act
            let outcome = accept_cas_forms(&deps, params, payload);

            // Assert
            assert_eq!(
                outcome,
                Err(CasCompositionRefusal::ReadOnlyOperationRequestsFinality {
                    operation,
                    requested_finality: finality,
                })
            );
        }
    }
} // accept_cas_forms_refuses_finality_on_read_only_operations

/// Covers: IC-05, PR-05, PR-06, BRANCH-ACCEPT-REFUSE-READ-ONLY-SAGA-WIRING
/// Contract: accept_cas_forms refuses finalizer_wired or compensation_wired on read-only operations when requested_finality is None.
/// Arrange: ServeHit and InspectCachePolicy stage plans with requested_finality = None and each non-false (finalizer_wired, compensation_wired) combination.
/// Act: invoke accept_cas_forms on each read-only wiring combination.
/// Assert: every call returns Err(ReadOnlyOperationWiresSagaHandlers) with exact operation and wiring flags.
#[test]
fn accept_cas_forms_refuses_saga_wiring_on_read_only_operations() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let payload = build_cas_acceptance_payload(Default::default());
    let wiring_cases = [(true, false), (false, true), (true, true)];
    let operations = [
        CasOperationKind::ServeHit,
        CasOperationKind::InspectCachePolicy,
    ];

    // Act & Assert
    for operation in operations {
        for (finalizer_wired, compensation_wired) in wiring_cases {
            // Arrange
            let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(operation),
                    requested_finality: Some(None),
                    finalizer_wired: Some(finalizer_wired),
                    compensation_wired: Some(compensation_wired),
                    ..Default::default()
                })),
                ..Default::default()
            });

            // Act
            let outcome = accept_cas_forms(&deps, params, payload);

            // Assert
            assert_eq!(
                outcome,
                Err(CasCompositionRefusal::ReadOnlyOperationWiresSagaHandlers {
                    operation,
                    finalizer_wired,
                    compensation_wired,
                })
            );
        }
    }
} // accept_cas_forms_refuses_saga_wiring_on_read_only_operations

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-MISSING-IRREVERSIBLE-FINALITY
/// Contract: accept_cas_forms refuses every irreversible CAS operation whose plan omits requested_finality.
/// Arrange: all six irreversible CasOperationKind variants with requested_finality = None.
/// Act: invoke accept_cas_forms on each irreversible operation.
/// Assert: every call returns Err(MissingIrreversibleFinalityMode { operation }).
#[test]
fn accept_cas_forms_refuses_missing_finality_on_irreversible_operations() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let payload = build_cas_acceptance_payload(Default::default());
    let irreversible_ops = [
        CasOperationKind::CommitArtifact,
        CasOperationKind::FinalizeCommit,
        CasOperationKind::CompensateCommit,
        CasOperationKind::PinProject,
        CasOperationKind::UnpinProject,
        CasOperationKind::EnforceQuotaEviction,
    ];

    // Act & Assert
    for operation in irreversible_ops {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                requested_finality: Some(None),
                ..Default::default()
            })),
            ..Default::default()
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(CasCompositionRefusal::MissingIrreversibleFinalityMode { operation })
        );
    }
} // accept_cas_forms_refuses_missing_finality_on_irreversible_operations

/// Covers: IC-05, PR-04, PR-05, BRANCH-ACCEPT-REFUSE-TERMINAL-FINALITY
/// Contract: accept_cas_forms refuses CasFinalityMode::Terminal on every irreversible CAS operation.
/// Arrange: CommitArtifact and PinProject stage plans requesting CasFinalityMode::Terminal.
/// Act: invoke accept_cas_forms on both plans.
/// Assert: both return Err(TerminalFinalityForbidden { operation, requested_finality: Terminal }).
#[test]
fn accept_cas_forms_refuses_terminal_finality_on_irreversible_operations() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let payload = build_cas_acceptance_payload(Default::default());
    let operations = [
        CasOperationKind::CommitArtifact,
        CasOperationKind::PinProject,
    ];

    // Act & Assert
    for operation in operations {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                requested_finality: Some(Some(CasFinalityMode::Terminal)),
                ..Default::default()
            })),
            ..Default::default()
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(CasCompositionRefusal::TerminalFinalityForbidden {
                operation,
                requested_finality: CasFinalityMode::Terminal,
            })
        );
    }
} // accept_cas_forms_refuses_terminal_finality_on_irreversible_operations

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-UNACCEPTED-OPERATION-FINALITY
/// Contract: accept_cas_forms refuses a CasAdmittedFinalityMode absent from operation_decl.admitted_finality_modes().
/// Arrange: FinalizeCommit (Resumable-only) requesting Compensable, and a Compensable-only CommitArtifact declaration requesting Resumable.
/// Act: invoke accept_cas_forms on both configurations.
/// Assert: returns Err(UnacceptedOperationFinalityMode) with exact operation and requested_finality.
#[test]
fn accept_cas_forms_refuses_finality_outside_operation_admitted_set() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let payload = build_cas_acceptance_payload(Default::default());
    let finalize_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::FinalizeCommit),
            requested_finality: Some(Some(CasFinalityMode::Compensable)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let compensable_only_decl = CasMemberDeclaration::from_cohesive(
        build_cas_cohesive_member_declaration_params(CasCohesiveMemberDeclarationParamsOverrides {
            operations: Some(build_cas_cohesive_operation_table(
                CasCohesiveOperationTableOverrides {
                    commit_artifact: Some(build_cas_valid_primary_irreversible_params(
                        CasValidPrimaryIrreversibleParamsOverrides {
                            finality_profile: Some(CasPrimaryFinalityProfile::CompensableOnly {
                                refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
                            }),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    );
    let commit_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(compensable_only_decl),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::CommitArtifact),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
    });

    // Act
    let finalize_outcome = accept_cas_forms(&deps, finalize_params, payload);
    let commit_outcome = accept_cas_forms(&deps, commit_params, payload);

    // Assert
    assert_eq!(
        finalize_outcome,
        Err(CasCompositionRefusal::UnacceptedOperationFinalityMode {
            operation: CasOperationKind::FinalizeCommit,
            requested_finality: CasAdmittedFinalityMode::Compensable,
        })
    );
    assert_eq!(
        commit_outcome,
        Err(CasCompositionRefusal::UnacceptedOperationFinalityMode {
            operation: CasOperationKind::CommitArtifact,
            requested_finality: CasAdmittedFinalityMode::Resumable,
        })
    );
} // accept_cas_forms_refuses_finality_outside_operation_admitted_set

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE
/// Contract: accept_cas_forms refuses Resumable finality when operation_decl.can_refuse_after_own_effect() is true.
/// Arrange: CommitArtifact declaring CompensableAndResumable with MayRefuseAfterOwnEffect paired with a Resumable stage plan.
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(PostEffectRefusalRequiresCompensableStage { operation: CommitArtifact }).
#[test]
fn accept_cas_forms_refuses_resumable_when_operation_can_refuse_after_own_effect() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let declaration = CasMemberDeclaration::from_cohesive(
        build_cas_cohesive_member_declaration_params(CasCohesiveMemberDeclarationParamsOverrides {
            operations: Some(build_cas_cohesive_operation_table(
                CasCohesiveOperationTableOverrides {
                    commit_artifact: Some(build_cas_valid_primary_irreversible_params(
                        CasValidPrimaryIrreversibleParamsOverrides {
                            finality_profile: Some(
                                CasPrimaryFinalityProfile::CompensableAndResumable {
                                    refusal_profile:
                                        CasCompensableRefusalProfile::MayRefuseAfterOwnEffect,
                                },
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    );
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::CommitArtifact),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            CasCompositionRefusal::PostEffectRefusalRequiresCompensableStage {
                operation: CasOperationKind::CommitArtifact,
            }
        )
    );
} // accept_cas_forms_refuses_resumable_when_operation_can_refuse_after_own_effect

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-COMPENSABLE-MISSING-SAGA-WIRING
/// Contract: accept_cas_forms refuses Compensable stages unless both finalizer_wired and compensation_wired are true.
/// Arrange: CommitArtifact with Compensable finality and each incomplete (finalizer_wired, compensation_wired) pair.
/// Act: invoke accept_cas_forms on each incomplete wiring combination.
/// Assert: every call returns Err(CompensableStageMissingSagaWiring) with exact operation and wiring booleans.
#[test]
fn accept_cas_forms_refuses_compensable_stage_missing_saga_wiring() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let payload = build_cas_acceptance_payload(Default::default());
    let incomplete_wirings = [(false, false), (true, false), (false, true)];

    // Act & Assert
    for (finalizer_wired, compensation_wired) in incomplete_wirings {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(CasOperationKind::CommitArtifact),
                requested_finality: Some(Some(CasFinalityMode::Compensable)),
                finalizer_wired: Some(finalizer_wired),
                compensation_wired: Some(compensation_wired),
                ..Default::default()
            })),
            ..Default::default()
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(CasCompositionRefusal::CompensableStageMissingSagaWiring {
                operation: CasOperationKind::CommitArtifact,
                finalizer_wired,
                compensation_wired,
            })
        );
    }
} // accept_cas_forms_refuses_compensable_stage_missing_saga_wiring

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-RESUMABLE-WIRES-COMPENSABLE-HANDLERS
/// Contract: accept_cas_forms refuses Resumable stages wiring finalizer or compensation handlers.
/// Arrange: CommitArtifact with Resumable finality and each non-false (finalizer_wired, compensation_wired) pair.
/// Act: invoke accept_cas_forms on each wiring combination.
/// Assert: every call returns Err(ResumableStageWiresCompensableHandlers) with exact operation and wiring booleans.
#[test]
fn accept_cas_forms_refuses_resumable_stage_wiring_compensable_handlers() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let payload = build_cas_acceptance_payload(Default::default());
    let bad_wirings = [(true, false), (false, true), (true, true)];

    // Act & Assert
    for (finalizer_wired, compensation_wired) in bad_wirings {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(CasOperationKind::CommitArtifact),
                requested_finality: Some(Some(CasFinalityMode::Resumable)),
                finalizer_wired: Some(finalizer_wired),
                compensation_wired: Some(compensation_wired),
                ..Default::default()
            })),
            ..Default::default()
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                CasCompositionRefusal::ResumableStageWiresCompensableHandlers {
                    operation: CasOperationKind::CommitArtifact,
                    finalizer_wired,
                    compensation_wired,
                }
            )
        );
    }
} // accept_cas_forms_refuses_resumable_stage_wiring_compensable_handlers

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-UNADMITTED-CRASH-REPETITION, BRANCH-ACCEPT-COMMIT-ARTIFACT
/// Contract: accept_cas_forms refuses MayRepeatAfterCrash when admit_crash_repetition is false and admits it when true.
/// Arrange: CommitArtifact declaring MayRepeatAfterCrash tested first with admit_crash_repetition = false and second with true.
/// Act: invoke accept_cas_forms on both plans.
/// Assert: false returns Err(UnadmittedCrashRepetition { operation: CommitArtifact }) and true returns Ok.
#[test]
fn accept_cas_forms_enforces_crash_repetition_admission() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let declaration = CasMemberDeclaration::from_cohesive(
        build_cas_cohesive_member_declaration_params(CasCohesiveMemberDeclarationParamsOverrides {
            operations: Some(build_cas_cohesive_operation_table(
                CasCohesiveOperationTableOverrides {
                    commit_artifact: Some(build_cas_valid_primary_irreversible_params(
                        CasValidPrimaryIrreversibleParamsOverrides {
                            crash_repetition: Some(CasCrashRepetitionBehavior::MayRepeatAfterCrash),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    );
    let refused_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(declaration.clone()),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            admit_crash_repetition: Some(false),
            ..Default::default()
        })),
    });
    let admitted_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            admit_crash_repetition: Some(true),
            ..Default::default()
        })),
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let refused = accept_cas_forms(&deps, refused_params, payload);
    let admitted = accept_cas_forms(&deps, admitted_params, payload);

    // Assert
    assert_eq!(
        refused,
        Err(CasCompositionRefusal::UnadmittedCrashRepetition {
            operation: CasOperationKind::CommitArtifact,
        })
    );
    assert!(admitted.is_ok());
} // accept_cas_forms_enforces_crash_repetition_admission

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-EXECUTION-SCOPE
/// Contract: accept_cas_forms refuses SagaRun on any operation, SagaFinalizer/SagaCompensation on read-only operations, and scopes absent from operation_decl.admitted_execution_scopes() on irreversible operations.
/// Arrange: (1) CommitArtifact with SagaRun, SagaFinalizer, SagaCompensation, and InnerFamilyCall on a StageExecutionOnly declaration; (2) ServeHit with SagaRun, SagaFinalizer, and SagaCompensation; (3) FinalizeCommit with StageExecution and SagaCompensation.
/// Act: invoke accept_cas_forms on every disallowed (operation, requested_execution_scope) case.
/// Assert: every case returns Err(UnacceptedExecutionScope { operation, requested_scope }).
#[test]
fn accept_cas_forms_refuses_disallowed_execution_scopes() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let stage_only_decl = CasMemberDeclaration::from_cohesive(
        build_cas_cohesive_member_declaration_params(CasCohesiveMemberDeclarationParamsOverrides {
            operations: Some(build_cas_cohesive_operation_table(
                CasCohesiveOperationTableOverrides {
                    commit_artifact: Some(build_cas_valid_primary_irreversible_params(
                        CasValidPrimaryIrreversibleParamsOverrides {
                            execution_scope_profile: Some(
                                CasPrimaryExecutionScopeProfile::StageExecutionOnly,
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    );
    let cases = [
        (
            build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(CasOperationKind::CommitArtifact),
                requested_finality: Some(Some(CasFinalityMode::Compensable)),
                finalizer_wired: Some(true),
                compensation_wired: Some(true),
                ..Default::default()
            }),
            &[
                IdempotencyScopeKind::SagaRun,
                IdempotencyScopeKind::InnerFamilyCall,
                IdempotencyScopeKind::SagaFinalizer,
                IdempotencyScopeKind::SagaCompensation,
            ][..],
        ),
        (
            build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(CasOperationKind::ServeHit),
                requested_finality: Some(None),
                finalizer_wired: Some(false),
                compensation_wired: Some(false),
                ..Default::default()
            }),
            &[
                IdempotencyScopeKind::SagaRun,
                IdempotencyScopeKind::SagaFinalizer,
                IdempotencyScopeKind::SagaCompensation,
            ][..],
        ),
        (
            build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(CasOperationKind::FinalizeCommit),
                requested_finality: Some(Some(CasFinalityMode::Resumable)),
                finalizer_wired: Some(false),
                compensation_wired: Some(false),
                ..Default::default()
            }),
            &[
                IdempotencyScopeKind::StageExecution,
                IdempotencyScopeKind::SagaCompensation,
            ][..],
        ),
    ];

    // Act & Assert
    for (plan_params, disallowed_scopes) in cases {
        let operation = plan_params.operation;
        for &requested_scope in disallowed_scopes {
            // Arrange
            let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
                declaration: Some(stage_only_decl.clone()),
                plan_params: Some(plan_params),
            });
            let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
                requested_execution_scope: Some(Some(requested_scope)),
                ..Default::default()
            });

            // Act
            let outcome = accept_cas_forms(&deps, params, payload);

            // Assert
            assert_eq!(
                outcome,
                Err(CasCompositionRefusal::UnacceptedExecutionScope {
                    operation,
                    requested_scope,
                }),
                "operation={} scope={}",
                operation.name(),
                requested_scope.name(),
            );
        }
    }
} // accept_cas_forms_refuses_disallowed_execution_scopes
