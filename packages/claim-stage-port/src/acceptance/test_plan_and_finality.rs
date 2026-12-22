//! Unit tests for operation, finality, crash-repetition, DAG ordering, saga wiring, collaborator parity, handover readiness, release namespace, and successor sidecar-count refusals in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageFinalityMode,
    ClaimStageIdentifier, ClaimStageInnerCapability, ClaimStageInputSlot,
    ClaimStageMemberDeclaration, ClaimStageMemberDeclarationOverrides, ClaimStageOperation,
    ClaimStageOutputSlot, ClaimStagePlanParametersOverrides,
    EscrowClaimOperationDeclarationParamsOverrides, IssuanceHandoverPolicy,
    ParameterSetLifecycleAction, SidecarMutationPolicy, build_claim_stage_member_declaration,
    build_claim_stage_plan_parameters, build_escrow_claim_operation_declaration_params,
};

use super::admit_claim_stage_composition;
use super::interface::ClaimStageCompositionRefusal;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageFinalityOrderingContextOverrides,
    ClaimStageInputFormsOverrides, build_claim_stage_acceptance_plan_params,
    build_claim_stage_finality_ordering_context, build_claim_stage_input_forms,
};

/// Covers: IC-05, BRANCH-ADMIT-OPERATION-MISMATCH, BRANCH-ADMIT-FINALITY-MODE-NOT-ADMITTED, BRANCH-ADMIT-CRASH-POLICY-NOT-ADMITTED
/// Contract: admit_claim_stage_composition refuses operation mismatch, unadmitted finality mode, and unadmitted crash-repetition policy in exact precedence order.
/// Arrange: ClaimEscrow declaration paired with mismatched operation, unadmitted Terminal finality mode, and unadmitted IdempotentFinalizerRetry crash policy.
/// Act: call admit_claim_stage_composition for each refusal case.
/// Assert: returns exact whole-error OperationMismatch, FinalityModeNotAdmitted, and CrashRepetitionPolicyNotAdmitted variants.
#[test]
fn refuses_operation_finality_and_crash_repetition_mismatches() {
    // Arrange
    let inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());

    let decl_claim =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_retire =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::RetireParameterSet),
                    parameter_set_lifecycle_action: Some(
                        ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let plan_terminal =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    finality_mode: Some(ClaimStageFinalityMode::Terminal),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let decl_no_finalizer_retry =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            admitted_crash_repetition_policies: Some(BTreeSet::from([
                ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
            ])),
            ..Default::default()
        });
    let plan_finalizer_retry =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    crash_repetition_policy: Some(
                        ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                    ),
                    execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let op_result = admit_claim_stage_composition(&decl_claim, &plan_retire, &inputs);
    let finality_result = admit_claim_stage_composition(&decl_claim, &plan_terminal, &inputs);
    let crash_result =
        admit_claim_stage_composition(&decl_no_finalizer_retry, &plan_finalizer_retry, &inputs);

    // Assert
    assert_eq!(
        op_result,
        Err(ClaimStageCompositionRefusal::OperationMismatch {
            declaration_operation: ClaimStageOperation::ClaimEscrow,
            plan_operation: ClaimStageOperation::RetireParameterSet,
        })
    );
    assert_eq!(
        finality_result,
        Err(ClaimStageCompositionRefusal::FinalityModeNotAdmitted {
            operation: ClaimStageOperation::ClaimEscrow,
            finality_mode: ClaimStageFinalityMode::Terminal,
        })
    );
    assert_eq!(
        crash_result,
        Err(
            ClaimStageCompositionRefusal::CrashRepetitionPolicyNotAdmitted {
                operation: ClaimStageOperation::ClaimEscrow,
                crash_repetition_policy: ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            }
        )
    );
} // refuses_operation_finality_and_crash_repetition_mismatches

/// Covers: IC-05, PC-05, CD-06, BRANCH-ADMIT-NON-COMPENSABLE-BEFORE-REFUSAL, BRANCH-ADMIT-REFUSAL-AFTER-NON-COMPENSABLE, BRANCH-ADMIT-COMPENSABLE-WIRING-MISSING, BRANCH-ADMIT-UNEXPECTED-SAGA-WIRING
/// Contract: admit_claim_stage_composition refuses non-compensable stages before refusal-capable stages, refusal-capable stages after non-compensable stages, compensable stages missing finalizer or compensation wiring, and non-compensable stages carrying saga wiring.
/// Arrange: Resumable, Terminal, and Compensable declarations paired with violating ClaimStageFinalityOrderingContext combinations.
/// Act: invoke admit_claim_stage_composition across all four finality-ordering and wiring refusal paths.
/// Assert: returns exact whole-error refusal variants with matching operation, finality mode, and wiring booleans.
#[test]
fn refuses_finality_dag_ordering_and_saga_wiring_violations() {
    // Arrange
    let inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());
    let non_compensable_modes = [
        ("resumable", ClaimStageFinalityMode::Resumable),
        ("terminal", ClaimStageFinalityMode::Terminal),
    ];
    let unexpected_wiring_cases = [
        ("finalizer_only", true, false),
        ("compensation_only", false, true),
        ("both_wired", true, true),
    ];
    let missing_wiring_cases = [
        ("missing_finalizer", false, true),
        ("missing_compensation", true, false),
        ("missing_both", false, false),
    ];

    // Act
    for (mode_name, non_compensable) in non_compensable_modes {
        let decl = ClaimStageMemberDeclaration::escrow_claim_for_operation(
            build_escrow_claim_operation_declaration_params(
                EscrowClaimOperationDeclarationParamsOverrides {
                    operation: Some(ClaimStageOperation::ClaimEscrow),
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    finality_mode: Some(non_compensable),
                },
            ),
        )
        .expect("canonical non-compensable declaration builds");

        let plan_before_refusal =
            build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
                plan_parameters: Some(build_claim_stage_plan_parameters(
                    ClaimStagePlanParametersOverrides {
                        finality_mode: Some(non_compensable),
                        ..Default::default()
                    },
                )),
                finality_ordering: Some(build_claim_stage_finality_ordering_context(
                    ClaimStageFinalityOrderingContextOverrides {
                        has_downstream_or_concurrent_refusal_capable_stage: Some(true),
                        has_non_compensable_upstream_or_concurrent_irreversible_stage: Some(false),
                        finalizer_wired_in_plan: Some(false),
                        compensation_wired_in_plan: Some(false),
                    },
                )),
                ..Default::default()
            });
        let before_refusal_result =
            admit_claim_stage_composition(&decl, &plan_before_refusal, &inputs);
        // Assert
        assert_eq!(
            before_refusal_result,
            Err(
                ClaimStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                    operation: ClaimStageOperation::ClaimEscrow,
                    finality_mode: non_compensable,
                }
            ),
            "case {mode_name}_before_refusal (BRANCH-ADMIT-NON-COMPENSABLE-BEFORE-REFUSAL)"
        );

        for (wiring_name, finalizer_wired, compensation_wired) in unexpected_wiring_cases {
            let plan_unexpected_saga =
                build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
                    plan_parameters: Some(build_claim_stage_plan_parameters(
                        ClaimStagePlanParametersOverrides {
                            finality_mode: Some(non_compensable),
                            ..Default::default()
                        },
                    )),
                    finality_ordering: Some(build_claim_stage_finality_ordering_context(
                        ClaimStageFinalityOrderingContextOverrides {
                            has_downstream_or_concurrent_refusal_capable_stage: Some(false),
                            has_non_compensable_upstream_or_concurrent_irreversible_stage: Some(
                                false,
                            ),
                            finalizer_wired_in_plan: Some(finalizer_wired),
                            compensation_wired_in_plan: Some(compensation_wired),
                        },
                    )),
                    ..Default::default()
                });
            let unexpected_saga_result =
                admit_claim_stage_composition(&decl, &plan_unexpected_saga, &inputs);
            // Assert
            assert_eq!(
                unexpected_saga_result,
                Err(
                    ClaimStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage {
                        operation: ClaimStageOperation::ClaimEscrow,
                        finality_mode: non_compensable,
                    }
                ),
                "case {mode_name}_{wiring_name} (BRANCH-ADMIT-UNEXPECTED-SAGA-WIRING)"
            );
        }
    }

    let decl_comp =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_after_non_comp =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            finality_ordering: Some(build_claim_stage_finality_ordering_context(
                ClaimStageFinalityOrderingContextOverrides {
                    has_non_compensable_upstream_or_concurrent_irreversible_stage: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let after_non_comp_result =
        admit_claim_stage_composition(&decl_comp, &plan_after_non_comp, &inputs);
    // Assert
    assert_eq!(
        after_non_comp_result,
        Err(
            ClaimStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation: ClaimStageOperation::ClaimEscrow,
            }
        )
    );

    for (wiring_name, finalizer_wired, compensation_wired) in missing_wiring_cases {
        let plan_missing_wiring =
            build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
                finality_ordering: Some(build_claim_stage_finality_ordering_context(
                    ClaimStageFinalityOrderingContextOverrides {
                        finalizer_wired_in_plan: Some(finalizer_wired),
                        compensation_wired_in_plan: Some(compensation_wired),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
        let missing_wiring_result =
            admit_claim_stage_composition(&decl_comp, &plan_missing_wiring, &inputs);
        // Assert
        assert_eq!(
            missing_wiring_result,
            Err(
                ClaimStageCompositionRefusal::CompensableWiringMissingInPlan {
                    operation: ClaimStageOperation::ClaimEscrow,
                    finalizer_wired,
                    compensation_wired,
                }
            ),
            "case compensable_{wiring_name} (BRANCH-ADMIT-COMPENSABLE-WIRING-MISSING)"
        );
    }
} // refuses_finality_dag_ordering_and_saga_wiring_violations

/// Covers: IC-05, PC-03, PC-05, CD-06, LC-09, BRANCH-ADMIT-COLLABORATOR-SET-MISMATCH, BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING
/// Contract: admit_claim_stage_composition computes exact missing and unexpected collaborator sets on parity mismatch, and scans mandatory capabilities in canonical ascending ClaimStageInnerCapability::ALL order.
/// Arrange: mismatched wired collaborator sets and declarations omitting required capabilities across ClaimEscrow, AddSidecar, PublishSuccessor, ReplaceCredential, and RetireParameterSet.
/// Act: call admit_claim_stage_composition for each collaborator-mismatch and under-wired declaration case.
/// Assert: returns exact CollaboratorSetMismatch sets and earliest missing capability in ClaimStageInnerCapability::ALL order.
#[test]
fn refuses_collaborator_mismatch_and_missing_required_inner_capabilities() {
    // Arrange
    let inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());
    let decl_claim =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_mismatch =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            wired_inner_capabilities: Some(BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::IntentSubmission,
                ClaimStageInnerCapability::SidecarGate,
                ClaimStageInnerCapability::IdempotencyStore,
            ])),
            ..Default::default()
        });

    let underwired_cases = [
        (
            "claim_escrow_missing_chain_ledger_first",
            "BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING",
            ClaimStageOperation::ClaimEscrow,
            IssuanceHandoverPolicy::None,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::RegisterAndMarkLive,
            BTreeSet::from([ClaimStageInnerCapability::IdempotencyStore]),
            ClaimStageInnerCapability::ChainLedger,
        ),
        (
            "claim_escrow_missing_claim_verifier",
            "BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING",
            ClaimStageOperation::ClaimEscrow,
            IssuanceHandoverPolicy::None,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::RegisterAndMarkLive,
            BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::IntentSubmission,
                ClaimStageInnerCapability::IdempotencyStore,
            ]),
            ClaimStageInnerCapability::ClaimVerifier,
        ),
        (
            "claim_escrow_handover_missing_delivery_prover",
            "BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING",
            ClaimStageOperation::ClaimEscrow,
            IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::RegisterAndMarkLive,
            BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::ClaimVerifier,
                ClaimStageInnerCapability::IntentSubmission,
                ClaimStageInnerCapability::IdempotencyStore,
            ]),
            ClaimStageInnerCapability::DeliveryProver,
        ),
        (
            "add_sidecar_missing_sidecar_gate",
            "BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING",
            ClaimStageOperation::AddSidecar,
            IssuanceHandoverPolicy::None,
            SidecarMutationPolicy::AppendForNewlyLiveSet,
            ParameterSetLifecycleAction::PreserveLive,
            BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::IntentSubmission,
                ClaimStageInnerCapability::IdempotencyStore,
            ]),
            ClaimStageInnerCapability::SidecarGate,
        ),
        (
            "publish_successor_missing_sidecar_gate",
            "BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING",
            ClaimStageOperation::PublishSuccessor,
            IssuanceHandoverPolicy::None,
            SidecarMutationPolicy::FullLiveSetCoverage,
            ParameterSetLifecycleAction::PreserveLive,
            BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::IntentSubmission,
                ClaimStageInnerCapability::IdempotencyStore,
            ]),
            ClaimStageInnerCapability::SidecarGate,
        ),
        (
            "replace_credential_missing_delivery_prover",
            "BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING",
            ClaimStageOperation::ReplaceCredential,
            IssuanceHandoverPolicy::None,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::PreserveLive,
            BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::IntentSubmission,
                ClaimStageInnerCapability::IdempotencyStore,
            ]),
            ClaimStageInnerCapability::DeliveryProver,
        ),
        (
            "retire_parameter_set_missing_intent_submission",
            "BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING",
            ClaimStageOperation::RetireParameterSet,
            IssuanceHandoverPolicy::None,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
            BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::IdempotencyStore,
            ]),
            ClaimStageInnerCapability::IntentSubmission,
        ),
    ];

    // Act
    let mismatch_result = admit_claim_stage_composition(&decl_claim, &plan_mismatch, &inputs);

    // Assert
    assert_eq!(
        mismatch_result,
        Err(ClaimStageCompositionRefusal::CollaboratorSetMismatch {
            missing_capabilities: BTreeSet::from([
                ClaimStageInnerCapability::ClaimVerifier,
                ClaimStageInnerCapability::DeliveryProver,
            ]),
            unexpected_capabilities: BTreeSet::from([ClaimStageInnerCapability::SidecarGate]),
        })
    );

    for (
        case_name,
        branch_tag,
        operation,
        handover_policy,
        sidecar_policy,
        lifecycle_action,
        caps,
        expected_missing,
    ) in underwired_cases
    {
        let decl = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            operation: Some(operation),
            inner_capabilities: Some(caps.clone()),
            ..Default::default()
        });
        let plan =
            build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
                plan_parameters: Some(build_claim_stage_plan_parameters(
                    ClaimStagePlanParametersOverrides {
                        operation: Some(operation),
                        issuance_handover_policy: Some(handover_policy),
                        sidecar_mutation_policy: Some(sidecar_policy),
                        parameter_set_lifecycle_action: Some(lifecycle_action),
                        ..Default::default()
                    },
                )),
                wired_inner_capabilities: Some(caps),
                declared_sidecar_count: Some(
                    (operation == ClaimStageOperation::PublishSuccessor).then_some(2),
                ),
                ..Default::default()
            });
        let result = admit_claim_stage_composition(&decl, &plan, &inputs);
        // Assert
        assert_eq!(
            result,
            Err(
                ClaimStageCompositionRefusal::RequiredInnerCapabilityMissing {
                    operation,
                    capability: expected_missing,
                }
            ),
            "case {case_name} ({branch_tag})"
        );
    }
} // refuses_collaborator_mismatch_and_missing_required_inner_capabilities

/// Covers: IC-05, PC-03, PC-05, CD-06, LC-09, BRANCH-ADMIT-HANDOVER-NOT-DECLARED, BRANCH-ADMIT-RELEASE-DISALLOWS-NAMESPACE, BRANCH-ADMIT-SUCCESSOR-SIDECAR-COUNT-INVALID
/// Contract: admit_claim_stage_composition refuses handover when the member omits handover slots, refuses Eip155 under PostQuantumOnly, and enforces exact declared_sidecar_count presence and equality on PublishSuccessor while forbidding it on other operations.
/// Arrange: ClaimEscrow declaration stripped of handover slots, Eip155 under PostQuantumOnly, PublishSuccessor with None and mismatched counts, and ClaimEscrow with Some(2).
/// Act: call admit_claim_stage_composition for each case.
/// Assert: returns exact HandoverNotDeclaredOnMember, ReleaseFormDisallowsChainNamespace, MissingSuccessorSidecarCount, SuccessorSidecarCountMismatch, and UnexpectedSuccessorSidecarCount errors.
#[test]
fn refuses_undeclared_handover_disallowed_release_namespace_and_invalid_sidecar_counts() {
    // Arrange
    let inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());

    let base_decl =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let mut accepted_no_handover = base_decl.accepted_input_forms().clone();
    accepted_no_handover.remove(&ClaimStageInputSlot::HandoverSecret);
    accepted_no_handover.remove(&ClaimStageInputSlot::HandoverProof);
    let mut emitted_no_handover = base_decl.emitted_output_forms().clone();
    emitted_no_handover.remove(&ClaimStageOutputSlot::HandoverAcceptance);
    let inheritances_no_handover = base_decl
        .output_inheritances()
        .iter()
        .copied()
        .filter(|inh| inh.output_slot != ClaimStageOutputSlot::HandoverAcceptance)
        .collect();
    let mut relations_no_handover = base_decl.required_relations().clone();
    relations_no_handover.remove(&ClaimStageCrossSlotRelation::HandoverPairedWithProof);
    let decl_no_handover =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            accepted_input_forms: Some(accepted_no_handover),
            emitted_output_forms: Some(emitted_no_handover),
            output_inheritances: Some(inheritances_no_handover),
            required_relations: Some(relations_no_handover),
            ..Default::default()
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
    let plan_eip155_pq_only =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            ..Default::default()
        });
    let decl_succ = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::PublishSuccessor),
        ..Default::default()
    });
    let succ_sidecar_count_cases = [
        (
            "publish_successor_missing_sidecar_count",
            "BRANCH-ADMIT-SUCCESSOR-SIDECAR-COUNT-INVALID",
            None,
            ClaimStageCompositionRefusal::MissingSuccessorSidecarCount {
                expected_live_set_count: 3,
            },
        ),
        (
            "publish_successor_mismatched_sidecar_count",
            "BRANCH-ADMIT-SUCCESSOR-SIDECAR-COUNT-INVALID",
            Some(2),
            ClaimStageCompositionRefusal::SuccessorSidecarCountMismatch {
                expected_live_set_count: 3,
                actual_sidecar_count: 2,
            },
        ),
    ];
    let plan_unexpected_count =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            declared_sidecar_count: Some(Some(2)),
            ..Default::default()
        });

    // Act
    let handover_result = admit_claim_stage_composition(&decl_no_handover, &plan_handover, &inputs);
    let namespace_result = admit_claim_stage_composition(&base_decl, &plan_eip155_pq_only, &inputs);
    let unexpected_count_result =
        admit_claim_stage_composition(&base_decl, &plan_unexpected_count, &inputs);

    // Assert
    assert_eq!(
        handover_result,
        Err(ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember {
            member_id: ClaimStageIdentifier::EscrowClaim,
        })
    );
    assert_eq!(
        namespace_result,
        Err(
            ClaimStageCompositionRefusal::ReleaseFormDisallowsChainNamespace {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                caip2_namespace: Caip2ChainNamespace::Eip155,
            }
        )
    );
    for (case_name, branch_tag, declared_count, expected_err) in succ_sidecar_count_cases {
        let plan_succ =
            build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
                plan_parameters: Some(build_claim_stage_plan_parameters(
                    ClaimStagePlanParametersOverrides {
                        operation: Some(ClaimStageOperation::PublishSuccessor),
                        sidecar_mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                        parameter_set_lifecycle_action: Some(
                            ParameterSetLifecycleAction::PreserveLive,
                        ),
                        live_parameter_set_count: Some(3),
                        ..Default::default()
                    },
                )),
                wired_inner_capabilities: Some(decl_succ.inner_capabilities().clone()),
                declared_sidecar_count: Some(declared_count),
                ..Default::default()
            });
        let result = admit_claim_stage_composition(&decl_succ, &plan_succ, &inputs);
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }
    assert_eq!(
        unexpected_count_result,
        Err(
            ClaimStageCompositionRefusal::UnexpectedSuccessorSidecarCount {
                operation: ClaimStageOperation::ClaimEscrow,
                actual_sidecar_count: 2,
            }
        )
    );
} // refuses_undeclared_handover_disallowed_release_namespace_and_invalid_sidecar_counts
