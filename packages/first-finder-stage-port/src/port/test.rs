//! Unit tests covering closed-set canonical ordering, port identifier spellings and nonzero wire codes, lifecycle-action predicates, compensable phase widening, and [`FirstFinderStagePortParams`] validation in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingTokenConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
};

use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderCheckpointKind, FirstFinderStageFinalityMode,
    FirstFinderStagePlanParametersOverrides, build_first_finder_stage_plan_parameters,
};

use super::{
    FirstFinderCompensableBootstrapPhase, FirstFinderStageInvocationKind,
    FirstFinderStageLifecycleAction, FirstFinderStageOutputKind, FirstFinderStagePortDomain,
    FirstFinderStagePortParams, FirstFinderStagePortParamsConstructorParamsOverrides,
    FirstFinderStagePortValidationError, FirstFinderStageResumeByKeyInput,
    FirstFinderStageResumeByKeyInputParamsOverrides, FirstFinderValidatedPhaseAction,
    FirstFinderValidatedPortParamsOverrides,
    build_first_finder_stage_port_params_constructor_params,
    build_first_finder_stage_resume_by_key_input_params, build_first_finder_validated_port_params,
};

/// Covers: FF-01, FF-03, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays across owned wire-coded identifiers and narrowed phase subsets match BTreeSet iteration order with strictly ascending wire codes, and ordered port value objects compare deterministically by variant then fields.
/// Arrange: ALL slices of all five closed enums plus ordered FirstFinderValidatedPhaseAction, FirstFinderValidatedPortParams, FirstFinderStagePortParams, and FirstFinderStageResumeByKeyInput samples.
/// Act: insert each ALL slice into a BTreeSet, check strictly ascending adjacent pairs and wire codes, and compare ordered value objects.
/// Assert: every BTreeSet order matches ALL identically, wire codes ascend 1..=N, compensable widening preserves FirstFinderBootstrapPhase order, and value objects sort deterministically.
#[test]
fn closed_set_all_orders_match_btreeset_and_wire_codes() {
    // Arrange
    let domains: Vec<_> = FirstFinderStagePortDomain::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let actions: Vec<_> = FirstFinderStageLifecycleAction::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let invocations: Vec<_> = FirstFinderStageInvocationKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let outputs: Vec<_> = FirstFinderStageOutputKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let compensable: Vec<_> = FirstFinderCompensableBootstrapPhase::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let plan = build_first_finder_stage_plan_parameters(
        FirstFinderStagePlanParametersOverrides::default(),
    );
    let exec_earlier = FirstFinderValidatedPhaseAction::Execute {
        target_phase: FirstFinderBootstrapPhase::ForegroundCasServe,
    };
    let exec_action = FirstFinderValidatedPhaseAction::Execute {
        target_phase: FirstFinderBootstrapPhase::EscrowCustodyHandover,
    };
    let fin_action = FirstFinderValidatedPhaseAction::FinalizeProvisional {
        target_phase: FirstFinderCompensableBootstrapPhase::ForegroundCasServe,
    };
    let fin_later = FirstFinderValidatedPhaseAction::FinalizeProvisional {
        target_phase: FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption,
    };
    let comp_action = FirstFinderValidatedPhaseAction::CompensateProvisional {
        target_phase: FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption,
    };
    let validated_exec =
        build_first_finder_validated_port_params(FirstFinderValidatedPortParamsOverrides {
            plan_parameters: Some(plan),
            phase_action: Some(exec_action),
        });
    let validated_fin =
        build_first_finder_validated_port_params(FirstFinderValidatedPortParamsOverrides {
            plan_parameters: Some(plan),
            phase_action: Some(fin_action),
        });
    let params_first = FirstFinderStagePortParams::from_validated(
        build_first_finder_validated_port_params(FirstFinderValidatedPortParamsOverrides {
            plan_parameters: Some(plan),
            phase_action: Some(exec_earlier),
        }),
    );
    let params_second = FirstFinderStagePortParams::from_validated(validated_fin);
    let resume_none = FirstFinderStageResumeByKeyInput::from_validated(
        build_first_finder_stage_resume_by_key_input_params(Default::default()),
    );
    let resume_some = FirstFinderStageResumeByKeyInput::from_validated(
        build_first_finder_stage_resume_by_key_input_params(
            FirstFinderStageResumeByKeyInputParamsOverrides {
                fencing_token: Some(Some(build_fencing_token(
                    FencingTokenConstructorParamsOverrides { sequence: Some(2) },
                ))),
                expected_input_fingerprint: Some(Some(build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides::default(),
                ))),
                last_observed_checkpoint: Some(Some(
                    FirstFinderCheckpointKind::CanonicalDeploymentRegistered,
                )),
            },
        ),
    );

    // Act
    let domain_codes: Vec<u8> = FirstFinderStagePortDomain::ALL
        .into_iter()
        .map(FirstFinderStagePortDomain::wire_code)
        .collect();
    let action_codes: Vec<u8> = FirstFinderStageLifecycleAction::ALL
        .into_iter()
        .map(FirstFinderStageLifecycleAction::wire_code)
        .collect();
    let invocation_codes: Vec<u8> = FirstFinderStageInvocationKind::ALL
        .into_iter()
        .map(FirstFinderStageInvocationKind::wire_code)
        .collect();
    let output_codes: Vec<u8> = FirstFinderStageOutputKind::ALL
        .into_iter()
        .map(FirstFinderStageOutputKind::wire_code)
        .collect();
    let widened_phases: Vec<_> = FirstFinderCompensableBootstrapPhase::ALL
        .into_iter()
        .map(FirstFinderCompensableBootstrapPhase::into_phase)
        .collect();

    // Assert
    assert_eq!(domains.as_slice(), &FirstFinderStagePortDomain::ALL);
    assert_eq!(actions.as_slice(), &FirstFinderStageLifecycleAction::ALL);
    assert_eq!(invocations.as_slice(), &FirstFinderStageInvocationKind::ALL);
    assert_eq!(outputs.as_slice(), &FirstFinderStageOutputKind::ALL);
    assert_eq!(
        compensable.as_slice(),
        &FirstFinderCompensableBootstrapPhase::ALL
    );
    assert_eq!(domain_codes, vec![1, 2, 3, 4]);
    assert_eq!(action_codes, vec![1, 2, 3]);
    assert_eq!(invocation_codes, vec![1, 2]);
    assert_eq!(output_codes, vec![1, 2, 3]);
    assert!(widened_phases.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(exec_earlier < exec_action);
    assert!(fin_action < fin_later);
    assert!(exec_action < fin_action && fin_action < comp_action);
    assert!(validated_exec < validated_fin);
    assert!(params_first < params_second);
    assert!(resume_none < resume_some);
} // closed_set_all_orders_match_btreeset_and_wire_codes

/// Covers: FF-01, FF-03, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every owned wire-coded port identifier maps variants to distinct canonical snake-case names and nonzero wire codes that round-trip TryFrom<&str>/TryFrom<u8>, while refusing unknown names, 0_u8, and out-of-range codes with typed domain errors.
/// Arrange: ALL slices of FirstFinderStagePortDomain, FirstFinderStageLifecycleAction, FirstFinderStageInvocationKind, and FirstFinderStageOutputKind plus unknown names and wire codes 0_u8 and 99_u8.
/// Act: inspect name() and wire_code(), round-trip via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and probe invalid names and wire codes.
/// Assert: all known spellings and codes round-trip identically with distinct values, and invalid inputs return exact UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn wire_coded_identifiers_round_trip_and_fail_closed() {
    // Arrange
    let domain_expected = [
        (FirstFinderStagePortDomain::Domain, "domain", 1_u8),
        (
            FirstFinderStagePortDomain::LifecycleAction,
            "lifecycle_action",
            2_u8,
        ),
        (
            FirstFinderStagePortDomain::InvocationKind,
            "invocation_kind",
            3_u8,
        ),
        (FirstFinderStagePortDomain::OutputKind, "output_kind", 4_u8),
    ];
    let action_expected = [
        (FirstFinderStageLifecycleAction::Execute, "execute", 1_u8),
        (
            FirstFinderStageLifecycleAction::FinalizeProvisional,
            "finalize_provisional",
            2_u8,
        ),
        (
            FirstFinderStageLifecycleAction::CompensateProvisional,
            "compensate_provisional",
            3_u8,
        ),
    ];
    let invocation_expected = [
        (FirstFinderStageInvocationKind::Fresh, "fresh", 1_u8),
        (
            FirstFinderStageInvocationKind::ResumeByKey,
            "resume_by_key",
            2_u8,
        ),
    ];
    let output_expected = [
        (
            FirstFinderStageOutputKind::ForegroundCasServed,
            "foreground_cas_served",
            1_u8,
        ),
        (
            FirstFinderStageOutputKind::BootstrapCompleted,
            "bootstrap_completed",
            2_u8,
        ),
        (
            FirstFinderStageOutputKind::BootstrapCheckpointRecorded,
            "bootstrap_checkpoint_recorded",
            3_u8,
        ),
    ];

    // Act & Assert
    for (variant, expected_name, expected_code) in domain_expected {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            FirstFinderStagePortDomain::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStagePortDomain::try_from(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStagePortDomain::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStagePortDomain::try_from(expected_code),
            Ok(variant)
        );
    }
    for (variant, expected_name, expected_code) in action_expected {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            FirstFinderStageLifecycleAction::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageLifecycleAction::try_from(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageLifecycleAction::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageLifecycleAction::try_from(expected_code),
            Ok(variant)
        );
    }
    for (variant, expected_name, expected_code) in invocation_expected {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            FirstFinderStageInvocationKind::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageInvocationKind::try_from(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageInvocationKind::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageInvocationKind::try_from(expected_code),
            Ok(variant)
        );
    }
    for (variant, expected_name, expected_code) in output_expected {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            FirstFinderStageOutputKind::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageOutputKind::try_from(expected_name),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageOutputKind::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            FirstFinderStageOutputKind::try_from(expected_code),
            Ok(variant)
        );
    }

    assert_eq!(
        FirstFinderStagePortDomain::try_from_name("unknown"),
        Err(FirstFinderStagePortValidationError::UnknownIdentifierName {
            domain: FirstFinderStagePortDomain::Domain,
            unrecognized_name: "unknown".to_owned(),
        })
    );
    assert_eq!(
        FirstFinderStageLifecycleAction::try_from_name("unknown"),
        Err(FirstFinderStagePortValidationError::UnknownIdentifierName {
            domain: FirstFinderStagePortDomain::LifecycleAction,
            unrecognized_name: "unknown".to_owned(),
        })
    );
    assert_eq!(
        FirstFinderStageInvocationKind::try_from_name("unknown"),
        Err(FirstFinderStagePortValidationError::UnknownIdentifierName {
            domain: FirstFinderStagePortDomain::InvocationKind,
            unrecognized_name: "unknown".to_owned(),
        })
    );
    assert_eq!(
        FirstFinderStageOutputKind::try_from_name("unknown"),
        Err(FirstFinderStagePortValidationError::UnknownIdentifierName {
            domain: FirstFinderStagePortDomain::OutputKind,
            unrecognized_name: "unknown".to_owned(),
        })
    );
    assert_eq!(
        FirstFinderStagePortDomain::try_from_wire_code(0_u8),
        Err(FirstFinderStagePortValidationError::UnknownWireCode {
            domain: FirstFinderStagePortDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        FirstFinderStageLifecycleAction::try_from_wire_code(99_u8),
        Err(FirstFinderStagePortValidationError::UnknownWireCode {
            domain: FirstFinderStagePortDomain::LifecycleAction,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        FirstFinderStageInvocationKind::try_from_wire_code(0_u8),
        Err(FirstFinderStagePortValidationError::UnknownWireCode {
            domain: FirstFinderStagePortDomain::InvocationKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        FirstFinderStageOutputKind::try_from_wire_code(99_u8),
        Err(FirstFinderStagePortValidationError::UnknownWireCode {
            domain: FirstFinderStagePortDomain::OutputKind,
            wire_code: 99_u8,
        })
    );
} // wire_coded_identifiers_round_trip_and_fail_closed

/// Covers: FF-03, BRANCH-LIFECYCLE-ACTION-EXECUTE, BRANCH-LIFECYCLE-ACTION-FINALIZE-PROVISIONAL, BRANCH-LIFECYCLE-ACTION-COMPENSATE-PROVISIONAL
/// Contract: Execute admits all finality modes under StageExecution/InnerFamilyCall; FinalizeProvisional admits Compensable only under SagaFinalizer; CompensateProvisional admits Compensable only under SagaCompensation.
/// Arrange: every (FirstFinderStageLifecycleAction, FirstFinderStageFinalityMode) pair and every (FirstFinderStageLifecycleAction, ExecutionIdempotencyScopeKind) pair.
/// Act: evaluate admits_finality_mode and admits_idempotency_scope across the full Cartesian product.
/// Assert: exact boolean matrix matches the finality and saga-scope rules with zero leakage.
#[test]
fn lifecycle_action_finality_and_idempotency_scope_matrix() {
    // Arrange
    let exec = FirstFinderStageLifecycleAction::Execute;
    let finalize = FirstFinderStageLifecycleAction::FinalizeProvisional;
    let compensate = FirstFinderStageLifecycleAction::CompensateProvisional;

    // Act
    let exec_finality = [
        exec.admits_finality_mode(FirstFinderStageFinalityMode::Compensable),
        exec.admits_finality_mode(FirstFinderStageFinalityMode::Terminal),
        exec.admits_finality_mode(FirstFinderStageFinalityMode::Resumable),
    ];
    let fin_finality = [
        finalize.admits_finality_mode(FirstFinderStageFinalityMode::Compensable),
        finalize.admits_finality_mode(FirstFinderStageFinalityMode::Terminal),
        finalize.admits_finality_mode(FirstFinderStageFinalityMode::Resumable),
    ];
    let comp_finality = [
        compensate.admits_finality_mode(FirstFinderStageFinalityMode::Compensable),
        compensate.admits_finality_mode(FirstFinderStageFinalityMode::Terminal),
        compensate.admits_finality_mode(FirstFinderStageFinalityMode::Resumable),
    ];
    let exec_scopes = [
        exec.admits_idempotency_scope(ExecutionIdempotencyScopeKind::StageExecution),
        exec.admits_idempotency_scope(ExecutionIdempotencyScopeKind::InnerFamilyCall),
        exec.admits_idempotency_scope(ExecutionIdempotencyScopeKind::SagaFinalizer),
        exec.admits_idempotency_scope(ExecutionIdempotencyScopeKind::SagaCompensation),
    ];
    let fin_scopes = [
        finalize.admits_idempotency_scope(ExecutionIdempotencyScopeKind::StageExecution),
        finalize.admits_idempotency_scope(ExecutionIdempotencyScopeKind::InnerFamilyCall),
        finalize.admits_idempotency_scope(ExecutionIdempotencyScopeKind::SagaFinalizer),
        finalize.admits_idempotency_scope(ExecutionIdempotencyScopeKind::SagaCompensation),
    ];
    let comp_scopes = [
        compensate.admits_idempotency_scope(ExecutionIdempotencyScopeKind::StageExecution),
        compensate.admits_idempotency_scope(ExecutionIdempotencyScopeKind::InnerFamilyCall),
        compensate.admits_idempotency_scope(ExecutionIdempotencyScopeKind::SagaFinalizer),
        compensate.admits_idempotency_scope(ExecutionIdempotencyScopeKind::SagaCompensation),
    ];

    // Assert
    assert_eq!(exec_finality, [true, true, true]);
    assert_eq!(fin_finality, [true, false, false]);
    assert_eq!(comp_finality, [true, false, false]);
    assert_eq!(exec_scopes, [true, true, false, false]);
    assert_eq!(fin_scopes, [false, false, true, false]);
    assert_eq!(comp_scopes, [false, false, false, true]);
} // lifecycle_action_finality_and_idempotency_scope_matrix

/// Covers: FF-01, FF-03, FF-04, BRANCH-COMPENSABLE-PHASE-WIDENING-AND-SPELLING, BRANCH-PORT-PARAMS-FROM-VALIDATED, BRANCH-PORT-PARAMS-VALID, BRANCH-PORT-PARAMS-DISALLOWED-FINALITY-ACTION
/// Contract: FirstFinderCompensableBootstrapPhase widens infallibly onto Compensable phases with matching names; FirstFinderStagePortParams::from_validated and try_new admit valid phase-action pairs and refuse provisional finalizer/compensation on Terminal and Resumable phases.
/// Arrange: all three compensable phases, valid plan parameters, and every (FirstFinderBootstrapPhase, FirstFinderStageLifecycleAction) pair.
/// Act: widen each compensable phase, call from_validated across Execute/FinalizeProvisional/CompensateProvisional, and call try_new over all 18 (phase, action) combinations.
/// Assert: every compensable phase widens to a Compensable phase with matching name, from_validated exposes exact accessors, valid pairs succeed, and all 6 disallowed Terminal/Resumable provisional pairs fail with LifecycleActionDisallowedForPhaseFinality.
#[test]
fn compensable_phase_widening_and_port_params_validation() {
    // Arrange
    let plan = build_first_finder_stage_plan_parameters(
        FirstFinderStagePlanParametersOverrides::default(),
    );
    let compensable_expected = [
        (
            FirstFinderCompensableBootstrapPhase::ForegroundCasServe,
            FirstFinderBootstrapPhase::ForegroundCasServe,
            "foreground_cas_serve",
        ),
        (
            FirstFinderCompensableBootstrapPhase::RegistryDeploymentAllocation,
            FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
            "registry_deployment_allocation",
        ),
        (
            FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption,
            FirstFinderBootstrapPhase::KemSetupAndEncryption,
            "kem_setup_and_encryption",
        ),
    ];

    // Act & Assert
    for (narrow, wide, spelling) in compensable_expected {
        assert_eq!(narrow.into_phase(), wide);
        assert_eq!(narrow.name(), spelling);
        assert_eq!(narrow.name(), wide.name());
        assert_eq!(
            narrow.into_phase().finality_mode(),
            FirstFinderStageFinalityMode::Compensable
        );

        let via_execute = FirstFinderStagePortParams::from_validated(
            build_first_finder_validated_port_params(FirstFinderValidatedPortParamsOverrides {
                plan_parameters: Some(plan),
                phase_action: Some(FirstFinderValidatedPhaseAction::Execute { target_phase: wide }),
            }),
        );
        assert_eq!(via_execute.plan_parameters(), plan);
        assert_eq!(via_execute.target_phase(), wide);
        assert_eq!(
            via_execute.finality_mode(),
            FirstFinderStageFinalityMode::Compensable
        );
        assert_eq!(
            via_execute.lifecycle_action(),
            FirstFinderStageLifecycleAction::Execute
        );

        let via_finalize = FirstFinderStagePortParams::from_validated(
            build_first_finder_validated_port_params(FirstFinderValidatedPortParamsOverrides {
                plan_parameters: Some(plan),
                phase_action: Some(FirstFinderValidatedPhaseAction::FinalizeProvisional {
                    target_phase: narrow,
                }),
            }),
        );
        assert_eq!(via_finalize.plan_parameters(), plan);
        assert_eq!(via_finalize.target_phase(), wide);
        assert_eq!(
            via_finalize.finality_mode(),
            FirstFinderStageFinalityMode::Compensable
        );
        assert_eq!(
            via_finalize.lifecycle_action(),
            FirstFinderStageLifecycleAction::FinalizeProvisional
        );

        let via_compensate = FirstFinderStagePortParams::from_validated(
            build_first_finder_validated_port_params(FirstFinderValidatedPortParamsOverrides {
                plan_parameters: Some(plan),
                phase_action: Some(FirstFinderValidatedPhaseAction::CompensateProvisional {
                    target_phase: narrow,
                }),
            }),
        );
        assert_eq!(via_compensate.target_phase(), wide);
        assert_eq!(
            via_compensate.lifecycle_action(),
            FirstFinderStageLifecycleAction::CompensateProvisional
        );
    }

    let base_params = build_first_finder_stage_port_params_constructor_params(Default::default());
    assert!(FirstFinderStagePortParams::try_new(base_params).is_ok());

    for phase in FirstFinderBootstrapPhase::ALL {
        for action in FirstFinderStageLifecycleAction::ALL {
            let outcome = FirstFinderStagePortParams::try_new(
                build_first_finder_stage_port_params_constructor_params(
                    FirstFinderStagePortParamsConstructorParamsOverrides {
                        plan_parameters: Some(plan),
                        target_phase: Some(phase),
                        lifecycle_action: Some(action),
                    },
                ),
            );
            if action.admits_finality_mode(phase.finality_mode()) {
                let built = outcome.expect("admitted (phase, action) pair constructs port params");
                assert_eq!(built.plan_parameters(), plan);
                assert_eq!(built.target_phase(), phase);
                assert_eq!(built.finality_mode(), phase.finality_mode());
                assert_eq!(built.lifecycle_action(), action);
            } else {
                assert_eq!(
                    outcome,
                    Err(
                        FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
                            phase,
                            finality_mode: phase.finality_mode(),
                            lifecycle_action: action,
                        }
                    )
                );
            }
        }
    }
} // compensable_phase_widening_and_port_params_validation
