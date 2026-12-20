//! Unit tests for incompatible execution-scope refusals across all disallowed operation-scope pairs in [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreInputSlotFormsOverrides,
    CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
    CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParamsOverrides,
    SlotTransitionOperationPlan, SlotTransitionStagePlanParamsOverrides, WrappingKeyWidthClass,
    build_credential_store_input_slot_forms, build_credential_store_stage_plan_params,
    build_distinct_wrapping_key_slot_pair, build_slot_transition_stage_plan_params,
    build_wrapping_key_slot_id,
};

use super::{
    CredentialStoreAcceptanceParamsOverrides, CredentialStoreAcceptancePayloadOverrides,
    CredentialStoreCompositionRefusal, accept_credential_store,
    build_credential_store_acceptance_deps, build_credential_store_acceptance_params,
    build_credential_store_acceptance_payload,
};

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE
/// Contract: accept_credential_store refuses every (operation_kind, execution_scope) pair not admitted by CredentialStoreOperationKind::admits_execution_scope.
/// Arrange: every disallowed (CredentialStoreOperationKind, ExecutionIdempotencyScopeKind) combination across all six operations and four scopes.
/// Act: invoke accept_credential_store for each disallowed pair.
/// Assert: every disallowed pair returns Err(IncompatibleExecutionScope) with the exact identifier, operation_kind, and execution_scope.
#[test]
fn incompatible_execution_scope_refused_across_all_disallowed_pairs() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "store_wrapping_key_under_saga_compensation",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
                },
            ),
        ),
        (
            "store_wrapping_key_under_saga_finalizer",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
                },
            ),
        ),
        (
            "load_wrapping_key_under_saga_compensation",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: build_wrapping_key_slot_id(Default::default()),
                            expected_width: WrappingKeyWidthClass::Bits256,
                        }),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
                },
            ),
        ),
        (
            "load_wrapping_key_under_saga_finalizer",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                        operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: build_wrapping_key_slot_id(Default::default()),
                            expected_width: WrappingKeyWidthClass::Bits256,
                        }),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
                },
            ),
        ),
        (
            "rotate_wrapping_key_under_saga_compensation",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
                },
            ),
        ),
        (
            "rotate_wrapping_key_under_saga_finalizer",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
                },
            ),
        ),
        (
            "finalize_wrapping_key_under_stage_execution",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            },
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                },
            ),
        ),
        (
            "finalize_wrapping_key_under_saga_compensation",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            },
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
                },
            ),
        ),
        (
            "compensate_wrapping_key_under_stage_execution",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            },
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::CompensateWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                },
            ),
        ),
        (
            "compensate_wrapping_key_under_saga_finalizer",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            },
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::CompensateWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
                },
            ),
        ),
        (
            "retire_wrapping_key_under_saga_compensation",
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                            operation: Some(SlotTransitionOperationPlan::RetireWrappingKey {
                                slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            }),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                    execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
                },
            ),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected)| {
            (
                case_name,
                branch_tag,
                accept_credential_store(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, expected, "{case_name} ({branch_tag})");
    }
} // incompatible_execution_scope_refused_across_all_disallowed_pairs
