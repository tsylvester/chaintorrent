//! Unit tests for compensable saga-wiring and crash-repetition admission refusals in [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationConstructorParamsOverrides,
    CredentialStoreFinalityMode, CredentialStoreIdentifier, CredentialStoreInputSlotFormsOverrides,
    CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
    CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParamsOverrides,
    SlotTransitionOperationPlan, SlotTransitionStagePlanParamsOverrides, WrappingKeyWidthClass,
    build_credential_store_declaration, build_credential_store_input_slot_forms,
    build_credential_store_stage_plan_params, build_distinct_wrapping_key_slot_pair,
    build_slot_transition_stage_plan_params, build_wrapping_key_slot_id,
};

use super::{
    CredentialStoreAcceptanceParamsOverrides, CredentialStoreAcceptancePayloadOverrides,
    CredentialStoreCompositionRefusal, accept_credential_store,
    build_credential_store_acceptance_deps, build_credential_store_acceptance_params,
    build_credential_store_acceptance_payload,
};

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING
/// Contract: accept_credential_store refuses StoreWrappingKey and RotateWrappingKey when saga_wiring_present is false.
/// Arrange: StoreWrappingKey and RotateWrappingKey stage plans with saga_wiring_present set to false.
/// Act: invoke accept_credential_store for both compensable operations.
/// Assert: both return Err(MissingCompensableSagaWiring) with CredentialStoreFinalityMode::Compensable.
#[test]
fn missing_compensable_saga_wiring_refused_for_store_and_rotate() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "store_wrapping_key_without_saga_wiring",
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::StoreWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                                saga_wiring_present: false,
                            },
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    finality_mode: CredentialStoreFinalityMode::Compensable,
                },
            ),
        ),
        (
            "rotate_wrapping_key_without_saga_wiring",
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            operation: Some(SlotTransitionOperationPlan::RotateWrappingKey {
                                slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                                saga_wiring_present: false,
                            }),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    finality_mode: CredentialStoreFinalityMode::Compensable,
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
} // missing_compensable_saga_wiring_refused_for_store_and_rotate

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION
/// Contract: accept_credential_store refuses every irreversible operation on a MayRepeatAfterCrash member when admits_crash_repetition is false.
/// Arrange: a MayRepeatAfterCrash declaration paired with admits_crash_repetition: false across all five irreversible operations.
/// Act: invoke accept_credential_store for StoreWrappingKey, RotateWrappingKey, FinalizeWrappingKey, CompensateWrappingKey, and RetireWrappingKey.
/// Assert: all five calls return Err(UnadmittedCrashRepetition) with CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash.
#[test]
fn unadmitted_crash_repetition_refused_for_irreversible_operations() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "store_wrapping_key_unadmitted_crash_repetition",
            "BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
                        crash_repetition_policy: Some(
                            CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                        ),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        admits_crash_repetition: Some(false),
                        ..Default::default()
                    },
                )),
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                    identifier: CredentialStoreIdentifier::WindowsDpapi,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    crash_repetition_policy:
                        CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                },
            ),
        ),
        (
            "rotate_wrapping_key_unadmitted_crash_repetition",
            "BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
                        crash_repetition_policy: Some(
                            CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                        ),
                        ..Default::default()
                    },
                )),
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            admits_crash_repetition: Some(false),
                            ..Default::default()
                        },
                    ),
                )),
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                    identifier: CredentialStoreIdentifier::WindowsDpapi,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    crash_repetition_policy:
                        CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                },
            ),
        ),
        (
            "finalize_wrapping_key_unadmitted_crash_repetition",
            "BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
                        crash_repetition_policy: Some(
                            CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                        ),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            },
                        ),
                        admits_crash_repetition: Some(false),
                        ..Default::default()
                    },
                )),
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
                CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                    identifier: CredentialStoreIdentifier::WindowsDpapi,
                    operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                    crash_repetition_policy:
                        CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                },
            ),
        ),
        (
            "compensate_wrapping_key_unadmitted_crash_repetition",
            "BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
                        crash_repetition_policy: Some(
                            CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                        ),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            },
                        ),
                        admits_crash_repetition: Some(false),
                        ..Default::default()
                    },
                )),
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
                CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                    identifier: CredentialStoreIdentifier::WindowsDpapi,
                    operation_kind: CredentialStoreOperationKind::CompensateWrappingKey,
                    crash_repetition_policy:
                        CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                },
            ),
        ),
        (
            "retire_wrapping_key_unadmitted_crash_repetition",
            "BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
                        crash_repetition_policy: Some(
                            CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                        ),
                        ..Default::default()
                    },
                )),
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            operation: Some(SlotTransitionOperationPlan::RetireWrappingKey {
                                slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                            }),
                            admits_crash_repetition: Some(false),
                            ..Default::default()
                        },
                    ),
                )),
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
                CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                    identifier: CredentialStoreIdentifier::WindowsDpapi,
                    operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                    crash_repetition_policy:
                        CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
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
} // unadmitted_crash_repetition_refused_for_irreversible_operations
