//! Unit tests for admitted compensable-write, read-only load, and resumable lifecycle-transition stages in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationConstructorParamsOverrides,
    CredentialStoreHolderScopeConstructorParamsOverrides, CredentialStoreInputSlot,
    CredentialStoreInputSlotFormsOverrides, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreOutputSlotForms, CredentialStoreSlotRelation,
    CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParamsOverrides,
    SlotTransitionOperationPlan, SlotTransitionStagePlanParamsOverrides,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass, WrappingKeyWidthProvenance,
    build_credential_store_declaration, build_credential_store_holder_scope,
    build_credential_store_input_slot_forms, build_credential_store_stage_plan_params,
    build_distinct_wrapping_key_slot_pair, build_slot_transition_stage_plan_params,
    build_wrapping_key_slot_id,
};

use super::{
    CredentialStoreAcceptanceParamsOverrides, CredentialStoreAcceptancePayloadOverrides,
    accept_credential_store, build_credential_store_acceptance_deps,
    build_credential_store_acceptance_params, build_credential_store_acceptance_payload,
};

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-COMPENSABLE-WRITE-ADMITTED
/// Contract: accept_credential_store admits StoreWrappingKey and RotateWrappingKey with saga wiring and derives Provisional PublicMultiUse output forms inheriting width from SingleUseWrappingKey.
/// Arrange: a dual-principal declaration paired with StoreWrappingKey (Bits256, EvmBytes20, StageExecution) and RotateWrappingKey (Bits512, ProtocolBytes64, InnerFamilyCall).
/// Act: invoke accept_credential_store on both compensable write stages.
/// Assert: both return Ok(CredentialStoreOutputSlotForms) with InheritedFromInputSlot(SingleUseWrappingKey), Provisional state, None secret form, and PublicMultiUse custody.
#[test]
fn compensable_write_stages_admitted_with_inherited_width_and_provisional_state() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let holder_scope =
        build_credential_store_holder_scope(CredentialStoreHolderScopeConstructorParamsOverrides {
            authorized_principals: Some(BTreeSet::from([
                evm_principal.clone(),
                pq_principal.clone(),
            ])),
            ..Default::default()
        });
    let declaration =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(holder_scope),
            crash_repetition_policy: Some(
                CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            ),
            ..Default::default()
        });
    let store_params =
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(declaration.clone()),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    holder_principal: Some(evm_principal),
                    execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
                    operation_input: Some(CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: build_wrapping_key_slot_id(Default::default()),
                        expected_width: WrappingKeyWidthClass::Bits256,
                        saga_wiring_present: true,
                    }),
                    admits_crash_repetition: Some(true),
                },
            )),
        });
    let store_payload =
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    single_use_wrapping_key_form: Some(Some(
                        WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                    )),
                },
            )),
        });
    let rotate_params =
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                build_slot_transition_stage_plan_params(SlotTransitionStagePlanParamsOverrides {
                    holder_principal: Some(pq_principal),
                    execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                    operation: Some(SlotTransitionOperationPlan::RotateWrappingKey {
                        slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                        expected_width: WrappingKeyWidthClass::Bits512,
                        saga_wiring_present: true,
                    }),
                    admits_crash_repetition: Some(true),
                }),
            )),
        });
    let rotate_payload =
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    single_use_wrapping_key_form: Some(Some(
                        WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                    )),
                },
            )),
        });

    // Act
    let store_result = accept_credential_store(&deps, store_params, store_payload);
    let rotate_result = accept_credential_store(&deps, rotate_params, rotate_payload);

    // Assert
    assert_eq!(
        store_result,
        Ok(CredentialStoreOutputSlotForms {
            holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
            wrapping_key_width: WrappingKeyWidthClass::Bits256,
            wrapping_key_width_provenance: WrappingKeyWidthProvenance::InheritedFromInputSlot(
                CredentialStoreInputSlot::SingleUseWrappingKey,
            ),
            resulting_slot_state: WrappingKeySlotLifecycleState::Provisional,
            loaded_wrapping_key_secret_form: None,
            outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        })
    );
    assert_eq!(
        rotate_result,
        Ok(CredentialStoreOutputSlotForms {
            holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
            wrapping_key_width: WrappingKeyWidthClass::Bits512,
            wrapping_key_width_provenance: WrappingKeyWidthProvenance::InheritedFromInputSlot(
                CredentialStoreInputSlot::SingleUseWrappingKey,
            ),
            resulting_slot_state: WrappingKeySlotLifecycleState::Provisional,
            loaded_wrapping_key_secret_form: None,
            outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        })
    );
} // compensable_write_stages_admitted_with_inherited_width_and_provisional_state

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-READ-ONLY-LOAD-ADMITTED
/// Contract: accept_credential_store admits read-only LoadWrappingKey without crash-repetition admission or unused write/transition slot relations and projects Active EncryptedMultiUse output forms with loaded_wrapping_key_secret_form.
/// Arrange: a narrow read-only LoadWrappingKey declaration with MayRepeatAfterCrash and only HolderPrincipalWithinDeclaredScope paired with admits_crash_repetition: false and single_use_wrapping_key_form: None for Bits256 and Bits512.
/// Act: invoke accept_credential_store for both widths.
/// Assert: both return Ok(CredentialStoreOutputSlotForms) with FixedByStagePlanParams, Active state, Some(expected_width.secret_form_descriptor()), and EncryptedMultiUse custody.
#[test]
fn read_only_load_stage_admitted_without_saga_or_crash_repetition_or_unused_relations() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "load_wrapping_key_bits256_narrow_read_only_declaration",
            "BRANCH-ACCEPT-READ-ONLY-LOAD-ADMITTED",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        supported_operations: Some(BTreeSet::from([
                            CredentialStoreOperationKind::LoadWrappingKey,
                        ])),
                        required_slot_relations: Some(BTreeSet::from([
                            CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
                        ])),
                        performs_irreversible_effect: Some(false),
                        supported_finality_modes: Some(BTreeSet::new()),
                        crash_repetition_policy: Some(
                            CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                        ),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: build_wrapping_key_slot_id(Default::default()),
                            expected_width: WrappingKeyWidthClass::Bits256,
                        }),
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
            Ok(CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::Active,
                loaded_wrapping_key_secret_form: Some(
                    WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                ),
                outcome_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            }),
        ),
        (
            "load_wrapping_key_bits512_narrow_read_only_declaration",
            "BRANCH-ACCEPT-READ-ONLY-LOAD-ADMITTED",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        supported_operations: Some(BTreeSet::from([
                            CredentialStoreOperationKind::LoadWrappingKey,
                        ])),
                        required_slot_relations: Some(BTreeSet::from([
                            CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
                        ])),
                        performs_irreversible_effect: Some(false),
                        supported_finality_modes: Some(BTreeSet::new()),
                        crash_repetition_policy: Some(
                            CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
                        ),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: build_wrapping_key_slot_id(Default::default()),
                            expected_width: WrappingKeyWidthClass::Bits512,
                        }),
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
            Ok(CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits512,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::Active,
                loaded_wrapping_key_secret_form: Some(
                    WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                ),
                outcome_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            }),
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
} // read_only_load_stage_admitted_without_saga_or_crash_repetition_or_unused_relations

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-RESUMABLE-TRANSITION-ADMITTED
/// Contract: accept_credential_store admits FinalizeWrappingKey, CompensateWrappingKey, and RetireWrappingKey with single_use_wrapping_key_form: None and projects Active, CompensatedRemoved, and Retired PublicMultiUse outputs.
/// Arrange: cohesive declaration and stage plans for FinalizeWrappingKey (SagaFinalizer), CompensateWrappingKey (SagaCompensation), and RetireWrappingKey (StageExecution and SagaFinalizer) with single_use_wrapping_key_form: None.
/// Act: invoke accept_credential_store on each resumable transition stage.
/// Assert: each returns Ok(CredentialStoreOutputSlotForms) with FixedByStagePlanParams, expected slot lifecycle state, None secret form, and PublicMultiUse custody.
#[test]
fn resumable_transition_stages_admitted_with_expected_slot_states() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "finalize_wrapping_key_bits256_under_saga_finalizer",
            "BRANCH-ACCEPT-RESUMABLE-TRANSITION-ADMITTED",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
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
            Ok(CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::Active,
                loaded_wrapping_key_secret_form: None,
                outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            }),
        ),
        (
            "compensate_wrapping_key_bits512_under_saga_compensation",
            "BRANCH-ACCEPT-RESUMABLE-TRANSITION-ADMITTED",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits512,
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
            Ok(CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits512,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::CompensatedRemoved,
                loaded_wrapping_key_secret_form: None,
                outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            }),
        ),
        (
            "retire_wrapping_key_bits256_under_stage_execution",
            "BRANCH-ACCEPT-RESUMABLE-TRANSITION-ADMITTED",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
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
            Ok(CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::Retired,
                loaded_wrapping_key_secret_form: None,
                outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            }),
        ),
        (
            "retire_wrapping_key_bits512_under_saga_finalizer",
            "BRANCH-ACCEPT-RESUMABLE-TRANSITION-ADMITTED",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                            operation: Some(SlotTransitionOperationPlan::RetireWrappingKey {
                                slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits512,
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
            Ok(CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits512,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::Retired,
                loaded_wrapping_key_secret_form: None,
                outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            }),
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
} // resumable_transition_stages_admitted_with_expected_slot_states
