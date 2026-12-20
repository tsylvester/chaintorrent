//! Unit tests for single-use wrapping-key slot presence, width mismatch, and check refusal precedence in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreIdentifier,
    CredentialStoreInputSlotFormsOverrides, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreSlotRelation, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParamsOverrides, SlotTransitionOperationPlan,
    SlotTransitionStagePlanParamsOverrides, WrappingKeyWidthClass,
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

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-MISSING-SINGLE-USE-WRAPPING-KEY-SLOT
/// Contract: accept_credential_store refuses StoreWrappingKey and RotateWrappingKey when input_forms.single_use_wrapping_key_form is None.
/// Arrange: StoreWrappingKey and RotateWrappingKey stage plans paired with single_use_wrapping_key_form: None.
/// Act: invoke accept_credential_store for both operations.
/// Assert: both return Err(MissingSingleUseWrappingKeySlot) with the refusing identifier and operation_kind.
#[test]
fn missing_single_use_wrapping_key_slot_refused_for_key_consuming_operations() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "store_wrapping_key_missing_single_use_slot",
            "BRANCH-ACCEPT-MISSING-SINGLE-USE-WRAPPING-KEY-SLOT",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(None),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                },
            ),
        ),
        (
            "rotate_wrapping_key_missing_single_use_slot",
            "BRANCH-ACCEPT-MISSING-SINGLE-USE-WRAPPING-KEY-SLOT",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(Default::default()),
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
                CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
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
} // missing_single_use_wrapping_key_slot_refused_for_key_consuming_operations

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPING-KEY-SLOT
/// Contract: accept_credential_store refuses LoadWrappingKey, FinalizeWrappingKey, CompensateWrappingKey, and RetireWrappingKey when input_forms.single_use_wrapping_key_form is Some.
/// Arrange: all four non-key-consuming operations paired with a Some(Bits256) single_use_wrapping_key_form.
/// Act: invoke accept_credential_store for each operation.
/// Assert: all four return Err(UnexpectedSingleUseWrappingKeySlot) carrying the unexpected SingleUseFormDescriptor.
#[test]
fn unexpected_single_use_wrapping_key_slot_refused_for_non_key_consuming_operations() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let unexpected_form = WrappingKeyWidthClass::Bits256.single_use_form_descriptor();
    let cases = [
        (
            "load_wrapping_key_with_unexpected_single_use_slot",
            "BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPING-KEY-SLOT",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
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
                        single_use_wrapping_key_form: Some(Some(unexpected_form)),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    unexpected_form,
                },
            ),
        ),
        (
            "finalize_wrapping_key_with_unexpected_single_use_slot",
            "BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPING-KEY-SLOT",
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
                        single_use_wrapping_key_form: Some(Some(unexpected_form)),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                    unexpected_form,
                },
            ),
        ),
        (
            "compensate_wrapping_key_with_unexpected_single_use_slot",
            "BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPING-KEY-SLOT",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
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
                        single_use_wrapping_key_form: Some(Some(unexpected_form)),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::CompensateWrappingKey,
                    unexpected_form,
                },
            ),
        ),
        (
            "retire_wrapping_key_with_unexpected_single_use_slot",
            "BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPING-KEY-SLOT",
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
                        single_use_wrapping_key_form: Some(Some(unexpected_form)),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                    unexpected_form,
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
} // unexpected_single_use_wrapping_key_slot_refused_for_non_key_consuming_operations

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-WRAPPING-KEY-WIDTH-MISMATCH
/// Contract: accept_credential_store refuses disagreement between the admitted SingleUseWrappingKey input width and plan_params.expected_width().
/// Arrange: StoreWrappingKey expecting Bits256 paired with Bits512 single-use input form, and expecting Bits512 paired with Bits256 single-use input form.
/// Act: invoke accept_credential_store on both mismatched width pairs.
/// Assert: both return Err(WrappingKeyWidthMismatch) with exact expected_width and received_width.
#[test]
fn wrapping_key_width_mismatch_refused_when_single_use_width_disagrees_with_plan() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let slot_id = build_wrapping_key_slot_id(Default::default());

    // Act
    let expected_256_got_512 = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    operation_input: Some(CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: slot_id,
                        expected_width: WrappingKeyWidthClass::Bits256,
                        saga_wiring_present: true,
                    }),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    single_use_wrapping_key_form: Some(Some(
                        WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                    )),
                    ..Default::default()
                },
            )),
        }),
    );
    let expected_512_got_256 = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    operation_input: Some(CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: slot_id,
                        expected_width: WrappingKeyWidthClass::Bits512,
                        saga_wiring_present: true,
                    }),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    single_use_wrapping_key_form: Some(Some(
                        WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                    )),
                    ..Default::default()
                },
            )),
        }),
    );

    // Assert
    assert_eq!(
        expected_256_got_512,
        Err(
            CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits256,
                received_width: WrappingKeyWidthClass::Bits512,
            }
        )
    );
    assert_eq!(
        expected_512_got_256,
        Err(
            CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits512,
                received_width: WrappingKeyWidthClass::Bits256,
            }
        )
    );
} // wrapping_key_width_mismatch_refused_when_single_use_width_disagrees_with_plan

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-UNSUPPORTED-OPERATION, BRANCH-ACCEPT-UNACCEPTED-HOLDER-PRINCIPAL-FORM, BRANCH-ACCEPT-UNSUPPORTED-WRAPPING-KEY-WIDTH
/// Contract: accept_credential_store evaluates checks in declared precedence order so earlier failures take priority over simultaneously violated downstream checks.
/// Arrange: three multi-fault inputs pairing (1) unsupported operation with missing slot relations and bad scope, (2) unaccepted principal form with unauthorized principal, and (3) unsupported wrapping-key width with missing single-use slot.
/// Act: invoke accept_credential_store on all three multi-fault inputs.
/// Assert: each returns the exact earliest refusal in the declared branch order (UnsupportedOperation, UnacceptedHolderPrincipalForm, UnsupportedWrappingKeyWidth).
#[test]
fn acceptance_refusal_precedence_respects_declared_check_order() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let slot_id = build_wrapping_key_slot_id(Default::default());
    let unauthorized_evm = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let op_precedes_relation_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::LoadWrappingKey,
            ])),
            required_slot_relations: Some(BTreeSet::from([
                CredentialStoreSlotRelation::TransitionTargetSlotDistinctFromPriorOrReplacement,
            ])),
            performs_irreversible_effect: Some(false),
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        });
    let width_precedes_slot_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            ..Default::default()
        });

    // Act
    let op_first = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(op_precedes_relation_decl),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                    operation_input: Some(CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: slot_id,
                        expected_width: WrappingKeyWidthClass::Bits256,
                        saga_wiring_present: false,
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
    );
    let form_before_principal = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    holder_principal: Some(unauthorized_evm),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
        }),
    );
    let width_before_missing_slot = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(width_precedes_slot_decl),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    operation_input: Some(CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: slot_id,
                        expected_width: WrappingKeyWidthClass::Bits512,
                        saga_wiring_present: true,
                    }),
                    admits_crash_repetition: Some(true),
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
    );

    // Assert
    assert_eq!(
        op_first,
        Err(CredentialStoreCompositionRefusal::UnsupportedOperation {
            identifier: CredentialStoreIdentifier::MacosKeychain,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        })
    );
    assert_eq!(
        form_before_principal,
        Err(
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        width_before_missing_slot,
        Err(
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits512,
            }
        )
    );
} // acceptance_refusal_precedence_respects_declared_check_order
