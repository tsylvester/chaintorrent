//! Unit tests covering `<InMemoryStoragePort as IStoragePort>::invoke` pre-custody receipt acceptance refusals
//! across `Fresh` and `ResumeByKey` envelopes and outer-edge backing-store fault simulations.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use crate::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    StorageCheckpointForm, StorageCheckpointInvocationInputsOverrides,
    StorageCheckpointOperationKind, StorageCheckpointRequestConstructorParamsOverrides,
    StorageCrashRepetitionBehavior, StorageDeclarationConstructorParamsOverrides,
    StorageIdentifier, StorageInputSlot, StoragePlanParamsConstructorParamsOverrides,
    StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides,
    build_single_use_storage_checkpoint_ticket, build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_product, build_storage_declaration, build_storage_plan_params,
    build_storage_transaction_request_product,
};
use crate::error::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    PreCustodyMemberStorageErrorParams, PreCustodyRefusalStorageErrorParams,
    ScopedStorageFailureContextParams, SingleStorageUnconsumedInputParams, StorageError,
    StorageFailureContext, StorageFailureScope, StoragePreCustodyDisposition,
    StorageRecoverableRefusalDetail, StorageSingleUseInput, StorageUnconsumedInputs,
    build_checkpoint_ticket_single_use_input, build_deployment_id_single_use_input,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StoragePayloadOverrides,
    StoragePortParamsOverrides, StorageTransactionInvocationInputsConstructorParamsOverrides,
    build_storage_payload, build_storage_port_params, build_storage_transaction_invocation_inputs,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageOuterEdgePreCustodyFault,
    StorageSubstituteMemberError, StorageSubstituteServiceState, build_in_memory_storage_port,
};

/// Covers: XA-03@v3, BRANCH-INVOKE-FRESH-RECEIPT-ACCEPTANCE-REFUSED@v3
/// Contract: invoke refuses Fresh transaction and checkpoint envelopes failing accept_storage_forms (including SagaRun scope and cross-domain plans) ahead of byte decoding and preserves all attached single-use inputs by move.
/// Arrange: operational InMemoryStoragePort, a Jobs AtomicWrite request carrying a SingleUseDeploymentId under a disallowed SagaRun StageIdempotencyKey, and a PrepareMigration checkpoint carrying a SingleUseStorageCheckpointTicket under a Transaction stage plan.
/// Act: poll port.invoke for both unaccepted Fresh payloads.
/// Assert: both resolve to whole-error-equal StorageError(ValueRefusal, ReceiptFormRefusal) and recover their exact single-use inputs by move.
#[test]
fn invoke_fresh_receipt_acceptance_refused_recovers_single_use_inputs() {
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let deploy_in = build_deployment_id_single_use_input(Default::default());
    let expected_deploy_in = build_deployment_id_single_use_input(Default::default());
    let tx_payload = build_storage_payload(StoragePayloadOverrides {
        idempotency_key: Some(saga_key),
        fencing_token: Some(None),
        input_fingerprint: Some(None),
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            build_storage_transaction_invocation_inputs(
                StorageTransactionInvocationInputsConstructorParamsOverrides {
                    request: Some(build_storage_transaction_request_product(
                        StorageTransactionRequestConstructorParamsOverrides {
                            form: Some(tx_form),
                            view: None,
                        },
                    )),
                    attached_single_use_inputs: Some(vec![deploy_in]),
                },
            ),
        ))),
    });
    let tx_params = build_storage_port_params(StoragePortParamsOverrides::default());
    let expected_tx_err =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::TransactionRequestSlot,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(tx_form),
                    stage_idempotency_key: Some(saga_key),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_deployment_id_single_use_input(Default::default()),
                },
            ),
        });

    let cp_form = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(cp_form),
            view: None,
        },
    );
    let expected_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(cp_form),
            view: None,
        },
    );
    let cp_payload = build_storage_payload(StoragePayloadOverrides {
        idempotency_key: Some(stage_key),
        fencing_token: Some(None),
        input_fingerprint: Some(None),
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
            build_storage_checkpoint_invocation_inputs(
                StorageCheckpointInvocationInputsOverrides {
                    request: Some(build_storage_checkpoint_request_product(
                        StorageCheckpointRequestConstructorParamsOverrides {
                            form: Some(cp_form),
                            view: None,
                        },
                    )),
                    migration_ticket: Some(Some(ticket)),
                },
            ),
        ))),
    });
    let expected_cp_err =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::CheckpointRequestSlot,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Checkpoint(cp_form),
                    stage_idempotency_key: Some(stage_key),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_checkpoint_ticket(
                CheckpointTicketUnconsumedInputParams {
                    migration_ticket: Some(build_single_use_storage_checkpoint_ticket(
                        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                            checkpoint_form: Some(cp_form),
                            view: None,
                        },
                    )),
                },
            ),
        });

    // Act
    let tx_err = poll_ready(port.invoke(tx_params, tx_payload))
        .expect_err("SagaRun Fresh transaction must fail receipt acceptance");
    let cp_err = poll_ready(port.invoke(tx_params, cp_payload)).expect_err(
        "cross-domain Fresh checkpoint on transaction plan must fail receipt acceptance",
    );

    // Assert
    assert_eq!(tx_err, expected_tx_err);
    assert_eq!(
        tx_err.into_unconsumed_single_use_inputs(),
        vec![expected_deploy_in]
    );
    assert_eq!(cp_err, expected_cp_err);
    assert_eq!(
        cp_err.into_unconsumed_single_use_inputs(),
        vec![StorageSingleUseInput::CheckpointTicket(expected_ticket)]
    );
} // invoke_fresh_receipt_acceptance_refused_recovers_single_use_inputs

/// Covers: XA-03@v3, BRANCH-INVOKE-RESUME-BY-KEY-ACCEPTANCE-REFUSED@v3
/// Contract: invoke refuses ResumeByKey envelopes on ReadOnlySnapshot plans, VerifyCheckpointIntegrity plans, and non-irreversible declarations with ReceiptFormRefusal and empty unconsumed inputs.
/// Arrange: operational InMemoryStoragePort, a ReadOnlySnapshot plan, a VerifyCheckpointIntegrity plan, and a read-only non-irreversible InMemoryStoragePort.
/// Act: poll port.invoke with ResumeByKey across all three unaccepted resume configurations.
/// Assert: each call returns whole-error-equal StorageError(ValueRefusal, ReceiptFormRefusal) with empty unconsumed_single_use_inputs.
#[test]
fn invoke_resume_by_key_acceptance_refused_rejects_read_only_and_non_irreversible_plans() {
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let read_plan = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadOnlySnapshot,
                    requires_fencing_token: false,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let verify_cp_form = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let verify_plan = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let non_irrev_decl = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([StorageTransactionForm::ReadSnapshot {
            table_schema: jobs_schema,
        }])),
        accepted_checkpoint_forms: Some(BTreeSet::from([verify_cp_form])),
        performs_irreversible_effect: Some(false),
        finality_mode: Some(None),
        crash_repetition: Some(StorageCrashRepetitionBehavior::ReadOnlyIdempotent),
        can_raise_post_admission_refusal: Some(false),
        refusal_can_follow_own_effect: Some(false),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let non_irrev_port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            declaration: Some(non_irrev_decl),
            initial_state: None,
        });
    let write_plan = build_storage_port_params(StoragePortParamsOverrides::default());

    // Act
    let read_err = poll_ready(port.invoke(
        read_plan,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect_err("ReadOnlySnapshot ResumeByKey must fail");
    let verify_err = poll_ready(port.invoke(
        verify_plan,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect_err("VerifyCheckpointIntegrity ResumeByKey must fail");
    let non_irrev_err = poll_ready(non_irrev_port.invoke(
        write_plan,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect_err("non-irreversible declaration ResumeByKey must fail");

    // Assert
    let expected_read_err =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::TransactionRequestSlot,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(StorageTransactionForm::ReadSnapshot {
                        table_schema: jobs_schema,
                    }),
                    stage_idempotency_key: Some(stage_key),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    let expected_verify_err =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::CheckpointRequestSlot,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Checkpoint(verify_cp_form),
                    stage_idempotency_key: Some(stage_key),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    let expected_non_irrev_err =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::TransactionRequestSlot,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(StorageTransactionForm::AtomicWrite {
                        table_schema: jobs_schema,
                    }),
                    stage_idempotency_key: Some(stage_key),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    assert_eq!(read_err, expected_read_err);
    assert!(read_err.into_unconsumed_single_use_inputs().is_empty());
    assert_eq!(verify_err, expected_verify_err);
    assert!(verify_err.into_unconsumed_single_use_inputs().is_empty());
    assert_eq!(non_irrev_err, expected_non_irrev_err);
    assert!(non_irrev_err.into_unconsumed_single_use_inputs().is_empty());
} // invoke_resume_by_key_acceptance_refused_rejects_read_only_and_non_irreversible_plans

/// Covers: XA-03@v3, BRANCH-INVOKE-OUTER-EDGE-PRE-CUSTODY-FAILURE@v3
/// Contract: invoke in OuterEdgePreCustodyFailure state refuses accepted calls ahead of byte decoding with OuterEdgePreCustody { fault } and preserves all attached single-use inputs by move.
/// Arrange: table of all three StorageOuterEdgePreCustodyFault variants paired with PreEffectFailure and ValueRefusal dispositions and an attached SingleUseStorageCheckpointTicket.
/// Act: poll port.invoke for an accepted AtomicWrite envelope against each fault-configured substitute.
/// Assert: every call returns whole-error-equal StorageError downcasting to OuterEdgePreCustody { fault } and recovers its unconsumed single-use ticket intact.
#[test]
fn invoke_outer_edge_pre_custody_failure_surfaces_typed_fault_and_recovers_inputs() {
    // Arrange
    let cases = [
        (
            StoragePreCustodyDisposition::PreEffectFailure,
            StorageOuterEdgePreCustodyFault::StoreUnavailable,
        ),
        (
            StoragePreCustodyDisposition::ValueRefusal,
            StorageOuterEdgePreCustodyFault::ReadOnlyBackingStore,
        ),
        (
            StoragePreCustodyDisposition::PreEffectFailure,
            StorageOuterEdgePreCustodyFault::CorruptedStoreHeader,
        ),
    ];
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_storage_port_params(StoragePortParamsOverrides::default());

    for (disposition, fault) in cases {
        let port = build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
                disposition,
                fault,
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        });
        let attached = build_checkpoint_ticket_single_use_input(Default::default());
        let expected_recovered = build_checkpoint_ticket_single_use_input(Default::default());
        let payload = build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(tx_form),
                                view: None,
                            },
                        )),
                        attached_single_use_inputs: Some(vec![attached]),
                    },
                ),
            ))),
        });
        let expected_member = StorageSubstituteMemberError::OuterEdgePreCustody { fault };
        let expected_outer =
            StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
                disposition,
                member_id: StorageIdentifier::Redb,
                source: Box::new(expected_member.clone()),
                context: Some(StorageFailureContext::from_scope(
                    ScopedStorageFailureContextParams {
                        scope: StorageFailureScope::Transaction(tx_form),
                        stage_idempotency_key: Some(stage_key),
                        fencing_token: None,
                    },
                )),
                unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                    SingleStorageUnconsumedInputParams {
                        input: build_checkpoint_ticket_single_use_input(Default::default()),
                    },
                ),
            });

        // Act
        let err = poll_ready(port.invoke(params, payload))
            .expect_err("outer-edge pre-custody fault must refuse invoke");

        // Assert
        assert_eq!(
            err,
            expected_outer,
            "outer error mismatch on `{}`",
            fault.name()
        );
        assert_eq!(
            err.downcast_member_source::<StorageSubstituteMemberError>(),
            Some(&expected_member),
            "member source mismatch on `{}`",
            fault.name()
        );
        assert_eq!(
            err.into_unconsumed_single_use_inputs(),
            vec![expected_recovered],
            "single-use recovery mismatch on `{}`",
            fault.name()
        );
    }
} // invoke_outer_edge_pre_custody_failure_surfaces_typed_fault_and_recovers_inputs
