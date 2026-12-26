//! Unit tests proving [`super::call_storage`] `ResumeByKey` pre-custody refusals across non-irreversible, read-only,
//! and out-of-scope stage plans under `XA-03@v4`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::declaration::{
    StorageCheckpointForm, StorageCrashRepetitionBehavior,
    StorageDeclarationConstructorParamsOverrides, StorageInputSlot,
    StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionMode, build_storage_declaration, build_storage_plan_params,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams,
    ScopedStorageFailureContextParams, StorageError, StorageFailureContext, StorageFailureScope,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use crate::port::{StorageInvocationEnvelope, StoragePayloadOverrides, build_storage_payload};

use super::test_support_port::{QueueStoragePort, poll_ready};
use super::{
    StorageCallDepsConstructorParamsOverrides, StorageCallParamsOverrides,
    StorageRegisteredMemberOverrides, build_storage_call_deps, build_storage_call_params,
    build_storage_registered_member, call_storage,
};

/// Covers: XA-03@v4, BRANCH-CALL-RESUME-BY-KEY-REFUSED@v3
/// Contract: call_storage refuses ResumeByKey envelopes when member.declaration.performs_irreversible_effect() is false, when the stage plan is non-mutating, or when accept_storage_forms rejects the plan-derived forms, before invoking IStoragePort.
/// Arrange: a ReadOnlyIdempotent member (!performs_irreversible_effect) and an irreversible JobStore-scoped member, paired across a 4-case table covering non-irreversible, ReadOnlySnapshot, VerifyCheckpointIntegrity, and out-of-scope CasIndex plans.
/// Act:     invoke call_storage with ResumeByKey for each case in the table.
/// Assert:  QueueStoragePort receives 0 invocations, every case returns Err matching the whole expected StorageError (ReceiptFormRefusal on TransactionRequestSlot, CheckpointRequestSlot, or TableSchemaSlot), and each carries 0 unconsumed inputs.
#[test]
fn call_storage_refuses_resume_by_key_on_non_irreversible_read_only_and_unaccepted_plans() {
    // Arrange
    let ro_port = QueueStoragePort::with_outcomes(Vec::new());
    let ro_invocations = Arc::clone(&ro_port.invocations);
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let read_tx_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let write_jobs_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let verify_cp_form = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let non_irreversible_deps =
        build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
            members: Some(vec![build_storage_registered_member(
                Arc::new(ro_port),
                StorageRegisteredMemberOverrides {
                    declaration: Some(build_storage_declaration(
                        StorageDeclarationConstructorParamsOverrides {
                            scoped_store_roots: Some(BTreeSet::from([
                                StorageRootIdentifier::JobStore,
                            ])),
                            accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
                            accepted_transaction_forms: Some(BTreeSet::from([read_tx_form])),
                            accepted_checkpoint_forms: Some(BTreeSet::from([verify_cp_form])),
                            performs_irreversible_effect: Some(false),
                            finality_mode: Some(None),
                            crash_repetition: Some(
                                StorageCrashRepetitionBehavior::ReadOnlyIdempotent,
                            ),
                            refusal_can_follow_own_effect: Some(false),
                            ..StorageDeclarationConstructorParamsOverrides::default()
                        },
                    )),
                },
            )]),
        });
    let rw_port = QueueStoragePort::with_outcomes(Vec::new());
    let rw_invocations = Arc::clone(&rw_port.invocations);
    let rw_deps = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(vec![build_storage_registered_member(
            Arc::new(rw_port),
            StorageRegisteredMemberOverrides {
                declaration: Some(build_storage_declaration(
                    StorageDeclarationConstructorParamsOverrides {
                        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
                        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
                        accepted_transaction_forms: Some(BTreeSet::from([
                            read_tx_form,
                            write_jobs_form,
                        ])),
                        accepted_checkpoint_forms: Some(BTreeSet::from([
                            verify_cp_form,
                            StorageCheckpointForm::CreateCheckpoint {
                                store_root: StorageRootIdentifier::JobStore,
                                schema_version: StorageSchemaVersion::V1,
                            },
                        ])),
                        ..StorageDeclarationConstructorParamsOverrides::default()
                    },
                )),
            },
        )]),
    });

    let cases = [
        (
            "BRANCH-CALL-RESUME-BY-KEY-REFUSED@v3: non_irreversible_member_resume",
            &non_irreversible_deps,
            build_storage_call_params(StorageCallParamsOverrides::default()),
            build_storage_payload(StoragePayloadOverrides {
                envelope: Some(StorageInvocationEnvelope::ResumeByKey),
                fencing_token: Some(None),
                input_fingerprint: Some(None),
                ..StoragePayloadOverrides::default()
            }),
            StorageInputSlot::TransactionRequestSlot,
            StorageFailureScope::Transaction(write_jobs_form),
        ),
        (
            "BRANCH-CALL-RESUME-BY-KEY-REFUSED@v3: read_only_snapshot_resume",
            &rw_deps,
            build_storage_call_params(StorageCallParamsOverrides {
                plan_params: Some(build_storage_plan_params(
                    StoragePlanParamsConstructorParamsOverrides {
                        operation_plan: Some(StorageStageOperationPlan::Transaction {
                            expected_table_schema: jobs_schema,
                            required_mode: StorageTransactionMode::ReadOnlySnapshot,
                            requires_fencing_token: false,
                            max_batch_operations: 4,
                        }),
                    },
                )),
                ..StorageCallParamsOverrides::default()
            }),
            build_storage_payload(StoragePayloadOverrides {
                envelope: Some(StorageInvocationEnvelope::ResumeByKey),
                fencing_token: Some(None),
                input_fingerprint: Some(None),
                ..StoragePayloadOverrides::default()
            }),
            StorageInputSlot::TransactionRequestSlot,
            StorageFailureScope::Transaction(read_tx_form),
        ),
        (
            "BRANCH-CALL-RESUME-BY-KEY-REFUSED@v3: verify_checkpoint_integrity_resume",
            &rw_deps,
            build_storage_call_params(StorageCallParamsOverrides {
                plan_params: Some(build_storage_plan_params(
                    StoragePlanParamsConstructorParamsOverrides {
                        operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                            target_store_root: StorageRootIdentifier::JobStore,
                            operation_kind: verify_cp_form.operation_kind(),
                            source_or_active_version: StorageSchemaVersion::V1,
                            target_version: StorageSchemaVersion::V1,
                        }),
                    },
                )),
                ..StorageCallParamsOverrides::default()
            }),
            build_storage_payload(StoragePayloadOverrides {
                envelope: Some(StorageInvocationEnvelope::ResumeByKey),
                fencing_token: Some(None),
                input_fingerprint: Some(None),
                ..StoragePayloadOverrides::default()
            }),
            StorageInputSlot::CheckpointRequestSlot,
            StorageFailureScope::Checkpoint(verify_cp_form),
        ),
        (
            "BRANCH-CALL-RESUME-BY-KEY-REFUSED@v3: unaccepted_table_schema_resume",
            &rw_deps,
            build_storage_call_params(StorageCallParamsOverrides {
                plan_params: Some(build_storage_plan_params(
                    StoragePlanParamsConstructorParamsOverrides {
                        operation_plan: Some(StorageStageOperationPlan::Transaction {
                            expected_table_schema: cas_schema,
                            required_mode: StorageTransactionMode::ReadWriteAtomic,
                            requires_fencing_token: false,
                            max_batch_operations: 4,
                        }),
                    },
                )),
                ..StorageCallParamsOverrides::default()
            }),
            build_storage_payload(StoragePayloadOverrides {
                envelope: Some(StorageInvocationEnvelope::ResumeByKey),
                fencing_token: Some(None),
                input_fingerprint: Some(None),
                ..StoragePayloadOverrides::default()
            }),
            StorageInputSlot::TableSchemaSlot,
            StorageFailureScope::Transaction(StorageTransactionForm::AtomicWrite {
                table_schema: cas_schema,
            }),
        ),
    ];

    // Act & Assert
    for (case_name, deps, call_params, payload, expected_slot, scope) in cases {
        let expected_error =
            StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
                disposition: StoragePreCustodyDisposition::ValueRefusal,
                detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal { expected_slot },
                context: Some(StorageFailureContext::from_scope(
                    ScopedStorageFailureContextParams {
                        scope,
                        stage_idempotency_key: Some(payload.idempotency_key),
                        fencing_token: None,
                    },
                )),
                unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                    EmptyStorageUnconsumedInputsParams,
                ),
            });
        // Act
        let result = poll_ready(call_storage(deps, call_params, payload));

        // Assert
        let err = result.expect_err(case_name);
        assert_eq!(err, expected_error, "case {case_name} whole-error mismatch");
        assert!(
            err.into_unconsumed_single_use_inputs().is_empty(),
            "case {case_name} must carry 0 unconsumed inputs"
        );
    }
    assert!(ro_invocations.lock().expect("ro mutex").is_empty());
    assert!(rw_invocations.lock().expect("rw mutex").is_empty());
} // call_storage_refuses_resume_by_key_on_non_irreversible_read_only_and_unaccepted_plans
