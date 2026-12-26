//! Unit tests covering store-root-isolated `CreateCheckpoint`, `VerifyCheckpoint`, and `RollbackCheckpoint`
//! over `InMemoryStoragePort`.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};

use crate::declaration::{
    DecodeStorageCheckpointResponseParams, DecodeStorageTransactionResponseParams,
    MAX_TRANSACTION_OPERATIONS_U16, STORAGE_BYTES64_WIDTH, StorageCheckpointForm,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointOperationKind,
    StorageCheckpointRequestConstructorParamsOverrides, StorageCheckpointRequestViewOverrides,
    StorageCheckpointResultForm, StoragePlanParamsConstructorParamsOverrides,
    StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan, StorageTableKeyView,
    StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    StorageTransactionResponseView, StorageTransactionResultForm,
    TransactionalMetadataRecordViewOverrides, build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_product, build_storage_checkpoint_request_view,
    build_storage_plan_params, build_storage_transaction_request_product,
    build_storage_transaction_request_view, build_transactional_metadata_record_view,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StoragePayloadOverrides, StoragePortParams, StoragePortParamsOverrides,
    StorageTransactionInvocationInputsConstructorParamsOverrides, build_storage_payload,
    build_storage_port_params, build_storage_transaction_invocation_inputs,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePort, InMemoryStoragePortConstructorParamsOverrides,
    build_in_memory_storage_port,
};

fn invoke_snapshot_records(
    port: &InMemoryStoragePort,
    params: StoragePortParams,
    payload: StoragePayload,
    table_schema: StorageTableSchemaForm,
) -> Vec<StorageTableRecordView> {
    let StorageOutput::Transaction(resp) =
        poll_ready(port.invoke(params, payload)).expect("ReadSnapshot must succeed")
    else {
        panic!("expected tx output");
    };
    let StorageTransactionResponseView::SnapshotRecords { records } = resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: StorageTransactionResultForm::SnapshotRecords { table_schema },
            expected_request_form: Some(StorageTransactionForm::ReadSnapshot { table_schema }),
        })
        .expect("decode")
        .view
    else {
        panic!("expected snapshot");
    };
    records.into_iter().map(|entry| entry.record).collect()
}

/// Covers: XA-03@v3, BRANCH-INVOKE-VERIFY-CHECKPOINT@v3, BRANCH-INVOKE-MUTATING-CHECKPOINT-COMMIT-RESTORE-AND-MIGRATION@v3
/// Contract: CreateCheckpoint, VerifyCheckpoint, and RollbackCheckpoint isolate snapshots per StorageRootIdentifier without disturbing other roots while preserving deterministic state digests across CreateCheckpoint and VerifyCheckpoint.
/// Arrange: operational InMemoryStoragePort with baseline rows on JobStore (Jobs) and LogsAndMetrics (Health), a JobStore checkpoint identifier, and post-checkpoint Jobs and Health mutations.
/// Act: create and verify a JobStore checkpoint, mutate Jobs and Health, and roll JobStore back.
/// Assert: VerifyCheckpoint matches CreateCheckpoint state digest, and RollbackCheckpoint restores Jobs pre-mutation row while preserving Health post-checkpoint write.
#[test]
fn invoke_checkpoint_create_verify_and_root_isolated_rollback() {
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let health_schema = StorageTableSchemaForm::Health {
        schema_version: StorageSchemaVersion::V1,
    };
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let row_key = StorageTableKeyView::Bytes64Key([0x51_u8; STORAGE_BYTES64_WIDTH]);
    let rec_v1 = StorageTableRecordView::TransactionalMetadata(Box::new(
        build_transactional_metadata_record_view(TransactionalMetadataRecordViewOverrides {
            stage_idempotency_key: Some(None),
            canonical_data_bytes: Some(b"baseline-v1".to_vec()),
            ..TransactionalMetadataRecordViewOverrides::default()
        }),
    ));
    let rec_v2 = StorageTableRecordView::TransactionalMetadata(Box::new(
        build_transactional_metadata_record_view(TransactionalMetadataRecordViewOverrides {
            stage_idempotency_key: Some(None),
            canonical_data_bytes: Some(b"mutated-v2".to_vec()),
            ..TransactionalMetadataRecordViewOverrides::default()
        }),
    ));
    let jobs_write_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let health_write_form = StorageTransactionForm::AtomicWrite {
        table_schema: health_schema,
    };
    let jobs_read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let health_read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: health_schema,
    };
    let jobs_write_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let health_write_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: health_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let jobs_read_params = build_storage_port_params(StoragePortParamsOverrides {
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
    let health_read_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: health_schema,
                    required_mode: StorageTransactionMode::ReadOnlySnapshot,
                    requires_fencing_token: false,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let verify_params = build_storage_port_params(StoragePortParamsOverrides {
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
    let create_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let rollback_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::RollbackToCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let k_jobs_base = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_001_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_health_base =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_002_000),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let k_jobs_mut = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_007_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_health_mut = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_008_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_read_post = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_099_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });

    poll_ready(port.invoke(
        jobs_write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_jobs_base),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(jobs_write_form),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(
                                            StorageTransactionFencingView::StageIdempotent {
                                                idempotency_key: k_jobs_base,
                                                input_fingerprint: fp,
                                            },
                                        ),
                                        operations: Some(vec![
                                            StorageTableOperationView::UpsertRecord {
                                                key: row_key.clone(),
                                                record: rec_v1.clone(),
                                            },
                                        ]),
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("baseline Jobs row write must succeed");
    poll_ready(port.invoke(
        health_write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_health_base),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(health_write_form),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(
                                            StorageTransactionFencingView::StageIdempotent {
                                                idempotency_key: k_health_base,
                                                input_fingerprint: fp,
                                            },
                                        ),
                                        operations: Some(vec![
                                            StorageTableOperationView::UpsertRecord {
                                                key: row_key.clone(),
                                                record: rec_v1.clone(),
                                            },
                                        ]),
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("baseline Health row write must succeed");

    let cp_id = [0x88_u8; STORAGE_BYTES64_WIDTH];
    let create_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let verify_form = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let rollback_form = StorageCheckpointForm::RollbackCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        target_version: StorageSchemaVersion::V1,
    };
    let k_create = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_004_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_verify = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_006_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_rollback = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_009_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });

    // Act
    let create_out = poll_ready(port.invoke(
        create_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_create),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(create_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_create),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(cp_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        ..StorageCheckpointInvocationInputsOverrides::default()
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("CreateCheckpoint must succeed");

    let verify_out = poll_ready(port.invoke(
        verify_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_verify),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(verify_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_verify),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(cp_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        ..StorageCheckpointInvocationInputsOverrides::default()
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("VerifyCheckpoint after CreateCheckpoint must succeed");

    poll_ready(port.invoke(
        jobs_write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_jobs_mut),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(jobs_write_form),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(
                                            StorageTransactionFencingView::StageIdempotent {
                                                idempotency_key: k_jobs_mut,
                                                input_fingerprint: fp,
                                            },
                                        ),
                                        operations: Some(vec![
                                            StorageTableOperationView::UpsertRecord {
                                                key: row_key.clone(),
                                                record: rec_v2.clone(),
                                            },
                                        ]),
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("mutated Jobs row write must succeed");
    poll_ready(port.invoke(
        health_write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_health_mut),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(health_write_form),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(
                                            StorageTransactionFencingView::StageIdempotent {
                                                idempotency_key: k_health_mut,
                                                input_fingerprint: fp,
                                            },
                                        ),
                                        operations: Some(vec![
                                            StorageTableOperationView::UpsertRecord {
                                                key: row_key.clone(),
                                                record: rec_v2.clone(),
                                            },
                                        ]),
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("mutated Health row write must succeed");

    poll_ready(port.invoke(
        rollback_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_rollback),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(rollback_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_rollback),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(cp_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        ..StorageCheckpointInvocationInputsOverrides::default()
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("RollbackCheckpoint on JobStore must succeed");

    // Assert
    let (StorageOutput::Checkpoint(create_resp), StorageOutput::Checkpoint(verify_resp)) =
        (create_out, verify_out)
    else {
        panic!("expected checkpoint responses");
    };
    let create_view = create_resp
        .decode_receipt(DecodeStorageCheckpointResponseParams {
            accepted_form: StorageCheckpointResultForm::CheckpointSnapshotReceipt {
                store_root: StorageRootIdentifier::JobStore,
                schema_version: StorageSchemaVersion::V1,
            },
            expected_request_form: Some(create_form),
        })
        .expect("create decode")
        .view;
    let verify_view = verify_resp
        .decode_receipt(DecodeStorageCheckpointResponseParams {
            accepted_form: StorageCheckpointResultForm::CheckpointVerifiedReceipt {
                store_root: StorageRootIdentifier::JobStore,
                schema_version: StorageSchemaVersion::V1,
            },
            expected_request_form: Some(verify_form),
        })
        .expect("verify decode")
        .view;
    assert_eq!(
        verify_view.state_digest_bytes64,
        create_view.state_digest_bytes64
    );
    let restored_jobs = invoke_snapshot_records(
        &port,
        jobs_read_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_read_post),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(jobs_read_form),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(StorageTransactionFencingView::ReadOnly),
                                        operations: Some(vec![
                                            StorageTableOperationView::GetByKey {
                                                key: row_key.clone(),
                                            },
                                        ]),
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
        jobs_schema,
    );
    let preserved_health = invoke_snapshot_records(
        &port,
        health_read_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_read_post),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(health_read_form),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(StorageTransactionFencingView::ReadOnly),
                                        operations: Some(vec![
                                            StorageTableOperationView::GetByKey { key: row_key },
                                        ]),
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
        health_schema,
    );
    assert_eq!(restored_jobs, vec![rec_v1]);
    assert_eq!(preserved_health, vec![rec_v2]);
} // invoke_checkpoint_create_verify_and_root_isolated_rollback
