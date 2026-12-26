//! Unit tests covering `<InMemoryStoragePort as IStoragePort>::invoke` isolated `ReadSnapshot`, settled output replay,
//! and mid-batch `CompareAndSwapRecord` conflict rollback with `ReplayedFailure`.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_observed_service_settlement, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};

use crate::declaration::{
    DecodeStorageTransactionResponseParams, MAX_SNAPSHOT_RETURNED_RECORDS,
    MAX_TRANSACTION_OPERATIONS_U16, STORAGE_BYTES64_WIDTH, StorageIdentifier,
    StoragePlanParamsConstructorParamsOverrides, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    StorageTransactionResponseView, StorageTransactionResultForm,
    TransactionalMetadataRecordViewOverrides, build_storage_plan_params,
    build_storage_transaction_request_product, build_storage_transaction_request_view,
    build_transactional_metadata_record_view,
};
use crate::error::{
    PreCustodyMemberStorageErrorParams, ScopedStorageFailureContextParams,
    SingleStorageUnconsumedInputParams, StorageDisposition, StorageError, StorageFailureContext,
    StorageFailureScope, StoragePreCustodyDisposition, StorageUnconsumedInputs,
    StorageZeroRecoveryRefusalDetail, ZeroRecoveryRefusalStorageErrorParams,
    build_deployment_id_single_use_input,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayloadOverrides,
    StoragePortParamsOverrides, StorageTransactionInvocationInputsConstructorParamsOverrides,
    build_storage_payload, build_storage_port_params, build_storage_transaction_invocation_inputs,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteMemberError,
    build_in_memory_storage_port,
};

/// Covers: XA-03@v3, BRANCH-INVOKE-READ-SNAPSHOT-ISOLATED-SUCCESS@v3
/// Contract: ReadSnapshot evaluates GetByKey and bounded RangeScan queries against committed tables, deduplicates and orders output keys strictly ascending by canonical_sort_bytes(), and enforces MAX_SNAPSHOT_RETURNED_RECORDS.
/// Arrange: operational InMemoryStoragePort populated in descending key order `[0x30, 0x10, 0x20]` on Jobs V1.
/// Act: poll ReadSnapshot combining a RangeScan (`max_records = 2` over `0x10..=0x30`) and a duplicate GetByKey (`0x20`) plus GetByKey (`0x30`).
/// Assert: decoded SnapshotRecords contains `[0x10, 0x20, 0x30]` in strictly ascending canonical key order with zero duplicates and count <= MAX_SNAPSHOT_RETURNED_RECORDS.
#[test]
fn invoke_read_snapshot_returns_isolated_ascending_bounded_records() {
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let write_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let k10 = StorageTableKeyView::Bytes64Key([0x10_u8; STORAGE_BYTES64_WIDTH]);
    let k20 = StorageTableKeyView::Bytes64Key([0x20_u8; STORAGE_BYTES64_WIDTH]);
    let k30 = StorageTableKeyView::Bytes64Key([0x30_u8; STORAGE_BYTES64_WIDTH]);
    let rec = StorageTableRecordView::TransactionalMetadata(Box::new(
        build_transactional_metadata_record_view(
            TransactionalMetadataRecordViewOverrides::default(),
        ),
    ));
    let write_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: stage_key,
                        input_fingerprint: fp,
                    }),
                    operations: Some(vec![
                        StorageTableOperationView::UpsertRecord {
                            key: k30.clone(),
                            record: rec.clone(),
                        },
                        StorageTableOperationView::UpsertRecord {
                            key: k10.clone(),
                            record: rec.clone(),
                        },
                        StorageTableOperationView::UpsertRecord {
                            key: k20.clone(),
                            record: rec,
                        },
                    ]),
                },
            )),
        },
    );
    poll_ready(port.invoke(
        build_storage_port_params(StoragePortParamsOverrides::default()),
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(write_req),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("initial 3-key Jobs write must succeed");

    let read_params = build_storage_port_params(StoragePortParamsOverrides {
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
    let read_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(read_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::ReadOnly),
                    operations: Some(vec![
                        StorageTableOperationView::RangeScan {
                            start_key_inclusive: k10.clone(),
                            end_key_inclusive: k30.clone(),
                            max_records: 2,
                        },
                        StorageTableOperationView::GetByKey { key: k20.clone() },
                        StorageTableOperationView::GetByKey { key: k30.clone() },
                    ]),
                },
            )),
        },
    );

    // Act
    let output = poll_ready(port.invoke(
        read_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(read_req),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("ReadSnapshot must succeed");

    // Assert
    let StorageOutput::Transaction(resp) = output else {
        panic!("expected StorageOutput::Transaction");
    };
    let decoded = resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: StorageTransactionResultForm::SnapshotRecords {
                table_schema: jobs_schema,
            },
            expected_request_form: Some(read_form),
        })
        .expect("SnapshotRecords must pass decode_receipt");
    let StorageTransactionResponseView::SnapshotRecords { records } = decoded.view else {
        panic!("expected SnapshotRecords view");
    };
    assert!(records.len() <= MAX_SNAPSHOT_RETURNED_RECORDS);
    let returned_keys: Vec<StorageTableKeyView> = records.into_iter().map(|e| e.key).collect();
    assert_eq!(returned_keys, vec![k10, k20, k30]);
} // invoke_read_snapshot_returns_isolated_ascending_bounded_records

/// Covers: XA-03@v3, BRANCH-INVOKE-SETTLED-REPLAY-OUTPUT@v3, BRANCH-INVOKE-TRANSACTION-OR-CHECKPOINT-CONFLICT-ROLLBACK@v3, BRANCH-INVOKE-SETTLED-REPLAY-FAILURE@v3
/// Contract: committed mutating calls replay identical Ok(StorageOutput) across Fresh and ResumeByKey without double-applying writes, while mid-batch CompareAndSwapRecord conflicts abort earlier batch operations, recover single-use inputs, and settle ReplayedFailure for retries.
/// Arrange: operational InMemoryStoragePort, an initial Jobs CompareAndSwapRecord insert under key_ok, and a 2-op batch `[UpsertRecord(uncommitted_key), CompareAndSwapRecord(absent_key, expected_existing = Some(rec))]` under key_conflict carrying SingleUseDeploymentId.
/// Act: commit key_ok and replay it via Fresh and ResumeByKey; execute key_conflict, verify uncommitted_key via ReadSnapshot, and retry key_conflict.
/// Assert: Fresh and ResumeByKey replays equal initial key_ok StorageOutput, first key_conflict call returns CompareAndSwapConflict recovering SingleUseDeploymentId, ReadSnapshot observes zero rows at uncommitted_key, and retrying key_conflict returns ReplayedFailure.
#[test]
fn invoke_settled_replay_output_and_mid_batch_conflict_rollback_with_replayed_failure() {
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let write_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let key_ok =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let key_conflict = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_500),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let row_a = StorageTableKeyView::Bytes64Key([0x11_u8; STORAGE_BYTES64_WIDTH]);
    let uncommitted_row = StorageTableKeyView::Bytes64Key([0x22_u8; STORAGE_BYTES64_WIDTH]);
    let absent_row = StorageTableKeyView::Bytes64Key([0x33_u8; STORAGE_BYTES64_WIDTH]);
    let rec = StorageTableRecordView::TransactionalMetadata(Box::new(
        build_transactional_metadata_record_view(
            TransactionalMetadataRecordViewOverrides::default(),
        ),
    ));
    let write_params = build_storage_port_params(StoragePortParamsOverrides::default());
    let ok_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: key_ok,
                        input_fingerprint: fp,
                    }),
                    operations: Some(vec![StorageTableOperationView::CompareAndSwapRecord {
                        key: row_a,
                        expected_existing: None,
                        replacement: rec.clone(),
                    }]),
                },
            )),
        },
    );
    let conflict_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: key_conflict,
                        input_fingerprint: fp,
                    }),
                    operations: Some(vec![
                        StorageTableOperationView::UpsertRecord {
                            key: uncommitted_row.clone(),
                            record: rec.clone(),
                        },
                        StorageTableOperationView::CompareAndSwapRecord {
                            key: absent_row,
                            expected_existing: Some(rec.clone()),
                            replacement: rec,
                        },
                    ]),
                },
            )),
        },
    );

    // Act
    let first_out = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_ok),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(ok_req.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("initial CAS insert must succeed");
    let fresh_replay_out = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_ok),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(ok_req),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("Fresh idempotent replay must return recorded output without re-running CAS");
    let resume_replay_out = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_ok),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("ResumeByKey replay must return recorded output");

    let conflict_err = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_conflict),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(conflict_req.clone()),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("mid-batch CAS conflict must abort whole transaction");
    let snapshot_out = poll_ready(port.invoke(
        build_storage_port_params(StoragePortParamsOverrides {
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
        }),
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_ok),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(read_form),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(StorageTransactionFencingView::ReadOnly),
                                        operations: Some(vec![
                                            StorageTableOperationView::GetByKey {
                                                key: uncommitted_row,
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
    ))
    .expect("post-conflict ReadSnapshot must succeed");
    let replayed_conflict_err = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_conflict),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(conflict_req),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect_err("retrying settled domain conflict must replay ReplayedFailure");

    // Assert
    assert_eq!(fresh_replay_out, first_out);
    assert_eq!(resume_replay_out, first_out);
    let StorageOutput::Transaction(first_resp) = &first_out else {
        panic!("expected committed transaction output");
    };
    let StorageTransactionResponseView::CommittedWrite {
        committed_at_unix_millis: first_commit_at,
        ..
    } = first_resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: StorageTransactionResultForm::CommittedWriteReceipt {
                table_schema: jobs_schema,
                fenced: false,
            },
            expected_request_form: Some(write_form),
        })
        .expect("first commit decode")
        .view
    else {
        panic!("expected CommittedWrite view");
    };
    let conflict_context = Some(StorageFailureContext::from_scope(
        ScopedStorageFailureContextParams {
            scope: StorageFailureScope::Transaction(write_form),
            stage_idempotency_key: Some(key_conflict),
            fencing_token: None,
        },
    ));
    let expected_conflict_member = StorageSubstituteMemberError::CompareAndSwapConflict {
        table_schema: jobs_schema,
    };
    let expected_conflict_outer =
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_conflict_member.clone()),
            context: conflict_context.clone(),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_deployment_id_single_use_input(Default::default()),
                },
            ),
        });
    let expected_settled_at = first_commit_at
        .saturating_add(1)
        .max(key_conflict.issued_at_unix_millis());
    let expected_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(expected_settled_at),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                        observed_at_unix_millis: Some(expected_settled_at),
                        observed_fact_bytes: Some(Vec::new()),
                    },
                ),
            )),
        });
    let expected_replayed_conflict =
        StorageError::from_zero_recovery_refusal(ZeroRecoveryRefusalStorageErrorParams {
            disposition: StorageDisposition::ValueRefusal,
            detail: StorageZeroRecoveryRefusalDetail::ReplayedFailure {
                outcome: expected_outcome,
            },
            context: conflict_context,
        });
    assert_eq!(conflict_err, expected_conflict_outer);
    assert_eq!(
        conflict_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_conflict_member)
    );
    assert_eq!(
        conflict_err.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(Default::default())]
    );
    let StorageOutput::Transaction(snap_resp) = snapshot_out else {
        panic!("expected snapshot output");
    };
    let snap_view = snap_resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: StorageTransactionResultForm::SnapshotRecords {
                table_schema: jobs_schema,
            },
            expected_request_form: Some(read_form),
        })
        .expect("snapshot decode")
        .view;
    assert_eq!(
        snap_view,
        StorageTransactionResponseView::SnapshotRecords {
            records: Vec::new(),
        }
    );
    assert_eq!(replayed_conflict_err, expected_replayed_conflict);
    assert!(
        replayed_conflict_err
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
} // invoke_settled_replay_output_and_mid_batch_conflict_rollback_with_replayed_failure
