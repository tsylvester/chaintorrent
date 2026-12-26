//! Unit tests covering `CrashBeforeCommit`, `AmbiguousCrashInFlight`, `LiveLeaseConflict`, higher-token
//! `ResumeByKey` takeover, and `u64::MAX` fencing overflow recovery.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyPrimitiveError,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_input_fingerprint, build_stage_idempotency_key,
};

use crate::declaration::{
    DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS_U16, STORAGE_BYTES64_WIDTH,
    StorageIdentifier, StoragePlanParamsConstructorParamsOverrides, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTableSchemaForm, StorageTransactionFencingView,
    StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    StorageTransactionResponseView, StorageTransactionResultForm,
    TransactionalMetadataRecordViewOverrides, build_storage_plan_params,
    build_storage_transaction_request_product, build_storage_transaction_request_view,
    build_transactional_metadata_record_view,
};
use crate::error::{
    PostCustodyMemberStorageErrorParams, PreCustodyMemberStorageErrorParams,
    PreCustodyRefusalStorageErrorParams, ScopedStorageFailureContextParams,
    SingleStorageUnconsumedInputParams, StorageError, StorageFailedOperationForm,
    StorageFailureContext, StorageFailureScope, StoragePostCustodyDisposition,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
    build_checkpoint_ticket_single_use_input, build_deployment_id_single_use_input,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayloadOverrides,
    StoragePortParamsOverrides, StorageTransactionInvocationInputsConstructorParamsOverrides,
    build_storage_payload, build_storage_port_params, build_storage_transaction_invocation_inputs,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteMemberError,
    StorageSubstituteServiceState, build_in_memory_storage_port,
};

/// Covers: XA-03@v3, BRANCH-INVOKE-SIMULATED-CRASH-BEFORE-COMMIT-ROLLBACK@v3, BRANCH-INVOKE-SIMULATED-AMBIGUOUS-IN-FLIGHT-CRASH@v3, BRANCH-INVOKE-IN-FLIGHT-LIVE-LEASE-CONFLICT@v3
/// Contract: CrashBeforeCommit discards uncommitted writes with PreEffectFailure and intact single-use recovery while AmbiguousCrashInFlight hides uncommitted rows, refuses non-superseding retries with LiveLeaseConflict, settles under a strictly higher FencingToken ResumeByKey, and recovers inputs pre-custody on u64::MAX token overflow.
/// Arrange: CrashBeforeCommit(1), AmbiguousCrashInFlight(1), SeededLiveLeaseKey, and AmbiguousCrashInFlight(1, initial_fencing_floor = u64::MAX) InMemoryStoragePort instances.
/// Act: execute a write on CrashBeforeCommit (then read + retry), execute a write on AmbiguousCrashInFlight (then read, equal-token retry, and higher-token ResumeByKey), test SeededLiveLeaseKey LiveLeaseConflict, and trigger u64::MAX advance overflow.
/// Assert: CrashBeforeCommit leaves zero rows and recovers inputs before succeeding on retry; AmbiguousCrashInFlight leaves zero visible rows until higher-token ResumeByKey settles them, equal-token retries return LiveLeaseConflict, and u64::MAX overflow returns PreEffectFailure(IdempotencyPrimitive(FencingTokenOverflow)) with intact recovery.
#[test]
fn invoke_simulated_crash_before_commit_and_ambiguous_in_flight_lease_takeover() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let write_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let fenced_form = StorageTransactionForm::LeaseFencedAtomicWrite {
        table_schema: jobs_schema,
    };
    let read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let row_key = StorageTableKeyView::Bytes64Key([0x77_u8; STORAGE_BYTES64_WIDTH]);
    let rec = StorageTableRecordView::TransactionalMetadata(Box::new(
        build_transactional_metadata_record_view(
            TransactionalMetadataRecordViewOverrides::default(),
        ),
    ));
    let write_params = build_storage_port_params(StoragePortParamsOverrides::default());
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
    let fenced_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: true,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let unfenced_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: stage_key,
                        input_fingerprint: fp,
                    }),
                    operations: Some(vec![StorageTableOperationView::UpsertRecord {
                        key: row_key.clone(),
                        record: rec.clone(),
                    }]),
                },
            )),
        },
    );
    let read_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(read_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::ReadOnly),
                    operations: Some(vec![StorageTableOperationView::GetByKey {
                        key: row_key.clone(),
                    }]),
                },
            )),
        },
    );

    let pre_crash_port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::CrashBeforeCommit {
                remaining_crashes: 1,
                initial_fencing_floor: None,
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        });
    let tok1 = FencingToken::initial();
    let tok2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let fenced_req_t1 = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(fenced_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::LeaseFenced {
                        idempotency_key: stage_key,
                        fencing_token: tok1,
                        input_fingerprint: fp,
                    }),
                    operations: Some(vec![StorageTableOperationView::UpsertRecord {
                        key: row_key.clone(),
                        record: rec,
                    }]),
                },
            )),
        },
    );
    let in_flight_port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::AmbiguousCrashInFlight {
                remaining_crashes: 1,
                initial_fencing_floor: None,
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        });
    let seeded_live_port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::SeededLiveLeaseKey {
                in_flight_key: stage_key,
                input_fingerprint: fp,
                operation_form: StorageFailedOperationForm::Transaction(fenced_form),
                active_lease_token: tok1,
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        });
    let max_tok = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(u64::MAX),
    });
    let overflow_port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::AmbiguousCrashInFlight {
                remaining_crashes: 1,
                initial_fencing_floor: Some(max_tok),
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        });

    // Act
    let pre_crash_err = poll_ready(pre_crash_port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(unfenced_req.clone()),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("first call on CrashBeforeCommit(1) must crash before commit");
    let pre_crash_read = poll_ready(pre_crash_port.invoke(
        read_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(read_req.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("ReadSnapshot after CrashBeforeCommit must succeed");
    let pre_crash_retry_ok = poll_ready(pre_crash_port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(unfenced_req.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("second call after CrashBeforeCommit(1) must commit");

    let in_flight_err = poll_ready(in_flight_port.invoke(
        fenced_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(Some(tok1)),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(fenced_req_t1.clone()),
                        attached_single_use_inputs: Some(vec![
                            build_checkpoint_ticket_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("first call on AmbiguousCrashInFlight(1) must leave lease unsettled");
    let in_flight_read = poll_ready(in_flight_port.invoke(
        read_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(read_req.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("ReadSnapshot while mutation is in flight must not see uncommitted row");
    let live_conflict_err = poll_ready(in_flight_port.invoke(
        fenced_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(Some(tok1)),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(fenced_req_t1.clone()),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("equal-token retry against active in-flight lease must return LiveLeaseConflict");
    let seeded_live_conflict_err = poll_ready(seeded_live_port.invoke(
        fenced_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(Some(tok1)),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(fenced_req_t1),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("equal-token retry against SeededLiveLeaseKey must return LiveLeaseConflict");
    let resume_takeover_out = poll_ready(in_flight_port.invoke(
        fenced_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(Some(tok2)),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("higher-token ResumeByKey must take over and settle the in-flight mutation");
    let post_takeover_read = poll_ready(in_flight_port.invoke(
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
    .expect("ReadSnapshot after ResumeByKey settlement must see committed row");
    let overflow_err = poll_ready(overflow_port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(unfenced_req),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("u64::MAX fencing floor advance must refuse pre-custody with overflow");

    // Assert
    let unfenced_context = Some(StorageFailureContext::from_scope(
        ScopedStorageFailureContextParams {
            scope: StorageFailureScope::Transaction(write_form),
            stage_idempotency_key: Some(stage_key),
            fencing_token: None,
        },
    ));
    let fenced_context = Some(StorageFailureContext::from_scope(
        ScopedStorageFailureContextParams {
            scope: StorageFailureScope::Transaction(fenced_form),
            stage_idempotency_key: Some(stage_key),
            fencing_token: Some(tok1),
        },
    ));
    let expected_pre_crash_member = StorageSubstituteMemberError::SimulatedCrashBeforeCommit {
        operation_form: StorageFailedOperationForm::Transaction(write_form),
    };
    let expected_pre_crash_outer =
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::PreEffectFailure,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_pre_crash_member.clone()),
            context: unfenced_context.clone(),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_deployment_id_single_use_input(Default::default()),
                },
            ),
        });
    assert_eq!(pre_crash_err, expected_pre_crash_outer);
    assert_eq!(
        pre_crash_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_pre_crash_member)
    );
    assert_eq!(
        pre_crash_err.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(Default::default())]
    );
    let StorageOutput::Transaction(pre_read_resp) = pre_crash_read else {
        panic!("expected transaction snapshot");
    };
    assert_eq!(
        pre_read_resp
            .decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: StorageTransactionResultForm::SnapshotRecords {
                    table_schema: jobs_schema,
                },
                expected_request_form: Some(read_form),
            })
            .expect("decode")
            .view,
        StorageTransactionResponseView::SnapshotRecords {
            records: Vec::new(),
        }
    );
    assert!(matches!(pre_crash_retry_ok, StorageOutput::Transaction(_)));

    let expected_in_flight_member = StorageSubstituteMemberError::SimulatedAmbiguousInFlightCrash {
        operation_form: StorageFailedOperationForm::Transaction(fenced_form),
    };
    let expected_in_flight_outer =
        StorageError::from_post_custody_member(PostCustodyMemberStorageErrorParams {
            disposition: StoragePostCustodyDisposition::AmbiguousInFlightFailure,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_in_flight_member.clone()),
            context: fenced_context.clone(),
        });
    assert_eq!(in_flight_err, expected_in_flight_outer);
    assert_eq!(
        in_flight_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_in_flight_member)
    );
    assert!(in_flight_err.into_unconsumed_single_use_inputs().is_empty());
    let StorageOutput::Transaction(if_read_resp) = in_flight_read else {
        panic!("expected transaction snapshot");
    };
    assert_eq!(
        if_read_resp
            .decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: StorageTransactionResultForm::SnapshotRecords {
                    table_schema: jobs_schema,
                },
                expected_request_form: Some(read_form),
            })
            .expect("decode")
            .view,
        StorageTransactionResponseView::SnapshotRecords {
            records: Vec::new(),
        }
    );
    let expected_live_conflict =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::LiveLeaseConflict,
            context: fenced_context,
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_deployment_id_single_use_input(Default::default()),
                },
            ),
        });
    assert_eq!(live_conflict_err, expected_live_conflict);
    assert_eq!(
        live_conflict_err.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(Default::default())]
    );
    assert_eq!(seeded_live_conflict_err, expected_live_conflict);
    assert_eq!(
        seeded_live_conflict_err.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(Default::default())]
    );
    assert!(matches!(resume_takeover_out, StorageOutput::Transaction(_)));
    let StorageOutput::Transaction(settled_read_resp) = post_takeover_read else {
        panic!("expected transaction snapshot");
    };
    let StorageTransactionResponseView::SnapshotRecords { records } = settled_read_resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: StorageTransactionResultForm::SnapshotRecords {
                table_schema: jobs_schema,
            },
            expected_request_form: Some(read_form),
        })
        .expect("decode")
        .view
    else {
        panic!("expected SnapshotRecords");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].key, row_key);

    let expected_overflow_member = StorageSubstituteMemberError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::FencingTokenOverflow,
    );
    let expected_overflow_outer =
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::PreEffectFailure,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_overflow_member.clone()),
            context: unfenced_context,
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_deployment_id_single_use_input(Default::default()),
                },
            ),
        });
    assert_eq!(overflow_err, expected_overflow_outer);
    assert_eq!(
        overflow_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_overflow_member)
    );
    assert_eq!(
        overflow_err.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(Default::default())]
    );
} // invoke_simulated_crash_before_commit_and_ambiguous_in_flight_lease_takeover
