//! Unit tests for `PurgeExpiredRecords` (settled-only eviction, encrypted ciphertext scrubbing, and `EscalatedUnresolvable` preservation) on [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_settled_output_slot, build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;

use crate::declaration::{
    FencedSagaEscalationParams, IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStorePlanParamsOverrides,
    InitialSagaRunProgressParams, NamespacedSagaRunKeyOverrides, OutcomeOutputSlotDeclaration,
    RetentionAndLeasePolicyOverrides, SagaEscalationState, SagaOperatorAlertState,
    SagaRunProgressRecord, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    ValidSagaLifecycleAndEscalation, build_idempotency_outcome_record,
    build_idempotency_outcome_record_form, build_idempotency_store_plan_params,
    build_namespaced_saga_run_key, build_outcome_output_slot_declaration,
    build_retention_and_lease_policy, build_single_use_custody_slot,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, CheckpointSagaRunRequestOverrides, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayloadOverrides, IdempotencyStorePortParamsOverrides,
    PurgeExpiredRecordsRequestOverrides, SagaCheckpointTransition,
    SettleStageOutcomeRequestOverrides, build_acquire_stage_lease_request,
    build_checkpoint_saga_run_request, build_idempotency_store_payload,
    build_idempotency_store_port_params, build_purge_expired_records_request,
    build_settle_stage_outcome_request,
};

use super::test::invoke_substitute;
use super::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute, build_inspect_substitute_snapshot_params,
    build_inspect_substitute_snapshot_payload,
};

/// Covers: XA-03@v2, BRANCH-INVOKE-PURGE-EXPIRED-RECORDS
/// Contract: PurgeExpiredRecords evicts only retention-expired settled stage records (scrubbing remaining encrypted ciphertexts) and terminal saga runs while preserving unsettled stage leases and EscalatedUnresolvable saga runs.
/// Arrange: one unsettled stage, two settled stages (one holding an unclaimed encrypted output slot), one Completed saga, and one EscalatedUnresolvable saga; advance clock past retention window.
/// Act: invoke PurgeExpiredRecords on StageLeasesAndOutcomes with batch_limit=1 twice and on SagaRuns with batch_limit=10.
/// Assert: first stage purge evicts 1 settled record with has_more_expired=true and erased_encrypted_slot_count=1, second evicts 1 with has_more_expired=false while preserving unsettled stage; saga purge evicts Completed while preserving EscalatedUnresolvable.
#[test]
fn purge_expired_records_evicts_settled_only_and_preserves_escalated_and_unsettled()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(IdempotencyStorePortParamsOverrides {
        plan_params: Some(build_idempotency_store_plan_params(
            IdempotencyStorePlanParamsOverrides {
                timing_policy: Some(build_retention_and_lease_policy(
                    RetentionAndLeasePolicyOverrides {
                        lease_duration_millis: Some(5_000),
                        retention_duration_millis: Some(10_000),
                    },
                )),
                ..Default::default()
            },
        )),
    });
    let ns = params.plan_params.namespace().clone();
    let unsettled_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x51_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x52_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(1_700_000_000_000),
        });
    let settled_a = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x52_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x53_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let settled_b = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x53_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x54_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let public_form = build_idempotency_outcome_record_form(Default::default());
    let enc_slot_decl =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0,
            slot_kind: ValidOutcomeOutputSlotKind::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            ),
        });
    let enc_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: enc_slot_decl,
        });

    let acq_unsettled = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(unsettled_key),
        expected_outcome_form: Some(public_form.clone()),
        ..Default::default()
    });
    let fp = acq_unsettled.input_fingerprint.composite_fingerprint();
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                acq_unsettled,
            ))),
        }),
    )?;
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(settled_a),
                    expected_outcome_form: Some(enc_form),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(settled_b),
                    expected_outcome_form: Some(public_form),
                    ..Default::default()
                }),
            ))),
        }),
    )?;

    let rec_a =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns.clone()),
            stage_key: Some(settled_a),
            input_fingerprint: Some(fp),
            deduplication_identity: Some(None),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    settled_at_unix_millis: Some(1_700_000_000_100),
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: vec![build_settled_output_slot(
                            SettledOutputSlotConstructorParamsOverrides {
                                slot_index: Some(0),
                                custody_mode: Some(
                                    OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                                ),
                                encoded_bytes: Some(vec![0xDE; 32]),
                            },
                        )],
                    }),
                    ..Default::default()
                },
            )),
            output_slot_declarations: Some(vec![enc_slot_decl]),
        });
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    outcome_record: Some(rec_a),
                    single_use_output_custody: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_index: Some(0),
                            slot_form: Some(SingleUseCustodySlotForm::IssuanceSecret(
                                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                            )),
                            value: None,
                        },
                    )]),
                }),
            ))),
        }),
    )?;

    let rec_b =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns.clone()),
            stage_key: Some(settled_b),
            input_fingerprint: Some(fp),
            deduplication_identity: Some(None),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    settled_at_unix_millis: Some(1_700_000_000_200),
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: vec![build_settled_output_slot(
                            SettledOutputSlotConstructorParamsOverrides {
                                slot_index: Some(0),
                                custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                                encoded_bytes: Some(vec![0xBE, 0xEF]),
                            },
                        )],
                    }),
                    ..Default::default()
                },
            )),
            output_slot_declarations: Some(vec![build_outcome_output_slot_declaration(
                Default::default(),
            )]),
        });
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    outcome_record: Some(rec_b),
                    single_use_output_custody: Some(Vec::new()),
                }),
            ))),
        }),
    )?;

    let completed_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0x54_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x55_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(1_700_000_000_000),
        });
    let escalated_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0x55_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x56_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(1_700_000_000_000),
        });
    let completed_rec = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(ns.clone()),
            run_key: Some(completed_key),
        }),
        fencing_token: FencingToken::initial(),
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::Completed {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    let esc_base = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(ns),
            run_key: Some(escalated_key),
        }),
        fencing_token: FencingToken::initial(),
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    let esc_rec = SagaRunProgressRecord::from_fenced_escalation(FencedSagaEscalationParams {
        previous_record: esc_base,
        fencing_token: FencingToken::initial(),
        alert_state: SagaOperatorAlertState::PendingOperatorAlert,
    });
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::InitialGrant(Box::new(
                        completed_rec,
                    ))),
                }),
            ))),
        }),
    )?;
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::InitialGrant(Box::new(esc_rec))),
                }),
            ))),
        }),
    )?;

    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(15_000),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;

    // Act
    let purge_stage_1 = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::PurgeExpiredRecords(
                build_purge_expired_records_request(PurgeExpiredRecordsRequestOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    batch_limit: Some(1),
                }),
            )),
        }),
    )?;
    let purge_stage_2 = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::PurgeExpiredRecords(
                build_purge_expired_records_request(PurgeExpiredRecordsRequestOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    batch_limit: Some(1),
                }),
            )),
        }),
    )?;
    let purge_saga = invoke_substitute(
        &substitute,
        params,
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::PurgeExpiredRecords(
                build_purge_expired_records_request(PurgeExpiredRecordsRequestOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    batch_limit: Some(10),
                }),
            )),
        }),
    )?;
    let snap = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    let IdempotencyStoreOutput::ExpiredRecordsPurged(p1) = purge_stage_1 else {
        return Err("expected ExpiredRecordsPurged".into());
    };
    assert_eq!(p1.purged_record_count, 1);
    assert_eq!(p1.erased_encrypted_slot_count, 1);
    assert!(p1.has_more_expired);
    let IdempotencyStoreOutput::ExpiredRecordsPurged(p2) = purge_stage_2 else {
        return Err("expected ExpiredRecordsPurged".into());
    };
    assert_eq!(p2.purged_record_count, 1);
    assert_eq!(p2.erased_encrypted_slot_count, 0);
    assert!(!p2.has_more_expired);
    let IdempotencyStoreOutput::ExpiredRecordsPurged(ps) = purge_saga else {
        return Err("expected ExpiredRecordsPurged".into());
    };
    assert_eq!(ps.purged_record_count, 1);
    assert!(!ps.has_more_expired);
    assert_eq!(snap.stage_record_count, 1);
    assert_eq!(snap.saga_record_count, 1);
    assert_eq!(snap.active_encrypted_custody_slot_count, 0);
    assert_eq!(snap.erased_encrypted_custody_slot_count, 1);
    Ok(())
} // purge_expired_records_evicts_settled_only_and_preserves_escalated_and_unsettled
