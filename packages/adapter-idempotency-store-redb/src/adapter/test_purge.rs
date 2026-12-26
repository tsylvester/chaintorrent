//! Unit tests proving `PurgeExpiredRecords` settled-only eviction, at-rest erasure accounting, `EscalatedUnresolvable` preservation, and `telemetry_capture::capture::arm` setting events for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreInputForm,
    OutcomeOutputSlotDeclaration, SagaEscalationState, SagaRunLifecycleState,
    SagaRunProgressRecord, SagaRunProgressRecordConstructorParams, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ListLapsedRecordsRequest, PurgeExpiredRecordsRequest,
    SagaCheckpointTransition, SettleStageOutcomeRequest,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;

use super::test_harness::{
    TEST_INITIAL_WALL_MILLIS, TestAdapterHarness, arm_adapter_telemetry,
    assert_outcome_events_omit_duration_millis, make_acquire_payload, make_fingerprint,
    make_issuance_secret_slot, make_public_outcome_form, make_stage_key,
};

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-PURGE-EXPIRED-RECORDS-SETTLED-ONLY@v2
/// Contract: PurgeExpiredRecords evicts only retention-expired settled stages and terminal sagas, erases unclaimed encrypted single-use outputs via at-rest-cipher-port and tracks erased_encrypted_slot_count, preserves unsettled stages and EscalatedUnresolvable sagas, and emits "retention_duration_millis" telemetry events.
/// Arrange: TestAdapterHarness with one settled stage holding an unclaimed encrypted IssuanceSecret output, one unsettled lapsed stage, one EscalatedUnresolvable saga, and one terminal Completed saga.
/// Act: advance clock past retention_duration_millis and call PurgeExpiredRecords on both tables under armed telemetry capture.
/// Assert: settled stage is purged with erased_encrypted_slot_count == 1 while unsettled stage survives; terminal saga is purged while EscalatedUnresolvable saga survives; telemetry captures "retention_duration_millis".
#[test]
fn purge_expired_evicts_settled_only_erases_encrypted_outputs_and_preserves_escalated_sagas() {
    // Arrange
    let harness = TestAdapterHarness::new("purge.retention");
    let ns = harness.plan_params.namespace().clone();
    let retention_ms = harness
        .plan_params
        .timing_policy()
        .retention_duration_millis();
    let fp = make_fingerprint(0x91);

    let k_settled = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x91,
        TEST_INITIAL_WALL_MILLIS,
    );
    let k_unsettled = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x92,
        TEST_INITIAL_WALL_MILLIS,
    );
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
    });
    let out_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let _ = harness.invoke_ok(make_acquire_payload(
        k_settled,
        fp.clone(),
        Vec::new(),
        None,
        out_form.clone(),
    ));
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ns.clone(),
            stage_key: k_settled,
            input_fingerprint: fp.composite_fingerprint(),
            deduplication_identity: None,
            envelope: SettlementOutcomeEnvelope::try_new(
                SettlementOutcomeEnvelopeConstructorParams {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    fencing_token: FencingToken::initial(),
                    settled_at_unix_millis: TEST_INITIAL_WALL_MILLIS,
                    payload: SettlementOutcomePayload::OutputProducts {
                        slots: vec![
                            SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                                slot_index: 0,
                                custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                                encoded_bytes: vec![0xBC; 32],
                            })
                            .expect("slot valid"),
                        ],
                    },
                },
            )
            .expect("envelope valid"),
            output_slot_declarations: vec![slot_decl],
        })
        .expect("record valid");
    let _ = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: out_form,
            observed_fact_kind: None,
        },
        input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: FencingToken::initial(),
            outcome_record,
            single_use_output_custody: vec![make_issuance_secret_slot(0)],
        })),
    });
    let _ = harness.invoke_ok(make_acquire_payload(
        k_unsettled,
        fp,
        Vec::new(),
        None,
        make_public_outcome_form(),
    ));

    let k_esc = make_stage_key(
        IdempotencyScopeKind::SagaRun,
        0x93,
        TEST_INITIAL_WALL_MILLIS,
    );
    let k_done = make_stage_key(
        IdempotencyScopeKind::SagaRun,
        0x94,
        TEST_INITIAL_WALL_MILLIS,
    );
    let esc_rec = SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        namespace: ns.clone(),
        run_key: k_esc,
        fencing_token: FencingToken::initial(),
        updated_at_unix_millis: TEST_INITIAL_WALL_MILLIS,
        lifecycle_state: SagaRunLifecycleState::EscalatedUnresolvable,
        escalation_state: SagaEscalationState::AlertDispatched,
        compensable_stages: Vec::new(),
    })
    .expect("escalated saga valid");
    let done_rec = SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        namespace: ns,
        run_key: k_done,
        fencing_token: FencingToken::initial(),
        updated_at_unix_millis: TEST_INITIAL_WALL_MILLIS,
        lifecycle_state: SagaRunLifecycleState::Completed,
        escalation_state: SagaEscalationState::Clear,
        compensable_stages: Vec::new(),
    })
    .expect("done saga valid");
    for rec in [esc_rec, done_rec] {
        let _ = harness.invoke_ok(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::InitialGrant(Box::new(rec)),
            })),
        });
    }

    harness.advance_wall(retention_ms.saturating_add(1));

    // Act
    let guard = arm_adapter_telemetry(128);
    let stage_purge_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 8,
        },
        input: IdempotencyStoreInput::PurgeExpiredRecords(PurgeExpiredRecordsRequest {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            batch_limit: 8,
        }),
    });
    let saga_purge_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            max_records: 8,
        },
        input: IdempotencyStoreInput::PurgeExpiredRecords(PurgeExpiredRecordsRequest {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            batch_limit: 8,
        }),
    });
    let captured = guard.finish();

    // Assert
    let IdempotencyStoreOutput::ExpiredRecordsPurged(stage_purged) = stage_purge_out else {
        panic!("expected ExpiredRecordsPurged");
    };
    assert_eq!(stage_purged.purged_record_count, 1);
    assert_eq!(stage_purged.erased_encrypted_slot_count, 1);
    assert!(!stage_purged.has_more_expired);

    let IdempotencyStoreOutput::ExpiredRecordsPurged(saga_purged) = saga_purge_out else {
        panic!("expected ExpiredRecordsPurged");
    };
    assert_eq!(saga_purged.purged_record_count, 1);
    assert_eq!(saga_purged.erased_encrypted_slot_count, 0);
    assert!(!saga_purged.has_more_expired);

    let remaining_stages = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 8,
        },
        input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            batch_limit: 8,
            resume_after_key: None,
            filter: None,
        })),
    });
    let IdempotencyStoreOutput::LapsedRecordsListed(rem_s) = remaining_stages else {
        panic!("expected LapsedRecordsListed");
    };
    assert_eq!(rem_s.entries.len(), 1);
    let remaining_sagas = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            max_records: 8,
        },
        input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            batch_limit: 8,
            resume_after_key: None,
            filter: None,
        })),
    });
    let IdempotencyStoreOutput::LapsedRecordsListed(rem_saga) = remaining_sagas else {
        panic!("expected LapsedRecordsListed");
    };
    assert_eq!(rem_saga.entries.len(), 1);
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("retention_duration_millis")),
        "expected retention_duration_millis setting event"
    );
    assert_outcome_events_omit_duration_millis(&captured);
}
