//! Unit tests proving `CheckpointSagaRun` transitions and `ListLapsedRecords` pagination/filtering with setting-named telemetry events via `telemetry_capture::capture::arm` for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, SagaEscalationState,
    SagaRunLifecycleState, SagaRunProgressRecord, SagaRunProgressRecordConstructorParams,
    ServiceDeduplicationForm, ServiceDeduplicationIdentity, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct,
};
use idempotency_store_port::error::IdempotencyStoreRefusalKind;
use idempotency_store_port::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, LapsedRecordEntry, LapsedRecordFilter, ListLapsedRecordsRequest,
    SagaCheckpointTransition,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::settings::RedbSettingKey;

use super::test_harness::{
    TEST_INITIAL_WALL_MILLIS, TestAdapterHarness, arm_adapter_telemetry,
    assert_outcome_events_omit_duration_millis, make_acquire_payload, make_fingerprint,
    make_public_outcome_form, make_stage_key,
};

/// Covers: XA-03@v2, XA-10@v3, BRANCH-CHECKPOINT-SAGA-RUN-TRANSITIONS@v2
/// Contract: CheckpointSagaRun enforces InitialGrant, FencedUpdate, and ReclaimLapsed transitions, rejects non-initial tokens on InitialGrant, rejects live/superseded/terminal conflicts, and moves terminal Completed runs to retention expiry with lease_expires_at_unix_millis == None.
/// Arrange: TestAdapterHarness with a SagaRun key and InitialGrant -> FencedUpdate -> ReclaimLapsed -> Terminal Completed transition sequence.
/// Act: execute InitialGrant (plus ahead-token refusal), live-conflict refusal, FencedUpdate, advance clock past lease expiry, ReclaimLapsed, and terminal FencedUpdate.
/// Assert: ahead token fails with SupersededFencingToken, ReclaimLapsed advances token from 1 to 2 with previous_lapsed_token == Some(1), terminal Completed sets retention_expires_at_unix_millis == Some(_) and lease_expires_at_unix_millis == None, and subsequent FencedUpdate refuses with RecordAlreadySettled.
#[test]
fn checkpoint_saga_run_enforces_initial_fenced_reclaim_and_terminal_transitions() {
    // Arrange
    let harness = TestAdapterHarness::new("saga.transitions");
    let ns = harness.plan_params.namespace().clone();
    let lease_ms = harness.plan_params.timing_policy().lease_duration_millis();
    let run_key = make_stage_key(
        IdempotencyScopeKind::SagaRun,
        0x71,
        TEST_INITIAL_WALL_MILLIS,
    );

    // Act
    // Non-initial token on InitialGrant refused as SupersededFencingToken (AheadOfGrant)
    let ahead_token = FencingToken::initial().advance().expect("token 2");
    let ahead_record = SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        namespace: ns.clone(),
        run_key,
        fencing_token: ahead_token,
        updated_at_unix_millis: TEST_INITIAL_WALL_MILLIS,
        lifecycle_state: SagaRunLifecycleState::ExecutingForward,
        escalation_state: SagaEscalationState::Clear,
        compensable_stages: Vec::new(),
    })
    .expect("ahead saga record valid");
    let ahead_err = harness
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::InitialGrant(Box::new(ahead_record)),
            })),
        })
        .expect_err("InitialGrant with token > 1 must fail");
    assert_eq!(
        ahead_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::SupersededFencingToken)
    );

    // Valid InitialGrant
    let initial_rec = SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        namespace: ns.clone(),
        run_key,
        fencing_token: FencingToken::initial(),
        updated_at_unix_millis: TEST_INITIAL_WALL_MILLIS,
        lifecycle_state: SagaRunLifecycleState::ExecutingForward,
        escalation_state: SagaEscalationState::Clear,
        compensable_stages: Vec::new(),
    })
    .expect("initial saga record valid");
    let grant_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version: SettlementOutcomeRecordVersion::V1,
            compensable_stage_count: 0,
        },
        input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
            transition: SagaCheckpointTransition::InitialGrant(Box::new(initial_rec)),
        })),
    });
    let IdempotencyStoreOutput::SagaRunCheckpointed(grant_resp) = grant_out else {
        panic!("expected SagaRunCheckpointed");
    };
    assert_eq!(grant_resp.active_fencing_token, FencingToken::initial());
    assert!(grant_resp.lease_expires_at_unix_millis.is_some());
    assert_eq!(grant_resp.retention_expires_at_unix_millis, None);

    // Live ReclaimLapsed refused
    let live_reclaim_err = harness
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::ReclaimLapsed { run_key },
            })),
        })
        .expect_err("ReclaimLapsed on live saga must fail with LiveLeaseConflict");
    assert_eq!(
        live_reclaim_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
    );

    // Advance past lease expiry -> ReclaimLapsed advances token to 2
    harness.advance_wall(lease_ms.saturating_add(1));
    let reclaim_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version: SettlementOutcomeRecordVersion::V1,
            compensable_stage_count: 0,
        },
        input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
            transition: SagaCheckpointTransition::ReclaimLapsed { run_key },
        })),
    });
    let IdempotencyStoreOutput::SagaRunCheckpointed(reclaimed) = reclaim_out else {
        panic!("expected SagaRunCheckpointed");
    };
    assert_eq!(reclaimed.active_fencing_token, ahead_token);
    assert_eq!(
        reclaimed.previous_lapsed_token,
        Some(FencingToken::initial())
    );

    // Terminal FencedUpdate under token 2 transitions to retention expiry
    let terminal_rec = SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        namespace: ns,
        run_key,
        fencing_token: ahead_token,
        updated_at_unix_millis: TEST_INITIAL_WALL_MILLIS.saturating_add(lease_ms.saturating_add(1)),
        lifecycle_state: SagaRunLifecycleState::Completed,
        escalation_state: SagaEscalationState::Clear,
        compensable_stages: Vec::new(),
    })
    .expect("terminal saga record valid");
    let terminal_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version: SettlementOutcomeRecordVersion::V1,
            compensable_stage_count: 0,
        },
        input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
            transition: SagaCheckpointTransition::FencedUpdate(Box::new(terminal_rec.clone())),
        })),
    });
    let IdempotencyStoreOutput::SagaRunCheckpointed(term_resp) = terminal_out else {
        panic!("expected SagaRunCheckpointed");
    };
    assert_eq!(term_resp.lease_expires_at_unix_millis, None);
    assert!(term_resp.retention_expires_at_unix_millis.is_some());

    // Subsequent update on terminal run refused as RecordAlreadySettled
    let settled_err = harness
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::FencedUpdate(Box::new(terminal_rec)),
            })),
        })
        .expect_err("FencedUpdate on terminal saga must refuse");
    // Assert
    assert_eq!(
        settled_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::RecordAlreadySettled)
    );
}

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-LIST-LAPSED-RECORDS-PAGINATED@v2
/// Contract: ListLapsedRecords paginates stage and saga tables in exact ascending StageIdempotencyKey order with accurate next_cursor, applies LapsedRecordFilter (failing closed on stage-only predicates for SagaRuns), and emits "lease_duration_millis" and "max_scan_batch_records" telemetry events.
/// Arrange: TestAdapterHarness with three lapsed stage leases (one carrying MerkleArtifact deduplication) and one lapsed saga run, under armed telemetry capture.
/// Act: paginate stage leases with batch_limit 2 -> cursor -> page 2, filter stage leases by MerkleArtifact, and query SagaRuns with and without a stage-only filter predicate.
/// Assert: pages return [k1, k2] with next_cursor == Some(k2) then [k3] with next_cursor == None, MerkleArtifact filter returns [k1] alone, SagaRuns fails closed on stage-only filter and returns [saga_key] unfiltered, and telemetry captures both setting-named events.
#[test]
fn list_lapsed_records_paginates_filters_and_emits_setting_events() {
    // Arrange
    let harness = TestAdapterHarness::new("scan.lapsed");
    let ns = harness.plan_params.namespace().clone();
    let lease_ms = harness.plan_params.timing_policy().lease_duration_millis();
    let fp = make_fingerprint(0x81);
    let form = make_public_outcome_form();
    let merkle_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ..Default::default()
    });
    let merkle_dedup = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::MerkleArtifact {
                artifact_root: merkle_root,
            },
        },
    );
    let k1 = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x11,
        TEST_INITIAL_WALL_MILLIS,
    );
    let k2 = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x22,
        TEST_INITIAL_WALL_MILLIS,
    );
    let k3 = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x33,
        TEST_INITIAL_WALL_MILLIS,
    );
    let _ = harness.invoke_ok(make_acquire_payload(
        k1,
        fp.clone(),
        Vec::new(),
        Some(merkle_dedup),
        form.clone(),
    ));
    let _ = harness.invoke_ok(make_acquire_payload(
        k2,
        fp.clone(),
        Vec::new(),
        None,
        form.clone(),
    ));
    let _ = harness.invoke_ok(make_acquire_payload(k3, fp, Vec::new(), None, form));

    let saga_key = make_stage_key(
        IdempotencyScopeKind::SagaRun,
        0x44,
        TEST_INITIAL_WALL_MILLIS,
    );
    let saga_rec = SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        namespace: ns,
        run_key: saga_key,
        fencing_token: FencingToken::initial(),
        updated_at_unix_millis: TEST_INITIAL_WALL_MILLIS,
        lifecycle_state: SagaRunLifecycleState::ExecutingForward,
        escalation_state: SagaEscalationState::Clear,
        compensable_stages: Vec::new(),
    })
    .expect("saga record valid");
    let _ = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version: SettlementOutcomeRecordVersion::V1,
            compensable_stage_count: 0,
        },
        input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
            transition: SagaCheckpointTransition::InitialGrant(Box::new(saga_rec)),
        })),
    });

    harness.advance_wall(lease_ms.saturating_add(1));

    // Act
    let guard = arm_adapter_telemetry(128);
    let p1_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 2,
        },
        input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            batch_limit: 2,
            resume_after_key: None,
            filter: None,
        })),
    });
    let IdempotencyStoreOutput::LapsedRecordsListed(p1) = p1_out else {
        panic!("expected LapsedRecordsListed");
    };
    let p2_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 2,
        },
        input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            batch_limit: 2,
            resume_after_key: p1.next_cursor,
            filter: None,
        })),
    });
    let IdempotencyStoreOutput::LapsedRecordsListed(p2) = p2_out else {
        panic!("expected LapsedRecordsListed");
    };
    let merkle_filter = LapsedRecordFilter {
        deduplication_form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        }),
        replay_keying_mode: None,
        caip2_namespace: None,
        principal_form: None,
        minimum_settlement_tier: None,
        pq_commitment_form: None,
        rotation_signer_scheme: None,
        commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        artifact_root: Some(merkle_root),
        custody_scope: None,
        custody_class: None,
        issuance_secret_form: None,
    };
    let filtered_stage_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 4,
        },
        input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            batch_limit: 4,
            resume_after_key: None,
            filter: Some(merkle_filter),
        })),
    });
    let IdempotencyStoreOutput::LapsedRecordsListed(filtered_stage) = filtered_stage_out else {
        panic!("expected LapsedRecordsListed");
    };
    let filtered_saga_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            max_records: 4,
        },
        input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            batch_limit: 4,
            resume_after_key: None,
            filter: Some(merkle_filter),
        })),
    });
    let IdempotencyStoreOutput::LapsedRecordsListed(filtered_saga) = filtered_saga_out else {
        panic!("expected LapsedRecordsListed");
    };
    let unfiltered_saga_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            max_records: 4,
        },
        input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            batch_limit: 4,
            resume_after_key: None,
            filter: None,
        })),
    });
    let IdempotencyStoreOutput::LapsedRecordsListed(unfiltered_saga) = unfiltered_saga_out else {
        panic!("expected LapsedRecordsListed");
    };
    let captured = guard.finish();

    // Assert
    assert_eq!(p1.entries.len(), 2);
    assert_eq!(p1.next_cursor, Some(k2));
    assert_eq!(p2.entries.len(), 1);
    assert_eq!(p2.next_cursor, None);
    assert_eq!(filtered_stage.entries.len(), 1);
    assert!(matches!(
        filtered_stage.entries[0],
        LapsedRecordEntry::StageLease(ref s) if s.stage_key == k1
    ));
    assert!(filtered_saga.entries.is_empty());
    assert_eq!(unfiltered_saga.entries.len(), 1);
    assert!(matches!(
        unfiltered_saga.entries[0],
        LapsedRecordEntry::SagaRun(ref s) if s.progress_record.run_key() == saga_key
    ));
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("lease_duration_millis")),
        "expected lease_duration_millis event"
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some(RedbSettingKey::MaxScanBatchRecords.name())),
        "expected max_scan_batch_records event"
    );
    assert_outcome_events_omit_duration_millis(&captured);
}
