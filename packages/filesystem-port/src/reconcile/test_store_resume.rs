//! Unit tests for store-resume error propagation, already-settled replay short-circuiting, and expected lapsed fencing-token pin checks in [`super::reconcile_filesystem_stage`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, InputFingerprintConstructorParamsOverrides,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_settled_output_slot, build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::KEYED_DIGEST_BYTE_LENGTH;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, build_idempotency_outcome_record,
    build_idempotency_outcome_record_form,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, KeyPayloadMismatchContextOverrides,
    LiveLeaseConflictContextOverrides, PreCustodyRefusalErrorParams,
    RecordNotFoundContextOverrides, build_key_payload_mismatch_context,
    build_live_lease_conflict_context, build_record_not_found_context,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreInput, IdempotencyStorePayloadOverrides,
    IdempotencyStorePortParams, SettleStageOutcomeRequestOverrides,
    build_idempotency_store_payload, build_settle_stage_outcome_request,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::build_filesystem_declaration;

use super::test::{ScriptedFilesystemPort, poll_ready};
use super::test_harness::{build_deps_with_port, seed_lapsed_stage_on_substitute};
use super::{
    FilesystemReconcileContextError, FilesystemReconcileDisposition, FilesystemReconcileError,
    FilesystemReconcileOutcomeKind, FilesystemTargetProbeState,
    ReconcileFilesystemStageParamsOverrides, ReconcileFilesystemStagePayloadOverrides,
    ReconcileFilesystemStageSuccessReturn, build_reconcile_filesystem_stage_params,
    build_reconcile_filesystem_stage_payload, reconcile_filesystem_stage,
};

/// Covers: XA-03@v2, BRANCH-RECONCILE-STORE-RESUME-ERROR
/// Contract: reconcile_filesystem_stage surfaces LiveLeaseConflict, RecordNotFound, and KeyPayloadMismatch errors from call_idempotency_store(ResumeStageByKey) verbatim without calling IFilesystemPort.
/// Arrange: real IdempotencyStorePortSubstitute holding an active live lease, an absent key, and a lapsed lease queried with a divergent expected_fingerprint.
/// Act: invoke reconcile_filesystem_stage against all three store states.
/// Assert: each returns Err(IdempotencyStore(_)) with the exact refusal kind (LiveLeaseConflict -> ActiveLeaseConflict, RecordNotFound and KeyPayloadMismatch -> PreReclamationRefusal) and zero filesystem port calls.
#[test]
fn store_resume_errors_surface_verbatim_without_touching_filesystem_port() {
    // Arrange
    let fs_port = ScriptedFilesystemPort::new(Vec::new());
    let key = build_stage_idempotency_key(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());

    let live_fixture =
        seed_lapsed_stage_on_substitute(key, outcome_form.clone(), Vec::new(), false);
    let live_deps = build_deps_with_port(
        build_filesystem_declaration(Default::default()),
        fs_port.clone(),
        live_fixture.store_deps,
    );
    let live_ns = live_fixture.store_plan_params.namespace().clone();
    let live_expires = key.issued_at_unix_millis().saturating_add(
        live_fixture
            .store_plan_params
            .timing_policy()
            .lease_duration_millis(),
    );
    let live_params =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            store_plan_params: Some(live_fixture.store_plan_params),
            ..Default::default()
        });

    let absent_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x99_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..Default::default()
    });

    let lapsed_fixture = seed_lapsed_stage_on_substitute(key, outcome_form, Vec::new(), true);
    let lapsed_ns = lapsed_fixture.store_plan_params.namespace().clone();
    let lapsed_deps = build_deps_with_port(
        build_filesystem_declaration(Default::default()),
        fs_port.clone(),
        lapsed_fixture.store_deps,
    );
    let lapsed_params =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            store_plan_params: Some(lapsed_fixture.store_plan_params),
            ..Default::default()
        });
    let wrong_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(boundary_wrappers::secret_wrapper::KeyedDigest {
            bytes: [0xEE_u8; KEYED_DIGEST_BYTE_LENGTH],
        }),
    });

    // Act
    let live_res = poll_ready(reconcile_filesystem_stage(
        &live_deps,
        live_params.clone(),
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            ..Default::default()
        }),
    ));
    let absent_res = poll_ready(reconcile_filesystem_stage(
        &live_deps,
        live_params,
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(absent_key),
            ..Default::default()
        }),
    ));
    let mismatch_res = poll_ready(reconcile_filesystem_stage(
        &lapsed_deps,
        lapsed_params,
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            optional_expected_fingerprint: Some(Some(wrong_fp)),
            ..Default::default()
        }),
    ));

    // Assert
    let expected_live = FilesystemReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(LiveLeaseConflictContextOverrides {
                    namespace: Some(live_ns.clone()),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(key),
                    active_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(live_expires),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let live_err = live_res.expect_err("live lease must conflict");
    assert_eq!(live_err, expected_live);
    assert_eq!(
        live_err.reconcile_disposition(),
        FilesystemReconcileDisposition::ActiveLeaseConflict
    );

    let expected_absent = FilesystemReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                build_record_not_found_context(RecordNotFoundContextOverrides {
                    namespace: Some(live_ns),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(absent_key),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let absent_err = absent_res.expect_err("absent key must fail with RecordNotFound");
    assert_eq!(absent_err, expected_absent);
    assert_eq!(
        absent_err.reconcile_disposition(),
        FilesystemReconcileDisposition::PreReclamationRefusal
    );

    let expected_mismatch = FilesystemReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
                build_key_payload_mismatch_context(KeyPayloadMismatchContextOverrides {
                    namespace: Some(lapsed_ns),
                    stage_key: Some(key),
                    recorded_fingerprint: Some(lapsed_fixture.input_fingerprint),
                    presented_fingerprint: Some(wrong_fp),
                    recorded_deduplication: Some(None),
                    presented_deduplication: Some(None),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let mismatch_err = mismatch_res.expect_err("divergent fingerprint must fail");
    assert_eq!(mismatch_err, expected_mismatch);
    assert_eq!(
        mismatch_err.reconcile_disposition(),
        FilesystemReconcileDisposition::PreReclamationRefusal
    );
    assert!(fs_port.recorded_calls().is_empty());
} // store_resume_errors_surface_verbatim_without_touching_filesystem_port

/// Covers: XA-03@v2, BRANCH-RECONCILE-STORE-ALREADY-SETTLED-OR-PIN-MISMATCH@v2
/// Contract: reconcile_filesystem_stage short-circuits already-settled OutputProducts records as AlreadySettledReplay with zero filesystem I/O, and rejects stale optional_expected_lapsed_token pins while emitting the lease_duration_millis reclamation event.
/// Arrange: one already-settled stage record and one lapsed in-flight stage record on real IdempotencyStorePortSubstitute.
/// Act: reconcile the settled record, and reconcile the lapsed record with a mismatched expected_lapsed_token pin while telemetry capture is armed via telemetry_capture::capture::arm.
/// Assert: settled record returns AlreadySettledReplay with zero filesystem calls, and mismatched pin returns ExpectedLapsedTokenMismatch after emitting store_plan_params.timing_policy.lease_duration_millis.
#[test]
fn settled_replay_short_circuits_and_stale_lapsed_token_pin_fails_closed() {
    // Arrange
    let fs_port = ScriptedFilesystemPort::new(Vec::new());
    let key = build_stage_idempotency_key(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let settled_fixture =
        seed_lapsed_stage_on_substitute(key, outcome_form.clone(), Vec::new(), false);
    let settled_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(settled_fixture.store_plan_params.namespace().clone()),
            stage_key: Some(key),
            input_fingerprint: Some(settled_fixture.input_fingerprint),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    settled_at_unix_millis: Some(key.issued_at_unix_millis() + 500),
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: vec![build_settled_output_slot(
                            SettledOutputSlotConstructorParamsOverrides {
                                encoded_bytes: Some(vec![1_u8; 24]),
                                ..Default::default()
                            },
                        )],
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let _ = poll_ready(settled_fixture.substitute.invoke(
        IdempotencyStorePortParams {
            plan_params: settled_fixture.store_plan_params.clone(),
        },
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    outcome_record: Some(settled_record.clone()),
                    single_use_output_custody: Some(Vec::new()),
                }),
            ))),
        }),
    ))
    .expect("settling fixture succeeds");
    let settled_deps = build_deps_with_port(
        build_filesystem_declaration(Default::default()),
        fs_port.clone(),
        settled_fixture.store_deps,
    );
    let settled_params =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            store_plan_params: Some(settled_fixture.store_plan_params),
            ..Default::default()
        });

    let pin_fixture = seed_lapsed_stage_on_substitute(key, outcome_form, Vec::new(), true);
    let pin_deps = build_deps_with_port(
        build_filesystem_declaration(Default::default()),
        fs_port.clone(),
        pin_fixture.store_deps,
    );
    let pin_params =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            store_plan_params: Some(pin_fixture.store_plan_params),
            ..Default::default()
        });
    let wrong_expected_token = FencingToken::initial().advance().expect("token 2");

    // Act
    let replay_res = poll_ready(reconcile_filesystem_stage(
        &settled_deps,
        settled_params,
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            ..Default::default()
        }),
    ));
    let pin_guard = arm(ArmCaptureParams {
        targets: vec!["filesystem_port::reconcile".to_owned()],
        max_records: 16,
    });
    let pin_res = poll_ready(reconcile_filesystem_stage(
        &pin_deps,
        pin_params,
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            optional_expected_lapsed_token: Some(Some(wrong_expected_token)),
            ..Default::default()
        }),
    ));
    let pin_tel = pin_guard.finish();

    // Assert
    let replay_ok = replay_res.expect("settled record replays as Ok");
    assert_eq!(
        replay_ok.outcome_kind(),
        FilesystemReconcileOutcomeKind::AlreadySettledReplay
    );
    assert_eq!(
        replay_ok.target_probe_state(),
        FilesystemTargetProbeState::NotProbed
    );
    match replay_ok {
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(replay) => {
            assert_eq!(replay.outcome_record, settled_record);
            assert_eq!(replay.output_slot_statuses.len(), 1);
        }
        ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(_)
        | ReconcileFilesystemStageSuccessReturn::SettledNoEffect(_) => {
            panic!("expected AlreadySettledReplay");
        }
    }
    assert_eq!(
        pin_res,
        Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::ExpectedLapsedTokenMismatch {
                expected_token: wrong_expected_token,
                actual_lapsed_token: FencingToken::initial(),
            }
        ))
    );
    assert!(pin_tel.events.iter().any(|e| {
        e.field("governed_setting") == Some("store_plan_params.timing_policy.lease_duration_millis")
    }));
    assert!(fs_port.recorded_calls().is_empty());
} // settled_replay_short_circuits_and_stale_lapsed_token_pin_fails_closed
