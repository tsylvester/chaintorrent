//! Unit tests proving intake receipt refusal, deadline/fencing overflow, clock/deadline faults, filesystem/`redb` rollback and framing failures, and at-rest cipher failure compensation with `telemetry_capture::capture::arm` assertions for [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::port_substitute::{
    AtRestSubstituteServiceState, AtRestSubstituteStateUpdateParams,
    AtRestSubstituteStateUpdatePayload,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, IdempotencyPrimitiveError, IdempotencyScopeKind,
};
use clock_port::port_substitute::{
    ClockSubstituteFault, ClockSubstituteServiceState, EnqueueSubstituteFaultParams,
    SetSubstituteServiceStateParams,
};
use filesystem_port::port_substitute::{
    FilesystemSubstituteState, TransitionFilesystemSubstituteStateParams,
    TransitionFilesystemSubstituteStatePayload,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreInput, IdempotencyStorePayload,
    IdempotencyStorePortParams, RenewStageLeaseRequest, ResumeStageByKeyRequest,
    StageLeaseAcquisitionDecision,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::error::{RedbErrorCauseKind, RedbIdempotencyStoreError, RedbStorageFailureKind};
use crate::settings::RedbSettingKey;

use super::test_harness::{
    TEST_INITIAL_WALL_MILLIS, TestAdapterHarness, arm_adapter_telemetry,
    assert_invoke_span_recorded, assert_outcome_events_omit_duration_millis,
    assert_table_scan_deadline_error, block_on_current_thread, make_acquire_payload,
    make_fingerprint, make_public_custody_slot, make_public_outcome_form, make_secret_custody_slot,
    make_stage_key,
};

/// Covers: XA-03@v2, CR-07@v3, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-DECODE-REFUSED@v2
/// Contract: invoke refuses foreign holder namespaces and variant/slot mismatches ahead of custody consumption, recovering every SingleUseCustodySlot intact in encounter order and emitting a secret-free span and refusal event.
/// Arrange: TestAdapterHarness bound to "holder.confined", a foreign plan_params ("holder.foreign"), a payload with two custody slots (secret + public), and an armed telemetry capture.
/// Act: invoke with foreign namespace and invoke with mismatched input_form vs input variant.
/// Assert: both return ValueRefusal(ReceiptFormRefusal) with all slots recovered intact in encounter order, zero disk mutation, and captured telemetry carries the invoke span and refusal event.
#[test]
fn invoke_refuses_foreign_namespace_and_envelope_mismatch_preserving_all_slots() {
    // Arrange
    let harness = TestAdapterHarness::new("holder.confined");
    let foreign_ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "holder.foreign".to_owned(),
    })
    .expect("foreign namespace valid");
    let foreign_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: foreign_ns,
        timing_policy: harness.plan_params.timing_policy(),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::new(),
    });
    let key = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x11,
        TEST_INITIAL_WALL_MILLIS,
    );
    let slot_0 = make_secret_custody_slot(0, 0xA1);
    let slot_1 = make_public_custody_slot(1, 0xB2);
    let payload = make_acquire_payload(
        key,
        make_fingerprint(0x21),
        vec![slot_0, slot_1],
        None,
        make_public_outcome_form(),
    );

    // Act
    let guard = arm_adapter_telemetry(64);
    let foreign_err = block_on_current_thread(harness.adapter.invoke(
        IdempotencyStorePortParams {
            plan_params: foreign_plan,
        },
        payload,
    ))
    .expect_err("foreign namespace must be refused");
    let mismatch_err = harness
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                idempotency_store_port::port::AcquireStageLeaseRequest {
                    stage_key: key,
                    input_fingerprint: make_fingerprint(0x21),
                    single_use_custody_inputs: vec![make_secret_custody_slot(2, 0xC3)],
                    deduplication_identity: None,
                    expected_outcome_form: make_public_outcome_form(),
                },
            )),
        })
        .expect_err("input_form/input variant mismatch must be refused");
    let captured = guard.finish();

    // Assert
    assert_eq!(
        foreign_err.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        foreign_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::ReceiptFormRefusal)
    );
    assert_eq!(
        foreign_err.instrumentation_summary().rejected_slot,
        Some(IdempotencyStoreSlotKind::HolderNamespace)
    );
    let recovered_foreign = foreign_err.into_unconsumed_single_use_slots();
    assert_eq!(recovered_foreign.len(), 2);
    assert_eq!(recovered_foreign[0].slot_index(), 0);
    assert_eq!(recovered_foreign[1].slot_index(), 1);

    assert_eq!(
        mismatch_err.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        mismatch_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::ReceiptFormRefusal)
    );
    let recovered_mismatch = mismatch_err.into_unconsumed_single_use_slots();
    assert_eq!(recovered_mismatch.len(), 1);
    assert_eq!(recovered_mismatch[0].slot_index(), 2);
    assert_invoke_span_recorded(&captured, "acquire_stage_lease", "holder.confined");
    assert_outcome_events_omit_duration_millis(&captured);
    assert!(
        captured
            .events
            .iter()
            .any(|event| event.field("disposition") == Some("value_refusal")),
        "expected value_refusal outcome event, got {:?}",
        captured.events
    );
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-INVOKE-DEADLINE-OR-FENCING-OVERFLOW@v2
/// Contract: lease-deadline u64 overflow maps to ValueRefusal ReceiptFormRefusal(TimingWindow) with unconsumed slots intact, and FencingToken::advance() overflow maps to PreEffectFailure downcastable to RedbIdempotencyStoreError(Primitive(FencingTokenOverflow)).
/// Arrange: TestAdapterHarness with a stage key issued at u64::MAX - 10 (overflowing lease_duration_millis) and a lapsed record seeded at FencingToken(u64::MAX).
/// Act: invoke AcquireStageLease at u64::MAX - 10 and invoke ResumeStageByKey against a lapsed u64::MAX fencing-token row.
/// Assert: deadline overflow yields ValueRefusal on TimingWindow recovering the slot; fencing overflow yields PreEffectFailure downcastable to RedbIdempotencyStoreError carrying FencingTokenOverflow.
#[test]
fn invoke_handles_deadline_overflow_and_fencing_token_overflow_cleanly() {
    // Arrange
    let harness = TestAdapterHarness::new("overflow.holder");
    let near_max_key = make_stage_key(IdempotencyScopeKind::StageExecution, 0x31, u64::MAX - 10);
    let overflow_payload = make_acquire_payload(
        near_max_key,
        make_fingerprint(0x32),
        vec![make_secret_custody_slot(0, 0xD1)],
        None,
        make_public_outcome_form(),
    );

    // Act
    let deadline_err = harness
        .invoke(overflow_payload)
        .expect_err("u64 deadline overflow must fail closed");

    // Assert deadline overflow
    assert_eq!(
        deadline_err.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        deadline_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::ReceiptFormRefusal)
    );
    assert_eq!(
        deadline_err.instrumentation_summary().rejected_slot,
        Some(IdempotencyStoreSlotKind::TimingWindow)
    );
    let recovered = deadline_err.into_unconsumed_single_use_slots();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].slot_index(), 0);

    // Arrange: seed a stage row carrying FencingToken(u64::MAX) and advance past lease expiry.
    let max_token = FencingToken::try_new(FencingTokenConstructorParams { sequence: u64::MAX })
        .expect("u64 max");
    let key_max = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x39,
        TEST_INITIAL_WALL_MILLIS,
    );
    let _ = harness.invoke_ok(make_acquire_payload(
        key_max,
        make_fingerprint(0x39),
        Vec::new(),
        None,
        make_public_outcome_form(),
    ));
    super::storage::overwrite_stage_fencing_token_for_test(&harness.adapter, key_max, max_token);
    harness.advance_wall(
        harness
            .plan_params
            .timing_policy()
            .lease_duration_millis()
            .saturating_add(1),
    );

    // Act
    let fence_err = harness
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: make_public_outcome_form(),
            },
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: key_max,
                expected_fingerprint: None,
                expected_outcome_form: None,
            })),
        })
        .expect_err("advancing u64::MAX fencing token must fail closed");

    // Assert fencing overflow
    assert_eq!(
        fence_err.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    let member = fence_err
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("fencing overflow preserves RedbIdempotencyStoreError");
    assert_eq!(member.cause_kind(), RedbErrorCauseKind::Primitive);
    assert_eq!(
        member.primitive_error(),
        Some(IdempotencyPrimitiveError::FencingTokenOverflow)
    );
}

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-INVOKE-CLOCK-OR-DEADLINE-FAILURE@v2
/// Contract: inner ClockError is preserved unchanged under PreEffectFailure with slots recovered, and exceeding call_deadline_millis emits a setting-named "call_deadline_millis" event and fails with CallDeadlineExceeded.
/// Arrange: one harness with ClockSubstituteFault::SourceUnavailable queued and one harness whose ClockPortSubstitute auto_step_millis exceeds call_deadline_millis, both under armed telemetry capture.
/// Act: invoke AcquireStageLease carrying a single-use secret slot on each harness.
/// Assert: SourceUnavailable preserves inner ClockError and recovers the slot; deadline breach returns CallDeadlineExceeded, recovers the slot, and records a "call_deadline_millis" event via telemetry_capture::capture::arm.
#[test]
fn invoke_preserves_clock_error_and_enforces_call_deadline_with_setting_event() {
    // Arrange clock outage
    let harness_fault = TestAdapterHarness::new("clock.fault");
    let _ = harness_fault
        .clock
        .enqueue_fault(EnqueueSubstituteFaultParams {
            fault: ClockSubstituteFault::SourceUnavailable,
        })
        .expect("enqueue succeeds");
    let key = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x41,
        TEST_INITIAL_WALL_MILLIS,
    );

    // Act clock outage
    let clock_err = harness_fault
        .invoke(make_acquire_payload(
            key,
            make_fingerprint(0x41),
            vec![make_secret_custody_slot(0, 0xE1)],
            None,
            make_public_outcome_form(),
        ))
        .expect_err("clock outage must fail pre-custody");

    // Assert clock outage
    assert_eq!(
        clock_err.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    let split = clock_err.split_unconsumed_single_use_inputs();
    assert_eq!(split.recovered_inputs.total_slot_count(), 1);
    let member = split
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("downcastable RedbIdempotencyStoreError");
    assert_eq!(member.cause_kind(), RedbErrorCauseKind::Clock);
    assert!(member.clock_error().is_some());

    // Arrange call deadline exceeded via clock auto_step_millis > call_deadline_millis
    let harness_deadline = TestAdapterHarness::with_options(
        "clock.deadline",
        100_u64,
        150_u64,
        PrincipalIdFormDescriptor::EvmBytes20,
    );

    // Act deadline breach across both mutating and scan operations
    let guard = arm_adapter_telemetry(64);
    let deadline_err = harness_deadline
        .invoke(make_acquire_payload(
            key,
            make_fingerprint(0x42),
            vec![make_secret_custody_slot(0, 0xE2)],
            None,
            make_public_outcome_form(),
        ))
        .expect_err("monotonic elapsed > call_deadline_millis must fail");
    let scan_deadline_err = harness_deadline
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 4,
            },
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(
                idempotency_store_port::port::ListLapsedRecordsRequest {
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    batch_limit: 4,
                    resume_after_key: None,
                    filter: None,
                },
            )),
        })
        .expect_err("ListLapsedRecords must also enforce call_deadline_millis");
    let captured = guard.finish();

    // Assert deadline breach
    let split_dl = deadline_err.split_unconsumed_single_use_inputs();
    assert_eq!(
        split_dl.error_without_inputs.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    assert_eq!(split_dl.recovered_inputs.total_slot_count(), 1);
    let member_dl = split_dl
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("downcastable RedbIdempotencyStoreError");
    assert_eq!(
        member_dl.storage_failure().map(|d| d.failure_kind()),
        Some(RedbStorageFailureKind::CallDeadlineExceeded)
    );
    assert_table_scan_deadline_error(
        &scan_deadline_err,
        harness_deadline.plan_params.namespace(),
        IdempotencyRecordTableKind::StageLeasesAndOutcomes,
    );
    assert_invoke_span_recorded(&captured, "acquire_stage_lease", "clock.deadline");
    assert_outcome_events_omit_duration_millis(&captured);
    assert!(
        captured
            .events
            .iter()
            .any(|event| event.field("setting") == Some(RedbSettingKey::CallDeadlineMillis.name())),
        "expected call_deadline_millis setting event, got {:?}",
        captured.events
    );
    let _ = harness_fault
        .clock
        .set_service_state(SetSubstituteServiceStateParams {
            service_state: ClockSubstituteServiceState::Operational,
        });
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-INVOKE-FILESYSTEM-OR-REDB-STORAGE-FAILURE@v2
/// Contract: filesystem failures roll back uncommitted mutations, compensate pre-commit sealed slots, and preserve inner FilesystemError unchanged; corrupt stored record version bytes fail closed with RecordFraming.
/// Arrange: TestAdapterHarness whose FilesystemPortSubstitute transitions to PreEffectIoUnavailable (and a second harness whose persisted row header version byte is corrupted to 0_u8).
/// Act: invoke AcquireStageLease during filesystem outage, restore filesystem to Healthy and re-acquire the same key, and read a corrupted-version row.
/// Assert: outage preserves inner FilesystemError and recovers the single-use slot intact; recovery succeeds cleanly without stale in-memory state; corrupted version byte fails closed with RedbStorageFailureKind::RecordFraming.
#[test]
fn invoke_rolls_back_on_filesystem_failure_and_refuses_corrupt_record_version() {
    // Arrange
    let harness = TestAdapterHarness::new("fs.rollback");
    let _ = harness.filesystem.transition_service_state(
        TransitionFilesystemSubstituteStateParams {
            target_state: FilesystemSubstituteState::PreEffectIoUnavailable,
        },
        TransitionFilesystemSubstituteStatePayload,
    );
    let key = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x51,
        TEST_INITIAL_WALL_MILLIS,
    );

    // Act: fail pre-commit while filesystem is offline
    let fs_err = harness
        .invoke(make_acquire_payload(
            key,
            make_fingerprint(0x51),
            vec![make_secret_custody_slot(0, 0xF1)],
            None,
            make_public_outcome_form(),
        ))
        .expect_err("offline filesystem must fail pre-custody");

    // Assert filesystem error preserved and slot recovered
    let split = fs_err.split_unconsumed_single_use_inputs();
    assert_eq!(
        split.error_without_inputs.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    assert_eq!(split.recovered_inputs.total_slot_count(), 1);
    let member = split
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("downcastable RedbIdempotencyStoreError");
    assert_eq!(member.cause_kind(), RedbErrorCauseKind::Filesystem);
    assert!(member.filesystem_error().is_some());

    // Act: bring filesystem back online and re-acquire cleanly (proving rollback left zero phantom row)
    let _ = harness.filesystem.transition_service_state(
        TransitionFilesystemSubstituteStateParams {
            target_state: FilesystemSubstituteState::Healthy,
        },
        TransitionFilesystemSubstituteStatePayload,
    );
    let ok_out = harness.invoke_ok(make_acquire_payload(
        key,
        make_fingerprint(0x51),
        vec![make_secret_custody_slot(0, 0xF1)],
        None,
        make_public_outcome_form(),
    ));
    assert!(matches!(
        ok_out,
        idempotency_store_port::port::IdempotencyStoreOutput::StageLeaseOrReplay(resp)
            if matches!(resp.decision, StageLeaseAcquisitionDecision::LeaseGranted(_))
    ));

    // Corrupt stored redb row format version byte to 0_u8 and verify fail-closed RecordFraming
    super::storage::corrupt_stage_row_version_for_test(&harness.adapter, key, 0_u8);
    let framing_err = harness
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
                stage_key: key,
                fencing_token: FencingToken::initial(),
            }),
        })
        .expect_err("version 0_u8 row must fail closed with RecordFraming");
    let framing_member = framing_err
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("downcastable RedbIdempotencyStoreError");
    assert_eq!(
        framing_member.storage_failure().map(|d| d.failure_kind()),
        Some(RedbStorageFailureKind::RecordFraming)
    );

    // Also test corrupt non-redb bytes on disk via call_filesystem load path on a freshly reopened adapter
    let corrupt_harness = TestAdapterHarness::new("corrupt.db");
    corrupt_harness.seed_raw_store_file_bytes(b"not-a-redb".to_vec());
    let reopened_corrupt = corrupt_harness.reopen();
    let db_err = block_on_current_thread(reopened_corrupt.invoke(
        IdempotencyStorePortParams {
            plan_params: corrupt_harness.plan_params.clone(),
        },
        make_acquire_payload(
            key,
            make_fingerprint(0x59),
            vec![make_secret_custody_slot(0, 0xF9)],
            None,
            make_public_outcome_form(),
        ),
    ))
    .expect_err("corrupt redb file must fail closed");
    let db_split = db_err.split_unconsumed_single_use_inputs();
    assert_eq!(db_split.recovered_inputs.total_slot_count(), 1);
    let db_member = db_split
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("downcastable RedbIdempotencyStoreError");
    assert_eq!(
        db_member.storage_failure().map(|d| d.failure_kind()),
        Some(RedbStorageFailureKind::DatabaseOpen)
    );

    // Unsettled post-rename crash returns AmbiguousInFlightFailure with zero recovered slots and keeps committed row intact on disk
    let ambig_harness = TestAdapterHarness::new("fs.ambiguous");
    let k_ambig = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x5B,
        TEST_INITIAL_WALL_MILLIS,
    );
    let _ = ambig_harness.invoke_ok(make_acquire_payload(
        key,
        make_fingerprint(0x5A),
        Vec::new(),
        None,
        make_public_outcome_form(),
    ));
    let _ = ambig_harness.filesystem.transition_service_state(
        TransitionFilesystemSubstituteStateParams {
            target_state: FilesystemSubstituteState::AmbiguousCrashAfterRenameBeforeConfirmation,
        },
        TransitionFilesystemSubstituteStatePayload,
    );
    let ambig_err = ambig_harness
        .invoke(make_acquire_payload(
            k_ambig,
            make_fingerprint(0x5B),
            vec![make_secret_custody_slot(0, 0xFA)],
            None,
            make_public_outcome_form(),
        ))
        .expect_err("unsettled post-rename crash must fail with AmbiguousInFlightFailure");
    assert_eq!(
        ambig_err.disposition(),
        IdempotencyStoreDisposition::AmbiguousInFlightFailure
    );
    let ambig_split = ambig_err.split_unconsumed_single_use_inputs();
    assert_eq!(ambig_split.recovered_inputs.total_slot_count(), 0);
    let ambig_member = ambig_split
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("downcastable RedbIdempotencyStoreError");
    assert_eq!(ambig_member.cause_kind(), RedbErrorCauseKind::Filesystem);

    let _ = ambig_harness.filesystem.transition_service_state(
        TransitionFilesystemSubstituteStateParams {
            target_state: FilesystemSubstituteState::Healthy,
        },
        TransitionFilesystemSubstituteStatePayload,
    );
    let post_ambig = ambig_harness
        .invoke(make_acquire_payload(
            k_ambig,
            make_fingerprint(0x5B),
            Vec::new(),
            None,
            make_public_outcome_form(),
        ))
        .expect_err("reloaded snapshot must observe committed live lease after ambiguous crash");
    assert_eq!(
        post_ambig.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
    );
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-INVOKE-AT-REST-CIPHER-FAILURE@v2
/// Contract: at-rest cipher failure splits unconsumed input via split_unconsumed_input, recovers all slots in encounter order, and preserves inner AtRestCipherError unchanged inside RedbIdempotencyStoreError.
/// Arrange: TestAdapterHarness whose InMemoryAtRestCipherPort is switched to KeySlotBackendOffline and an AcquireStageLease carrying both a public slot (index 0) and a secret slot (index 1).
/// Act: invoke AcquireStageLease during cipher outage.
/// Assert: returns PreEffectFailure downcastable to RedbIdempotencyStoreError carrying inner AtRestCipherError, recovering both single-use slots intact in ascending index order [0, 1].
#[test]
fn invoke_recovers_all_slots_and_preserves_at_rest_cipher_error() {
    // Arrange
    let harness = TestAdapterHarness::new("cipher.fault");
    let _ = harness
        .cipher
        .set_service_state(
            AtRestSubstituteStateUpdateParams,
            AtRestSubstituteStateUpdatePayload {
                next_state: AtRestSubstituteServiceState::KeySlotBackendOffline,
            },
        )
        .expect("cipher state transition succeeds");
    let key = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x61,
        TEST_INITIAL_WALL_MILLIS,
    );
    let payload = make_acquire_payload(
        key,
        make_fingerprint(0x61),
        vec![
            make_public_custody_slot(0, 0x1A),
            make_secret_custody_slot(1, 0x2B),
        ],
        None,
        make_public_outcome_form(),
    );

    // Act
    let err = harness
        .invoke(payload)
        .expect_err("offline cipher must fail pre-custody");

    // Assert
    let split = err.split_unconsumed_single_use_inputs();
    assert_eq!(
        split.error_without_inputs.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    assert_eq!(split.recovered_inputs.total_slot_count(), 2);
    assert_eq!(split.recovered_inputs.raw_wrappers.len(), 2);
    assert_eq!(split.recovered_inputs.raw_wrappers[0].slot_index, 0);
    assert_eq!(split.recovered_inputs.raw_wrappers[1].slot_index, 1);
    let member = split
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("downcastable RedbIdempotencyStoreError");
    assert_eq!(member.cause_kind(), RedbErrorCauseKind::AtRestCipher);
    assert!(member.at_rest_cipher_error().is_some());
}
