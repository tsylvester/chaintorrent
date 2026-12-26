//! Unit and telemetry-capture tests covering adversarial wire faults, receipt mismatches, corrupt settled replays, and absent-cache resumes on [`super::IpcOperatorEscalationAdapter`] `escalate_incident` (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreIdentifier, InputFingerprintRecord, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    SingleSlotInputFingerprintParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationProtocolProfile, OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind, OperatorEscalationInputSlot,
    OperatorEscalationPlanParams, OperatorEscalationReceiptFormDescriptor,
};
use operator_escalation_port::error::{
    OperatorEscalationReplayDisposition, OperatorEscalationTypedFailure,
};
use operator_escalation_port::port::{
    EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
    OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
};
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX;
use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationErrorCause, IpcReceiptMismatchKind,
};
use crate::settings::{ESCALATION_IPC_FRAME_PREFIX_BYTES, MIN_ESCALATION_RECEIPT_FRAME_BYTES};

use super::mock_sink::ScriptedSinkFault;
use super::test_harness::{
    TEST_INITIAL_UNIX_MILLIS, arm_adapter_telemetry, assert_member_cause_error,
    assert_refusal_escalation_error, build_wired_fixture, compute_fingerprint,
    host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key, run_async,
};

/// Covers: XA-04@v5, RO-05@v3, BRANCH-ESCALATE-RECEIPT-FRAME-TOO-LARGE-OR-CODEC-MISMATCH
/// Contract: escalate_incident rejects oversized inbound receipt prefixes ahead of allocation (emitting "max_receipt_frame_bytes"), unsupported wire/status codes, truncated receipt bodies, and all four receipt identity mismatches as AmbiguousInFlightFailure.
/// Arrange: wired fixture with MIN_ESCALATION_RECEIPT_FRAME_BYTES ceiling and scripted sink faults covering oversized prefix, bad wire version, bad status tag, truncated receipt, and form/key/fencing/fingerprint mismatches.
/// Act: arm telemetry capture and invoke escalate_incident across each scripted fault.
/// Assert: every case matches the whole expected outer OperatorEscalationError and whole downcast IpcOperatorEscalationError, and oversized prefix emits "max_receipt_frame_bytes".
#[test]
fn escalate_rejects_oversized_receipt_frames_codec_errors_and_identity_mismatches() {
    // Arrange
    let fixture = build_wired_fixture(None, Some(MIN_ESCALATION_RECEIPT_FRAME_BYTES), 0_u64);
    let params = EscalateIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let expected_form = OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded;
    let cap = Some(EscalatedCapabilityKind::FilesystemCommit);
    let job = Some(EscalatedDurableJobState::LapsedInFlightUnresolvable);

    // Act & Assert: oversized prefix
    fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::OversizedReceiptFramePrefix {
            announced_receipt_len: 1_000_000_u32,
        }));
    let guard = arm_adapter_telemetry();
    let k1 = make_stage_key(IdempotencyScopeKind::StageExecution, 30_u8);
    let over_err = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: k1,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(k1, 1_u32),
            }),
        },
    ))
    .expect_err("oversized receipt prefix must refuse");
    let captured = guard.finish();
    assert_member_cause_error(
        &over_err,
        Some(k1),
        IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
            announced_bytes: ESCALATION_IPC_FRAME_PREFIX_BYTES + 1_000_000_usize,
            max_frame_bytes: MIN_ESCALATION_RECEIPT_FRAME_BYTES,
        },
        cap,
        job,
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("max_receipt_frame_bytes")
    }));

    // Codec faults
    for (idx, (fault, expected_decl_err)) in [
        (
            ScriptedSinkFault::UnsupportedWireVersion,
            OperatorEscalationDeclarationError::UnsupportedEncodingVersion { wire_code: 99_u8 },
        ),
        (
            ScriptedSinkFault::UnsupportedStatusTag,
            OperatorEscalationDeclarationError::UnsupportedEncodingVersion { wire_code: 99_u8 },
        ),
        (
            ScriptedSinkFault::TruncatedReceiptBody,
            OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                remaining_bytes: 3_usize,
            },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        fixture.sink.set_scripted_fault(Some(fault));
        let tag = u8::try_from(31_usize + idx).unwrap_or(31_u8);
        let key = make_stage_key(IdempotencyScopeKind::StageExecution, tag);
        let err = run_async(fixture.adapter.escalate_incident(
            params,
            EscalateIncidentPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: make_host_unresolvable_alert(key, 1_u32),
                }),
            },
        ))
        .expect_err("malformed wire response must fail");
        assert_member_cause_error(
            &err,
            Some(key),
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                source: Box::new(expected_decl_err),
            },
            cap,
            job,
        );
    }

    // All 4 receipt identity mismatch kinds
    let mismatch_cases = [
        (
            ScriptedSinkFault::MismatchedReceiptForm,
            IpcReceiptMismatchKind::FormDescriptor,
            40_u8,
        ),
        (
            ScriptedSinkFault::MismatchedReceiptKey,
            IpcReceiptMismatchKind::IdempotencyKey,
            41_u8,
        ),
        (
            ScriptedSinkFault::MismatchedReceiptFencingToken,
            IpcReceiptMismatchKind::FencingToken,
            42_u8,
        ),
        (
            ScriptedSinkFault::MismatchedReceiptFingerprint,
            IpcReceiptMismatchKind::AlertFingerprint,
            43_u8,
        ),
    ];
    for (fault, expected_mismatch, tag) in mismatch_cases {
        fixture.sink.set_scripted_fault(Some(fault));
        let key = make_stage_key(IdempotencyScopeKind::StageExecution, tag);
        let err = run_async(fixture.adapter.escalate_incident(
            params,
            EscalateIncidentPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: make_host_unresolvable_alert(key, 1_u32),
                }),
            },
        ))
        .expect_err("identity mismatch must fail");
        assert_member_cause_error(
            &err,
            Some(key),
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: expected_mismatch,
                expected_form,
            },
            cap,
            job,
        );
    }
} // escalate_rejects_oversized_receipt_frames_codec_errors_and_identity_mismatches

fn seed_stage_lease_in_store(
    fixture: &super::test_harness::WiredAdapterFixture,
    key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    alert: &operator_escalation_port::declaration::OperatorEscalationAlertProduct,
) -> (
    IdempotencyStoreCallDeps,
    boundary_wrappers::idempotency_primitives::InputFingerprint,
    FencingToken,
) {
    let digest = alert
        .keyed_digest(ProductKeyedDigestParams {
            secret: &fixture.digest_witness.key_secret,
            digest_key: &fixture.digest_witness.digest_key,
            context: &fixture.digest_witness.transcript_context,
        })
        .expect("digest valid");
    let fp = compute_fingerprint(alert, &fixture.digest_witness);
    let selection = fixture.declaration.idempotency_store_selection();
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: selection.input_fingerprint_slot_form(),
        slot_digest: digest,
    })
    .expect("slot valid");
    let fp_record = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: fp,
        slot,
    });
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_cloned = Arc::clone(&fixture.store);
    let store_port: Arc<dyn IIdempotencyStorePort> = store_cloned;
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: store_port,
            },
        )]),
    };
    let op_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: key.scope_kind(),
        fingerprint_slots: vec![selection.input_fingerprint_slot_form()],
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: selection.outcome_record_form().clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = op_slots.to_input_form();
    let acq_out = run_async(call_idempotency_store(
        &store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: selection.plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: key,
                call_started_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: key,
                        input_fingerprint: fp_record,
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity: None,
                        expected_outcome_form: selection.outcome_record_form().clone(),
                    },
                )),
            },
        },
    ))
    .expect("seed lease succeeds");
    let fencing_token = match acq_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(g) => g.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => unreachable!("fresh key"),
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            unreachable!("acquire returns StageLeaseOrReplay")
        }
    };
    (store_deps, fp, fencing_token)
}

/// Covers: XA-03@v3, XA-04@v5, BRANCH-ESCALATE-RESUME-ABSENT-SINK-WITHOUT-CACHED-ALERT@v2, BRANCH-ESCALATE-SINK-POLICY-OR-KEY-PAYLOAD-MISMATCH
/// Contract: ResumeByKey reclaiming a lapsed lease when the sink returns AbsentOnProbe and the in-process cache has no entry returns ProductCodec(EmptyProductEncoding) (AmbiguousInFlightFailure), and sink SinkPolicyRejected maps to ValueRefusal while sink ReplayedObservedRejection maps to ReplayedFailure.
/// Arrange: wired fixture with a pre-seeded lapsed lease in the store (simulating a process restart with an empty adapter cache), plus SinkPolicyValueRejected and ReplayedObservedRejection scripted sink states.
/// Act: invoke escalate_incident(ResumeByKey) on the seeded lapsed key, Fresh on SinkPolicyValueRejected, and Fresh on ReplayedObservedRejection.
/// Assert: absent-cache resume matches whole outer/member AmbiguousInFlightFailure ProductCodec(EmptyProductEncoding) and emits "timing_policy.lease_duration_millis"; sink policy matches whole outer/member ValueRefusal SinkPolicyRejected; replayed observed rejection matches whole outer ValueRefusal ReplayedFailure.
#[test]
fn escalate_resume_without_cached_alert_and_sink_policy_or_replayed_rejection() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 0_u64);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 50_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);
    let selection = fixture.declaration.idempotency_store_selection();
    let _ = seed_stage_lease_in_store(&fixture, key, &alert);
    let _ = fixture.store.advance_virtual_clock(
        AdvanceSubstituteClockParams {
            delta_millis: selection.timing_policy().lease_duration_millis(),
        },
        AdvanceSubstituteClockPayload,
    );
    let params = EscalateIncidentParams {
        plan_params: host_unresolvable_plan(),
    };

    // Act (ResumeByKey without cached alert)
    let guard = arm_adapter_telemetry();
    let resume_err = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("absent sink without cached alert must return AmbiguousInFlightFailure");
    let captured = guard.finish();

    // Assert
    assert_member_cause_error(
        &resume_err,
        Some(key),
        IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::InFlightDispatch,
            source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
        },
        None,
        None,
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.field("setting") == Some("timing_policy.lease_duration_millis")
    }));

    // Act & Assert (SinkPolicyRejected)
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::SinkPolicyValueRejected);
    let policy_key = make_stage_key(IdempotencyScopeKind::StageExecution, 51_u8);
    let policy_err = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: policy_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(policy_key, 1_u32),
            }),
        },
    ))
    .expect_err("sink policy rejection must return ValueRefusal");
    assert_member_cause_error(
        &policy_err,
        Some(policy_key),
        IpcOperatorEscalationErrorCause::SinkPolicyRejected,
        Some(EscalatedCapabilityKind::FilesystemCommit),
        Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    );

    // Act & Assert (ReplayedObservedRejection from sink)
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::Healthy);
    fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::ReplayedObservedRejection(
            ObservedSettlementFactKind::CounterpartyStateOccupied,
        )));
    let rep_key = make_stage_key(IdempotencyScopeKind::StageExecution, 52_u8);
    let rep_err = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: rep_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(rep_key, 1_u32),
            }),
        },
    ))
    .expect_err("replayed observed rejection must return ReplayedFailure");
    let expected_obs =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            observed_fact_bytes: Vec::new(),
        })
        .expect("observed settlement valid");
    let expected_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            observation: expected_obs,
        })
        .expect("observed outcome valid");
    assert_refusal_escalation_error(
        &rep_err,
        OperatorEscalationTypedFailure::ReplayedFailure {
            disposition: OperatorEscalationReplayDisposition::ValueRefusal,
            outcome: expected_outcome,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        Some(rep_key),
        Some(EscalatedCapabilityKind::FilesystemCommit),
    );
} // escalate_resume_without_cached_alert_and_sink_policy_or_replayed_rejection

/// Covers: XA-04@v5, RO-05@v3, BRANCH-ESCALATE-SETTLED-REPLAY-CORRUPT-OR-FORM-MISMATCH
/// Contract: escalate_incident rejects corrupt settled store receipt bytes as SettledPostEffectFailure (ProductCodec under ReplayVerification) and maps plan-form disagreement on ResumeByKey to ValueRefusal ReceiptFormRefusal.
/// Arrange: wired fixture with one settled store record carrying truncated receipt bytes and one validly settled HostProcessUnresolvableLease record resumed under EvmProtocolUnresolvableLease plan.
/// Act: invoke escalate_incident(ResumeByKey) on both records.
/// Assert: corrupt bytes match whole outer/member SettledPostEffectFailure ProductCodec(ReplayVerification); mismatched plan matches whole outer ValueRefusal ReceiptFormRefusal.
#[test]
fn escalate_rejects_corrupt_settled_replay_and_form_mismatch_on_resume() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 0_u64);
    let corrupt_key = make_stage_key(IdempotencyScopeKind::StageExecution, 60_u8);
    let alert = make_host_unresolvable_alert(corrupt_key, 1_u32);
    let selection = fixture.declaration.idempotency_store_selection();
    let (store_deps, fp, fencing_token) = seed_stage_lease_in_store(&fixture, corrupt_key, &alert);
    let corrupt_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: vec![1_u8, 1_u8, 2_u8],
    })
    .expect("corrupt slot builds");
    let env = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token,
        settled_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![corrupt_slot],
        },
    })
    .expect("envelope builds");
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: selection.plan_params().namespace().clone(),
            stage_key: corrupt_key,
            input_fingerprint: fp,
            deduplication_identity: None,
            envelope: env,
            output_slot_declarations: vec![slot_decl],
        })
        .expect("outcome record builds");
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: corrupt_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: selection.outcome_record_form().clone(),
        observed_fact_kind: None,
    };
    let settle_form = settle_slots.to_input_form();
    let _ = run_async(call_idempotency_store(
        &store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: selection.plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: corrupt_key,
                call_started_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            },
            operation_slots: settle_slots,
            store_payload: IdempotencyStorePayload {
                input_form: settle_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))
    .expect("corrupt settled record committed");

    // Also commit one valid HostProcessUnresolvableLease record
    let valid_key = make_stage_key(IdempotencyScopeKind::StageExecution, 61_u8);
    let _ = run_async(fixture.adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: valid_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(valid_key, 1_u32),
            }),
        },
    ))
    .expect("valid commit succeeds");

    // Act
    let corrupt_err = run_async(fixture.adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: corrupt_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("corrupt settled slot must fail");
    let form_mismatch_err = run_async(fixture.adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: OperatorEscalationPlanParams {
                expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                expected_protocol_profile: EscalationProtocolProfile::BaseEvm,
            },
        },
        EscalateIncidentPayload {
            idempotency_key: valid_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("mismatched plan form on ResumeByKey must fail");

    // Assert
    assert_member_cause_error(
        &corrupt_err,
        Some(corrupt_key),
        IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::ReplayVerification,
            source: Box::new(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: 3_usize,
                },
            ),
        },
        None,
        None,
    );
    assert_refusal_escalation_error(
        &form_mismatch_err,
        OperatorEscalationTypedFailure::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        Some(valid_key),
        Some(EscalatedCapabilityKind::FilesystemCommit),
    );
} // escalate_rejects_corrupt_settled_replay_and_form_mismatch_on_resume
