//! Unit and telemetry-capture tests covering adversarial wire faults, receipt mismatches, corrupt settled replays, and absent-cache resumes on [`super::IpcOperatorEscalationAdapter`] `escalate_incident` (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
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
    EscalationProtocolProfile, OperatorEscalationDeclarationError, OperatorEscalationIncidentKind,
    OperatorEscalationPlanParams, OperatorEscalationReceiptFormDescriptor,
};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationRefusalKind,
};
use operator_escalation_port::port::{
    EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
    OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
};
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX;
use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationError, IpcOperatorEscalationErrorCause,
    IpcOperatorEscalationErrorKind, IpcReceiptMismatchKind,
};
use crate::settings::MIN_ESCALATION_RECEIPT_FRAME_BYTES;

use super::mock_sink::ScriptedSinkFault;
use super::test_harness::{
    TEST_INITIAL_UNIX_MILLIS, arm_adapter_telemetry, build_wired_fixture, compute_fingerprint,
    host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key, run_async,
};

/// Covers: XA-04, RO-05, BRANCH-ESCALATE-RECEIPT-FRAME-TOO-LARGE-OR-CODEC-MISMATCH
/// Contract: escalate_incident rejects oversized inbound receipt prefixes ahead of allocation (emitting "max_receipt_frame_bytes"), unsupported wire/status codes, truncated receipt bodies, and all four receipt identity mismatches as AmbiguousInFlightFailure.
/// Arrange: wired fixture with MIN_ESCALATION_RECEIPT_FRAME_BYTES ceiling and scripted sink faults covering oversized prefix, bad wire version, bad status tag, truncated receipt, and form/key/fencing/fingerprint mismatches.
/// Act: arm telemetry capture and invoke escalate_incident across each scripted fault.
/// Assert: oversized prefix returns ReceiptFrameTooLarge and emits "max_receipt_frame_bytes"; codec errors return ProductCodec; identity mismatches return exact IpcReceiptMismatchKind variants.
#[test]
fn escalate_rejects_oversized_receipt_frames_codec_errors_and_identity_mismatches() {
    // Arrange
    let fixture = build_wired_fixture(None, Some(MIN_ESCALATION_RECEIPT_FRAME_BYTES), 0_u64);
    let params = EscalateIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let expected_form = OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded;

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
    assert_eq!(
        over_err.disposition(),
        OperatorEscalationDisposition::AmbiguousInFlightFailure,
    );
    assert_eq!(
        over_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::kind),
        Some(IpcOperatorEscalationErrorKind::ReceiptFrameTooLarge),
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("max_receipt_frame_bytes")
    }));

    // Codec faults
    for (idx, fault) in [
        ScriptedSinkFault::UnsupportedWireVersion,
        ScriptedSinkFault::UnsupportedStatusTag,
        ScriptedSinkFault::TruncatedReceiptBody,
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
        assert_eq!(
            err.disposition(),
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        );
        assert_eq!(
            err.downcast_member_source_ref::<IpcOperatorEscalationError>()
                .map(IpcOperatorEscalationError::kind),
            Some(IpcOperatorEscalationErrorKind::ProductCodec),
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
        assert_eq!(
            err.disposition(),
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        );
        assert_eq!(
            err.downcast_member_source_ref::<IpcOperatorEscalationError>()
                .map(IpcOperatorEscalationError::cause),
            Some(&IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: expected_mismatch,
                expected_form,
            }),
        );
    }
} // escalate_rejects_oversized_receipt_frames_codec_errors_and_identity_mismatches

/// Covers: XA-03, XA-04, BRANCH-ESCALATE-RESUME-ABSENT-SINK-WITHOUT-CACHED-ALERT, BRANCH-ESCALATE-SINK-POLICY-OR-KEY-PAYLOAD-MISMATCH
/// Contract: ResumeByKey reclaiming a lapsed lease when the sink returns AbsentOnProbe and the in-process cache has no entry returns ProductCodec(EmptyProductEncoding) (AmbiguousInFlightFailure), and sink SinkPolicyRejected maps to ValueRefusal while sink ReplayedObservedRejection maps to ReplayedFailure.
/// Arrange: wired fixture with a pre-seeded lapsed lease in the store (simulating a process restart with an empty adapter cache), plus SinkPolicyValueRejected and ReplayedObservedRejection scripted sink states.
/// Act: invoke escalate_incident(ResumeByKey) on the seeded lapsed key, Fresh on SinkPolicyValueRejected, and Fresh on ReplayedObservedRejection.
/// Assert: absent-cache resume returns AmbiguousInFlightFailure ProductCodec(EmptyProductEncoding) and emits "timing_policy.lease_duration_millis"; sink policy returns ValueRefusal SinkPolicyRejected; replayed observed rejection returns ValueRefusal ReplayedSettlement.
#[test]
fn escalate_resume_without_cached_alert_and_sink_policy_or_replayed_rejection() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 0_u64);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 50_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);
    let digest = alert
        .keyed_digest(ProductKeyedDigestParams {
            secret: &fixture.digest_witness.key_secret,
            digest_key: &fixture.digest_witness.digest_key,
            context: &fixture.digest_witness.transcript_context,
        })
        .expect("digest valid");
    let fp = compute_fingerprint(&alert, &fixture.digest_witness);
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
    let _ = run_async(call_idempotency_store(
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
    assert_eq!(
        resume_err.disposition(),
        OperatorEscalationDisposition::AmbiguousInFlightFailure,
    );
    assert_eq!(
        resume_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::declaration_error),
        Some(&OperatorEscalationDeclarationError::EmptyProductEncoding),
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
    assert_eq!(
        policy_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(
        policy_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::kind),
        Some(IpcOperatorEscalationErrorKind::SinkPolicyRejected),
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
    assert_eq!(
        rep_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(
        rep_err.refusal_kind(),
        Some(OperatorEscalationRefusalKind::ReplayedSettlement),
    );
} // escalate_resume_without_cached_alert_and_sink_policy_or_replayed_rejection

/// Covers: XA-04, RO-05, BRANCH-ESCALATE-SETTLED-REPLAY-CORRUPT-OR-FORM-MISMATCH
/// Contract: escalate_incident rejects corrupt settled store receipt bytes as SettledPostEffectFailure (ProductCodec under ReplayVerification) and maps plan-form disagreement on ResumeByKey to ValueRefusal ReceiptFormRefusal.
/// Arrange: wired fixture with one settled store record carrying truncated receipt bytes and one validly settled HostProcessUnresolvableLease record resumed under EvmProtocolUnresolvableLease plan.
/// Act: invoke escalate_incident(ResumeByKey) on both records.
/// Assert: corrupt bytes return SettledPostEffectFailure ProductCodec(ReplayVerification); mismatched plan returns ValueRefusal ReceiptFormRefusal.
#[test]
fn escalate_rejects_corrupt_settled_replay_and_form_mismatch_on_resume() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 0_u64);
    let corrupt_key = make_stage_key(IdempotencyScopeKind::StageExecution, 60_u8);
    let alert = make_host_unresolvable_alert(corrupt_key, 1_u32);
    let digest = alert
        .keyed_digest(ProductKeyedDigestParams {
            secret: &fixture.digest_witness.key_secret,
            digest_key: &fixture.digest_witness.digest_key,
            context: &fixture.digest_witness.transcript_context,
        })
        .expect("digest valid");
    let fp = compute_fingerprint(&alert, &fixture.digest_witness);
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
    let acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: corrupt_key.scope_kind(),
        fingerprint_slots: vec![selection.input_fingerprint_slot_form()],
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: selection.outcome_record_form().clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let acq_form = acq_slots.to_input_form();
    let acq_out = run_async(call_idempotency_store(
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
            operation_slots: acq_slots,
            store_payload: IdempotencyStorePayload {
                input_form: acq_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: corrupt_key,
                        input_fingerprint: fp_record,
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity: None,
                        expected_outcome_form: selection.outcome_record_form().clone(),
                    },
                )),
            },
        },
    ))
    .expect("acquire succeeds");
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
    assert_eq!(
        corrupt_err.disposition(),
        OperatorEscalationDisposition::SettledPostEffectFailure,
    );
    let corrupt_member = corrupt_err
        .downcast_member_source_ref::<IpcOperatorEscalationError>()
        .expect("MemberSource must be IpcOperatorEscalationError");
    assert_eq!(
        corrupt_member.call_phase(),
        IpcEscalationCallPhase::ReplayVerification
    );
    assert_eq!(
        corrupt_member.kind(),
        IpcOperatorEscalationErrorKind::ProductCodec
    );
    assert_eq!(
        form_mismatch_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal,
    );
    assert_eq!(
        form_mismatch_err.refusal_kind(),
        Some(OperatorEscalationRefusalKind::ReceiptForm),
    );
} // escalate_rejects_corrupt_settled_replay_and_form_mismatch_on_resume
