//! Unit tests covering `ResumeStageByKey` store-error propagation, `SettledReplay` observed-failure replay, invalid replay slot/receipt refusals, and `SettledReplay` success for [`super::reconcile_operator_escalation`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, IdempotencyScopeKind,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    MultiUseOutputCustodyMode, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
    OutcomeOutputSlotDeclaration, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyEmittedOutputRefusalParams, PreCustodyRefusalErrorParams, RecordNotFoundContext,
    RecordNotFoundFromKeyParams, ReplayedFailureErrorParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, SettledStageReplay, StageLeaseRenewedResponseOverrides,
    StageResumeDecision, StageResumedOrReplayResponse, build_stage_lease_renewed_response,
};

use crate::declaration::{
    EscalationRecordDisposition, OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptViewOverrides,
    build_operator_escalation_receipt_view,
};
use crate::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};

use super::interface::{
    EscalationRecordReconcileOutcome, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcilePayload, OperatorEscalationReconcileProtocolError,
    OperatorEscalationReconcileRequest, OperatorEscalationReconcileSuccessReturn,
    ReconciledReceiptViolationKind,
};
use super::interface_outcomes::{PolledWithTelemetry, SubstituteStoreAndDeps};
use super::mock::{
    OperatorEscalationReconcilePayloadOverrides, SingleEscalationReconcileRequestOverrides,
    build_escalation_reconcile_execution_context, build_operator_escalation_reconcile_params,
    build_operator_escalation_reconcile_payload, build_single_escalation_reconcile_request,
};
use super::reconcile_operator_escalation;
use super::test_harness::{ScriptedEscalationPort, ScriptedStorePort, poll_future_with_telemetry};
use super::test_seed::{
    SeedSettledObservedParams, SeedSettledOutputParams, SeedStageLeaseParams,
    encode_v1_receipt_slot_bytes, make_deps, make_store_call_deps_for_port,
    new_substitute_and_deps, no_effect_observed_outcome_form, output_products_slot0_form,
    seed_settled_observed_failure, seed_settled_output_slot, seed_stage_lease,
};

fn single_key_payload(
    stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
) -> OperatorEscalationReconcilePayload {
    build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
        request: Some(OperatorEscalationReconcileRequest::SingleKey(
            build_single_escalation_reconcile_request(SingleEscalationReconcileRequestOverrides {
                stage_key: Some(stage_key),
                ..Default::default()
            }),
        )),
        ..Default::default()
    })
}

fn scripted_settled_replay_deps(
    params: &super::interface::OperatorEscalationReconcileParams,
    port: &Arc<ScriptedEscalationPort>,
    outcome_record: IdempotencyOutcomeRecord,
    retention_expires_at_unix_millis: u64,
) -> super::interface::OperatorEscalationReconcileDeps {
    let scope_kind = outcome_record.stage_key().scope_kind();
    let store = Arc::new(ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: output_products_slot0_form(),
            },
            decision: StageResumeDecision::SettledReplay(Box::new(SettledStageReplay {
                outcome_record,
                retention_expires_at_unix_millis,
                output_slot_statuses: Vec::new(),
            })),
        })),
    )]));
    make_deps(make_store_call_deps_for_port(store), port.handle(), None)
}

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-RESUME-STORE-ERROR-PROPAGATED
/// Contract: SingleKey propagates ResumeStageByKey store errors (such as RecordNotFound) unchanged inside IdempotencyStore and refuses mismatched store outputs with UnexpectedStoreOutput without invoking reconcile_incident.
/// Arrange: (1) empty IdempotencyStorePortSubstitute triggering RecordNotFound, and (2) ScriptedStorePort returning StageLeaseRenewed on ResumeStageByKey.
/// Act: invoke reconcile_operator_escalation against both stores and invoke expect_stage_resumed_or_replay on StageLeaseRenewed.
/// Assert: missing key returns whole-equal ValueRefusal RecordNotFound IdempotencyStoreError, mismatched store output propagates whole-equal AmbiguousInFlight EmittedOutputForm IdempotencyStoreError, expect_stage_resumed_or_replay returns UnexpectedStoreOutput { ResumeStageByKey, RenewStageLease }, and port calls remain 0.
#[test]
fn resume_store_error_and_unexpected_output_propagate_without_port_io() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps_missing = make_deps(store_deps, port.handle(), None);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let wrong_store = Arc::new(ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            StageLeaseRenewedResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: params.store_plan_params.namespace().clone(),
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form: output_products_slot0_form(),
                }),
                ..Default::default()
            },
        ))),
    )]));
    let deps_wrong = make_deps(
        make_store_call_deps_for_port(wrong_store),
        port.handle(),
        None,
    );
    let payload = build_operator_escalation_reconcile_payload(Default::default());
    let stage_key = match &payload.request {
        OperatorEscalationReconcileRequest::SingleKey(req) => req.stage_key,
        OperatorEscalationReconcileRequest::LapsedBatch(_) => {
            panic!("default payload request is SingleKey")
        }
    };
    let expected_not_found =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                    record_key: NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                        namespace: params.store_plan_params.namespace().clone(),
                        key: stage_key,
                    }),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_wrong_output = IdempotencyStoreError::from_post_custody_emitted_output_refusal(
        PostCustodyEmittedOutputRefusalParams {
            disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            declaration_error: None,
        },
    );

    // Act
    let missing_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_missing,
        params.clone(),
        payload.clone(),
    ))
    .output;
    let wrong_res =
        poll_future_with_telemetry(reconcile_operator_escalation(&deps_wrong, params, payload))
            .output;
    let direct_mismatch = super::descriptor_projection::expect_stage_resumed_or_replay(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            Default::default(),
        ))),
    );

    // Assert
    assert_eq!(
        missing_res,
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(expected_not_found)
        ))
    );
    assert_eq!(
        wrong_res,
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(expected_wrong_output)
        ))
    );
    assert_eq!(
        direct_mismatch,
        Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // resume_store_error_and_unexpected_output_propagate_without_port_io

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-RESUME-STORE-ERROR-PROPAGATED, BRANCH-RECONCILE-SETTLED-REPLAY-OBSERVED-FAILURE
/// Contract: SettledReplay carrying an ObservedSettlement outcome record narrows to ObservedSettlementOutcome and fails closed with OperatorEscalationError ValueRefusal ReplayedFailure (zero stored errors or codes) without invoking reconcile_incident, while a real substitute settled with ObservedSettlement propagates IdempotencyStoreError ValueRefusal ReplayedFailure unchanged.
/// Arrange: ScriptedStorePort returning StageResumedOrReplay::SettledReplay over a validated ObservedSettlement NoEffectObserved outcome record, plus real substitute verification via seed_settled_observed_failure.
/// Act: invoke reconcile_operator_escalation on the settled observed-failure stage key.
/// Assert: scripted replay returns whole-equal Err(OperatorEscalation(ValueRefusal, ReplayedFailure)), substitute replay propagates whole-equal Err(IdempotencyStore(ValueRefusal, ReplayedFailure(ObservedSettlementOutcomeRecord))), and port calls remain 0.
#[test]
fn settled_replay_observed_failure_surfaces_data_only_replayed_failure() {
    // Arrange
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let observed = boundary_wrappers::idempotency_primitives::ObservedServiceSettlement::try_new(
        boundary_wrappers::idempotency_primitives::ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: 1_700_000_002_000,
            observed_fact_bytes: vec![0x42_u8],
        },
    )
    .expect("valid observed settlement");
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: FencingToken::initial(),
        settled_at_unix_millis: 1_700_000_003_000,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .expect("valid envelope");
    let expected_observed_outcome = match envelope.clone().into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(outcome) => outcome,
        SettlementOutcomeNarrowing::OutputProducts(_) => {
            panic!("envelope carries ObservedSettlement")
        }
    };
    let expected_replayed_failure = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::ReplayedFailure {
            disposition: OperatorEscalationReplayDisposition::ValueRefusal,
            outcome: expected_observed_outcome,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: params.degraded_dependency,
        recovery_action: params.recovery_action,
        idempotency_key: Some(stage_key),
        escalated_capability: None,
    });
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: fp,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .expect("valid outcome record");
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = scripted_settled_replay_deps(&params, &port, outcome_record, 1_700_000_063_000);

    // Also verify real substitute settled observed failure path propagates cleanly
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps: real_store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let tok = seed_stage_lease(SeedStageLeaseParams {
        store_deps: &real_store_deps,
        store_plan_params: &params.store_plan_params,
        run_key,
        stage_key,
        fingerprint: fp,
        expected_outcome_form: no_effect_observed_outcome_form(),
        deduplication_identity: None,
        single_use_custody_inputs: Vec::new(),
    });
    let seeded_observed_outcome = seed_settled_observed_failure(SeedSettledObservedParams {
        store_deps: &real_store_deps,
        store_plan_params: &params.store_plan_params,
        run_key,
        stage_key,
        fencing_token: tok,
        fingerprint: fp,
        settled_at_unix_millis: 1_700_000_002_000,
        fact_kind: ObservedSettlementFactKind::NoEffectObserved,
    });
    let expected_store_replayed_failure =
        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            observed_outcome: seeded_observed_outcome,
        });
    let real_deps = make_deps(real_store_deps, port.handle(), None);
    let payload = single_key_payload(stage_key);

    // Act
    let scripted_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params.clone(),
        payload.clone(),
    ))
    .output;
    let real_res =
        poll_future_with_telemetry(reconcile_operator_escalation(&real_deps, params, payload))
            .output;

    // Assert
    assert_eq!(
        scripted_res,
        Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
            Box::new(expected_replayed_failure)
        ))
    );
    assert_eq!(
        real_res,
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(expected_store_replayed_failure)
        ))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // settled_replay_observed_failure_surfaces_data_only_replayed_failure

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-SETTLED-REPLAY-INVALID-SLOT-OR-RECEIPT
/// Contract: SettledReplay OutputProducts refuses non-slot-0/wrong-custody slots (SettledReplaySlotInvalid), truncated/corrupt 193-byte V1 frames (SettledReceiptDecode / IdempotencyPrimitive), and decoded receipt key or fingerprint mismatches (ReconciledReceiptInvariantViolation) without invoking reconcile_incident.
/// Arrange: settled replays with (1) 2 output slots, (2) truncated 4-byte slot payload, (3) invalid IdempotencyScopeKind tag 0xFF, (4) mismatched idempotency_key inside valid 193-byte receipt, and (5) mismatched alert_fingerprint inside valid 193-byte receipt.
/// Act: invoke reconcile_operator_escalation across all five corrupt settled replay fixtures.
/// Assert: returns SettledReplaySlotInvalid, SettledReceiptDecode, IdempotencyPrimitive, ReconciledReceiptInvariantViolation(IdempotencyKeyMismatch), and ReconciledReceiptInvariantViolation(AlertFingerprintMismatch) respectively with zero port calls.
#[test]
fn settled_replay_invalid_slot_or_receipt_refuses_fail_closed() {
    // Arrange
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let other_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_001_000),
        ..Default::default()
    });
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let other_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(KeyedDigest {
            bytes: [0x88_u8; 64],
        }),
    });
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));

    // (1) Two output slots via ScriptedStorePort
    let slot0_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let slot1_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 1_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let two_slot_env =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: 1_700_000_002_000,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![
                    SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                        slot_index: 0_u16,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        encoded_bytes: vec![1_u8],
                    })
                    .expect("slot0"),
                    SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                        slot_index: 1_u16,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        encoded_bytes: vec![2_u8],
                    })
                    .expect("slot1"),
                ],
            },
        })
        .expect("two slot env");
    let two_slot_rec =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: fp,
            deduplication_identity: None,
            envelope: two_slot_env,
            output_slot_declarations: vec![slot0_decl, slot1_decl],
        })
        .expect("two slot rec");
    let deps_two_slots =
        scripted_settled_replay_deps(&params, &port, two_slot_rec, 1_700_000_062_000);

    let seed_with_bytes = |bytes: Vec<u8>| {
        let SubstituteStoreAndDeps {
            substitute: _sub,
            store_deps: sdeps,
        } = new_substitute_and_deps(1_700_000_000_000);
        let tok = seed_stage_lease(SeedStageLeaseParams {
            store_deps: &sdeps,
            store_plan_params: &params.store_plan_params,
            run_key,
            stage_key,
            fingerprint: fp,
            expected_outcome_form: output_products_slot0_form(),
            deduplication_identity: None,
            single_use_custody_inputs: Vec::new(),
        });
        seed_settled_output_slot(SeedSettledOutputParams {
            store_deps: &sdeps,
            store_plan_params: &params.store_plan_params,
            run_key,
            stage_key,
            fencing_token: tok,
            fingerprint: fp,
            settled_at_unix_millis: 1_700_000_002_000,
            encoded_bytes: bytes,
        });
        make_deps(sdeps, port.handle(), None)
    };

    let deps_truncated = seed_with_bytes(vec![1_u8, 1_u8, 2_u8, 3_u8]);

    let receipt_bytes = |key, fingerprint| {
        let view = build_operator_escalation_receipt_view(OperatorEscalationReceiptViewOverrides {
            idempotency_key: Some(key),
            alert_fingerprint: Some(fingerprint),
            ..Default::default()
        });
        encode_v1_receipt_slot_bytes(
            OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            &view,
        )
    };
    let mut bad_scope_bytes = receipt_bytes(stage_key, fp);
    bad_scope_bytes[2] = 0xFF_u8;
    let deps_bad_scope = seed_with_bytes(bad_scope_bytes);
    let deps_wrong_key = seed_with_bytes(receipt_bytes(other_key, fp));
    let deps_wrong_fp = seed_with_bytes(receipt_bytes(stage_key, other_fp));

    let payload = single_key_payload(stage_key);

    // Act
    let cases = [
        (
            &deps_two_slots,
            OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid {
                stage_key,
                slot_count: 2,
            },
        ),
        (
            &deps_truncated,
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: 4,
                },
            ),
        ),
        (
            &deps_bad_scope,
            OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::UnknownScopeKindTag { tag: 0xFF_u8 },
            ),
        ),
        (
            &deps_wrong_key,
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::IdempotencyKeyMismatch,
            },
        ),
        (
            &deps_wrong_fp,
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::AlertFingerprintMismatch,
            },
        ),
    ];
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(deps, expected)| {
            let actual = poll_future_with_telemetry(reconcile_operator_escalation(
                deps,
                params.clone(),
                payload.clone(),
            ))
            .output;
            (actual, expected)
        })
        .collect();

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(
            actual,
            Err(OperatorEscalationReconcileErrorReturn::Protocol(expected))
        );
    }
    assert_eq!(port.reconcile_call_count(), 0);
} // settled_replay_invalid_slot_or_receipt_refuses_fail_closed

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-SETTLED-REPLAY-SUCCESS
/// Contract: SettledReplay carrying a valid 193-byte V1 slot 0 decodes, normalizes record_disposition to DeduplicatedReplay, and returns SettledReplay without calling reconcile_incident.
/// Arrange: substitute store seeded with a settled NewlyRecorded 193-byte V1 acknowledgement receipt for stage_key.
/// Act: invoke reconcile_operator_escalation on SingleKey.
/// Assert: returns Ok(SingleKey(SettledReplay)) with DeduplicatedReplay disposition, matching fencing token and timestamps, resolution_kind="settled_replay" telemetry, and zero port calls.
#[test]
fn settled_replay_success_normalizes_disposition_to_deduplicated_replay_without_port_io() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let token = seed_stage_lease(SeedStageLeaseParams {
        store_deps: &store_deps,
        store_plan_params: &params.store_plan_params,
        run_key,
        stage_key,
        fingerprint: fp,
        expected_outcome_form: output_products_slot0_form(),
        deduplication_identity: None,
        single_use_custody_inputs: Vec::new(),
    });
    let stored_view =
        build_operator_escalation_receipt_view(OperatorEscalationReceiptViewOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(token),
            alert_fingerprint: Some(fp),
            record_disposition: Some(EscalationRecordDisposition::NewlyRecorded),
            recorded_at_unix_millis: Some(1_700_000_002_000),
            ..Default::default()
        });
    seed_settled_output_slot(SeedSettledOutputParams {
        store_deps: &store_deps,
        store_plan_params: &params.store_plan_params,
        run_key,
        stage_key,
        fencing_token: token,
        fingerprint: fp,
        settled_at_unix_millis: 1_700_000_002_000,
        encoded_bytes: encode_v1_receipt_slot_bytes(
            OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            &stored_view,
        ),
    });
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(store_deps, port.handle(), None);
    let payload = single_key_payload(stage_key);

    // Act
    let PolledWithTelemetry {
        output: result,
        telemetry,
    } = poll_future_with_telemetry(reconcile_operator_escalation(&deps, params, payload));

    // Assert
    match result {
        Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(outcome)) => match *outcome {
            EscalationRecordReconcileOutcome::SettledReplay(rec) => {
                assert_eq!(rec.stage_key, stage_key);
                assert_eq!(rec.settled_fencing_token, token);
                assert_eq!(rec.settled_at_unix_millis, 1_700_000_002_000);
                assert_eq!(
                    rec.receipt_view.record_disposition,
                    EscalationRecordDisposition::DeduplicatedReplay
                );
                assert_eq!(
                    rec.acknowledgement_receipt.form_descriptor(),
                    OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
                );
            }
            other @ (EscalationRecordReconcileOutcome::ReceiptCommitted(_)
            | EscalationRecordReconcileOutcome::NoEffectSettled(_)
            | EscalationRecordReconcileOutcome::RetryPending(_)) => {
                panic!("expected SettledReplay, got {other:?}")
            }
        },
        other => panic!("expected Ok(SingleKey(SettledReplay)), got {other:?}"),
    }
    assert_eq!(port.reconcile_call_count(), 0);
    assert_eq!(
        telemetry
            .last_event()
            .and_then(|e| e.get("resolution_kind"))
            .map(String::as_str),
        Some("settled_replay")
    );
} // settled_replay_success_normalizes_disposition_to_deduplicated_replay_without_port_io
