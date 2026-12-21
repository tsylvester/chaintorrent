//! Unit tests for outer-edge refusal, slot-form, decode/oversized, deduplication, and key-payload mismatch branches of `IOperatorEscalationPort::escalate_incident` on [`super::OperatorEscalationPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingTokenConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_observed_service_settlement, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};

use crate::declaration::{
    EscalationDiagnosticContextOverrides, EscalationProtocolProfile, EscalationRecordDisposition,
    HostUnresolvableLeaseAlertViewOverrides, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationDeclarationError, OperatorEscalationInputSlot,
    OperatorEscalationPlanParamsOverrides, OperatorEscalationReceiptProductReceiptParamsOverrides,
    build_escalation_diagnostic_context, build_host_unresolvable_lease_alert_view,
    build_operator_escalation_alert_product, build_operator_escalation_plan_params,
    build_operator_escalation_receipt_product_receipt_params,
    build_raw_operator_escalation_alert_product,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParamsOverrides, OperatorEscalationRefusalDetail,
    build_operator_escalation_error,
};
use crate::port::{
    EscalateIncidentParamsOverrides, EscalateIncidentPayloadOverrides, IOperatorEscalationPort,
    OperatorEscalationInputOverrides, OperatorEscalationInvocationEnvelope,
    build_escalate_incident_params, build_escalate_incident_payload,
    build_operator_escalation_input,
};

use super::interface::{
    OperatorEscalationSubstituteMemberError, OperatorEscalationSubstituteState,
};
use super::mock::{
    InspectEscalationSubstituteParamsOverrides, InspectEscalationSubstitutePayloadOverrides,
    OperatorEscalationPortSubstituteConstructorParamsOverrides,
    TransitionEscalationSubstituteStateParamsOverrides,
    TransitionEscalationSubstituteStatePayloadOverrides,
    build_inspect_escalation_substitute_params, build_inspect_escalation_substitute_payload,
    build_operator_escalation_port_substitute, build_transition_escalation_substitute_state_params,
    build_transition_escalation_substitute_state_payload,
};
use super::test_harness::{assert_member_error, poll_future_with_telemetry, poll_ready_future};

/// Covers: XA-04@v2, BRANCH-ESCALATE-OUTER-PRE-EFFECT-UNAVAILABLE, BRANCH-ESCALATE-OUTER-SINK-POLICY-REJECTED
/// Contract: escalate_incident refuses ChannelUnavailableBeforeEffect with PreEffectFailure(IpcChannelUnavailable) and SinkPolicyValueRejected with ValueRefusal(SinkIntakePolicyRejected) ahead of decoding or mutation while emitting the substitute span and outcome event.
/// Arrange: substitute transitioned to ChannelUnavailableBeforeEffect and then SinkPolicyValueRejected.
/// Act: invoke escalate_incident in each state under telemetry capture.
/// Assert: exact whole outer errors and downcastable member errors are returned, zero records are persisted, and span "operator_escalation_substitute_escalate" is emitted.
#[test]
fn escalate_incident_refuses_outer_edge_unavailable_and_policy_rejected_states() {
    // Arrange
    let sub = build_operator_escalation_port_substitute(
        OperatorEscalationPortSubstituteConstructorParamsOverrides {
            initial_state: Some(OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect),
            ..Default::default()
        },
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x11_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x12_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
        idempotency_key: Some(key),
        ..Default::default()
    });

    // Act
    let unavailable = poll_future_with_telemetry(|| sub.escalate_incident(params, payload.clone()));
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides {
                target_state: Some(OperatorEscalationSubstituteState::SinkPolicyValueRejected),
            },
        ),
        build_transition_escalation_substitute_state_payload(
            TransitionEscalationSubstituteStatePayloadOverrides,
        ),
    );
    let rejected = poll_future_with_telemetry(|| sub.escalate_incident(params, payload));
    let snap = sub.inspect_snapshot(
        build_inspect_escalation_substitute_params(
            InspectEscalationSubstituteParamsOverrides::default(),
        ),
        build_inspect_escalation_substitute_payload(InspectEscalationSubstitutePayloadOverrides),
    );

    // Assert
    let unavailable_err = unavailable.output.expect_err("unavailable fails");
    let expected_unavailable =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
            ))),
            idempotency_key: Some(Some(key)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_member_error(
        &unavailable_err,
        &expected_unavailable,
        &OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
    );
    assert!(
        unavailable
            .telemetry
            .span_names
            .iter()
            .any(|name| name == "operator_escalation_substitute_escalate")
    );
    let rejected_err = rejected.output.expect_err("sink policy rejects");
    let expected_rejected =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationSubstituteMemberError::SinkIntakePolicyRejected,
            ))),
            idempotency_key: Some(Some(key)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_member_error(
        &rejected_err,
        &expected_rejected,
        &OperatorEscalationSubstituteMemberError::SinkIntakePolicyRejected,
    );
    assert!(snap.recorded_incidents.is_empty());
    assert_eq!(snap.in_flight_lease_count, 0);
} // escalate_incident_refuses_outer_edge_unavailable_and_policy_rejected_states

/// Covers: XA-04@v2, BRANCH-ESCALATE-SLOT-FORM-ACCEPTANCE-REFUSED, BRANCH-ESCALATE-FRESH-RECEIPT-DECODE-OR-DIGEST-REFUSED
/// Contract: escalate_incident refuses plan-disagreeing slot forms via ReceiptFormRefusal and refuses oversized/malformed alert encodings via ValueRefusal MemberSource downcastable to OperatorEscalationDeclarationError while emitting max_operator_escalation_alert_encoded_bytes on oversized alerts.
/// Arrange: Healthy substitute, a mismatched alert form, and an oversized raw alert encoding exceeding MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES.
/// Act: invoke escalate_incident on the mismatched alert form and on the oversized raw alert encoding under telemetry capture.
/// Assert: mismatched form returns whole ValueRefusal ReceiptFormRefusal; oversized alert returns whole ValueRefusal MemberSource(ProductEncodingExceedsMaximum) and emits setting event "max_operator_escalation_alert_encoded_bytes".
#[test]
fn escalate_incident_refuses_plan_mismatch_and_oversized_alert_decode() {
    // Arrange
    let sub = build_operator_escalation_port_substitute(Default::default());
    let expected_form = OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease;
    let wrong_form = OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease;
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x12_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x13_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let wrong_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(wrong_form),
            view: None,
        },
    );
    let oversized_len = MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1;
    let oversized_alert =
        build_raw_operator_escalation_alert_product(expected_form, vec![1_u8; oversized_len]);
    let params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());

    // Act
    let form_refusal = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key),
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(wrong_alert),
                }),
            )),
        }),
    ))
    .expect_err("form mismatch refused");
    let oversized = poll_future_with_telemetry(|| {
        sub.escalate_incident(
            params,
            build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                    build_operator_escalation_input(OperatorEscalationInputOverrides {
                        incident_alert: Some(oversized_alert),
                    }),
                )),
            }),
        )
    });

    // Assert
    let expected_form_refusal =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                    expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                    received_form: wrong_form,
                },
            )),
            idempotency_key: Some(Some(key)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_eq!(form_refusal, expected_form_refusal);
    let oversized_err = oversized.output.expect_err("oversized alert refused");
    let expected_decode_err = OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
        actual_bytes: oversized_len,
        max_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    };
    let expected_oversized_outer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                expected_decode_err.clone(),
            ))),
            idempotency_key: Some(Some(key)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_member_error(
        &oversized_err,
        &expected_oversized_outer,
        &expected_decode_err,
    );
    assert!(
        oversized
            .telemetry
            .has_setting_event("max_operator_escalation_alert_encoded_bytes")
    );
} // escalate_incident_refuses_plan_mismatch_and_oversized_alert_decode

/// Covers: XA-04@v2, BRANCH-ESCALATE-KEY-PAYLOAD-MISMATCH, BRANCH-ESCALATE-SETTLED-REPLAY-OR-REPLAYED-FAILURE
/// Contract: matching Fresh or ResumeByKey retries replay DeduplicatedReplay incrementing replay_count, divergent Fresh payloads fail with KeyPayloadMismatch, disagreeing ResumeByKey plan forms fail with ReceiptFormRefusal, and settled observed failures replay ReplayedFailure.
/// Arrange: Healthy substitute recording key_a and ObservedServiceRejectionSettled state settling key_b.
/// Act: replay key_a with matching Fresh, matching ResumeByKey, divergent Fresh, and mismatched-plan ResumeByKey; then replay key_b with matching Fresh under Healthy state.
/// Assert: matching replays yield DeduplicatedReplay with replay_count == 2; divergent Fresh yields whole KeyPayloadMismatch; mismatched ResumeByKey yields whole ReceiptFormRefusal; key_b replay yields whole ValueRefusal ReplayedFailure.
#[test]
fn escalate_incident_enforces_deduplication_key_mismatch_and_replayed_failure() {
    // Arrange
    let sub = build_operator_escalation_port_substitute(Default::default());
    let other_form = OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease;
    let key_a = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x21_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let key_b = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x23_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x24_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let alert_v1 = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides::default(),
    );
    let alert_v2 = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(build_escalation_diagnostic_context(
                        EscalationDiagnosticContextOverrides {
                            attempt_count: Some(2),
                            ..Default::default()
                        },
                    )),
                }),
            )),
            ..Default::default()
        },
    );
    let params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let other_params = build_escalate_incident_params(EscalateIncidentParamsOverrides {
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
                ..Default::default()
            },
        )),
    });
    let _ = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_a),
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(alert_v1.clone()),
                }),
            )),
        }),
    ))
    .expect("initial commit succeeds");
    let state_payload = build_transition_escalation_substitute_state_payload(
        TransitionEscalationSubstituteStatePayloadOverrides,
    );
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides {
                target_state: Some(
                    OperatorEscalationSubstituteState::ObservedServiceRejectionSettled,
                ),
            },
        ),
        state_payload,
    );
    let _ = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_b),
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(alert_v1.clone()),
                }),
            )),
        }),
    ))
    .expect_err("key_b settles observed service rejection");
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides::default(),
        ),
        state_payload,
    );

    // Act
    let fresh_replay = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_a),
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(alert_v1.clone()),
                }),
            )),
        }),
    ))
    .expect("fresh replay succeeds");
    let resume_replay = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_a),
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("resume replay succeeds");
    let payload_mismatch = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_a),
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(alert_v2),
                }),
            )),
        }),
    ))
    .expect_err("divergent payload rejected");
    let resume_plan_mismatch = poll_ready_future(sub.escalate_incident(
        other_params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_a),
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect_err("resume plan mismatch rejected");
    let key_b_replay = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_b),
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(alert_v1),
                }),
            )),
        }),
    ))
    .expect_err("settled observed failure replays ReplayedFailure");
    let snap = sub.inspect_snapshot(
        build_inspect_escalation_substitute_params(
            InspectEscalationSubstituteParamsOverrides::default(),
        ),
        build_inspect_escalation_substitute_payload(InspectEscalationSubstitutePayloadOverrides),
    );

    // Assert
    let receipt_params = build_operator_escalation_receipt_product_receipt_params(
        OperatorEscalationReceiptProductReceiptParamsOverrides::default(),
    );
    let fresh_view = fresh_replay
        .acknowledgement_receipt
        .decode_receipt(receipt_params)
        .expect("fresh replay decodes");
    let resume_view = resume_replay
        .acknowledgement_receipt
        .decode_receipt(receipt_params)
        .expect("resume replay decodes");
    assert_eq!(
        fresh_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay
    );
    assert_eq!(
        resume_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay
    );
    assert_eq!(snap.recorded_incidents[&key_a].replay_count, 2);
    assert_eq!(snap.settled_observed_failure_count, 1);
    let expected_payload_mismatch =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::KeyPayloadMismatch,
            )),
            idempotency_key: Some(Some(key_a)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_eq!(payload_mismatch, expected_payload_mismatch);
    let expected_resume_plan_mismatch =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                    expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                    received_form: other_form,
                },
            )),
            idempotency_key: Some(Some(key_a)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_eq!(resume_plan_mismatch, expected_resume_plan_mismatch);
    let expected_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(2) },
            )),
            settled_at_unix_millis: Some(1_700_000_000_000),
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
                    observed_at_unix_millis: Some(1_700_000_000_000),
                    observed_fact_bytes: Some(Vec::new()),
                },
            )),
            ..Default::default()
        });
    let expected_key_b_replay =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::ReplayedFailure {
                    outcome: expected_outcome,
                },
            )),
            idempotency_key: Some(Some(key_b)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_eq!(key_b_replay, expected_key_b_replay);
} // escalate_incident_enforces_deduplication_key_mismatch_and_replayed_failure
