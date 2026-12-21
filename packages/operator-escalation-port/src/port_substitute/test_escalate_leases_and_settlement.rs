//! Unit tests for in-flight leases, live conflicts, lapsed recovery, deadline overflow, observed rejection, and post-commit failure states of `IOperatorEscalationPort::escalate_incident` on [`super::OperatorEscalationPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_observed_service_settlement, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};

use crate::declaration::{
    EscalationRecordDisposition, OperatorEscalationReceiptProductReceiptParamsOverrides,
    build_operator_escalation_receipt_product_receipt_params,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParamsOverrides, OperatorEscalationRefusalDetail,
    build_operator_escalation_error,
};
use crate::port::{
    EscalateIncidentParamsOverrides, EscalateIncidentPayloadOverrides, IOperatorEscalationPort,
    OperatorEscalationInvocationEnvelope, build_escalate_incident_params,
    build_escalate_incident_payload,
};

use super::interface::{
    OperatorEscalationSubstituteMemberError, OperatorEscalationSubstituteState,
};
use super::mock::{
    AdvanceEscalationSubstituteClockParamsOverrides,
    AdvanceEscalationSubstituteClockPayloadOverrides,
    OperatorEscalationPortSubstituteConstructorParamsOverrides,
    TransitionEscalationSubstituteStateParamsOverrides,
    TransitionEscalationSubstituteStatePayloadOverrides,
    build_advance_escalation_substitute_clock_params,
    build_advance_escalation_substitute_clock_payload, build_operator_escalation_port_substitute,
    build_transition_escalation_substitute_state_params,
    build_transition_escalation_substitute_state_payload,
};
use super::test_harness::{assert_member_error, poll_future_with_telemetry, poll_ready_future};

/// Covers: XA-04@v2, BRANCH-ESCALATE-LIVE-LEASE-CONFLICT-OR-UNKNOWN-RESUME-KEY, BRANCH-ESCALATE-IN-FLIGHT-INTERRUPTED-OR-OVERFLOW
/// Contract: InterruptedInFlightBeforeRecord persists a fenced in-flight lease and emits timing_policy.lease_duration_millis, concurrent attempts fail with LiveLeaseConflict, unknown ResumeByKey fails with UnknownResumeKey, and clock advance past lease_duration_millis permits monotonic FencingToken completion; lease-deadline arithmetic overflow returns PreEffectFailure.
/// Arrange: substitute started in InterruptedInFlightBeforeRecord and a second substitute near u64::MAX for deadline overflow.
/// Act: test unknown ResumeByKey, trigger InterruptedInFlightBeforeRecord, hit LiveLeaseConflict before lapse, advance clock past lease window, complete via Healthy ResumeByKey, and trigger lease deadline overflow.
/// Assert: UnknownResumeKey returns whole ValueRefusal with downcastable UnknownResumeKey, interruption returns whole AmbiguousInFlightFailure with downcastable InFlightDeliveryInterrupted and lease setting event, concurrent attempt returns whole PreEffectFailure LiveLeaseConflict, post-lapse ResumeByKey emits lease setting event and commits NewlyRecorded under token 2, and overflow returns whole PreEffectFailure with downcastable LeaseDeadlineArithmeticOverflow.
#[test]
fn escalate_incident_handles_in_flight_leases_conflicts_lapsed_recovery_and_overflow() {
    // Arrange
    let sub = build_operator_escalation_port_substitute(
        OperatorEscalationPortSubstituteConstructorParamsOverrides {
            initial_state: Some(OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord),
            ..Default::default()
        },
    );
    let unknown_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x30_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x31_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let lease_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x32_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let fresh_lease_payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
        idempotency_key: Some(lease_key),
        ..Default::default()
    });
    let resume_lease_payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
        idempotency_key: Some(lease_key),
        envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
    });
    let overflow_sub = build_operator_escalation_port_substitute(
        OperatorEscalationPortSubstituteConstructorParamsOverrides {
            initial_state: Some(OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord),
            initial_unix_millis: Some(u64::MAX - 10),
            ..Default::default()
        },
    );

    // Act
    let unknown_err = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(unknown_key),
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect_err("unknown key refused");
    let interrupted =
        poll_future_with_telemetry(|| sub.escalate_incident(params, fresh_lease_payload.clone()));
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides::default(),
        ),
        build_transition_escalation_substitute_state_payload(
            TransitionEscalationSubstituteStatePayloadOverrides,
        ),
    );
    let live_conflict =
        poll_ready_future(sub.escalate_incident(params, resume_lease_payload.clone()))
            .expect_err("live lease conflicts");
    let _ = sub
        .advance_virtual_clock(
            build_advance_escalation_substitute_clock_params(
                AdvanceEscalationSubstituteClockParamsOverrides::default(),
            ),
            build_advance_escalation_substitute_clock_payload(
                AdvanceEscalationSubstituteClockPayloadOverrides,
            ),
        )
        .expect("advance past lease");
    let recovered =
        poll_future_with_telemetry(|| sub.escalate_incident(params, resume_lease_payload));
    let overflow_err =
        poll_ready_future(overflow_sub.escalate_incident(params, fresh_lease_payload))
            .expect_err("deadline overflow refused");

    // Assert
    let expected_unknown_member = OperatorEscalationSubstituteMemberError::UnknownResumeKey {
        idempotency_key: unknown_key,
    };
    let expected_unknown_outer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                expected_unknown_member,
            ))),
            idempotency_key: Some(Some(unknown_key)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_member_error(
        &unknown_err,
        &expected_unknown_outer,
        &expected_unknown_member,
    );
    let interrupted_err = interrupted.output.expect_err("interrupted fails");
    let expected_interrupted_outer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::AmbiguousInFlightFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationSubstituteMemberError::InFlightDeliveryInterrupted,
            ))),
            idempotency_key: Some(Some(lease_key)),
            ..Default::default()
        });
    assert_member_error(
        &interrupted_err,
        &expected_interrupted_outer,
        &OperatorEscalationSubstituteMemberError::InFlightDeliveryInterrupted,
    );
    assert!(
        interrupted
            .telemetry
            .has_setting_event("timing_policy.lease_duration_millis")
    );
    let expected_live_conflict =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::LiveLeaseConflict,
            )),
            idempotency_key: Some(Some(lease_key)),
            ..Default::default()
        });
    assert_eq!(live_conflict, expected_live_conflict);
    let recovered_out = recovered.output.expect("post-lapse recovery succeeds");
    assert!(
        recovered
            .telemetry
            .has_setting_event("timing_policy.lease_duration_millis")
    );
    let recovered_view = recovered_out
        .acknowledgement_receipt
        .decode_receipt(build_operator_escalation_receipt_product_receipt_params(
            OperatorEscalationReceiptProductReceiptParamsOverrides::default(),
        ))
        .expect("recovered receipt decodes");
    assert_eq!(recovered_view.fencing_token.sequence(), 2);
    assert_eq!(
        recovered_view.record_disposition,
        EscalationRecordDisposition::NewlyRecorded
    );
    let expected_overflow_member =
        OperatorEscalationSubstituteMemberError::LeaseDeadlineArithmeticOverflow {
            granted_at_unix_millis: u64::MAX - 10,
            lease_duration_millis: 5_000,
        };
    let expected_overflow_outer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                expected_overflow_member,
            ))),
            idempotency_key: Some(Some(lease_key)),
            ..Default::default()
        });
    assert_member_error(
        &overflow_err,
        &expected_overflow_outer,
        &expected_overflow_member,
    );
} // escalate_incident_handles_in_flight_leases_conflicts_lapsed_recovery_and_overflow

/// Covers: XA-04@v2, BRANCH-ESCALATE-OBSERVED-SERVICE-REJECTION-SETTLED, BRANCH-ESCALATE-COMMIT-INCIDENT-AND-POST-COMMIT-OUTCOME, BRANCH-ESCALATE-SETTLED-REPLAY-OR-REPLAYED-FAILURE
/// Contract: ObservedServiceRejectionSettled persists data-only ObservedSettlementOutcome and replays ReplayedFailure; ResponseLostAfterSinkCommit and PostSettlementNotificationFailed commit the incident durably while surfacing AmbiguousInFlightFailure and SettledPostEffectFailure.
/// Arrange: substitute exercised across ObservedServiceRejectionSettled, ResponseLostAfterSinkCommit, and PostSettlementNotificationFailed with distinct keys.
/// Act: invoke escalate_incident in each state, then transition to Healthy and replay each key via ResumeByKey.
/// Assert: observed rejection returns whole SettledPostEffectFailure with downcastable ObservedCounterpartyRejectionSettled and replays whole ValueRefusal ReplayedFailure with CounterpartyStateOccupied; ResponseLostAfterSinkCommit and PostSettlementNotificationFailed return whole AmbiguousInFlightFailure(PostCommitAcknowledgementLost) and SettledPostEffectFailure(OperatorSurfaceNotificationFailed) while committing the incidents so Healthy ResumeByKey replays DeduplicatedReplay under fencing tokens 2 and 3.
#[test]
fn escalate_incident_commits_observed_rejection_and_post_commit_failure_states() {
    // Arrange
    let sub = build_operator_escalation_port_substitute(
        OperatorEscalationPortSubstituteConstructorParamsOverrides {
            initial_state: Some(OperatorEscalationSubstituteState::ObservedServiceRejectionSettled),
            ..Default::default()
        },
    );
    let key_obs = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x41_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let key_lost = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x43_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let key_notif = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x45_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x46_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let state_payload = build_transition_escalation_substitute_state_payload(
        TransitionEscalationSubstituteStatePayloadOverrides,
    );

    // Act
    let obs_err = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_obs),
            ..Default::default()
        }),
    ))
    .expect_err("observed rejection returns settled failure");
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides {
                target_state: Some(OperatorEscalationSubstituteState::ResponseLostAfterSinkCommit),
            },
        ),
        state_payload,
    );
    let lost_err = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_lost),
            ..Default::default()
        }),
    ))
    .expect_err("response lost returns ambiguous failure");
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides {
                target_state: Some(
                    OperatorEscalationSubstituteState::PostSettlementNotificationFailed,
                ),
            },
        ),
        state_payload,
    );
    let notif_err = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_notif),
            ..Default::default()
        }),
    ))
    .expect_err("notification failed returns settled post-effect failure");
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides::default(),
        ),
        state_payload,
    );
    let obs_replay = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_obs),
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect_err("observed failure replays ReplayedFailure");
    let lost_replay = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_lost),
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("committed lost response replays cleanly");
    let notif_replay = poll_ready_future(sub.escalate_incident(
        params,
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(key_notif),
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("committed notification failure replays cleanly");

    // Assert
    let expected_obs_member =
        OperatorEscalationSubstituteMemberError::ObservedCounterpartyRejectionSettled {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        };
    let expected_obs_outer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                expected_obs_member,
            ))),
            idempotency_key: Some(Some(key_obs)),
            ..Default::default()
        });
    assert_member_error(&obs_err, &expected_obs_outer, &expected_obs_member);
    let expected_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(FencingToken::initial()),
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
    let expected_obs_replay =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::ReplayedFailure {
                    outcome: expected_outcome,
                },
            )),
            idempotency_key: Some(Some(key_obs)),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_eq!(obs_replay, expected_obs_replay);
    let expected_lost_outer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::AmbiguousInFlightFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationSubstituteMemberError::PostCommitAcknowledgementLost,
            ))),
            idempotency_key: Some(Some(key_lost)),
            ..Default::default()
        });
    assert_member_error(
        &lost_err,
        &expected_lost_outer,
        &OperatorEscalationSubstituteMemberError::PostCommitAcknowledgementLost,
    );
    let expected_notif_outer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationSubstituteMemberError::OperatorSurfaceNotificationFailed,
            ))),
            idempotency_key: Some(Some(key_notif)),
            ..Default::default()
        });
    assert_member_error(
        &notif_err,
        &expected_notif_outer,
        &OperatorEscalationSubstituteMemberError::OperatorSurfaceNotificationFailed,
    );
    let receipt_params = build_operator_escalation_receipt_product_receipt_params(
        OperatorEscalationReceiptProductReceiptParamsOverrides::default(),
    );
    let lost_view = lost_replay
        .acknowledgement_receipt
        .decode_receipt(receipt_params)
        .expect("lost replay decodes");
    let notif_view = notif_replay
        .acknowledgement_receipt
        .decode_receipt(receipt_params)
        .expect("notif replay decodes");
    assert_eq!(
        lost_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay
    );
    assert_eq!(lost_view.fencing_token.sequence(), 2);
    assert_eq!(
        notif_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay
    );
    assert_eq!(notif_view.fencing_token.sequence(), 3);
} // escalate_incident_commits_observed_rejection_and_post_commit_failure_states
