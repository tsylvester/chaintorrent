//! Unit tests for every branch of `IOperatorEscalationPort::reconcile_incident` on [`super::OperatorEscalationPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_observed_service_settlement, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::deployment_identity::{
    ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};

use crate::declaration::{
    EscalationProtocolProfile, EscalationRecordDisposition,
    MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationDeclarationError,
    OperatorEscalationIncidentKind, OperatorEscalationInputSlot,
    OperatorEscalationPlanParamsOverrides, build_operator_escalation_alert_product,
    build_operator_escalation_plan_params,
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
    ReconcileIncidentParamsOverrides, ReconcileIncidentPayloadOverrides,
    build_escalate_incident_params, build_escalate_incident_payload,
    build_operator_escalation_input, build_reconcile_incident_params,
    build_reconcile_incident_payload,
};

use super::interface::{
    OperatorEscalationSubstituteMemberError, OperatorEscalationSubstituteState,
};
use super::mock::{
    TransitionEscalationSubstituteStateParamsOverrides, build_operator_escalation_port_substitute,
    build_operator_escalation_substitute_subject_factory,
    build_transition_escalation_substitute_state_params,
    build_transition_escalation_substitute_state_payload,
};
use super::test_harness::{assert_member_error, poll_future_with_telemetry, poll_ready_future};

/// Covers: XA-04@v2, BRANCH-RECONCILE-INCIDENT-OUTER-REFUSAL-OR-PLAN-FORM-REFUSED, BRANCH-RECONCILE-INCIDENT-RETRY-ALERT-DECODE-OR-SCOPE-REFUSED
/// Contract: reconcile_incident refuses outer-edge unavailable/policy states, rejects plan-mismatched retry alerts with ReceiptFormRefusal, and rejects oversized or incompatible-scope retry alerts with ValueRefusal MemberSource downcastable to OperatorEscalationDeclarationError.
/// Arrange: substitute exercised across ChannelUnavailableBeforeEffect, SinkPolicyValueRejected, and Healthy with plan-mismatched, oversized, and incompatible-scope retry alerts.
/// Act: invoke reconcile_incident across all five refusal conditions under telemetry capture.
/// Assert: exact whole outer errors, refusal details, downcastable member/declaration errors, span "operator_escalation_substitute_reconcile", and oversized setting event are emitted.
#[test]
fn reconcile_incident_refuses_outer_states_plan_mismatch_decode_and_scope_errors() {
    // Arrange
    let factory = build_operator_escalation_substitute_subject_factory(Default::default());
    let witness = factory.digest_witness();
    let sub = build_operator_escalation_port_substitute(Default::default());
    let form = OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease;
    let wrong_form = OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease;
    let [key, bad_scope_key] = [
        (None, 0x51_u8),
        (Some(IdempotencyScopeKind::SagaCompensation), 0x53_u8),
    ]
    .map(|(scope_kind, fill)| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind,
            correlation_id: Some([fill; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        })
    });
    let valid_alert = build_operator_escalation_alert_product(Default::default());
    let wrong_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(wrong_form),
            view: None,
        },
    );
    let digest = valid_alert
        .keyed_digest(build_product_keyed_digest_params(
            &witness.key_secret,
            &witness.digest_key,
            &witness.transcript_context,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("alert keyed_digest succeeds");
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(digest),
    });
    let params = build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let probe_payload = build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
        idempotency_key: Some(key),
        expected_alert_fingerprint: Some(fp),
        retry_alert: Some(None),
        ..Default::default()
    });
    let state_payload = build_transition_escalation_substitute_state_payload(Default::default());
    let oversized_len = MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1;
    let expected_oversized_decl =
        OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: oversized_len,
            max_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
        };
    let expected_scope_decl =
        OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
            incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
            scope_kind: IdempotencyScopeKind::SagaCompensation,
        };

    // Act
    let [unavail, policy] = [
        OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect,
        OperatorEscalationSubstituteState::SinkPolicyValueRejected,
    ]
    .map(|target_state| {
        let _ = sub.transition_service_state(
            build_transition_escalation_substitute_state_params(
                TransitionEscalationSubstituteStateParamsOverrides {
                    target_state: Some(target_state),
                },
            ),
            state_payload,
        );
        poll_future_with_telemetry(|| sub.reconcile_incident(params, probe_payload.clone()))
    });
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(Default::default()),
        state_payload,
    );
    let [plan_err, scope_err] =
        [(key, wrong_alert), (bad_scope_key, valid_alert)].map(|(target_key, retry)| {
            poll_ready_future(sub.reconcile_incident(
                params,
                build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
                    idempotency_key: Some(target_key),
                    expected_alert_fingerprint: Some(fp),
                    retry_alert: Some(Some(retry)),
                    ..Default::default()
                }),
            ))
            .expect_err("retry alert or scope rejected")
        });
    let oversized = poll_future_with_telemetry(|| {
        sub.reconcile_incident(
            params,
            build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
                idempotency_key: Some(key),
                expected_alert_fingerprint: Some(fp),
                retry_alert: Some(Some(build_raw_operator_escalation_alert_product(
                    form,
                    vec![1_u8; oversized_len],
                ))),
                ..Default::default()
            }),
        )
    });

    // Assert
    let unavail_err = unavail.output.expect_err("unavailable fails");
    let policy_err = policy.output.expect_err("policy rejects");
    for (actual, disposition, expected_member) in [
        (
            &unavail_err,
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
        ),
        (
            &policy_err,
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationSubstituteMemberError::SinkIntakePolicyRejected,
        ),
    ] {
        assert_member_error(
            actual,
            &build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                    expected_member,
                ))),
                idempotency_key: Some(Some(key)),
                escalated_capability: Some(None),
                ..Default::default()
            }),
            &expected_member,
        );
    }
    assert!(
        unavail
            .telemetry
            .span_names
            .iter()
            .any(|name| name == "operator_escalation_substitute_reconcile")
    );
    assert_eq!(
        plan_err,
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
        })
    );
    let oversized_err = oversized.output.expect_err("oversized decode fails");
    for (actual, err_key, cap_override, expected_decl) in [
        (&oversized_err, key, Some(None), &expected_oversized_decl),
        (&scope_err, bad_scope_key, None, &expected_scope_decl),
    ] {
        assert_member_error(
            actual,
            &build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::ValueRefusal),
                cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                    expected_decl.clone(),
                ))),
                idempotency_key: Some(Some(err_key)),
                escalated_capability: cap_override,
                ..Default::default()
            }),
            expected_decl,
        );
    }
    assert!(
        oversized
            .telemetry
            .has_setting_event("max_operator_escalation_alert_encoded_bytes")
    );
} // reconcile_incident_refuses_outer_states_plan_mismatch_decode_and_scope_errors

/// Covers: XA-04@v2, BRANCH-RECONCILE-INCIDENT-SUPERSEDED-TOKEN-OR-FINGERPRINT-MISMATCH, BRANCH-RECONCILE-INCIDENT-EXISTING-REPLAY-OR-OBSERVED-FAILURE
/// Contract: reconcile_incident rejects superseded tokens with PreEffectFailure, rejects plan-form and fingerprint mismatches with ValueRefusal, replays existing recorded incidents as DeduplicatedReplay, and replays existing observed failures as ValueRefusal ReplayedFailure.
/// Arrange: substitute with a recorded incident under token 2 and a settled observed failure under token 3.
/// Act: probe the recorded incident with token 1 (superseded), mismatched plan form, mismatched fingerprint, and valid token 2; then probe the observed failure with valid token 3.
/// Assert: token 1 yields whole PreEffectFailure with downcastable SupersededReconcileFencingToken, plan mismatch yields whole ValueRefusal ReceiptFormRefusal, fingerprint mismatch yields whole ValueRefusal KeyPayloadMismatch, valid probe yields Some(DeduplicatedReplay) preserving token 2 and alert_fingerprint, and observed failure probe yields whole ValueRefusal ReplayedFailure.
#[test]
fn reconcile_incident_enforces_fencing_fingerprints_and_existing_record_replays() {
    // Arrange
    let factory = build_operator_escalation_substitute_subject_factory(Default::default());
    let witness = factory.digest_witness();
    let sub = build_operator_escalation_port_substitute(Default::default());
    let other_form = OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease;
    let [key_1, key_2, key_obs] = [0x61_u8, 0x63_u8, 0x65_u8].map(|fill| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([fill; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        })
    });
    let esc_params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let alert = build_operator_escalation_alert_product(Default::default());
    let digest = alert
        .keyed_digest(build_product_keyed_digest_params(
            &witness.key_secret,
            &witness.digest_key,
            &witness.transcript_context,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("alert keyed_digest succeeds");
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(digest),
    });
    let fresh_env = OperatorEscalationInvocationEnvelope::Fresh(build_operator_escalation_input(
        OperatorEscalationInputOverrides {
            incident_alert: Some(alert),
        },
    ));
    let state_payload = build_transition_escalation_substitute_state_payload(Default::default());
    for (target_state, key, is_settled_rejection) in [
        (OperatorEscalationSubstituteState::Healthy, key_1, false),
        (OperatorEscalationSubstituteState::Healthy, key_2, false),
        (
            OperatorEscalationSubstituteState::ObservedServiceRejectionSettled,
            key_obs,
            true,
        ),
    ] {
        let _ = sub.transition_service_state(
            build_transition_escalation_substitute_state_params(
                TransitionEscalationSubstituteStateParamsOverrides {
                    target_state: Some(target_state),
                },
            ),
            state_payload,
        );
        let seeded = poll_ready_future(sub.escalate_incident(
            esc_params,
            build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(fresh_env.clone()),
            }),
        ));
        if is_settled_rejection {
            let _ = seeded.expect_err("token 3 settled observed rejection");
        } else {
            let _ = seeded.expect("token issued");
        }
    }
    let _ = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(Default::default()),
        state_payload,
    );
    let token_1 = FencingToken::initial();
    let [token_2, token_3] = [2_u64, 3_u64].map(|seq| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(seq),
        })
    });
    let wrong_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xEE_u8; 64]),
        })),
    });
    let rec_params = build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let other_rec_params = build_reconcile_incident_params(ReconcileIncidentParamsOverrides {
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
                ..Default::default()
            },
        )),
    });

    let observed_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(token_3),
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
    let refusal_cases = [
        (
            "plan_mismatch (BRANCH-RECONCILE-INCIDENT-SUPERSEDED-TOKEN-OR-FINGERPRINT-MISMATCH)",
            other_rec_params,
            key_2,
            token_2,
            fp,
            OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: other_form,
            },
        ),
        (
            "fingerprint_mismatch (BRANCH-RECONCILE-INCIDENT-SUPERSEDED-TOKEN-OR-FINGERPRINT-MISMATCH)",
            rec_params,
            key_2,
            token_2,
            wrong_fp,
            OperatorEscalationRefusalDetail::KeyPayloadMismatch,
        ),
        (
            "observed_failure_replay (BRANCH-RECONCILE-INCIDENT-EXISTING-REPLAY-OR-OBSERVED-FAILURE)",
            rec_params,
            key_obs,
            token_3,
            fp,
            OperatorEscalationRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
        ),
    ]
    .map(|(case_name, params_row, target_key, tok, expected_fp, detail)| {
        let payload_row = build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
            idempotency_key: Some(target_key),
            fencing_token: Some(tok),
            expected_alert_fingerprint: Some(expected_fp),
            retry_alert: Some(None),
        });
        let expected_err = build_operator_escalation_error(
            OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::ValueRefusal),
                cause: Some(OperatorEscalationErrorCause::RefusalDetail(detail)),
                idempotency_key: Some(Some(target_key)),
                escalated_capability: Some(None),
                ..Default::default()
            },
        );
        (case_name, params_row, payload_row, expected_err)
    });

    // Act
    let [res_superseded, res_replay] = [token_1, token_2].map(|tok| {
        poll_ready_future(sub.reconcile_incident(
            rec_params,
            build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
                idempotency_key: Some(key_2),
                fencing_token: Some(tok),
                expected_alert_fingerprint: Some(fp),
                retry_alert: Some(None),
            }),
        ))
        .map_err(Box::new)
    });
    let superseded = res_superseded.expect_err("superseded token rejected");
    let replay = res_replay.expect("valid probe replays");
    let refusal_outcomes =
        refusal_cases.map(|(case_name, params_row, payload_row, expected_err)| {
            (
                case_name,
                poll_ready_future(sub.reconcile_incident(params_row, payload_row)),
                expected_err,
            )
        });

    // Assert
    for (case_name, actual, expected_err) in refusal_outcomes {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    let expected_superseded =
        OperatorEscalationSubstituteMemberError::SupersededReconcileFencingToken {
            presented_token: token_1,
            active_token: token_2,
        };
    assert_member_error(
        &superseded,
        &build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                expected_superseded,
            ))),
            idempotency_key: Some(Some(key_2)),
            escalated_capability: Some(None),
            ..Default::default()
        }),
        &expected_superseded,
    );
    let receipt = replay.recorded_receipt.expect("receipt present");
    let decoded = receipt
        .decode_receipt(build_operator_escalation_receipt_product_receipt_params(
            Default::default(),
        ))
        .expect("replayed receipt decodes");
    assert_eq!(
        decoded.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay
    );
    assert_eq!(decoded.fencing_token, token_2);
    assert_eq!(decoded.alert_fingerprint, fp);
} // reconcile_incident_enforces_fencing_fingerprints_and_existing_record_replays

/// Covers: XA-04@v2, BRANCH-RECONCILE-INCIDENT-ABSENT-PROBE-OR-FENCED-RETRY-RECORD
/// Contract: absent sink probe returns recorded_receipt: None without mutating state, while fenced retry_alert: Some(_) commits NewlyRecorded under Healthy or surfaces Interrupted/Observed/ResponseLost/NotificationFailed states consistently.
/// Arrange: Healthy substitute with absent keys exercised across read-only probe, Healthy fenced retry, InterruptedInFlightBeforeRecord, ObservedServiceRejectionSettled, ResponseLostAfterSinkCommit, and PostSettlementNotificationFailed.
/// Act: invoke reconcile_incident for each case.
/// Assert: probe returns None, Healthy retry returns Some(NewlyRecorded) preserving caller idempotency_key, fencing_token, and alert_fingerprint, and each fault state surfaces its expected whole outer error, disposition, and downcastable member error.
#[test]
fn reconcile_incident_handles_absent_probe_and_fenced_retry_outcomes() {
    // Arrange
    let factory = build_operator_escalation_substitute_subject_factory(Default::default());
    let witness = factory.digest_witness();
    let sub = build_operator_escalation_port_substitute(Default::default());
    let [key_probe, key_int, key_obs, key_lost, key_notif] =
        [0x71_u8, 0x73_u8, 0x75_u8, 0x77_u8, 0x79_u8].map(|fill| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([fill; CORRELATION_ID_BYTE_LENGTH]),
                ..Default::default()
            })
        });
    let alert = build_operator_escalation_alert_product(Default::default());
    let digest = alert
        .keyed_digest(build_product_keyed_digest_params(
            &witness.key_secret,
            &witness.digest_key,
            &witness.transcript_context,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("alert keyed_digest succeeds");
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(digest),
    });
    let token_5 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });
    let rec_params = build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let state_payload = build_transition_escalation_substitute_state_payload(Default::default());
    let fault_cases = [
        (
            "interrupted_in_flight",
            OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord,
            key_int,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationSubstituteMemberError::InFlightDeliveryInterrupted,
        ),
        (
            "observed_service_rejection_settled",
            OperatorEscalationSubstituteState::ObservedServiceRejectionSettled,
            key_obs,
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationSubstituteMemberError::ObservedCounterpartyRejectionSettled {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            },
        ),
        (
            "response_lost_after_sink_commit",
            OperatorEscalationSubstituteState::ResponseLostAfterSinkCommit,
            key_lost,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationSubstituteMemberError::PostCommitAcknowledgementLost,
        ),
        (
            "post_settlement_notification_failed",
            OperatorEscalationSubstituteState::PostSettlementNotificationFailed,
            key_notif,
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationSubstituteMemberError::OperatorSurfaceNotificationFailed,
        ),
    ]
    .map(|(name, state, key, disp, member)| {
        let payload = build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
            idempotency_key: Some(key),
            fencing_token: Some(token_5),
            expected_alert_fingerprint: Some(fp),
            retry_alert: Some(Some(alert.clone())),
        });
        let outer =
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(disp),
                cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(member))),
                idempotency_key: Some(Some(key)),
                ..Default::default()
            });
        (name, state, payload, outer, member)
    });

    // Act
    let [absent, committed] = [None, Some(alert)].map(|retry_alert| {
        poll_ready_future(sub.reconcile_incident(
            rec_params,
            build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
                idempotency_key: Some(key_probe),
                fencing_token: Some(token_5),
                expected_alert_fingerprint: Some(fp),
                retry_alert: Some(retry_alert),
            }),
        ))
        .expect("probe or fenced retry succeeds")
    });
    let fault_outcomes = fault_cases.map(|(name, state, payload, outer, member)| {
        let _ = sub.transition_service_state(
            build_transition_escalation_substitute_state_params(
                TransitionEscalationSubstituteStateParamsOverrides {
                    target_state: Some(state),
                },
            ),
            state_payload,
        );
        let err = poll_ready_future(sub.reconcile_incident(rec_params, payload)).expect_err(name);
        (err, outer, member)
    });

    // Assert
    for (err, expected_outer, expected_member) in fault_outcomes {
        assert_member_error(&err, &expected_outer, &expected_member);
    }
    assert!(absent.recorded_receipt.is_none());
    let receipt = committed.recorded_receipt.expect("committed receipt");
    let decoded = receipt
        .decode_receipt(build_operator_escalation_receipt_product_receipt_params(
            Default::default(),
        ))
        .expect("committed receipt decodes");
    assert_eq!(decoded.idempotency_key, key_probe);
    assert_eq!(decoded.fencing_token, token_5);
    assert_eq!(decoded.alert_fingerprint, fp);
    assert_eq!(
        decoded.record_disposition,
        EscalationRecordDisposition::NewlyRecorded
    );
} // reconcile_incident_handles_absent_probe_and_fenced_retry_outcomes
