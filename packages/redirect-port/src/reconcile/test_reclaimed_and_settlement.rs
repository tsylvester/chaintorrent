//! Unit tests for post-reclamation host settlement observation, observed-output commitment, observed-service-state settlement, single-use release, and telemetry in [`super::reconcile_redirect`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeKind, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordConstructorParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, IdempotencyStoreRefusalKind,
    PreCustodyMemberErrorParams, RecoveredSingleUseInputs, ReplayedFailureErrorParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageOutcomeSettledResponseOverrides,
    build_stage_outcome_settled_response,
};

use crate::declaration::{
    RedirectDeclarationError, RedirectOperationKind, RedirectOutputOverrides, build_redirect_output,
};
use crate::error::{
    RedirectError, RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
    RedirectReceiptSlot, RedirectReplayDisposition,
};
use crate::port::{RedirectPortValidationError, RedirectSettlementObservation};

use super::interface::{
    RedirectReconcileError, RedirectReconcileErrorKind, RedirectReconcileOutcome,
    RedirectReconcileOutcomeKind,
};
use super::mock::{
    RedirectReconcileParamsOverrides, RedirectReconcilePayloadOverrides,
    build_redirect_reconcile_params, build_redirect_reconcile_payload,
};
use super::reconcile_redirect;
use super::test_harness::{
    ScriptedRedirectPort, ScriptedStorePort, SyntheticHostMemberError, SyntheticStoreMemberError,
    TEST_HOST_MEMBER_MESSAGE, TEST_SENTINEL_SECRET, TEST_STORE_MEMBER_MESSAGE,
    make_deps_with_ports, make_in_flight_lapsed_store, make_presence_nonce,
    make_reclaimed_response_presence, make_valid_key_aligned_output, poll_ready,
};
use super::test_telemetry_capture::capture_reconcile;

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-OBSERVE-PORT-ERROR-PROPAGATED
/// Contract: reconcile_redirect leaves the reclaimed store lease unsettled and propagates observe_settlement RedirectError with whole-error equality and opaque member source intact.
/// Arrange: lapsed in-flight lease in real IdempotencyStorePortSubstitute and ScriptedRedirectPort returning a pre-effect SyntheticHostMemberError on observe_settlement.
/// Act: execute reconcile_redirect.
/// Assert: returns exact Err(RedirectPort(_)) downcasting SyntheticHostMemberError, observe was called once under advanced FencingToken(2), and invoke was never called.
#[test]
fn reconcile_propagates_observe_port_error_leaving_lease_unsettled() -> Result<(), String> {
    // Arrange
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let (store, _fp) = make_in_flight_lapsed_store(&params, &payload, Some(nonce))?;
    let observe_err = RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
        disposition: RedirectPreEffectDisposition::PreEffectFailure,
        member_source: Box::new(SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE,
        }),
        unconsumed_single_use: None,
    });
    let expected_err = RedirectReconcileError::RedirectPort(Box::new(
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(SyntheticHostMemberError {
                message: TEST_HOST_MEMBER_MESSAGE,
            }),
            unconsumed_single_use: None,
        }),
    ));
    let redirect_port = ScriptedRedirectPort::new(vec![Err(observe_err)], Vec::new());
    let deps = make_deps_with_ports(redirect_port.clone(), store);

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    let err = match outcome {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected RedirectPort error, observed {ok:?}")),
    };
    assert_eq!(err, expected_err);
    assert_eq!(err.kind(), RedirectReconcileErrorKind::RedirectPort);
    assert_eq!(
        err.find_source_in_chain::<SyntheticHostMemberError>(),
        Some(&SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE
        })
    );
    assert_eq!(redirect_port.observe_call_count(), 1);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    let recorded = redirect_port.recorded_observe_params();
    assert_eq!(recorded[0].reclaimed_lease_token.sequence(), 2_u64);
    Ok(())
} // reconcile_propagates_observe_port_error_leaving_lease_unsettled

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-OBSERVE-RECEIPT-REFUSAL
/// Contract: reconcile_redirect refuses persisting a non-conformant CommittedOutput from observe_settlement and returns exact ObservationReceipt error.
/// Arrange: lapsed in-flight lease in real IdempotencyStorePortSubstitute and ScriptedRedirectPort returning CommittedOutput with wrong operation FinalizeRedirect for a BackupAndApply plan.
/// Act: execute reconcile_redirect.
/// Assert: returns exact Err(ObservationReceipt(DeclarationReceipt { expected_slot: OutputOperation, source: OutputOperationMismatch })) and invoke was never called.
#[test]
fn reconcile_refuses_non_conformant_observed_committed_output() -> Result<(), String> {
    // Arrange
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let (store, _fp) = make_in_flight_lapsed_store(&params, &payload, Some(nonce))?;
    let bad_output = build_redirect_output(RedirectOutputOverrides {
        operation: Some(RedirectOperationKind::FinalizeRedirect),
        active_scope_form: Some(payload.input_slot_forms.scope_target),
        backup_snapshot: None,
    });
    let redirect_port = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::CommittedOutput(
            Box::new(bad_output),
        ))],
        Vec::new(),
    );
    let deps = make_deps_with_ports(redirect_port.clone(), store);

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(RedirectReconcileError::ObservationReceipt(
            RedirectPortValidationError::DeclarationReceipt {
                expected_slot: RedirectReceiptSlot::OutputOperation,
                source: Box::new(RedirectDeclarationError::OutputOperationMismatch {
                    expected_operation: RedirectOperationKind::BackupAndApply,
                    actual_operation: RedirectOperationKind::FinalizeRedirect,
                }),
            }
        ))
    );
    assert_eq!(redirect_port.observe_call_count(), 1);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    Ok(())
} // reconcile_refuses_non_conformant_observed_committed_output

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-OBSERVED-COMMITTED-OUTPUT-SETTLED, BRANCH-RECONCILE-OBSERVED-COMMITTED-SETTLE-ERROR
/// Contract: reconcile_redirect settles a conformant observed CommittedOutput under the reclaimed FencingToken and emits CommittedHostOutput, and surfaces store failure intact with whole-error equality and opaque source downcasting if SettleStageOutcome fails.
/// Arrange: (1) real IdempotencyStorePortSubstitute with lapsed PresenceConfirmed lease and conformant CommittedOutput; (2) scripted store returning ReclaimedInFlight then SyntheticStoreMemberError on SettleStageOutcome.
/// Act: execute reconcile_redirect for happy settlement (under capture_reconcile), follow-up replay, and the store-error settlement path.
/// Assert: happy path returns Ok(CommittedHostOutput) with active_fencing_token == 2, previous_lapsed_token == Some(1), lease event emitted, and subsequent replay returns Ok(ReplayedOutput); error path returns exact Err(IdempotencyStore(_)) preserving SyntheticStoreMemberError.
#[test]
fn reconcile_settles_observed_committed_output_and_surfaces_settle_errors() -> Result<(), String> {
    // Arrange — happy path
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let (store, _fp) = make_in_flight_lapsed_store(&params, &payload, Some(nonce))?;
    let committed_output = make_valid_key_aligned_output(&params, &payload);
    let redirect_port = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::CommittedOutput(
            Box::new(committed_output.clone()),
        ))],
        Vec::new(),
    );
    let deps = make_deps_with_ports(redirect_port.clone(), store.clone());

    // Act — happy path + follow-up replay
    let captured =
        capture_reconcile(|| reconcile_redirect(&deps, params.clone(), payload.clone()))?;
    let replay_after = poll_ready(reconcile_redirect(&deps, params.clone(), payload.clone()))?;

    // Assert — happy path
    match captured.outcome {
        Ok(RedirectReconcileOutcome::CommittedHostOutput(rec)) => {
            assert_eq!(rec.output, committed_output);
            assert_eq!(rec.active_fencing_token.sequence(), 2_u64);
            assert_eq!(rec.previous_lapsed_token, Some(FencingToken::initial()));
        }
        other => {
            return Err(format!(
                "expected Ok(CommittedHostOutput), observed {other:?}"
            ));
        }
    }
    assert_eq!(redirect_port.observe_call_count(), 1);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    assert!(captured.events.iter().any(|ev| {
        ev.fields.str_field("governed_setting") == Some("timing_policy.lease_duration_millis")
    }));
    let ok_event = captured
        .events
        .last()
        .ok_or_else(|| "missing outcome event".to_owned())?;
    assert_eq!(
        ok_event.fields.str_field("outcome_kind"),
        Some(RedirectReconcileOutcomeKind::CommittedHostOutput.name())
    );
    assert!(
        !captured
            .events
            .iter()
            .any(|ev| ev.fields.contains_substring(TEST_SENTINEL_SECRET))
    );
    match replay_after {
        Ok(RedirectReconcileOutcome::ReplayedOutput(rec)) => {
            assert_eq!(rec.output, committed_output);
            assert_eq!(rec.active_fencing_token.sequence(), 2_u64);
            assert_eq!(rec.previous_lapsed_token, None);
        }
        other => {
            return Err(format!("expected Ok(ReplayedOutput), observed {other:?}"));
        }
    }

    // Arrange — settle error path
    let payload_fail =
        build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload_fail.idempotency_key.into_stage_idempotency_key();
    let resumed_resp = make_reclaimed_response_presence(&params, &payload_fail, stage_key)?;
    let settle_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE,
        }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_settle_err = RedirectReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(SyntheticStoreMemberError {
                message: TEST_STORE_MEMBER_MESSAGE,
            }),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let scripted_store = ScriptedStorePort::new(vec![Ok(resumed_resp), Err(settle_err)]);
    let redirect_port2 = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::CommittedOutput(
            Box::new(committed_output),
        ))],
        Vec::new(),
    );
    let deps_fail = make_deps_with_ports(redirect_port2, scripted_store);

    // Act — settle error path
    let fail_outcome = poll_ready(reconcile_redirect(&deps_fail, params, payload_fail))?;

    // Assert — settle error path
    let err = match fail_outcome {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected IdempotencyStore error, observed {ok:?}")),
    };
    assert_eq!(err, expected_settle_err);
    assert_eq!(err.kind(), RedirectReconcileErrorKind::IdempotencyStore);
    assert_eq!(
        err.find_source_in_chain::<SyntheticStoreMemberError>(),
        Some(&SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE
        })
    );
    Ok(())
} // reconcile_settles_observed_committed_output_and_surfaces_settle_errors

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-OBSERVED-STATE-SETTLED, BRANCH-RECONCILE-OBSERVED-STATE-SETTLE-ERROR
/// Contract: reconcile_redirect commits ObservedServiceState facts to the store, releases any NoEffectObserved SingleUseWrapper by move without leaking sentinel bytes, records store_refusal_kind on replayed-failure error events, surfaces SettleStageOutcome IdempotencyStore errors intact with opaque member source, and fails closed with CustodySlotMismatch when StageOutcomeSettled returns empty released_unconsumed_inputs on NoEffectObserved.
/// Arrange: (1) real IdempotencyStorePortSubstitute with lapsed PresenceConfirmed lease and observe_settlement returning ObservedServiceState(NoEffectObserved); (2) scripted store returning ReclaimedInFlight then SyntheticStoreMemberError on SettleStageOutcome; (3) scripted store returning ReclaimedInFlight then StageOutcomeSettled with empty released_unconsumed_inputs when 1 wrapper is expected.
/// Act: execute reconcile_redirect on happy path and follow-up retry (both under capture_reconcile), then on the store-error path and the empty-release custody mismatch path.
/// Assert: happy path resolves to Ok(ObservedServiceSettlement) carrying the exact released SingleUseWrapper and follow-up retry returns exact Err(IdempotencyStore(ReplayedFailure)) with matching replayed_outcome_record and store_refusal_kind == "replayed_failure"; store-error path returns exact Err(IdempotencyStore(_)) downcasting SyntheticStoreMemberError; empty-release path returns Err(CustodySlotMismatch { expected_slots: 1, actual_slots: 0 }).
#[test]
fn reconcile_settles_observed_service_state_with_single_use_release_and_handles_settle_errors()
-> Result<(), String> {
    // Arrange — happy path with real store substitute
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_descriptor = nonce.form_descriptor();
    let (store, fp) = make_in_flight_lapsed_store(&params, &payload, Some(nonce))?;
    let expected_observed_at = payload.reconcile_started_at_unix_millis.saturating_add(50);
    let observed_fact =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: expected_observed_at,
            observed_fact_bytes: b"npmrc-unchanged".to_vec(),
        })
        .map_err(|err| format!("{err}"))?;
    let start_millis = payload.idempotency_key.issued_at_unix_millis();
    let expected_granted_at = start_millis
        .saturating_add(
            params
                .store_plan_params
                .timing_policy()
                .lease_duration_millis(),
        )
        .saturating_add(1_000_u64);
    let expected_settled_at = payload
        .reconcile_started_at_unix_millis
        .max(expected_granted_at)
        .max(start_millis)
        .max(expected_observed_at);
    let expected_replayed_record = ObservedSettlementOutcomeRecord::try_new(
        ObservedSettlementOutcomeRecordConstructorParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key: payload.idempotency_key.into_stage_idempotency_key(),
            input_fingerprint: fp,
            deduplication_identity: None,
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial()
                .advance()
                .map_err(|err| format!("{err}"))?,
            settled_at_unix_millis: expected_settled_at,
            observed_settlement: observed_fact.clone(),
        },
    )
    .map_err(|err| format!("{err}"))?;
    let expected_retry_err = RedirectReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            observed_outcome: expected_replayed_record.clone(),
        }),
    ));
    let redirect_port = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::ObservedServiceState(
            Box::new(observed_fact),
        ))],
        Vec::new(),
    );
    let deps = make_deps_with_ports(redirect_port, store);

    // Act — happy path + follow-up retry
    let captured =
        capture_reconcile(|| reconcile_redirect(&deps, params.clone(), payload.clone()))?;
    let retry_captured =
        capture_reconcile(|| reconcile_redirect(&deps, params.clone(), payload.clone()))?;

    // Assert — happy path + follow-up retry
    match captured.outcome {
        Ok(RedirectReconcileOutcome::ObservedServiceSettlement(state)) => {
            assert_eq!(state.reclaimed_fencing_token.sequence(), 2_u64);
            assert_eq!(state.previous_lapsed_token, FencingToken::initial());
            assert_eq!(
                state.replay_disposition(),
                RedirectReplayDisposition::ValueRefusal
            );
            assert!(state.has_released_single_use());
            assert_eq!(state.released_single_use_form(), Some(expected_descriptor));
            let released = state.into_released_single_use();
            assert_eq!(released, Some(expected_nonce));
        }
        other => {
            return Err(format!(
                "expected Ok(ObservedServiceSettlement), observed {other:?}"
            ));
        }
    }
    assert!(
        !captured
            .events
            .iter()
            .any(|ev| ev.fields.contains_substring(TEST_SENTINEL_SECRET))
    );
    let retry_err = match retry_captured.outcome {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected ReplayedFailure error, observed {ok:?}")),
    };
    assert_eq!(retry_err, expected_retry_err);
    assert_eq!(
        retry_err.kind(),
        RedirectReconcileErrorKind::IdempotencyStore
    );
    assert_eq!(
        retry_err.replayed_outcome_record(),
        Some(&expected_replayed_record)
    );
    assert!(!retry_err.has_unconsumed_single_use());
    let retry_event = retry_captured
        .events
        .last()
        .ok_or_else(|| "missing retry outcome event".to_owned())?;
    assert_eq!(
        retry_event.fields.str_field("error_kind"),
        Some(RedirectReconcileErrorKind::IdempotencyStore.name())
    );
    assert_eq!(
        retry_event.fields.str_field("store_refusal_kind"),
        Some(IdempotencyStoreRefusalKind::ReplayedFailure.name())
    );

    // Arrange — IdempotencyStore settle error path
    let payload_err =
        build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload_err.idempotency_key.into_stage_idempotency_key();
    let resumed_resp = make_reclaimed_response_presence(&params, &payload_err, stage_key)?;
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE,
        }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_store_err = RedirectReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(SyntheticStoreMemberError {
                message: TEST_STORE_MEMBER_MESSAGE,
            }),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let scripted_store = ScriptedStorePort::new(vec![Ok(resumed_resp), Err(store_err)]);
    let observed_fact2 =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
            observed_at_unix_millis: payload_err.reconcile_started_at_unix_millis,
            observed_fact_bytes: Vec::new(),
        })
        .map_err(|err| format!("{err}"))?;
    let redirect_port2 = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::ObservedServiceState(
            Box::new(observed_fact2),
        ))],
        Vec::new(),
    );
    let deps_err = make_deps_with_ports(redirect_port2, scripted_store);

    // Act — IdempotencyStore settle error path
    let err_outcome = poll_ready(reconcile_redirect(&deps_err, params.clone(), payload_err))?;

    // Assert — IdempotencyStore settle error path
    let err = match err_outcome {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected IdempotencyStore error, observed {ok:?}")),
    };
    assert_eq!(err, expected_store_err);
    assert_eq!(
        err.find_source_in_chain::<SyntheticStoreMemberError>(),
        Some(&SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE
        })
    );

    // Arrange — empty released_unconsumed_inputs custody mismatch path
    let payload_mismatch =
        build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let mismatch_key = payload_mismatch
        .idempotency_key
        .into_stage_idempotency_key();
    let resumed_resp_mismatch =
        make_reclaimed_response_presence(&params, &payload_mismatch, mismatch_key)?;
    let settled_at = payload_mismatch.reconcile_started_at_unix_millis;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let empty_release_resp = IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
        build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: mismatch_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form,
            }),
            stage_key: Some(mismatch_key),
            settled_fencing_token: Some(
                FencingToken::initial()
                    .advance()
                    .map_err(|e| format!("{e}"))?,
            ),
            outcome_kind: Some(SettlementOutcomeKind::ObservedServiceSettlement),
            observed_fact_kind: Some(Some(ObservedSettlementFactKind::NoEffectObserved)),
            settled_at_unix_millis: Some(settled_at),
            retention_expires_at_unix_millis: Some(settled_at.saturating_add(60_000)),
            output_custody_confirmations: Some(Vec::new()),
            released_unconsumed_inputs: Some(RecoveredSingleUseInputs::from_custody_slots(
                Vec::new(),
            )),
        }),
    ));
    let scripted_store_mismatch =
        ScriptedStorePort::new(vec![Ok(resumed_resp_mismatch), Ok(empty_release_resp)]);
    let observed_fact3 =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: settled_at,
            observed_fact_bytes: Vec::new(),
        })
        .map_err(|err| format!("{err}"))?;
    let redirect_port3 = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::ObservedServiceState(
            Box::new(observed_fact3),
        ))],
        Vec::new(),
    );
    let deps_mismatch = make_deps_with_ports(redirect_port3, scripted_store_mismatch);

    // Act — empty released_unconsumed_inputs custody mismatch path
    let mismatch_outcome =
        poll_ready(reconcile_redirect(&deps_mismatch, params, payload_mismatch))?;

    // Assert — empty released_unconsumed_inputs custody mismatch path
    assert_eq!(
        mismatch_outcome,
        Err(RedirectReconcileError::CustodySlotMismatch {
            expected_slots: 1,
            actual_slots: 0,
        })
    );
    Ok(())
} // reconcile_settles_observed_service_state_with_single_use_release_and_handles_settle_errors
