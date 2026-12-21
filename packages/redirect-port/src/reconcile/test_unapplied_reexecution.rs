//! Unit tests for `UnappliedOnHost` re-execution, `ValueRefusal` `NoEffectObserved` settlement, non-value invoke propagation, output-receipt refusal, and output settlement in [`super::reconcile_redirect`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordConstructorParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStoreRefusalKind,
    PostCustodyEmittedOutputRefusalParams, PreCustodyMemberErrorParams, ReplayedFailureErrorParams,
};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseRenewedResponse};

use crate::declaration::{
    RedirectDeclarationError, RedirectOperationKind, RedirectOutputOverrides, build_redirect_output,
};
use crate::error::{
    RedirectDisposition, RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPostCustodyMemberErrorParams, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams,
    RedirectRefusalDetail, RedirectRefusalKind,
};
use crate::port::RedirectSettlementObservation;

use super::interface::{
    RedirectReconcileError, RedirectReconcileErrorKind, RedirectReconcileOutcome,
    RedirectReconcileOutcomeKind, RedirectRefusalSettlementError, RedirectRefusalSettlementFailure,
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

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-UNAPPLIED-INVOKE-VALUE-REFUSAL-SETTLED
/// Contract: when observe_settlement returns UnappliedOnHost and invoke returns ValueRefusal, reconcile_redirect settles data-only NoEffectObserved, attaches any store-released SingleUseWrapper by move onto RedirectError preserving its opaque MemberSource or LiveRefusalDetail, emits redirect_refusal_kind and store_refusal_kind on captured error events, and subsequent retries observe ReplayedFailure with zero single-use remaining.
/// Arrange: two real IdempotencyStorePortSubstitute instances with lapsed PresenceConfirmed leases: one where invoke returns ValueRefusal with SyntheticHostMemberError and one with LiveRefusalDetail::KeyPayloadMismatch.
/// Act: execute reconcile_redirect on both (capturing tracing telemetry on retry and LiveRefusalDetail) and re-run reconcile_redirect on the first store to verify idempotent replay.
/// Assert: both return exact Err(RedirectPort(_)) carrying the exact SingleUseWrapper with intact opaque member source / refusal detail, follow-up retry returns exact Err(IdempotencyStore(ReplayedFailure)) with matching replayed_outcome_record and has_unconsumed_single_use() == false, and captured error events report store_refusal_kind == "replayed_failure" and redirect_refusal_kind == "key_payload_mismatch".
#[test]
fn reconcile_settles_unapplied_value_refusal_and_attaches_released_single_use() -> Result<(), String>
{
    // Arrange — MemberSource ValueRefusal
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_nonce1 = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_descriptor = nonce.form_descriptor();
    let (store1, fp1) = make_in_flight_lapsed_store(&params, &payload, Some(nonce))?;
    let start_millis = payload.idempotency_key.issued_at_unix_millis();
    let expected_granted_at = start_millis
        .saturating_add(
            params
                .store_plan_params
                .timing_policy()
                .lease_duration_millis(),
        )
        .saturating_add(1_000_u64);
    let expected_base_settled_at = payload
        .reconcile_started_at_unix_millis
        .max(expected_granted_at)
        .max(start_millis);
    let expected_no_effect =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: expected_base_settled_at,
            observed_fact_bytes: Vec::new(),
        })
        .map_err(|err| format!("{err}"))?;
    let expected_replayed_record = ObservedSettlementOutcomeRecord::try_new(
        ObservedSettlementOutcomeRecordConstructorParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key: payload.idempotency_key.into_stage_idempotency_key(),
            input_fingerprint: fp1,
            deduplication_identity: None,
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial()
                .advance()
                .map_err(|err| format!("{err}"))?,
            settled_at_unix_millis: expected_base_settled_at,
            observed_settlement: expected_no_effect,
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
    let member_refusal =
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(SyntheticHostMemberError {
                message: TEST_HOST_MEMBER_MESSAGE,
            }),
            unconsumed_single_use: None,
        });
    let expected_err1_outer = RedirectReconcileError::RedirectPort(Box::new(
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(SyntheticHostMemberError {
                message: TEST_HOST_MEMBER_MESSAGE,
            }),
            unconsumed_single_use: None,
        }),
    ));
    let redirect_port1 = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::UnappliedOnHost)],
        vec![Err(member_refusal)],
    );
    let deps1 = make_deps_with_ports(redirect_port1.clone(), store1);

    // Act — MemberSource ValueRefusal + follow-up retry
    let first = poll_ready(reconcile_redirect(&deps1, params.clone(), payload.clone()))?;
    let retry_captured =
        capture_reconcile(|| reconcile_redirect(&deps1, params.clone(), payload.clone()))?;

    // Assert — MemberSource ValueRefusal
    let err1 = match first {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected RedirectPort error, observed {ok:?}")),
    };
    assert_eq!(err1.kind(), RedirectReconcileErrorKind::RedirectPort);
    assert!(err1.has_unconsumed_single_use());
    assert_eq!(err1.unconsumed_single_use_form(), Some(expected_descriptor));
    assert_eq!(
        err1.find_source_in_chain::<SyntheticHostMemberError>(),
        Some(&SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE
        })
    );
    assert_eq!(redirect_port1.invoke_call_count(), 1);
    assert_eq!(
        redirect_port1.recorded_invoke_params()[0]
            .reclaimed_lease_token
            .map(FencingToken::sequence),
        Some(2_u64)
    );
    let split1 = err1.take_unconsumed_single_use();
    assert_eq!(split1.error, expected_err1_outer);
    assert_eq!(split1.unconsumed_single_use, Some(expected_nonce1));

    let retry_err = match retry_captured.outcome {
        Err(e) => e,
        Ok(ok) => {
            return Err(format!(
                "expected ReplayedFailure on retry, observed {ok:?}"
            ));
        }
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
    assert_eq!(
        retry_err
            .idempotency_store_error()
            .and_then(|e| e.instrumentation_summary().refusal_kind),
        Some(IdempotencyStoreRefusalKind::ReplayedFailure)
    );
    let retry_event = retry_captured
        .events
        .last()
        .ok_or_else(|| "missing retry error event".to_owned())?;
    assert_eq!(
        retry_event.fields.str_field("store_refusal_kind"),
        Some(IdempotencyStoreRefusalKind::ReplayedFailure.name())
    );

    // Arrange — LiveRefusalDetail ValueRefusal
    let nonce2 = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_nonce2 = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let (store2, _fp2) = make_in_flight_lapsed_store(&params, &payload, Some(nonce2))?;
    let live_refusal =
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            detail: RedirectLiveRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use: None,
        });
    let expected_err2_outer = RedirectReconcileError::RedirectPort(Box::new(
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            detail: RedirectLiveRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use: None,
        }),
    ));
    let redirect_port2 = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::UnappliedOnHost)],
        vec![Err(live_refusal)],
    );
    let deps2 = make_deps_with_ports(redirect_port2, store2);

    // Act — LiveRefusalDetail ValueRefusal
    let second_captured = capture_reconcile(|| reconcile_redirect(&deps2, params, payload))?;

    // Assert — LiveRefusalDetail ValueRefusal
    let err2 = match second_captured.outcome {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected RedirectPort error, observed {ok:?}")),
    };
    assert!(err2.has_unconsumed_single_use());
    assert_eq!(
        err2.redirect_error()
            .and_then(RedirectError::refusal_detail),
        Some(&RedirectRefusalDetail::KeyPayloadMismatch)
    );
    let split2 = err2.take_unconsumed_single_use();
    assert_eq!(split2.error, expected_err2_outer);
    assert_eq!(split2.unconsumed_single_use, Some(expected_nonce2));
    let err2_event = second_captured
        .events
        .last()
        .ok_or_else(|| "missing live refusal error event".to_owned())?;
    assert_eq!(
        err2_event.fields.str_field("error_kind"),
        Some(RedirectReconcileErrorKind::RedirectPort.name())
    );
    assert_eq!(
        err2_event.fields.str_field("redirect_disposition"),
        Some(RedirectDisposition::ValueRefusal.name())
    );
    assert_eq!(
        err2_event.fields.str_field("redirect_refusal_kind"),
        Some(RedirectRefusalKind::KeyPayloadMismatch.name())
    );
    Ok(())
} // reconcile_settles_unapplied_value_refusal_and_attaches_released_single_use

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-UNAPPLIED-INVOKE-VALUE-REFUSAL-SETTLE-FAILED
/// Contract: when invoke returns ValueRefusal and subsequent NoEffectObserved SettleStageOutcome fails, reconcile_redirect returns exact RefusalSettlement preserving BOTH the adapter ValueRefusal (and its opaque source) AND the secondary store error (and its opaque source).
/// Arrange: ScriptedStorePort returning ReclaimedInFlight followed by SyntheticStoreMemberError on SettleStageOutcome, paired with ScriptedRedirectPort returning UnappliedOnHost then ValueRefusal(SyntheticHostMemberError).
/// Act: execute reconcile_redirect.
/// Assert: resolves to exact Err(RefusalSettlement(_)) where find_source_in_chain downcasts BOTH SyntheticHostMemberError and SyntheticStoreMemberError intact.
#[test]
fn reconcile_preserves_both_errors_when_refusal_settlement_fails() -> Result<(), String> {
    // Arrange
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let resumed_resp = make_reclaimed_response_presence(&params, &payload, stage_key)?;
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE,
        }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let scripted_store = ScriptedStorePort::new(vec![Ok(resumed_resp), Err(store_err)]);
    let host_refusal = RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
        disposition: RedirectPreEffectDisposition::ValueRefusal,
        member_source: Box::new(SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE,
        }),
        unconsumed_single_use: None,
    });
    let expected_err =
        RedirectReconcileError::RefusalSettlement(Box::new(RedirectRefusalSettlementFailure {
            redirect_error: RedirectError::from_pre_effect_member(
                RedirectPreEffectMemberErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    member_source: Box::new(SyntheticHostMemberError {
                        message: TEST_HOST_MEMBER_MESSAGE,
                    }),
                    unconsumed_single_use: None,
                },
            ),
            settlement_error: RedirectRefusalSettlementError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(SyntheticStoreMemberError {
                        message: TEST_STORE_MEMBER_MESSAGE,
                    }),
                    unconsumed_single_use_slots: Vec::new(),
                }),
            )),
        }));
    let redirect_port = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::UnappliedOnHost)],
        vec![Err(host_refusal)],
    );
    let deps = make_deps_with_ports(redirect_port, scripted_store);

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    let err = match outcome {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected RefusalSettlement, observed {ok:?}")),
    };
    assert_eq!(err, expected_err);
    assert_eq!(err.kind(), RedirectReconcileErrorKind::RefusalSettlement);
    assert_eq!(
        err.find_source_in_chain::<SyntheticHostMemberError>(),
        Some(&SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE
        })
    );
    assert_eq!(
        err.find_source_in_chain::<SyntheticStoreMemberError>(),
        Some(&SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE
        })
    );
    Ok(())
} // reconcile_preserves_both_errors_when_refusal_settlement_fails

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-UNAPPLIED-INVOKE-NON-VALUE-ERROR-PROPAGATED
/// Contract: when observe_settlement returns UnappliedOnHost and invoke returns PreEffectFailure, SettledPostEffectFailure, or AmbiguousInFlightFailure, reconcile_redirect writes zero outcome record to the store and propagates RedirectError unchanged.
/// Arrange: three ScriptedStorePort instances returning ReclaimedInFlight (verifying call_count == 1 so SettleStageOutcome is never called) paired with invoke returning PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: execute reconcile_redirect on all three dispositions.
/// Assert: each returns exact Err(RedirectPort(_)) with matching disposition and opaque host member source, and store call_count remains 1 (zero SettleStageOutcome calls).
#[test]
fn reconcile_propagates_non_value_invoke_errors_without_settling_store() -> Result<(), String> {
    // Arrange
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let cases = [
        (
            RedirectDisposition::PreEffectFailure,
            RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                member_source: Box::new(SyntheticHostMemberError {
                    message: TEST_HOST_MEMBER_MESSAGE,
                }),
                unconsumed_single_use: None,
            }),
            RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                member_source: Box::new(SyntheticHostMemberError {
                    message: TEST_HOST_MEMBER_MESSAGE,
                }),
                unconsumed_single_use: None,
            }),
        ),
        (
            RedirectDisposition::SettledPostEffectFailure,
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                member_source: Box::new(SyntheticHostMemberError {
                    message: TEST_HOST_MEMBER_MESSAGE,
                }),
            }),
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                member_source: Box::new(SyntheticHostMemberError {
                    message: TEST_HOST_MEMBER_MESSAGE,
                }),
            }),
        ),
        (
            RedirectDisposition::AmbiguousInFlightFailure,
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(SyntheticHostMemberError {
                    message: TEST_HOST_MEMBER_MESSAGE,
                }),
            }),
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(SyntheticHostMemberError {
                    message: TEST_HOST_MEMBER_MESSAGE,
                }),
            }),
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (expected_disp, invoke_err, expected_err) in cases {
        let resumed_resp = make_reclaimed_response_presence(&params, &payload, stage_key)?;
        let store_port = ScriptedStorePort::new(vec![Ok(resumed_resp)]);
        let redirect_port = ScriptedRedirectPort::new(
            vec![Ok(RedirectSettlementObservation::UnappliedOnHost)],
            vec![Err(invoke_err)],
        );
        let deps = make_deps_with_ports(redirect_port, store_port.clone());
        let outcome = poll_ready(reconcile_redirect(&deps, params.clone(), payload.clone()))?;
        outcomes.push((
            expected_disp,
            expected_err,
            outcome,
            store_port.call_count(),
        ));
    }

    // Assert
    for (expected_disp, expected_err, outcome, store_calls) in outcomes {
        let err = match outcome {
            Err(e) => e,
            Ok(ok) => return Err(format!("expected RedirectPort error, observed {ok:?}")),
        };
        assert_eq!(
            err,
            RedirectReconcileError::RedirectPort(Box::new(expected_err))
        );
        assert_eq!(err.kind(), RedirectReconcileErrorKind::RedirectPort);
        assert_eq!(
            err.redirect_error().map(RedirectError::disposition),
            Some(expected_disp)
        );
        assert_eq!(
            err.find_source_in_chain::<SyntheticHostMemberError>(),
            Some(&SyntheticHostMemberError {
                message: TEST_HOST_MEMBER_MESSAGE
            })
        );
        assert_eq!(store_calls, 1);
    }
    Ok(())
} // reconcile_propagates_non_value_invoke_errors_without_settling_store

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-UNAPPLIED-INVOKE-OUTPUT-RECEIPT-REFUSAL
/// Contract: when invoke returns a non-conformant RedirectOutput after UnappliedOnHost, reconcile_redirect refuses settling the store and returns exact EmittedOutputReceipt.
/// Arrange: ScriptedStorePort returning ReclaimedInFlight paired with ScriptedRedirectPort returning UnappliedOnHost then an output with mismatched operation FinalizeRedirect.
/// Act: execute reconcile_redirect.
/// Assert: returns exact Err(EmittedOutputReceipt(OutputOperationMismatch)) and store call_count remains 1 (zero SettleStageOutcome calls).
#[test]
fn reconcile_refuses_non_conformant_reexecuted_output_without_settling_store() -> Result<(), String>
{
    // Arrange
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let resumed_resp = make_reclaimed_response_presence(&params, &payload, stage_key)?;
    let store_port = ScriptedStorePort::new(vec![Ok(resumed_resp)]);
    let bad_output = build_redirect_output(RedirectOutputOverrides {
        operation: Some(RedirectOperationKind::FinalizeRedirect),
        active_scope_form: Some(payload.input_slot_forms.scope_target),
        backup_snapshot: None,
    });
    let redirect_port = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::UnappliedOnHost)],
        vec![Ok(bad_output)],
    );
    let deps = make_deps_with_ports(redirect_port, store_port.clone());

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(RedirectReconcileError::EmittedOutputReceipt(Box::new(
            RedirectDeclarationError::OutputOperationMismatch {
                expected_operation: RedirectOperationKind::BackupAndApply,
                actual_operation: RedirectOperationKind::FinalizeRedirect,
            }
        )))
    );
    assert_eq!(store_port.call_count(), 1);
    Ok(())
} // reconcile_refuses_non_conformant_reexecuted_output_without_settling_store

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-UNAPPLIED-INVOKE-OUTPUT-SETTLED, BRANCH-RECONCILE-UNAPPLIED-INVOKE-SETTLE-ERROR
/// Contract: when observe_settlement returns UnappliedOnHost and invoke returns a conformant RedirectOutput, reconcile_redirect commits V1 OutputProducts to the store under the reclaimed FencingToken and returns Ok(ReExecutedHostOutput), and surfaces SettleStageOutcome IdempotencyStore errors intact.
/// Arrange: (1) real IdempotencyStorePortSubstitute with lapsed PresenceConfirmed lease, UnappliedOnHost observation, and conformant invoke output; (2) scripted store returning ReclaimedInFlight then mismatched StageLeaseRenewed on SettleStageOutcome rejected by call_idempotency_store.
/// Act: execute reconcile_redirect on both setups (capturing tracing telemetry on the happy path) and re-run reconcile_redirect on the real store to confirm settled replay.
/// Assert: happy path returns Ok(ReExecutedHostOutput) with active_fencing_token == 2, previous_lapsed_token == Some(1), span/lease/outcome events emitted cleanly, follow-up replay returns Ok(ReplayedOutput), and error path returns exact Err(IdempotencyStore(emitted_output_refusal)).
#[test]
fn reconcile_reexecutes_unapplied_host_and_settles_or_surfaces_settle_error() -> Result<(), String>
{
    // Arrange — happy path
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let (store, _fp) = make_in_flight_lapsed_store(&params, &payload, Some(nonce))?;
    let expected_output = make_valid_key_aligned_output(&params, &payload);
    let redirect_port = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::UnappliedOnHost)],
        vec![Ok(expected_output.clone())],
    );
    let deps = make_deps_with_ports(redirect_port.clone(), store);

    // Act — happy path + follow-up replay
    let captured =
        capture_reconcile(|| reconcile_redirect(&deps, params.clone(), payload.clone()))?;
    let replay = poll_ready(reconcile_redirect(&deps, params.clone(), payload.clone()))?;

    // Assert — happy path
    match captured.outcome {
        Ok(RedirectReconcileOutcome::ReExecutedHostOutput(rec)) => {
            assert_eq!(rec.output, expected_output);
            assert_eq!(rec.active_fencing_token.sequence(), 2_u64);
            assert_eq!(rec.previous_lapsed_token, Some(FencingToken::initial()));
        }
        other => {
            return Err(format!(
                "expected Ok(ReExecutedHostOutput), observed {other:?}"
            ));
        }
    }
    assert_eq!(redirect_port.observe_call_count(), 1);
    assert_eq!(redirect_port.invoke_call_count(), 1);
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == "redirect_reconcile")
    );
    assert!(captured.events.iter().any(|ev| {
        ev.fields.str_field("governed_setting") == Some("timing_policy.lease_duration_millis")
    }));
    let ok_event = captured
        .events
        .last()
        .ok_or_else(|| "missing outcome event".to_owned())?;
    assert_eq!(
        ok_event.fields.str_field("outcome_kind"),
        Some(RedirectReconcileOutcomeKind::ReExecutedHostOutput.name())
    );
    assert!(
        !captured
            .events
            .iter()
            .any(|ev| ev.fields.contains_substring(TEST_SENTINEL_SECRET))
    );
    match replay {
        Ok(RedirectReconcileOutcome::ReplayedOutput(rec)) => {
            assert_eq!(rec.output, expected_output);
            assert_eq!(rec.active_fencing_token.sequence(), 2_u64);
            assert_eq!(rec.previous_lapsed_token, None);
        }
        other => {
            return Err(format!("expected Ok(ReplayedOutput), observed {other:?}"));
        }
    }

    // Arrange — settle error path
    let payload_err =
        build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload_err.idempotency_key.into_stage_idempotency_key();
    let resumed_resp = make_reclaimed_response_presence(&params, &payload_err, stage_key)?;
    let wrong_settle_output =
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: stage_key.scope_kind(),
            },
            stage_key,
            active_fencing_token: FencingToken::initial()
                .advance()
                .map_err(|err| format!("{err}"))?,
            renewed_at_unix_millis: payload_err.reconcile_started_at_unix_millis,
            lease_expires_at_unix_millis: payload_err
                .reconcile_started_at_unix_millis
                .saturating_add(5_000),
        }));
    let scripted_store = ScriptedStorePort::new(vec![Ok(resumed_resp), Ok(wrong_settle_output)]);
    let redirect_port2 = ScriptedRedirectPort::new(
        vec![Ok(RedirectSettlementObservation::UnappliedOnHost)],
        vec![Ok(expected_output)],
    );
    let deps_err = make_deps_with_ports(redirect_port2, scripted_store);

    // Act — settle error path
    let err_outcome = poll_ready(reconcile_redirect(&deps_err, params, payload_err))?;

    // Assert — settle error path
    assert_eq!(
        err_outcome,
        Err(RedirectReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                PostCustodyEmittedOutputRefusalParams {
                    disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    declaration_error: None,
                },
            )
        )))
    );
    Ok(())
} // reconcile_reexecutes_unapplied_host_and_settles_or_surfaces_settle_error
