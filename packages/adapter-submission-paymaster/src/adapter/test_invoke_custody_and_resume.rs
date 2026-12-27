//! One-behavior-per-test unit tests for `BRANCH-INVOKE-IDEMPOTENCY-CUSTODY-OR-REPLAY` and transport retry/timeout handling.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyStoreInputForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::{
    TlsProfileDescriptorConstructorParamsOverrides, build_tls_profile_descriptor,
};
use submission_port::declaration::{
    SubmissionIdentifier, SubmissionOperationKind, SubmissionPaymentClassForm,
};
use submission_port::error::{
    SubmissionDisposition, SubmissionRecoveryAction, SubmissionRefusalDetail,
};
use submission_port::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionKeyedRequest, SubmissionPortParams,
    SubmissionPortPayload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{
    PaymasterFailureCategory, PaymasterInnerFamily, PaymasterSubmissionError,
    PaymasterWireFaultKind,
};
use crate::settings::{
    PaymasterRetryBackoffPolicyOverrides, PaymasterSubmissionSettingsOverrides,
    build_paymaster_retry_backoff_policy, build_paymaster_submission_settings,
};

use super::custody::acquire_custody_lease;
use super::interface::TestTransportFn;
use super::test::{
    build_test_inner_deps, conforming_test_transport, make_base_fresh_input, make_base_plan,
    make_exec_key, run_async,
};
use super::{
    PaymasterSubmissionAdapter, PaymasterSubmissionAdapterParamsOverrides,
    build_paymaster_submission_adapter_params,
};

/// Covers: XA-03@v3, XA-04, RO-04, BRANCH-INVOKE-IDEMPOTENCY-CUSTODY-OR-REPLAY
/// Contract: pre-custody KeyPayloadMismatch from idempotency-store-port wraps IdempotencyStoreError unchanged in PaymasterSubmissionError and recovers the exact SignedIntentProduct in constant time.
/// Arrange: adapter with stage key 0x61 already settled for nonce 1, plus a fresh nonce 2 intent reusing stage key 0x61 and an identical expected SignedIntentProduct copy.
/// Act: invoke SubmitIntent reusing stage key 0x61 with the distinct nonce 2 payload.
/// Assert: returns ValueRefusal, downcasts to PaymasterSubmissionError with InnerFamily(IdempotencyStore) and preserved IdempotencyStoreError, and recovers exact SignedIntentProduct.
#[test]
fn invoke_idempotency_pre_custody_mismatch_recovers_signed_intent() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let key = make_exec_key(0x61);
        let (first, _) = make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 500);
        let _ = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: plan.clone(),
                },
                SubmissionPortPayload {
                    idempotency_key: key,
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(first),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("initial submit must succeed: {err}"));
        let (second, _) = make_base_fresh_input(IntentActionKind::Grant, 2, 4_200_000_000, 500);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 2, 4_200_000_000, 500);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: key,
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(second),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("key payload mismatch must fail"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(downcast.category(), PaymasterFailureCategory::InnerFamily);
        assert_eq!(
            downcast.inner_family(),
            Some(PaymasterInnerFamily::IdempotencyStore)
        );
        assert!(downcast.idempotency_store_error().is_some());
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
    });
} // invoke_idempotency_pre_custody_mismatch_recovers_signed_intent

/// Covers: XA-03@v3, RO-04, BRANCH-INVOKE-IDEMPOTENCY-CUSTODY-OR-REPLAY
/// Contract: resuming a settled SubmitIntent by key replays the previously settled SubmissionReceipt without issuing a second outbound transport exchange.
/// Arrange: adapter with transport call counter, one settled Fresh SubmitIntent on stage key 0x62, and a ResumeByKey payload for the same stage key.
/// Act: invoke SubmitIntent with ResumeByKey on stage key 0x62.
/// Assert: returns the exact same SubmissionOutput::Receipt as the initial submission and transport call count remains 1.
#[test]
fn invoke_idempotency_settled_positive_replay_returns_recorded_receipt() {
    run_async(async {
        // Arrange
        let transport_calls = Arc::new(AtomicU8::new(0));
        let calls_clone = Arc::clone(&transport_calls);
        let base_transport = conforming_test_transport();
        let counting_transport: TestTransportFn = Arc::new(move |req, op, ns| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            base_transport(req, op, ns)
        });
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(counting_transport);
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let key = make_exec_key(0x62);
        let (fresh, dedup_key) =
            make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 500);
        let first_out = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: plan.clone(),
                },
                SubmissionPortPayload {
                    idempotency_key: key,
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("initial submit must succeed: {err}"));
        let tls_profile =
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());

        // Act
        let replayed_out = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: key,
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                        deduplication_key: dedup_key,
                        tls_profile,
                    }),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("settled replay must succeed: {err}"));

        // Assert
        assert_eq!(replayed_out, first_out);
        assert_eq!(transport_calls.load(Ordering::SeqCst), 1);
    });
} // invoke_idempotency_settled_positive_replay_returns_recorded_receipt

/// Covers: XA-03@v3, XA-04, RO-04, BRANCH-INVOKE-IDEMPOTENCY-CUSTODY-OR-REPLAY
/// Contract: replaying a stage key settled with ObservedSettlement maps to SubmissionError::from_typed_refusal(SettledPostEffectFailure, ReplayedFailure) carrying zero single-use wrapper.
/// Arrange: adapter whose idempotency store has stage key 0x63 acquired and settled with an ObservedServiceSettlement(RevertedOnServiceState).
/// Act: invoke SubmitIntent with ResumeByKey on stage key 0x63.
/// Assert: returns SettledPostEffectFailure with Paymaster identifier, InspectObservedSettlement recovery action, ReplayedFailure detail carrying RevertedOnServiceState, and None unconsumed signed intent.
#[test]
fn invoke_idempotency_settled_observed_settlement_returns_replayed_failure() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let key = make_exec_key(0x63);
        let stage_key = key.into_stage_idempotency_key();
        let (fresh, dedup_key) =
            make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 500);
        let (lease_out, fp) = acquire_custody_lease(
            &adapter,
            SubmissionOperationKind::SubmitIntent,
            stage_key,
            1_700_000_000_000,
            &dedup_key,
            None,
            fresh.signed_intent,
        )
        .await
        .unwrap_or_else(|err| unreachable!("lease acquire must succeed: {err}"));
        let fence = match lease_out {
            IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
                StageLeaseAcquisitionDecision::SettledReplay(_) => unreachable!(),
            },
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => unreachable!(),
        };
        let observation =
            ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                observed_at_unix_millis: 1_700_000_000_050,
                observed_fact_bytes: vec![0xDE, 0xAD],
            })
            .unwrap_or_else(|err| unreachable!("valid observation: {err}"));
        let envelope =
            SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token: fence,
                settled_at_unix_millis: 1_700_000_000_100,
                payload: SettlementOutcomePayload::ObservedSettlement(observation),
            })
            .unwrap_or_else(|err| unreachable!("valid envelope: {err}"));
        let obs_form =
            IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                arm_form: IdempotencyOutcomeArmForm::ObservedSettlement {
                    allowed_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                },
            })
            .unwrap_or_else(|err| unreachable!("valid obs form: {err}"));
        let outcome_record =
            IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                namespace: adapter.idempotency_store_plan_params.namespace().clone(),
                stage_key,
                input_fingerprint: fp,
                deduplication_identity: None,
                envelope,
                output_slot_declarations: Vec::new(),
            })
            .unwrap_or_else(|err| unreachable!("valid outcome record: {err}"));
        let _ = call_idempotency_store(
            &adapter.deps.idempotency_store,
            IdempotencyStoreCallParams {
                identifier: adapter.idempotency_store_identifier,
                plan_params: adapter.idempotency_store_plan_params.clone(),
            },
            IdempotencyStoreCallPayload {
                execution_context: IdempotencyCallExecutionContext {
                    run_key: stage_key,
                    call_started_at_unix_millis: 1_700_000_000_100,
                },
                operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: obs_form.clone(),
                    observed_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                },
                store_payload: IdempotencyStorePayload {
                    input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                        scope_kind: stage_key.scope_kind(),
                        record_version: SettlementOutcomeRecordVersion::V1,
                        outcome_form: obs_form,
                        observed_fact_kind: Some(
                            ObservedSettlementFactKind::RevertedOnServiceState,
                        ),
                    },
                    input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                        SettleStageOutcomeRequest {
                            fencing_token: fence,
                            outcome_record,
                            single_use_output_custody: Vec::new(),
                        },
                    )),
                },
            },
        )
        .await
        .unwrap_or_else(|err| unreachable!("settle observed failure must succeed: {err}"));
        let tls_profile =
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: key,
                    fencing_token: Some(fence),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                        deduplication_key: dedup_key,
                        tls_profile,
                    }),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("settled ObservedSettlement must replay as error"));

        // Assert
        assert_eq!(
            err.disposition(),
            SubmissionDisposition::SettledPostEffectFailure
        );
        assert_eq!(err.identifier(), Some(SubmissionIdentifier::Paymaster));
        assert_eq!(
            err.recovery_action(),
            SubmissionRecoveryAction::InspectObservedSettlement
        );
        assert!(matches!(
            err.refusal_detail(),
            Some(SubmissionRefusalDetail::ReplayedFailure { outcome })
                if outcome.observation().fact_kind()
                    == ObservedSettlementFactKind::RevertedOnServiceState
        ));
        assert!(err.into_unconsumed_signed_intent().is_none());
    });
} // invoke_idempotency_settled_observed_settlement_returns_replayed_failure

/// Covers: RO-01@v3, LC-13@v3, XA-04, XA-11@v2, RO-04, RO-05, BRANCH-INVOKE-SUBMIT-TRANSPORT-OR-AMBIGUOUS-FAILURE
/// Contract: invoke retries transient HTTP rejections via clock wait, classifies post-broadcast timeout as AmbiguousInFlightFailure, and emits retry and call_deadline_millis telemetry events.
/// Arrange: adapter with max_retry_attempts = 2, transport returning HttpStatusRejected then RequestTimedOut, and armed telemetry-capture guard.
/// Act: invoke SubmitIntent with Fresh envelope.
/// Assert: returns AmbiguousInFlightFailure after 2 attempts with None unconsumed signed intent, and captures max_retry_attempts_key and call_deadline_millis events.
#[test]
fn invoke_submit_retries_http_rejection_and_classifies_timeout_ambiguous() {
    run_async(async {
        // Arrange
        let retry_policy =
            build_paymaster_retry_backoff_policy(PaymasterRetryBackoffPolicyOverrides {
                max_retry_attempts: Some(2),
                initial_backoff_millis: Some(50),
                max_backoff_millis: Some(200),
                ..Default::default()
            });
        let settings = build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides {
            retry_backoff: Some(retry_policy),
            ..Default::default()
        });
        let params =
            build_paymaster_submission_adapter_params(PaymasterSubmissionAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            });
        let attempts = Arc::new(AtomicU8::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let timeout_transport: TestTransportFn = Arc::new(move |_, _, _| {
            let count = attempts_clone.fetch_add(1, Ordering::SeqCst);
            if count == 0 {
                Err(PaymasterWireFaultKind::HttpStatusRejected)
            } else {
                Err(PaymasterWireFaultKind::RequestTimedOut)
            }
        });
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(timeout_transport);
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_submission_paymaster::adapter".to_owned()],
            max_records: 128,
        });
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let (fresh, _) = make_base_fresh_input(IntentActionKind::Grant, 10, 4_200_000_000, 500);

        // Act
        let ambig_err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x41),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("timeout after retry must fail"));
        let captured = guard.finish();

        // Assert
        assert_eq!(
            ambig_err.disposition(),
            SubmissionDisposition::AmbiguousInFlightFailure
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(ambig_err.into_unconsumed_signed_intent().is_none());
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("max_retry_attempts_key") == Some("max_retry_attempts"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting_key") == Some("call_deadline_millis"))
        );
    });
} // invoke_submit_retries_http_rejection_and_classifies_timeout_ambiguous
