//! Unit tests covering `QueryReceipt` settlement, canonicalization, pending, observed refusal, `Absent` `SettleNoEffectObserved`, `Absent` `RerunUnderDeduplicationKey` (receipt, pending, refusal, stripped single-use error, unexpected `Absent`), and `tracing` span/event instrumentation.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeRecordVersion, build_observed_service_settlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};

use crate::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptConstructorParamsOverrides, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams, SubmissionReceiptViewOverrides, SubmissionSettlementStatus,
    build_submission_member_declaration, build_submission_plan_parameters,
    build_submission_receipt, build_submission_receipt_view,
};
use crate::error::{
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
};
use crate::port::{
    SubmissionAbsentStatus, SubmissionObservedRefusal, SubmissionOutput, SubmissionPendingStatus,
};

use super::super::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileError, SubmissionReconcileOutcome,
    SubmissionReconcileOutcomeKind, SubmissionReconcileParamsOverrides,
    build_submission_reconcile_params, reconcile_submission_lapsed_lease,
};
use super::harness::{
    INITIAL_STORE_TIME_MILLIS, LEASE_LAPSE_ADVANCE_MILLIS, ScriptedSubmissionPort,
    advance_store_clock, block_on_future, build_aligned_base_signed_intent_and_dedup,
    build_compensable_member_declaration, build_default_reconcile_deps,
    build_reconcile_fixture_params_and_payload, build_store_substitute_and_deps,
    chain_intent_dedup_identity, seed_in_flight_stage,
};
use super::tracing_harness::with_captured_telemetry;

/// Covers: XA-03, LC-13, X33, BRANCH-RECONCILE-QUERY-RECEIPT-SETTLED
/// Contract: reconcile_submission_lapsed_lease canonicalizes ConfirmedSettlement receipts onto OnChainCommit on Terminal plans, persists OutputProducts via SettleStageOutcome under the advanced FencingToken, emits lease/retention setting events and submission_reconcile span fields, and refuses non-conforming receipts.
/// Arrange: lapsed IdempotencyStorePortSubstitute stage and ScriptedSubmissionPort returning ConfirmedSettlement on QueryReceipt; plus a second case returning a tier below minimum_confirmation_tier.
/// Act: invoke reconcile_submission_lapsed_lease under with_captured_telemetry for the valid case and directly for the low-tier refusal.
/// Assert: valid case yields SettledFromQueryReceipt with canonical OnChainCommit ConfirmedAtTier receipt, advanced FencingToken, submission_reconcile span with required attributes, and lease/retention setting events; low-tier case returns PortReceiptTierBelowMinimum.
#[test]
fn query_receipt_canonicalizes_confirmed_settlement_settles_store_and_emits_telemetry() {
    // Arrange
    let (signed_intent, dedup) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 51);
    let plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            minimum_confirmation_tier: Some(SettlementTierIdentifier::Soft),
            ..Default::default()
        });
    let call_started_at = INITIAL_STORE_TIME_MILLIS + LEASE_LAPSE_ADVANCE_MILLIS;
    let (params, payload) =
        build_reconcile_fixture_params_and_payload(plan, dedup.clone(), call_started_at);
    let (sub, store_deps) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(signed_intent),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub, LEASE_LAPSE_ADVANCE_MILLIS);

    let confirmed_receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
        view: Some(build_submission_receipt_view(
            SubmissionReceiptViewOverrides {
                identifier: Some(SubmissionIdentifier::SelfFunded),
                funding_mode: Some(SubmissionFundingMode::SelfFunded),
                finality_mode: Some(SubmissionFinalityMode::Resumable),
                settlement_status: Some(SubmissionSettlementStatus::ConfirmedAtTier),
                settlement_tier: Some(SettlementTierIdentifier::Settled),
                deduplication_key: Some(dedup.clone()),
                settled_at_unix_millis: Some(call_started_at + 400),
                ..Default::default()
            },
        )),
    });
    let port = ScriptedSubmissionPort::new(vec![Ok(SubmissionOutput::Receipt(confirmed_receipt))]);
    let decl = build_submission_member_declaration(Default::default());
    let deps = build_default_reconcile_deps(port.clone(), decl.clone(), store_deps);

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_submission_lapsed_lease(
            &deps,
            params.clone(),
            payload.clone(),
        ))
    });
    let outcome = result.expect("QueryReceipt ConfirmedSettlement settles cleanly");

    // Assert
    assert_eq!(
        outcome.outcome_kind(),
        SubmissionReconcileOutcomeKind::SettledFromQueryReceipt
    );
    let SubmissionReconcileOutcome::SettledFromQueryReceipt(settled) = outcome else {
        panic!("expected SettledFromQueryReceipt");
    };
    let decoded = settled
        .receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::OnChainCommit,
        })
        .expect("canonicalized OnChainCommit receipt decodes");
    assert_eq!(
        decoded.settlement_status,
        SubmissionSettlementStatus::ConfirmedAtTier
    );
    assert_eq!(decoded.settlement_tier, SettlementTierIdentifier::Settled);
    assert!(settled.active_fencing_token > settled.previous_lapsed_token);
    assert_eq!(port.recorded_calls().len(), 1);

    let span = telemetry
        .spans
        .iter()
        .find(|s| s.name == "submission_reconcile")
        .expect("submission_reconcile span recorded");
    assert_eq!(
        span.fields.get("run_key_scope").map(String::as_str),
        Some("saga_run")
    );
    assert_eq!(
        span.fields.get("stage_key_scope").map(String::as_str),
        Some("stage_execution")
    );
    assert_eq!(
        span.fields.get("member_identifier").map(String::as_str),
        Some("self_funded")
    );
    assert_eq!(
        span.fields.get("operation_kind").map(String::as_str),
        Some("submit_intent")
    );
    assert_eq!(
        span.fields.get("intent_nonce_counter").map(String::as_str),
        Some("51")
    );
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("setting").map(String::as_str)
            == Some("store_plan_params.timing_policy.lease_duration_millis")
    }));
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("setting").map(String::as_str)
            == Some("store_plan_params.timing_policy.retention_duration_millis")
    }));
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("outcome_kind").map(String::as_str) == Some("settled_from_query_receipt")
            && ev.get("duration_millis").map(String::as_str) == Some("400")
    }));

    // Low confirmation tier refusal
    let (intent_low, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 51);
    let (sub_low, store_deps_low) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_low,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(intent_low),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_low, LEASE_LAPSE_ADVANCE_MILLIS);
    let low_tier_receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
        view: Some(build_submission_receipt_view(
            SubmissionReceiptViewOverrides {
                identifier: Some(SubmissionIdentifier::SelfFunded),
                settlement_tier: Some(SettlementTierIdentifier::Included),
                deduplication_key: Some(dedup),
                settled_at_unix_millis: Some(call_started_at + 100),
                ..Default::default()
            },
        )),
    });
    let low_port =
        ScriptedSubmissionPort::new(vec![Ok(SubmissionOutput::Receipt(low_tier_receipt))]);
    let deps_low = build_default_reconcile_deps(low_port, decl, store_deps_low);
    let err_low = block_on_future(reconcile_submission_lapsed_lease(
        &deps_low, params, payload,
    ))
    .expect_err("tier below minimum refused");
    assert_eq!(
        err_low,
        SubmissionReconcileError::PortReceiptTierBelowMinimum {
            minimum_tier: SettlementTierIdentifier::Soft,
            actual_tier: SettlementTierIdentifier::Included,
        }
    );
} // query_receipt_canonicalizes_confirmed_settlement_settles_store_and_emits_telemetry

/// Covers: XA-03, LC-13, X33, BRANCH-RECONCILE-QUERY-PENDING
/// Contract: reconcile_submission_lapsed_lease returns StillPendingOnChain leaving the reclaimed lease open and emitting submission_plan_params.deadline_millis when QueryReceipt returns Pending, and refuses identity/deduplication mismatches.
/// Arrange: lapsed IdempotencyStorePortSubstitute stage and ScriptedSubmissionPort returning aligned SubmissionPendingStatus, plus a mismatched-identifier Pending case.
/// Act: invoke reconcile_submission_lapsed_lease under with_captured_telemetry for the valid case and directly for the mismatch case.
/// Assert: valid case returns StillPendingOnChain with deadline_millis setting event; mismatch case returns PortResponseIdentityMismatch.
#[test]
fn query_pending_keeps_lease_open_and_emits_deadline_setting_event() {
    // Arrange
    let (signed_intent, dedup) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 60);
    let plan = build_submission_plan_parameters(Default::default());
    let call_started_at = INITIAL_STORE_TIME_MILLIS + LEASE_LAPSE_ADVANCE_MILLIS;
    let (params, payload) =
        build_reconcile_fixture_params_and_payload(plan, dedup.clone(), call_started_at);
    let (sub, store_deps) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(signed_intent),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub, LEASE_LAPSE_ADVANCE_MILLIS);

    let pending_status = SubmissionPendingStatus {
        identifier: SubmissionIdentifier::SelfFunded,
        deduplication_key: dedup.clone(),
        observed_tier: Some(SettlementTierIdentifier::Included),
        observed_at_unix_millis: NonZeroU64::new(call_started_at + 250).expect("nonzero"),
    };
    let port =
        ScriptedSubmissionPort::new(vec![Ok(SubmissionOutput::Pending(pending_status.clone()))]);
    let decl = build_submission_member_declaration(Default::default());
    let deps = build_default_reconcile_deps(port, decl.clone(), store_deps);

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_submission_lapsed_lease(
            &deps,
            params.clone(),
            payload.clone(),
        ))
    });
    let outcome = result.expect("pending observation returns StillPendingOnChain");

    // Assert
    assert_eq!(
        outcome.outcome_kind(),
        SubmissionReconcileOutcomeKind::StillPendingOnChain
    );
    let SubmissionReconcileOutcome::StillPendingOnChain(pending) = outcome else {
        panic!("expected StillPendingOnChain");
    };
    assert_eq!(pending.pending_status, pending_status);
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("setting").map(String::as_str) == Some("submission_plan_params.deadline_millis")
    }));

    // Mismatched identifier refusal
    let (intent_bad, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 60);
    let (sub_bad, store_deps_bad) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_bad,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(intent_bad),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_bad, LEASE_LAPSE_ADVANCE_MILLIS);
    let bad_port = ScriptedSubmissionPort::new(vec![Ok(SubmissionOutput::Pending(
        SubmissionPendingStatus {
            identifier: SubmissionIdentifier::Paymaster,
            deduplication_key: dedup,
            observed_tier: None,
            observed_at_unix_millis: NonZeroU64::new(call_started_at + 100).expect("nonzero"),
        },
    ))]);
    let err_bad = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(bad_port, decl, store_deps_bad),
        params,
        payload,
    ))
    .expect_err("wrong pending identifier refused");
    assert_eq!(
        err_bad,
        SubmissionReconcileError::PortResponseIdentityMismatch {
            expected_identifier: SubmissionIdentifier::SelfFunded,
            actual_identifier: SubmissionIdentifier::Paymaster,
        }
    );
} // query_pending_keeps_lease_open_and_emits_deadline_setting_event

/// Covers: XA-03, LC-13, X33, BRANCH-RECONCILE-QUERY-OBSERVED-REFUSAL-SETTLED, BRANCH-RECONCILE-ABSENT-SETTLE-NO-EFFECT
/// Contract: reconcile_submission_lapsed_lease persists ObservedServiceSettlement on QueryReceipt ObservedRefusal or Absent + SettleNoEffectObserved, releasing the unconsumed SignedIntentProduct once by move solely on SubmitIntent + NoEffectObserved and releasing None on non-NoEffectObserved facts or non-SubmitIntent operations.
/// Arrange: three lapsed IdempotencyStorePortSubstitute stages: (1) SubmitIntent receiving QueryReceipt ObservedRefusal(DeadlineElapsedUnfulfilled), (2) SubmitIntent receiving QueryReceipt Absent under SettleNoEffectObserved, and (3) CompensateProvisional receiving QueryReceipt Absent under SettleNoEffectObserved.
/// Act: invoke reconcile_submission_lapsed_lease on all three stages.
/// Assert: (1) returns SettledObservedRefusal with released_unconsumed_signed_intent == None; (2) returns SettledObservedRefusal with released_unconsumed_signed_intent == Some(EvmEip712); (3) returns SettledObservedRefusal with released_unconsumed_signed_intent == None.
#[test]
fn query_observed_refusal_and_absent_settle_no_effect_control_single_use_release() {
    // Arrange
    let (intent_1, dedup) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 70);
    let (intent_2, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 70);
    let call_started_at = INITIAL_STORE_TIME_MILLIS + LEASE_LAPSE_ADVANCE_MILLIS;

    let submit_plan = build_submission_plan_parameters(Default::default());
    let (params_1, payload_1) = build_reconcile_fixture_params_and_payload(
        submit_plan.clone(),
        dedup.clone(),
        call_started_at,
    );
    let (sub_1, store_deps_1) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_1,
        &params_1.store_call_params,
        payload_1.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(intent_1),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_1, LEASE_LAPSE_ADVANCE_MILLIS);
    let deadline_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
            observed_at_unix_millis: Some(call_started_at + 100),
            ..Default::default()
        });
    let port_1 = ScriptedSubmissionPort::new(vec![Ok(SubmissionOutput::ObservedRefusal(
        SubmissionObservedRefusal {
            identifier: SubmissionIdentifier::SelfFunded,
            deduplication_key: dedup.clone(),
            observation: deadline_obs,
        },
    ))]);

    // Case 2: Absent + SettleNoEffectObserved on SubmitIntent -> releases single-use SignedIntentProduct
    let params_2 = build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
        submission_plan_params: Some(submit_plan),
        absence_policy: Some(SubmissionReconcileAbsencePolicy::SettleNoEffectObserved),
        ..Default::default()
    });
    let (sub_2, store_deps_2) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_2,
        &params_2.store_call_params,
        payload_1.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(intent_2),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_2, LEASE_LAPSE_ADVANCE_MILLIS);
    let absent = SubmissionAbsentStatus {
        identifier: SubmissionIdentifier::SelfFunded,
        deduplication_key: dedup.clone(),
        observed_at_unix_millis: NonZeroU64::new(call_started_at + 200).expect("nonzero"),
    };
    let port_2 = ScriptedSubmissionPort::new(vec![Ok(SubmissionOutput::Absent(absent.clone()))]);

    // Case 3: Absent + SettleNoEffectObserved on CompensateProvisional -> releases None
    let comp_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            ..Default::default()
        });
    let params_3 = build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
        submission_plan_params: Some(comp_plan),
        absence_policy: Some(SubmissionReconcileAbsencePolicy::SettleNoEffectObserved),
        ..Default::default()
    });
    let (sub_3, store_deps_3) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_3,
        &params_3.store_call_params,
        payload_1.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        None,
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_3, LEASE_LAPSE_ADVANCE_MILLIS);
    let port_3 = ScriptedSubmissionPort::new(vec![Ok(SubmissionOutput::Absent(absent))]);

    let decl = build_submission_member_declaration(Default::default());
    let comp_decl = build_compensable_member_declaration(SubmissionIdentifier::SelfFunded);

    // Act
    let out_1 = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port_1, decl.clone(), store_deps_1),
        params_1,
        payload_1.clone(),
    ))
    .expect("DeadlineElapsedUnfulfilled settles");
    let out_2 = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port_2, decl, store_deps_2),
        params_2,
        payload_1.clone(),
    ))
    .expect("SubmitIntent Absent SettleNoEffectObserved settles");
    let out_3 = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port_3, comp_decl, store_deps_3),
        params_3,
        payload_1,
    ))
    .expect("CompensateProvisional Absent SettleNoEffectObserved settles");

    // Assert
    assert_eq!(
        out_1.outcome_kind(),
        SubmissionReconcileOutcomeKind::SettledObservedRefusal
    );
    assert!(out_1.into_released_signed_intent().is_none());

    assert_eq!(
        out_2.outcome_kind(),
        SubmissionReconcileOutcomeKind::SettledObservedRefusal
    );
    let released = out_2
        .into_released_signed_intent()
        .expect("SubmitIntent NoEffectObserved releases unconsumed SignedIntentProduct");
    assert_eq!(
        released.form_descriptor(),
        SignedIntentFormDescriptor::EvmEip712
    );

    assert_eq!(
        out_3.outcome_kind(),
        SubmissionReconcileOutcomeKind::SettledObservedRefusal
    );
    assert!(out_3.into_released_signed_intent().is_none());
} // query_observed_refusal_and_absent_settle_no_effect_control_single_use_release

/// Covers: XA-03, LC-13, X33, BRANCH-RECONCILE-ABSENT-RERUN-SETTLED-OR-PENDING, BRANCH-RECONCILE-ABSENT-RERUN-ERROR-OR-UNEXPECTED-ABSENT
/// Contract: When QueryReceipt returns Absent under RerunUnderDeduplicationKey, reconcile_submission_lapsed_lease re-executes the original irreversible operation under active_fencing_token and recorded input_fingerprint, settles Receipt as SettledAfterRerun, strips any reconstructed SignedIntentProduct from rerun SubmissionError while durable custody persists, and refuses Absent on rerun with RerunReturnedAbsent.
/// Arrange: three lapsed IdempotencyStorePortSubstitute stages with QueryReceipt returning Absent followed by: (1) SubmitIntent Receipt, (2) SubmitIntent PreEffect SubmissionError carrying an unconsumed SignedIntentProduct, and (3) SubmitIntent returning Absent.
/// Act: invoke reconcile_submission_lapsed_lease on all three cases.
/// Assert: (1) invokes QueryReceipt then Fresh fenced SubmitIntent and returns SettledAfterRerun; (2) returns SubmissionReconcileError::Submission whose unconsumed_signed_intent_form() is None while preserving disposition and detail; (3) returns RerunReturnedAbsent.
#[test]
fn absent_rerun_settles_receipt_strips_error_single_use_and_refuses_second_absent() {
    // Arrange
    let (intent_1, dedup) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 80);
    let (intent_2, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 80);
    let (intent_err_copy, _) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 80);
    let (intent_3, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 80);
    let call_started_at = INITIAL_STORE_TIME_MILLIS + LEASE_LAPSE_ADVANCE_MILLIS;
    let plan = build_submission_plan_parameters(Default::default());
    let (params, payload) =
        build_reconcile_fixture_params_and_payload(plan, dedup.clone(), call_started_at);
    let absent = SubmissionAbsentStatus {
        identifier: SubmissionIdentifier::SelfFunded,
        deduplication_key: dedup.clone(),
        observed_at_unix_millis: NonZeroU64::new(call_started_at + 100).expect("nonzero"),
    };
    let rerun_receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
        view: Some(build_submission_receipt_view(
            SubmissionReceiptViewOverrides {
                identifier: Some(SubmissionIdentifier::SelfFunded),
                deduplication_key: Some(dedup.clone()),
                settled_at_unix_millis: Some(call_started_at + 300),
                ..Default::default()
            },
        )),
    });

    // Case 1: Absent -> Receipt
    let (sub_1, store_deps_1) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_1,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(intent_1),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_1, LEASE_LAPSE_ADVANCE_MILLIS);
    let port_1 = ScriptedSubmissionPort::new(vec![
        Ok(SubmissionOutput::Absent(absent.clone())),
        Ok(SubmissionOutput::Receipt(rerun_receipt.clone())),
    ]);

    // Case 2: Absent -> PreEffect SubmissionError carrying unconsumed SignedIntentProduct (must be stripped!)
    let (sub_2, store_deps_2) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_2,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(intent_2),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_2, LEASE_LAPSE_ADVANCE_MILLIS);
    let port_err_with_intent =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::PreEffectFailure,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::KeyPayloadMismatch,
                unconsumed_signed_intent: Some(intent_err_copy),
            },
        });
    let expected_stripped =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::PreEffectFailure,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::KeyPayloadMismatch,
                unconsumed_signed_intent: None,
            },
        });
    let port_2 = ScriptedSubmissionPort::new(vec![
        Ok(SubmissionOutput::Absent(absent.clone())),
        Err(port_err_with_intent),
    ]);

    // Case 3: Absent -> Absent (RerunReturnedAbsent)
    let (sub_3, store_deps_3) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_3,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(intent_3),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_3, LEASE_LAPSE_ADVANCE_MILLIS);
    let port_3 = ScriptedSubmissionPort::new(vec![
        Ok(SubmissionOutput::Absent(absent.clone())),
        Ok(SubmissionOutput::Absent(absent)),
    ]);

    let decl = build_submission_member_declaration(Default::default());

    // Act
    let out_1 = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port_1.clone(), decl.clone(), store_deps_1),
        params.clone(),
        payload.clone(),
    ))
    .expect("rerun receipt settles as SettledAfterRerun");
    let err_2 = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port_2, decl.clone(), store_deps_2),
        params.clone(),
        payload.clone(),
    ))
    .expect_err("rerun error surfaces stripped");
    let err_3 = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port_3, decl, store_deps_3),
        params,
        payload,
    ))
    .expect_err("rerun Absent refused");

    // Assert
    assert_eq!(
        out_1.outcome_kind(),
        SubmissionReconcileOutcomeKind::SettledAfterRerun
    );
    let SubmissionReconcileOutcome::SettledAfterRerun(settled) = out_1 else {
        panic!("expected SettledAfterRerun");
    };
    assert_eq!(settled.receipt, rerun_receipt);
    let calls = port_1.recorded_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].operation_kind,
        SubmissionOperationKind::QueryReceipt
    );
    assert!(!calls[0].had_fencing_token);
    assert_eq!(
        calls[1].operation_kind,
        SubmissionOperationKind::SubmitIntent
    );
    assert!(calls[1].had_fencing_token);
    assert!(calls[1].had_input_fingerprint);
    assert!(calls[1].is_fresh);

    assert_eq!(
        err_2,
        SubmissionReconcileError::Submission(Box::new(expected_stripped))
    );
    let SubmissionReconcileError::Submission(inner_err) = err_2 else {
        panic!("expected Submission error");
    };
    assert!(inner_err.unconsumed_signed_intent_form().is_none());
    assert_eq!(err_3, SubmissionReconcileError::RerunReturnedAbsent);
} // absent_rerun_settles_receipt_strips_error_single_use_and_refuses_second_absent
