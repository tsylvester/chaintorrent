//! Unit tests covering reclaimed custody/deduplication validation and query port error propagation with opaque-source recovery and error telemetry.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyStoreIdentifier, IdempotencyStoreOutputForm,
    ProtocolProductCustodySlotParams, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStageOverrides, StageResumeDecision,
    StageResumedOrReplayResponse, build_resumed_in_flight_stage,
};
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentConstructorParams, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentView, build_pq_signed_intent_view,
};

use crate::declaration::{
    SubmissionFinalityMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPlanParametersConstructorParamsOverrides, build_submission_member_declaration,
    build_submission_plan_parameters,
};
use crate::error::{
    AmbiguousInFlightRecoveryAction, SampleSubmissionMemberError,
    SampleSubmissionMemberErrorOverrides, SubmissionMemberErrorOutcome,
    TypedSubmissionMemberErrorParams, build_sample_submission_member_error,
};

use super::super::{SubmissionReconcileError, reconcile_submission_lapsed_lease};
use super::harness::{
    INITIAL_STORE_TIME_MILLIS, LEASE_LAPSE_ADVANCE_MILLIS, ScriptedStorePort,
    ScriptedSubmissionPort, advance_store_clock, block_on_future,
    build_aligned_base_signed_intent_and_dedup, build_compensable_member_declaration,
    build_default_reconcile_deps, build_reconcile_fixture_params_and_payload,
    build_store_substitute_and_deps, chain_intent_dedup_identity,
    expected_single_output_outcome_form, seed_in_flight_stage,
};
use super::tracing_harness::with_captured_telemetry;

/// Covers: XA-03, LC-13, X33, BRANCH-RECONCILE-RECLAIMED-CUSTODY-OR-DEDUP-INVALID
/// Contract: reconcile_submission_lapsed_lease refuses reclaimed leases with missing/mismatched recorded_deduplication, wrong custody slot counts, wrong SignedIntent form, or custodied SignedIntent deriving a different deduplication key before invoking ISubmissionPort.
/// Arrange: lapsed IdempotencyStorePortSubstitute stages with missing deduplication, mismatched custodied intent nonce, and HostResource deduplication, plus scripted stores returning non-empty custody for CompensateProvisional and PqNativeMlDsa87 custody for an EvmEip712 SubmitIntent plan.
/// Act: invoke reconcile_submission_lapsed_lease across each corrupted reclamation state.
/// Assert: returns exact RecordedDeduplicationMismatch, CustodyDeduplicationMismatch, CustodySlotContractInvalid, and CustodySignedIntentFormMismatch errors with zero submission port calls.
#[test]
fn reclaimed_custody_and_dedup_validation_fails_closed_before_port_call() {
    // Arrange
    let (intent_nonce_30, dedup_30) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 30);
    let (intent_nonce_31, _dedup_31) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 31);
    let plan = build_submission_plan_parameters(Default::default());
    let (params, payload) = build_reconcile_fixture_params_and_payload(
        plan,
        dedup_30.clone(),
        INITIAL_STORE_TIME_MILLIS + LEASE_LAPSE_ADVANCE_MILLIS,
    );

    // Case 1: missing recorded_deduplication on reclaimed stage
    let (sub_no_dedup, store_deps_no_dedup) =
        build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_no_dedup,
        &params.store_call_params,
        payload.stage_key,
        None,
        Some(intent_nonce_30),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_no_dedup, LEASE_LAPSE_ADVANCE_MILLIS);

    // Case 2: custodied signed intent nonce 31 disagrees with recorded/payload dedup nonce 30
    let (sub_bad_intent, store_deps_bad_intent) =
        build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_bad_intent,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup_30)),
        Some(intent_nonce_31),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_bad_intent, LEASE_LAPSE_ADVANCE_MILLIS);

    // Case 3: CompensateProvisional with unexpected non-empty custody via scripted store
    let (extra_intent, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 30);
    let comp_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            ..Default::default()
        });
    let (comp_params, comp_payload) = build_reconcile_fixture_params_and_payload(
        comp_plan,
        dedup_30.clone(),
        INITIAL_STORE_TIME_MILLIS + LEASE_LAPSE_ADVANCE_MILLIS,
    );
    let comp_resumed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
        stage_key: Some(comp_payload.stage_key.into_stage_idempotency_key()),
        recorded_deduplication: Some(Some(chain_intent_dedup_identity(&dedup_30))),
        in_flight_custody_slots: Some(vec![SingleUseCustodySlot::from_protocol_product(
            ProtocolProductCustodySlotParams {
                slot_index: 0,
                product: CustodyEligibleProtocolProduct::SignedIntent(extra_intent),
            },
        )]),
        ..Default::default()
    });
    let comp_output =
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: comp_params
                    .store_call_params
                    .plan_params
                    .namespace()
                    .clone(),
                scope_kind: comp_payload.stage_key.scope_kind(),
                custodied_input_slots: Vec::new(),
                expected_outcome_form: expected_single_output_outcome_form(
                    SettlementOutcomeRecordVersion::V1,
                ),
            },
            decision: StageResumeDecision::ReclaimedInFlight(Box::new(comp_resumed)),
        }));
    let comp_store = ScriptedStorePort::new(vec![Ok(comp_output)]);
    let comp_store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(comp_store, Default::default()),
        )])),
    });

    // Case 4: HostResource recorded_deduplication instead of ChainIntent
    let host_dedup = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: "local.file".to_owned(),
        },
    )
    .expect("valid host dedup");
    let (intent_host, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 30);
    let (sub_host, store_deps_host) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_host,
        &params.store_call_params,
        payload.stage_key,
        Some(host_dedup),
        Some(intent_host),
        SettlementOutcomeRecordVersion::V1,
    );
    advance_store_clock(&sub_host, LEASE_LAPSE_ADVANCE_MILLIS);

    // Case 5: PqNativeMlDsa87 custodied signed intent on EvmEip712 plan via scripted store
    let pq_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
        view: SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(Default::default())),
    })
    .expect("valid PQ signed intent");
    let wrong_form_resumed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
        stage_key: Some(payload.stage_key.into_stage_idempotency_key()),
        recorded_deduplication: Some(Some(chain_intent_dedup_identity(&dedup_30))),
        in_flight_custody_slots: Some(vec![SingleUseCustodySlot::from_protocol_product(
            ProtocolProductCustodySlotParams {
                slot_index: 0,
                product: CustodyEligibleProtocolProduct::SignedIntent(pq_intent),
            },
        )]),
        ..Default::default()
    });
    let wrong_form_output =
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: params.store_call_params.plan_params.namespace().clone(),
                scope_kind: payload.stage_key.scope_kind(),
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
                expected_outcome_form: expected_single_output_outcome_form(
                    SettlementOutcomeRecordVersion::V1,
                ),
            },
            decision: StageResumeDecision::ReclaimedInFlight(Box::new(wrong_form_resumed)),
        }));
    let wrong_form_store_deps =
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                build_idempotency_store_registered_member(
                    ScriptedStorePort::new(vec![Ok(wrong_form_output)]),
                    Default::default(),
                ),
            )])),
        });

    let port = ScriptedSubmissionPort::new(Vec::new());
    let decl = build_submission_member_declaration(Default::default());
    let comp_decl = build_compensable_member_declaration(SubmissionIdentifier::SelfFunded);

    // Act
    let err_no_dedup = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port.clone(), decl.clone(), store_deps_no_dedup),
        params.clone(),
        payload.clone(),
    ))
    .expect_err("missing dedup refused");
    let err_bad_intent = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port.clone(), decl.clone(), store_deps_bad_intent),
        params.clone(),
        payload.clone(),
    ))
    .expect_err("custodied intent dedup mismatch refused");
    let err_comp_custody = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port.clone(), comp_decl, comp_store_deps),
        comp_params,
        comp_payload,
    ))
    .expect_err("non-empty provisional custody refused");
    let err_host_dedup = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port.clone(), decl.clone(), store_deps_host),
        params.clone(),
        payload.clone(),
    ))
    .expect_err("non-ChainIntent dedup refused");
    let err_wrong_form = block_on_future(reconcile_submission_lapsed_lease(
        &build_default_reconcile_deps(port.clone(), decl, wrong_form_store_deps),
        params,
        payload,
    ))
    .expect_err("mismatched custodied signed intent form refused");

    // Assert
    assert_eq!(
        err_no_dedup,
        SubmissionReconcileError::RecordedDeduplicationMismatch
    );
    assert_eq!(
        err_bad_intent,
        SubmissionReconcileError::CustodyDeduplicationMismatch
    );
    assert_eq!(
        err_comp_custody,
        SubmissionReconcileError::CustodySlotContractInvalid {
            expected_slot_count: 0,
            actual_slot_count: 1,
        }
    );
    assert_eq!(
        err_host_dedup,
        SubmissionReconcileError::RecordedDeduplicationMismatch
    );
    assert_eq!(
        err_wrong_form,
        SubmissionReconcileError::CustodySignedIntentFormMismatch {
            expected_form: SignedIntentFormDescriptor::EvmEip712,
            actual_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        }
    );
    assert!(port.recorded_calls().is_empty());
} // reclaimed_custody_and_dedup_validation_fails_closed_before_port_call

/// Covers: XA-03, LC-13, X33, BRANCH-RECONCILE-QUERY-PORT-ERROR
/// Contract: reconcile_submission_lapsed_lease propagates QueryReceipt SubmissionError unchanged (preserving whole outer equality, opaque member-error downcasting, and structured disposition/refusal_detail error telemetry) while leaving durable custody intact in idempotency-store-port.
/// Arrange: lapsed IdempotencyStorePortSubstitute stage and ScriptedSubmissionPort returning AmbiguousInFlightFailure with SampleSubmissionMemberError on QueryReceipt.
/// Act: invoke reconcile_submission_lapsed_lease under with_captured_telemetry and inspect the returned error, telemetry event, and store snapshot.
/// Assert: returns exact SubmissionReconcileError::Submission with matching opaque SampleSubmissionMemberError downcast, Some(source), error telemetry carrying disposition/refusal_detail, and intact in-flight store stage record.
#[test]
fn query_port_error_propagates_intact_and_preserves_opaque_member_source() {
    // Arrange
    let (signed_intent, dedup) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 40);
    let plan = build_submission_plan_parameters(Default::default());
    let (params, payload) = build_reconcile_fixture_params_and_payload(
        plan,
        dedup.clone(),
        INITIAL_STORE_TIME_MILLIS + LEASE_LAPSE_ADVANCE_MILLIS,
    );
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

    let sample_err = build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
        label: Some("rpc-timeout".to_owned()),
    });
    let build_port_err = || {
        crate::error::SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(sample_err.clone()),
            outcome: SubmissionMemberErrorOutcome::AmbiguousInFlightFailure {
                recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
            },
        })
    };
    let port = ScriptedSubmissionPort::new(vec![Err(build_port_err())]);
    let decl = build_submission_member_declaration(Default::default());
    let deps = build_default_reconcile_deps(port.clone(), decl, store_deps);

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_submission_lapsed_lease(&deps, params, payload))
    });
    let err = result.expect_err("query port error surfaces");
    let snap = sub.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    assert_eq!(
        err,
        SubmissionReconcileError::Submission(Box::new(build_port_err()))
    );
    let SubmissionReconcileError::Submission(inner) = &err else {
        panic!("expected Submission error, got {err:?}");
    };
    assert_eq!(
        inner.downcast_member_source::<SampleSubmissionMemberError>(),
        Some(&sample_err)
    );
    assert!(err.source().is_some());
    assert_eq!(snap.stage_record_count, 1);
    assert_eq!(snap.erased_encrypted_custody_slot_count, 0);
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("outcome").map(String::as_str) == Some("err")
            && ev.get("disposition").map(String::as_str) == Some("ambiguous_in_flight_failure")
            && ev.get("refusal_detail").map(String::as_str) == Some("member_source")
    }));
    let calls = port.recorded_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].operation_kind,
        SubmissionOperationKind::QueryReceipt
    );
    assert!(!calls[0].had_fencing_token);
    assert!(!calls[0].is_fresh);
} // query_port_error_propagates_intact_and_preserves_opaque_member_source
