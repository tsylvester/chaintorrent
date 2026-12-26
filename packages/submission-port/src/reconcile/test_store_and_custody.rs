//! Unit tests covering already-settled store replays (receipt and observed refusal) and store resume error propagation.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeRecordVersion, build_observed_service_settlement,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    LiveLeaseConflictContext, LiveLeaseConflictContextConstructorParams,
    PostCustodyEmittedOutputRefusalParams, PreCustodyRefusalErrorParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageLeaseRenewedResponseOverrides, build_stage_lease_renewed_response,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    SubmissionIdentifier, SubmissionReceiptConstructorParamsOverrides,
    SubmissionReceiptFormDescriptor, SubmissionReceiptViewOverrides,
    build_submission_member_declaration, build_submission_plan_parameters,
    build_submission_receipt, build_submission_receipt_view,
};

use super::super::{
    SubmissionReconcileError, SubmissionReconcileOutcome, SubmissionReconcileOutcomeKind,
    reconcile_submission_lapsed_lease,
};
use super::harness::{
    INITIAL_STORE_TIME_MILLIS, ScriptedStorePort, ScriptedSubmissionPort, SeedStageSettlementBase,
    block_on_future, build_aligned_base_signed_intent_and_dedup, build_default_reconcile_deps,
    build_reconcile_fixture_params_and_payload, build_store_substitute_and_deps,
    chain_intent_dedup_identity, seed_in_flight_stage, settle_stage_with_observation,
    settle_stage_with_receipt,
};

/// Covers: XA-03@v2, LC-13@v2, X33@v2, BRANCH-RECONCILE-STORE-ALREADY-SETTLED-RECEIPT@v2
/// Contract: reconcile_submission_lapsed_lease returns AlreadySettledReceipt without invoking ISubmissionPort when ResumeStageByKey replays an already-settled positive receipt, and refuses RecordedDeduplicationMismatch if the stored deduplication identity disagrees.
/// Arrange: IdempotencyStorePortSubstitute seeded and settled with a valid Base OnChainCommit receipt, plus a second store settled under a different nonce deduplication identity.
/// Act: invoke reconcile_submission_lapsed_lease against both stores.
/// Assert: aligned store yields AlreadySettledReceipt matching the settled receipt with zero ISubmissionPort invocations; mismatched store returns RecordedDeduplicationMismatch.
#[test]
fn already_settled_receipt_replays_without_calling_submission_port() {
    // Arrange
    let (signed_intent, dedup) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 11);
    let (_, other_dedup) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 12);
    let plan = build_submission_plan_parameters(Default::default());
    let (params, payload) = build_reconcile_fixture_params_and_payload(
        plan,
        dedup.clone(),
        INITIAL_STORE_TIME_MILLIS + 2_000,
    );
    let settled_receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
        view: Some(build_submission_receipt_view(
            SubmissionReceiptViewOverrides {
                identifier: Some(SubmissionIdentifier::SelfFunded),
                deduplication_key: Some(dedup.clone()),
                settled_at_unix_millis: Some(INITIAL_STORE_TIME_MILLIS + 1_000),
                ..Default::default()
            },
        )),
    });

    let (_sub_ok, store_deps_ok) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let fp_ok = seed_in_flight_stage(
        &store_deps_ok,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(signed_intent),
        SettlementOutcomeRecordVersion::V1,
    );
    settle_stage_with_receipt(
        &store_deps_ok,
        &params.store_call_params,
        SeedStageSettlementBase {
            stage_key: payload.stage_key,
            input_fingerprint: fp_ok,
            dedup: Some(chain_intent_dedup_identity(&dedup)),
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            settled_at_unix_millis: INITIAL_STORE_TIME_MILLIS + 1_000,
        },
        &settled_receipt,
    );

    let (signed_intent_bad, _) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 11);
    let (_sub_bad, store_deps_bad) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let fp_bad = seed_in_flight_stage(
        &store_deps_bad,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&other_dedup)),
        Some(signed_intent_bad),
        SettlementOutcomeRecordVersion::V1,
    );
    settle_stage_with_receipt(
        &store_deps_bad,
        &params.store_call_params,
        SeedStageSettlementBase {
            stage_key: payload.stage_key,
            input_fingerprint: fp_bad,
            dedup: Some(chain_intent_dedup_identity(&other_dedup)),
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            settled_at_unix_millis: INITIAL_STORE_TIME_MILLIS + 1_000,
        },
        &settled_receipt,
    );

    let port = ScriptedSubmissionPort::new(Vec::new());
    let decl = build_submission_member_declaration(Default::default());
    let deps_ok = build_default_reconcile_deps(port.clone(), decl.clone(), store_deps_ok);
    let deps_bad = build_default_reconcile_deps(port.clone(), decl, store_deps_bad);

    // Act
    let outcome = block_on_future(reconcile_submission_lapsed_lease(
        &deps_ok,
        params.clone(),
        payload.clone(),
    ))
    .expect("settled receipt replay succeeds");
    let err_mismatch = block_on_future(reconcile_submission_lapsed_lease(
        &deps_bad, params, payload,
    ))
    .expect_err("mismatched deduplication identity refused");

    // Assert
    assert_eq!(
        outcome.outcome_kind(),
        SubmissionReconcileOutcomeKind::AlreadySettledReceipt
    );
    let SubmissionReconcileOutcome::AlreadySettledReceipt(replayed) = outcome else {
        panic!("expected AlreadySettledReceipt");
    };
    assert_eq!(replayed.receipt, settled_receipt);
    assert_eq!(replayed.output_slot_statuses.len(), 1);
    assert_eq!(
        err_mismatch,
        SubmissionReconcileError::RecordedDeduplicationMismatch
    );
    assert!(port.recorded_calls().is_empty());
} // already_settled_receipt_replays_without_calling_submission_port

/// Covers: XA-03@v2, LC-13@v2, X33@v2, BRANCH-RECONCILE-STORE-ALREADY-SETTLED-OBSERVED-REFUSAL@v2
/// Contract: reconcile_submission_lapsed_lease maps IdempotencyStoreRefusalDetail::ReplayedFailure to AlreadySettledObservedRefusal without invoking ISubmissionPort and refuses deduplication identity mismatches.
/// Arrange: IdempotencyStorePortSubstitute settled with a data-only ObservedServiceSettlement (NoEffectObserved) under aligned deduplication identity, plus a second store settled under a different nonce deduplication identity.
/// Act: invoke reconcile_submission_lapsed_lease against both stores.
/// Assert: aligned store returns AlreadySettledObservedRefusal carrying the exact observation, initial fencing token, and settled timestamp; mismatched store returns RecordedDeduplicationMismatch; zero ISubmissionPort invocations.
#[test]
fn already_settled_observed_refusal_replays_without_calling_submission_port() {
    // Arrange
    let (signed_intent, dedup) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 15);
    let (_, other_dedup) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 16);
    let plan = build_submission_plan_parameters(Default::default());
    let (params, payload) = build_reconcile_fixture_params_and_payload(
        plan,
        dedup.clone(),
        INITIAL_STORE_TIME_MILLIS + 3_000,
    );
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(INITIAL_STORE_TIME_MILLIS + 1_500),
            ..Default::default()
        });
    let (_sub_ok, store_deps_ok) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let fp_ok = seed_in_flight_stage(
        &store_deps_ok,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(signed_intent),
        SettlementOutcomeRecordVersion::V1,
    );
    settle_stage_with_observation(
        &store_deps_ok,
        &params.store_call_params,
        SeedStageSettlementBase {
            stage_key: payload.stage_key,
            input_fingerprint: fp_ok,
            dedup: Some(chain_intent_dedup_identity(&dedup)),
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            settled_at_unix_millis: INITIAL_STORE_TIME_MILLIS + 1_500,
        },
        observation.clone(),
    );

    let (signed_intent_bad, _) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 15);
    let (_sub_bad, store_deps_bad) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let fp_bad = seed_in_flight_stage(
        &store_deps_bad,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&other_dedup)),
        Some(signed_intent_bad),
        SettlementOutcomeRecordVersion::V1,
    );
    settle_stage_with_observation(
        &store_deps_bad,
        &params.store_call_params,
        SeedStageSettlementBase {
            stage_key: payload.stage_key,
            input_fingerprint: fp_bad,
            dedup: Some(chain_intent_dedup_identity(&other_dedup)),
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            settled_at_unix_millis: INITIAL_STORE_TIME_MILLIS + 1_500,
        },
        observation.clone(),
    );

    let port = ScriptedSubmissionPort::new(Vec::new());
    let decl = build_submission_member_declaration(Default::default());
    let deps_ok = build_default_reconcile_deps(port.clone(), decl.clone(), store_deps_ok);
    let deps_bad = build_default_reconcile_deps(port.clone(), decl, store_deps_bad);

    // Act
    let outcome = block_on_future(reconcile_submission_lapsed_lease(
        &deps_ok,
        params.clone(),
        payload.clone(),
    ))
    .expect("replayed observed refusal succeeds");
    let err_mismatch = block_on_future(reconcile_submission_lapsed_lease(
        &deps_bad, params, payload,
    ))
    .expect_err("mismatched deduplication identity refused");

    // Assert
    assert_eq!(
        outcome.outcome_kind(),
        SubmissionReconcileOutcomeKind::AlreadySettledObservedRefusal
    );
    let SubmissionReconcileOutcome::AlreadySettledObservedRefusal(replayed) = outcome else {
        panic!("expected AlreadySettledObservedRefusal");
    };
    assert_eq!(replayed.observation, observation);
    assert_eq!(replayed.fencing_token, FencingToken::initial());
    assert_eq!(
        replayed.settled_at_unix_millis,
        INITIAL_STORE_TIME_MILLIS + 1_500
    );
    assert_eq!(
        err_mismatch,
        SubmissionReconcileError::RecordedDeduplicationMismatch
    );
    assert!(port.recorded_calls().is_empty());
} // already_settled_observed_refusal_replays_without_calling_submission_port

/// Covers: XA-03@v2, BRANCH-RECONCILE-STORE-RESUME-ERROR-OR-UNEXPECTED-OUTPUT@v2
/// Contract: reconcile_submission_lapsed_lease preserves non-ReplayedFailure IdempotencyStoreError unchanged across LiveLeaseConflict on an unexpired lease and call_idempotency_store's EmittedOutputForm refusal when a scripted store emits StageLeaseRenewed for ResumeStageByKey.
/// Arrange: an unexpired in-flight stage on IdempotencyStorePortSubstitute (triggering LiveLeaseConflict) and a scripted store port returning StageLeaseRenewed for ResumeStageByKey.
/// Act: invoke reconcile_submission_lapsed_lease against both stores.
/// Assert: unexpired store returns exact IdempotencyStore(LiveLeaseConflict) with Some(source); mismatched output returns exact IdempotencyStore(EmittedOutputForm) with zero submission port calls.
#[test]
fn store_resume_live_lease_conflict_and_unexpected_output_are_surfaced() {
    // Arrange
    let (signed_intent, dedup) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 21);
    let plan = build_submission_plan_parameters(Default::default());
    let (params, payload) = build_reconcile_fixture_params_and_payload(
        plan,
        dedup.clone(),
        INITIAL_STORE_TIME_MILLIS + 500,
    );
    let (_sub, store_deps_live) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let _ = seed_in_flight_stage(
        &store_deps_live,
        &params.store_call_params,
        payload.stage_key,
        Some(chain_intent_dedup_identity(&dedup)),
        Some(signed_intent),
        SettlementOutcomeRecordVersion::V1,
    );

    let expected_live_ctx =
        LiveLeaseConflictContext::try_new(LiveLeaseConflictContextConstructorParams {
            namespace: params.store_call_params.plan_params.namespace().clone(),
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            stage_key: payload.stage_key.into_stage_idempotency_key(),
            active_fencing_token: FencingToken::initial(),
            lease_expires_at_unix_millis: INITIAL_STORE_TIME_MILLIS
                + params
                    .store_call_params
                    .plan_params
                    .timing_policy()
                    .lease_duration_millis(),
        })
        .expect("valid expected LiveLeaseConflictContext");
    let expected_live_err = SubmissionReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                expected_live_ctx,
            )),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let expected_wrong_err = SubmissionReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        ),
    ));

    let wrong_output = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: params.store_call_params.plan_params.namespace().clone(),
                scope_kind: payload.stage_key.scope_kind(),
            }),
            stage_key: Some(payload.stage_key.into_stage_idempotency_key()),
            ..Default::default()
        }),
    ));
    let scripted_store = ScriptedStorePort::new(vec![Ok(wrong_output)]);
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_deps_wrong = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                scripted_store,
                idempotency_store_port::call::IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(store_decl),
                },
            ),
        )])),
    });

    let port = ScriptedSubmissionPort::new(Vec::new());
    let decl = build_submission_member_declaration(Default::default());
    let deps_live = build_default_reconcile_deps(port.clone(), decl.clone(), store_deps_live);
    let deps_wrong = build_default_reconcile_deps(port.clone(), decl, store_deps_wrong);

    // Act
    let err_live = block_on_future(reconcile_submission_lapsed_lease(
        &deps_live,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("live lease refused");
    let err_wrong = block_on_future(reconcile_submission_lapsed_lease(
        &deps_wrong,
        params,
        payload,
    ))
    .expect_err("unexpected output refused");

    // Assert
    assert_eq!(err_live, expected_live_err);
    assert!(err_live.source().is_some());
    assert_eq!(err_wrong, expected_wrong_err);
    assert!(port.recorded_calls().is_empty());
} // store_resume_live_lease_conflict_and_unexpected_output_are_surfaced
