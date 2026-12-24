//! Unit tests for committed-output port invocation, output conformance, and replay over [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::FencingToken;
use idempotency_store_port::declaration::SingleUseCustodySlotForm;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides,
    PrefetchedSetMatchOutputConstructorParamsOverrides, ResolutionStageInvocationEnvelope,
    ResolutionStageOperationKind, ResolutionStageOutput, build_enqueued_grant_request_batch_output,
    build_prefetched_set_match_output,
};

use super::interface::{
    RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1, ResolutionStageReconcileOutcome,
    ResolutionStageReconcileTarget, ResolutionStageUnresolvableCause,
};
use super::mock::{
    ResolutionStageReconcilePayloadOverrides, build_resolution_stage_reconcile_payload,
};
use super::reconcile_resolution_stage;
use super::test_harness::{
    ScriptedStagePort, TEST_BASE_UNIX_MILLIS, TEST_LAPSED_UNIX_MILLIS, advance_store_past_lease,
    make_deps_with_ports, make_evm_signed_intent, make_exec_key, make_grant_batch_params,
    make_prefetch_params, make_saga_run_key, make_store_substitute, poll_ready,
    seed_in_flight_stage,
};

/// Covers: XA-03@v2, PR-10, PR-11, LC-12, BRANCH-RECONCILE-RECORD-PORT-SETTLED-OUTPUT@v2
/// Contract: reconciling a lapsed EnqueueGrantRequestBatch or PrefetchSetMatch lease over IdempotencyStorePortSubstitute emits timing_policy.lease_duration_millis, invokes IResolutionStagePort with ResumeByKey and advanced FencingToken, validates embedded product receipts, commits canonical versioned OutputProducts, erases single-use input custody, and subsequent SingleStageKey reconciliation replays AlreadySettledOutput without re-invoking the port.
/// Boundary: resolution-stage-port::reconcile -> IdempotencyStorePortSubstitute & IResolutionStagePort.
/// Mocked: stateful IdempotencyStorePortSubstitute (real substitute) and ScriptedStagePort.
/// Arrange: real IdempotencyStorePortSubstitute with one lapsed EnqueueGrantRequestBatch record carrying a custodied SignedIntentProduct and one lapsed PrefetchSetMatch record.
/// Act: run reconcile_resolution_stage on each operation, then re-run on the settled grant-batch key.
/// Assert: both settle with SettledOutput (token 1 -> 2), port received ResumeByKey with expected_fencing_token == 2, telemetry recorded timing_policy.lease_duration_millis, settled slot-0 bytes start with version V1 and operation wire_code, and re-run yields AlreadySettledOutput with zero second port call.
#[test]
fn reclaimed_grant_batch_and_prefetch_settle_output_products_and_replay_idempotently() {
    // Arrange — Grant Request Batch (PR-10, LC-12)
    let ns_grant = "stage.resolution.settle_grant";
    let sub_grant = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let run_key = make_saga_run_key();
    let grant_key = make_exec_key(0x51, TEST_BASE_UNIX_MILLIS);
    let grant_fp = seed_in_flight_stage(
        &sub_grant,
        ns_grant,
        run_key,
        grant_key,
        vec![make_evm_signed_intent()],
    );
    advance_store_past_lease(&sub_grant);
    let grant_output = build_enqueued_grant_request_batch_output(
        EnqueuedGrantRequestBatchOutputConstructorParamsOverrides::default(),
    );
    assert!(
        !grant_output
            .request_state()
            .confers_authorization_without_entitlement_view()
    );
    let stage_grant = ScriptedStagePort::new(vec![Ok(
        ResolutionStageOutput::EnqueuedGrantRequestBatch(grant_output.clone()),
    )]);
    let deps_grant = make_deps_with_ports(Arc::new(sub_grant.clone()), stage_grant.clone());
    let params_grant = make_grant_batch_params(ns_grant);
    let capture = arm(ArmCaptureParams {
        targets: vec!["resolution_stage_port::reconcile".to_owned()],
        max_records: 16,
    });

    // Act — First pass settles grant batch
    let report = poll_ready(reconcile_resolution_stage(
        &deps_grant,
        params_grant.clone(),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        }),
    ))
    .expect("lapsed grant-batch reconciliation succeeds");
    let telemetry = capture.finish();

    // Act — Replay pass returns AlreadySettledOutput with zero port invocation
    let replay_report = poll_ready(reconcile_resolution_stage(
        &deps_grant,
        params_grant,
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 100),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key: grant_key,
                expected_fingerprint: Some(grant_fp),
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
            }),
        }),
    ))
    .expect("settled replay succeeds");

    // Assert — Grant Batch
    assert_eq!(report.settled_output_count(), 1);
    let expected_token_2 = FencingToken::initial().advance().expect("token 2");
    assert!(matches!(
        &report.entries[0].outcome,
        ResolutionStageReconcileOutcome::SettledOutput(settled)
            if settled.previous_lapsed_token == FencingToken::initial()
                && settled.settled_fencing_token == expected_token_2
                && settled.stage_output == ResolutionStageOutput::EnqueuedGrantRequestBatch(grant_output)
    ));
    let calls = stage_grant.take_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].params.expected_output_form,
        report.expected_output_form
    );
    assert_eq!(
        calls[0].payload.execution_context.fencing_token(),
        Some(expected_token_2)
    );
    assert!(matches!(
        &calls[0].payload.envelope,
        ResolutionStageInvocationEnvelope::ResumeByKey(resume)
            if resume.expected_fencing_token == expected_token_2
                && resume.operation_kind == ResolutionStageOperationKind::EnqueueGrantRequestBatch
                && resume.recorded_settlement.is_none()
    ));
    assert!(
        telemetry
            .events
            .iter()
            .any(|ev| ev.field("setting") == Some("timing_policy.lease_duration_millis"))
    );
    assert_eq!(replay_report.already_settled_count(), 1);
    if let ResolutionStageReconcileOutcome::AlreadySettledOutput(replayed) =
        &replay_report.entries[0].outcome
    {
        let payload = replayed.settled_replay.outcome_record.envelope().payload();
        if let boundary_wrappers::idempotency_primitives::SettlementOutcomePayload::OutputProducts {
            slots,
        } = payload
        {
            assert_eq!(slots.len(), 1);
            assert_eq!(
                slots[0].encoded_bytes()[0],
                RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1
            );
            assert_eq!(
                slots[0].encoded_bytes()[1],
                ResolutionStageOperationKind::EnqueueGrantRequestBatch.wire_code()
            );
        } else {
            panic!("expected OutputProducts payload on settled replay");
        }
    } else {
        panic!("expected AlreadySettledOutput on replay");
    }

    // Arrange — PrefetchSetMatch (PR-11)
    let ns_prefetch = "stage.resolution.settle_prefetch";
    let sub_prefetch = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let prefetch_key = make_exec_key(0x52, TEST_BASE_UNIX_MILLIS);
    let _ = seed_in_flight_stage(
        &sub_prefetch,
        ns_prefetch,
        run_key,
        prefetch_key,
        Vec::new(),
    );
    advance_store_past_lease(&sub_prefetch);
    let prefetch_output =
        build_prefetched_set_match_output(PrefetchedSetMatchOutputConstructorParamsOverrides {
            output_form: Some(
                crate::declaration::ResolutionStageOutputForm::PrefetchedSetMatch {
                    commitment_scheme:
                        protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
                    locator_kind: protocol_products::swarm_locators::SwarmLocatorKind::BitTorrentV1,
                    credential_form:
                        protocol_products::credential_forms::CredentialForm::C12MpCat5Asset,
                    finality_mode: crate::declaration::ResolutionStageFinalityMode::Compensable,
                },
            ),
            ..Default::default()
        });
    let stage_prefetch = ScriptedStagePort::new(vec![Ok(
        ResolutionStageOutput::PrefetchedSetMatch(prefetch_output.clone()),
    )]);
    let deps_prefetch = make_deps_with_ports(Arc::new(sub_prefetch), stage_prefetch.clone());

    // Act — Settle PrefetchSetMatch
    let prefetch_report = poll_ready(reconcile_resolution_stage(
        &deps_prefetch,
        make_prefetch_params(ns_prefetch),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        }),
    ))
    .expect("prefetch reconciliation succeeds");

    // Assert — PrefetchSetMatch
    assert_eq!(prefetch_report.settled_output_count(), 1);
    assert!(matches!(
        &prefetch_report.entries[0].outcome,
        ResolutionStageReconcileOutcome::SettledOutput(settled)
            if settled.stage_output == ResolutionStageOutput::PrefetchedSetMatch(prefetch_output)
    ));
    assert_eq!(stage_prefetch.call_count(), 1);
} // reclaimed_grant_batch_and_prefetch_settle_output_products_and_replay_idempotently

/// Covers: XA-03@v2, BRANCH-RECONCILE-RECORD-PORT-OUTPUT-CONFORMANCE-OR-SETTLE-FAILED
/// Contract: when IResolutionStagePort returns a wrong output form, a mismatched PrincipalId receipt form, or when reconciled_at precedes stage_key.issued_at_unix_millis, reconcile_resolution_stage refuses persisting the output and appends UnresolvableForEscalation carrying the exact cause with reclaimed_fencing_token == Some(token).
/// Boundary: resolution-stage-port::reconcile -> IResolutionStagePort / protocol-products::deployment_identity.
/// Mocked: stateful IdempotencyStorePortSubstitute and ScriptedStagePort returning non-conformant outputs.
/// Arrange: three lapsed records over IdempotencyStorePortSubstitute testing (1) PrefetchedSetMatch output emitted for EnqueueGrantRequestBatch, (2) ProtocolBytes64 PrincipalId emitted for EvmBytes20 expected_output_form, and (3) reconciled_at_unix_millis < stage_key.issued_at_unix_millis.
/// Act: run reconcile_resolution_stage on each case.
/// Assert: each returns UnresolvableForEscalation with reclaimed_fencing_token == Some(token_2) and exact UnexpectedStageOutputForm, DeploymentIdentity(PrincipalIdFormMismatch), or TimestampPrecedesKeyIssue cause.
#[test]
fn post_invoke_output_conformance_and_timestamp_failures_escalate_without_persisting() {
    // Arrange
    let run_key = make_saga_run_key();
    let token_2 = FencingToken::initial().advance().expect("token 2");

    // Case 1: UnexpectedStageOutputForm
    let ns1 = "stage.resolution.bad_out_form";
    let sub1 = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let key1 = make_exec_key(0x61, TEST_BASE_UNIX_MILLIS);
    let _ = seed_in_flight_stage(&sub1, ns1, run_key, key1, Vec::new());
    advance_store_past_lease(&sub1);
    let wrong_output =
        ResolutionStageOutput::PrefetchedSetMatch(build_prefetched_set_match_output(
            PrefetchedSetMatchOutputConstructorParamsOverrides::default(),
        ));
    let wrong_form = wrong_output.output_form();
    let stage1 = ScriptedStagePort::new(vec![Ok(wrong_output)]);

    // Act
    let report1 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(Arc::new(sub1), stage1),
        make_grant_batch_params(ns1),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key: key1,
                expected_fingerprint: None,
                custodied_input_slots: Vec::new(),
            }),
        }),
    ))
    .expect("conformance failure yields entry");

    // Assert
    assert!(matches!(
        &report1.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.reclaimed_fencing_token == Some(token_2)
                && rec.cause == ResolutionStageUnresolvableCause::UnexpectedStageOutputForm {
                    expected_form: report1.expected_output_form,
                    actual_form: wrong_form,
                }
    ));

    // Arrange — Case 2: PrincipalId::decode_receipt fails with PrincipalIdFormMismatch
    let ns2 = "stage.resolution.bad_principal";
    let sub2 = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let key2 = make_exec_key(0x62, TEST_BASE_UNIX_MILLIS);
    let _ = seed_in_flight_stage(&sub2, ns2, run_key, key2, Vec::new());
    advance_store_past_lease(&sub2);
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView { bytes: [0xAB; 64] },
        )),
    });
    let mismatched_principal_out = build_enqueued_grant_request_batch_output(
        EnqueuedGrantRequestBatchOutputConstructorParamsOverrides {
            requester_principal: Some(proto_principal),
            ..Default::default()
        },
    );
    let stage2 = ScriptedStagePort::new(vec![Ok(
        ResolutionStageOutput::EnqueuedGrantRequestBatch(mismatched_principal_out),
    )]);

    // Act
    let report2 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(Arc::new(sub2), stage2),
        make_grant_batch_params(ns2),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key: key2,
                expected_fingerprint: None,
                custodied_input_slots: Vec::new(),
            }),
        }),
    ))
    .expect("receipt decode failure yields entry");

    // Assert
    assert!(matches!(
        &report2.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.reclaimed_fencing_token == Some(token_2)
                && rec.cause == ResolutionStageUnresolvableCause::DeploymentIdentity(
                    DeploymentIdentityError::PrincipalIdFormMismatch {
                        expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                        actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    }
                )
    ));

    // Arrange — Case 3: reconciled_at_unix_millis < stage_key.issued_at_unix_millis()
    let ns3 = "stage.resolution.early_ts";
    let sub3 = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let key3 = make_exec_key(0x63, TEST_BASE_UNIX_MILLIS);
    let _ = seed_in_flight_stage(&sub3, ns3, run_key, key3, Vec::new());
    advance_store_past_lease(&sub3);
    let stage3 =
        ScriptedStagePort::new(vec![Ok(ResolutionStageOutput::EnqueuedGrantRequestBatch(
            build_enqueued_grant_request_batch_output(Default::default()),
        ))]);

    // Act
    let report3 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(Arc::new(sub3), stage3),
        make_grant_batch_params(ns3),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS - 1),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key: key3,
                expected_fingerprint: None,
                custodied_input_slots: Vec::new(),
            }),
        }),
    ))
    .expect("early timestamp yields entry");

    // Assert
    assert!(matches!(
        &report3.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.reclaimed_fencing_token == Some(token_2)
                && rec.cause == ResolutionStageUnresolvableCause::TimestampPrecedesKeyIssue {
                    issued_at_unix_millis: TEST_BASE_UNIX_MILLIS,
                    reconciled_at_unix_millis: TEST_BASE_UNIX_MILLIS - 1,
                }
    ));
} // post_invoke_output_conformance_and_timestamp_failures_escalate_without_persisting
