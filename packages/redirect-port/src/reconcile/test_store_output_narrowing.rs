//! Unit tests directly proving `UnexpectedStoreOutput` fail-closed narrowing across all non-matching [`idempotency_store_port::port::IdempotencyStoreOutput`] arms and verifying `reconcile_redirect` propagation of store output-receipt refusals.

use boundary_wrappers::idempotency_primitives::FencingToken;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageLeaseRenewedResponse, build_expired_records_purged_response,
    build_lapsed_records_listed_response, build_saga_run_checkpointed_response,
    build_single_use_outputs_claimed_response, build_stage_lease_or_replay_response,
    build_stage_lease_renewed_response, build_stage_outcome_settled_response,
    build_stage_resumed_or_replay_response,
};

use super::engine_helpers::{
    expect_refusal_settled_output, expect_resumed_output, expect_settled_output,
};
use super::interface::{RedirectReconcileError, RedirectRefusalSettlementError};
use super::mock::{
    RedirectReconcileParamsOverrides, RedirectReconcilePayloadOverrides,
    build_redirect_reconcile_params, build_redirect_reconcile_payload,
};
use super::reconcile_redirect;
use super::test_harness::{
    ScriptedRedirectPort, ScriptedStorePort, make_deps_with_ports, poll_ready,
};

fn all_store_outputs() -> [(IdempotencyStoreOperationKind, IdempotencyStoreOutput); 8] {
    [
        (
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                build_stage_lease_or_replay_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                build_stage_resumed_or_replay_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
                build_stage_lease_renewed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                build_stage_outcome_settled_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
                build_single_use_outputs_claimed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
                build_saga_run_checkpointed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::ListLapsedRecords,
            IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                build_lapsed_records_listed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::PurgeExpiredRecords,
            IdempotencyStoreOutput::ExpiredRecordsPurged(build_expired_records_purged_response(
                Default::default(),
            )),
        ),
    ]
}

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-RECONCILE-RESUME-UNEXPECTED-STORE-OUTPUT@v3, BRANCH-RECONCILE-OBSERVED-COMMITTED-SETTLE-ERROR@v3, BRANCH-RECONCILE-OBSERVED-STATE-SETTLE-ERROR@v3, BRANCH-RECONCILE-UNAPPLIED-INVOKE-VALUE-REFUSAL-SETTLE-FAILED@v3, BRANCH-RECONCILE-UNAPPLIED-INVOKE-SETTLE-ERROR@v3
/// Contract: expect_resumed_output, expect_settled_output, and expect_refusal_settled_output accept their matching IdempotencyStoreOutput arm and fail closed with exact UnexpectedStoreOutput across all 7 non-matching IdempotencyStoreOutput arms.
/// Arrange: all 8 canonical IdempotencyStoreOutput variants produced by idempotency_store_port::port builders for each of the three narrowing helpers.
/// Act: invoke expect_resumed_output, expect_settled_output, and expect_refusal_settled_output across every IdempotencyStoreOutput variant.
/// Assert: the matching variant resolves to Ok(_) and every non-matching variant resolves to exact Err(UnexpectedStoreOutput) naming the exact expected and actual IdempotencyStoreOperationKind.
#[test]
fn store_output_narrowing_helpers_fail_closed_with_exact_unexpected_store_output() {
    // Arrange
    let resumed_cases = all_store_outputs();
    let settled_cases = all_store_outputs();
    let refusal_settled_cases = all_store_outputs();

    // Act
    let resumed_results: Vec<_> = resumed_cases
        .into_iter()
        .map(|(op, output)| (op, expect_resumed_output(output)))
        .collect();
    let settled_results: Vec<_> = settled_cases
        .into_iter()
        .map(|(op, output)| (op, expect_settled_output(output)))
        .collect();
    let refusal_settled_results: Vec<_> = refusal_settled_cases
        .into_iter()
        .map(|(op, output)| (op, expect_refusal_settled_output(output)))
        .collect();

    // Assert
    for (op, result) in resumed_results {
        if op == IdempotencyStoreOperationKind::ResumeStageByKey {
            assert!(result.is_ok(), "ResumeStageByKey arm must succeed");
        } else {
            assert_eq!(
                result,
                Err(RedirectReconcileError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    actual_operation: op,
                }),
                "non-resume arm {op:?} must return exact UnexpectedStoreOutput"
            );
        }
    }
    for (op, result) in settled_results {
        if op == IdempotencyStoreOperationKind::SettleStageOutcome {
            assert!(result.is_ok(), "SettleStageOutcome arm must succeed");
        } else {
            assert_eq!(
                result,
                Err(RedirectReconcileError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                    actual_operation: op,
                }),
                "non-settle arm {op:?} must return exact UnexpectedStoreOutput"
            );
        }
    }
    for (op, result) in refusal_settled_results {
        if op == IdempotencyStoreOperationKind::SettleStageOutcome {
            assert!(result.is_ok(), "SettleStageOutcome arm must succeed");
        } else {
            assert_eq!(
                result,
                Err(RedirectRefusalSettlementError::UnexpectedStoreOutput {
                    actual_operation: op,
                }),
                "non-refusal-settle arm {op:?} must return exact UnexpectedStoreOutput"
            );
        }
    }
} // store_output_narrowing_helpers_fail_closed_with_exact_unexpected_store_output

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-RECONCILE-RESUME-STORE-ERROR-PROPAGATED@v3
/// Contract: reconcile_redirect fails closed when a ResumeStageByKey store substitute returns a mismatched StageLeaseRenewed arm rejected by call_idempotency_store's output receipt check, never invoking IRedirectPort.
/// Arrange: ScriptedStorePort returning IdempotencyStoreOutput::StageLeaseRenewed in response to ResumeStageByKey.
/// Act: execute reconcile_redirect.
/// Assert: returns exact Err(IdempotencyStore(emitted_output_refusal)) with zero redirect-port calls.
#[test]
fn reconcile_fails_closed_on_unexpected_resume_store_output() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let wrong_output =
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: payload.idempotency_key.scope_kind(),
            },
            stage_key: payload.idempotency_key.into_stage_idempotency_key(),
            active_fencing_token: FencingToken::initial(),
            renewed_at_unix_millis: payload.reconcile_started_at_unix_millis,
            lease_expires_at_unix_millis: payload
                .reconcile_started_at_unix_millis
                .saturating_add(5_000),
        }));
    let store_port = ScriptedStorePort::new(vec![Ok(wrong_output)]);
    let deps = make_deps_with_ports(redirect_port.clone(), store_port.clone());

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(RedirectReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                PostCustodyEmittedOutputRefusalParams {
                    disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    declaration_error: None,
                },
            )
        )))
    );
    assert_eq!(store_port.call_count(), 1);
    assert_eq!(redirect_port.observe_call_count(), 0);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    Ok(())
} // reconcile_fails_closed_on_unexpected_resume_store_output
