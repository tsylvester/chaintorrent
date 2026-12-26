//! Unit tests covering post-invocation output-receipt refusal and full `Fresh` / `ResumeByKey` / `FinalizeRedirect` / `CompensateRestore` lifecycle branches of [`super::call_redirect`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    RedirectBackupSnapshotFormOverrides, RedirectConsentInput, RedirectDeclarationError,
    RedirectExecutionPayloadOverrides, RedirectInputOverrides, RedirectInvocationEnvelope,
    RedirectMemberDeclarationParamsOverrides, RedirectOperationKind, RedirectScopeFormOverrides,
    RedirectSnapshotLifecycleState, RedirectStagePlanParamsOverrides,
    build_redirect_backup_snapshot_form, build_redirect_execution_payload, build_redirect_input,
    build_redirect_member_declaration, build_redirect_scope_form, build_redirect_stage_plan_params,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPostCustodyRefusalDetailParams, RedirectReceiptSlot,
};

use super::call_redirect;
use super::interface::RedirectCallFn;
use super::mock::{
    RedirectCallDepsOverrides, RedirectCallParamsOverrides, build_redirect_call_deps,
    build_redirect_call_params,
};
use super::test_harness::{TestPortBehavior, TestRedirectPort, poll_ready};

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-OUTPUT-RECEIPT-REFUSED@v3
/// Contract: call_redirect refuses every non-conforming RedirectOutput with post-custody SettledPostEffectFailure, unconsumed_single_use == None, and exact RedirectReceiptSlot plus declaration_error classification.
/// Arrange: five faulty ports emitting mismatched plan scope, mismatched plan backup policy, mismatched Fresh input.scope_form, mismatched output operation, and mismatched output backup snapshot alongside whole expected post-custody RedirectError values.
/// Act: invoke call_redirect against each faulty port.
/// Assert: each faulty output returns a RedirectError whole-equal to its expected SettledPostEffectFailure ReceiptFormRefusal error and yields None from into_unconsumed_single_use.
#[test]
fn call_redirect_refuses_non_conforming_port_outputs_as_post_custody_failure() -> Result<(), String>
{
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let params = build_redirect_call_params(RedirectCallParamsOverrides::default());
    let base_scope_form = build_redirect_scope_form(RedirectScopeFormOverrides::default());
    let base_snapshot_form =
        build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides::default());
    let cases = [
        (
            "mismatched_plan_scope",
            TestPortBehavior::EmitMismatchedPlanScope,
            RedirectError::from_post_custody_refusal_detail(
                RedirectPostCustodyRefusalDetailParams {
                    disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: RedirectReceiptSlot::OutputActiveScope,
                        declaration_error: None,
                    },
                },
            ),
        ),
        (
            "mismatched_plan_backup_policy",
            TestPortBehavior::EmitMismatchedPlanBackupPolicy,
            RedirectError::from_post_custody_refusal_detail(
                RedirectPostCustodyRefusalDetailParams {
                    disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: RedirectReceiptSlot::OutputActiveScope,
                        declaration_error: None,
                    },
                },
            ),
        ),
        (
            "mismatched_fresh_input_scope_form",
            TestPortBehavior::EmitMismatchedFreshInputScopeForm,
            RedirectError::from_post_custody_refusal_detail(
                RedirectPostCustodyRefusalDetailParams {
                    disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: RedirectReceiptSlot::OutputActiveScope,
                        declaration_error: Some(RedirectDeclarationError::ScopeFormMismatch {
                            expected_form: base_scope_form,
                            actual_form: build_redirect_scope_form(RedirectScopeFormOverrides {
                                principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                                ..Default::default()
                            }),
                        }),
                    },
                },
            ),
        ),
        (
            "mismatched_output_operation",
            TestPortBehavior::EmitMismatchedOutputOperation,
            RedirectError::from_post_custody_refusal_detail(
                RedirectPostCustodyRefusalDetailParams {
                    disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: RedirectReceiptSlot::OutputOperation,
                        declaration_error: Some(
                            RedirectDeclarationError::OutputOperationMismatch {
                                expected_operation: RedirectOperationKind::BackupAndApply,
                                actual_operation: RedirectOperationKind::CompensateRestore,
                            },
                        ),
                    },
                },
            ),
        ),
        (
            "mismatched_output_snapshot",
            TestPortBehavior::EmitMismatchedOutputSnapshot,
            RedirectError::from_post_custody_refusal_detail(
                RedirectPostCustodyRefusalDetailParams {
                    disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: RedirectReceiptSlot::OutputBackupSnapshot,
                        declaration_error: Some(
                            RedirectDeclarationError::BackupSnapshotFormMismatch {
                                expected_form: base_snapshot_form,
                                actual_form: build_redirect_backup_snapshot_form(
                                    RedirectBackupSnapshotFormOverrides {
                                        lifecycle_state: Some(
                                            RedirectSnapshotLifecycleState::CompensatedRestored,
                                        ),
                                        ..Default::default()
                                    },
                                ),
                            },
                        ),
                    },
                },
            ),
        ),
    ];
    let mut rows = Vec::with_capacity(cases.len());
    for (label, behavior, expected_err) in cases {
        let deps = build_redirect_call_deps(
            TestRedirectPort::new_handle(declaration.clone(), behavior),
            RedirectCallDepsOverrides::default(),
        );
        let payload =
            build_redirect_execution_payload(RedirectExecutionPayloadOverrides::default());
        rows.push((label, deps, payload, expected_err));
    }

    for (label, deps, payload, expected_err) in rows {
        // Act
        let err = match poll_ready(call_redirect(&deps, params, payload))? {
            Ok(output) => {
                return Err(format!(
                    "expected output refusal for {label}, got {output:?}"
                ));
            }
            Err(err) => err,
        };

        // Assert
        assert_eq!(err, expected_err, "{label}");
        assert_eq!(err.into_unconsumed_single_use(), None, "{label}");
    }
    Ok(())
} // call_redirect_refuses_non_conforming_port_outputs_as_post_custody_failure

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-FRESH-AND-RESUME-SUCCESS@v3
/// Contract: call_redirect matches RedirectCallFn, dispatches with reclaimed_lease_token == None across Fresh and ResumeByKey envelopes, and returns verified RedirectOutput across BackupAndApply, ResumeByKey replay, FinalizeRedirect, and CompensateRestore.
/// Arrange: a conformant TestRedirectPort registered under Npm and payloads for BackupAndApply (Fresh + ResumeByKey), FinalizeRedirect (Fresh), and CompensateRestore (Fresh).
/// Act: execute the full four-call lifecycle sequence through call_redirect via a RedirectCallFn pointer.
/// Assert: all four port calls pass reclaimed_lease_token == None, BackupAndApply emits ProvisionalApplied, ResumeByKey returns the identical RedirectOutput, FinalizeRedirect emits FinalizedActive, and CompensateRestore emits CompensatedRestored.
#[test]
fn call_redirect_succeeds_across_fresh_resume_finalize_and_compensate() -> Result<(), String> {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let port = TestRedirectPort::new_arc(declaration, TestPortBehavior::Conformant);
    let deps = build_redirect_call_deps(port.clone(), RedirectCallDepsOverrides::default());
    let call_fn: RedirectCallFn = call_redirect;
    let apply_params = build_redirect_call_params(RedirectCallParamsOverrides::default());
    let apply_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    let apply_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        idempotency_key: Some(apply_key),
        ..Default::default()
    });
    let resume_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        idempotency_key: Some(apply_key),
        envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
    });
    let finalize_params = build_redirect_call_params(RedirectCallParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::FinalizeRedirect),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let restore_params = build_redirect_call_params(RedirectCallParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::CompensateRestore),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let apply_output = poll_ready(call_fn(&deps, apply_params, apply_payload))?
        .map_err(|err| format!("apply failed: {err}"))?;
    let resume_output = poll_ready(call_fn(&deps, apply_params, resume_payload))?
        .map_err(|err| format!("resume failed: {err}"))?;

    let finalize_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                correlation_id: Some([0x22_u8; 32]),
                ..Default::default()
            },
        )),
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::SagaGoverned),
                prior_snapshot: Some(Some(apply_output.backup_snapshot.clone())),
                ..Default::default()
            }),
        ))),
    });
    let finalize_output = poll_ready(call_fn(&deps, finalize_params, finalize_payload))?
        .map_err(|err| format!("finalize failed: {err}"))?;

    let restore_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                correlation_id: Some([0x33_u8; 32]),
                ..Default::default()
            },
        )),
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::SagaGoverned),
                prior_snapshot: Some(Some(finalize_output.backup_snapshot.clone())),
                ..Default::default()
            }),
        ))),
    });
    let restore_output = poll_ready(call_fn(&deps, restore_params, restore_payload))?
        .map_err(|err| format!("restore failed: {err}"))?;

    // Assert
    assert_eq!(
        port.reclaimed_lease_flags(),
        vec![false, false, false, false]
    );
    assert_eq!(
        apply_output.backup_snapshot.form().lifecycle_state,
        RedirectSnapshotLifecycleState::ProvisionalApplied
    );
    assert_eq!(resume_output, apply_output);
    assert_eq!(
        finalize_output.backup_snapshot.form().lifecycle_state,
        RedirectSnapshotLifecycleState::FinalizedActive
    );
    assert_eq!(
        restore_output.backup_snapshot.form().lifecycle_state,
        RedirectSnapshotLifecycleState::CompensatedRestored
    );
    Ok(())
} // call_redirect_succeeds_across_fresh_resume_finalize_and_compensate
