//! Unit tests covering `IInstallStagePort::invoke` error dispositions (live lease, retryable pre-effect, ambiguous in-flight escalation, key-payload mismatch, value refusal, and post-effect failure with opaque member-source downcasting) and `Send` future compensation reconciliation for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, SingleUseCustodySlotForm, build_idempotency_store_declaration,
};

use crate::acceptance::build_install_stage_input_forms;
use crate::declaration::InstallOperationKind;
use crate::error::{
    InstallStageContextParamsOverrides, InstallStageError,
    InstallStageMemberRecoveryErrorParamsOverrides,
    InstallStagePostEffectMemberErrorParamsOverrides, InstallStagePreEffectRefusalParamsOverrides,
    InstallStageReplayedFailureParamsOverrides, TestInstallStageMemberError,
    UnconsumedInstallStageInputs, build_install_stage_context_params,
    build_install_stage_member_recovery_error_params,
    build_install_stage_post_effect_member_error_params,
    build_install_stage_pre_effect_refusal_params, build_install_stage_replayed_failure_params,
    build_test_install_stage_member_error,
};

use super::dispatch::reconcile_install_stage;
use super::interface::{
    InstallStageEscalationReason, InstallStageReconcileEntryOutcome, InstallStageReconcileTarget,
};
use super::mock::{
    EscalationNeededEntryOverrides, InstallStageReconcilePayloadOverrides,
    LiveLeaseSkippedEntryOverrides, ReconciledOutputEntryOverrides, RetryableFailureEntryOverrides,
    build_escalation_needed_entry, build_install_stage_reconcile_params,
    build_install_stage_reconcile_payload, build_live_lease_skipped_entry,
    build_reconciled_output_entry, build_retryable_failure_entry,
};
use super::test_harness::{
    INITIAL_TEST_UNIX_MILLIS, ScriptedInstallStagePort, ScriptedStorePort,
    advance_substitute_clock, expect_escalation, expect_retryable_failure,
    extract_onboarding_single_use_form, make_conformant_output, make_execution_key,
    make_onboarding_custody_slot, make_reconcile_deps, make_resume_reclaimed_response,
    make_store_deps, make_substitute_store, poll_ready, seed_in_flight_stage,
};

fn run_stage_error_case(
    stage_error: InstallStageError,
) -> (
    super::interface::InstallStageReconcileOutcome,
    Vec<IdempotencyStoreOperationKind>,
    boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
    FencingToken,
) {
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0xB1_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let expected_form =
        SingleUseCustodySlotForm::RawWrapper(extract_onboarding_single_use_form(&input_forms));
    let token2 = FencingToken::initial().advance().expect("token 2");
    let now = INITIAL_TEST_UNIX_MILLIS.saturating_add(6_000_u64);
    let resume_resp = Ok(make_resume_reclaimed_response(
        &params,
        key,
        FencingToken::initial(),
        token2,
        now,
        vec![expected_form],
        vec![make_onboarding_custody_slot(0x33_u8, &input_forms)],
    ));
    let store = ScriptedStorePort::new(vec![resume_resp]);
    let stage_port = ScriptedInstallStagePort::new(vec![Err(stage_error)]);
    let decl = build_idempotency_store_declaration(Default::default());
    let deps = make_reconcile_deps(make_store_deps(decl, store.clone()), stage_port);
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        stage_input_forms: Some(input_forms),
        target: Some(InstallStageReconcileTarget::SingleKey {
            execution_key: key,
            expected_fingerprint: None,
        }),
    });
    let outcome = poll_ready(reconcile_install_stage(&deps, params, payload))
        .expect("stage error must map into entry outcome");
    (outcome, store.observed_operations(), key, token2)
}

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-STAGE-ERR-LIVE-LEASE@v3, BRANCH-RECONCILE-STAGE-ERR-RETRYABLE@v4, BRANCH-RECONCILE-STAGE-ERR-AMBIGUOUS-IN-FLIGHT
/// Contract: stage LiveLeaseConflict maps to LiveLeaseSkipped with None token/expiry, PreEffectFailure leaves custody unsettled and surfaces RetryableFailure, and AmbiguousInFlightFailure leaves custody unsettled and surfaces EscalationNeeded(StageAmbiguousInFlightFailure) — both preserving opaque member-source downcasting.
/// Arrange: three scripted stage errors: LiveLeaseConflict, PreEffectFailure(TestInstallStageMemberError), and AmbiguousInFlightFailure(TestInstallStageMemberError).
/// Act: run reconcile_install_stage on each stage error.
/// Assert: LiveLeaseConflict yields LiveLeaseSkipped(None, None), PreEffectFailure yields RetryableFailure, AmbiguousInFlightFailure yields EscalationNeeded(StageAmbiguousInFlightFailure), both preserve exact downcastable TestInstallStageMemberError, and SettleStageOutcome is never invoked.
#[test]
fn stage_live_lease_and_retryable_errors_skip_settlement_and_preserve_member_source() {
    // Arrange
    let live_err = InstallStageError::live_lease_conflict_in_flight(
        build_install_stage_context_params(InstallStageContextParamsOverrides {
            operation: Some(Some(InstallOperationKind::CleanInstall)),
            checkpoint: Some(None),
        }),
    );
    let pre_member = build_test_install_stage_member_error(Default::default());
    let pre_err =
        InstallStageError::pre_effect_member(build_install_stage_member_recovery_error_params(
            InstallStageMemberRecoveryErrorParamsOverrides {
                member_source: Some(Box::new(pre_member.clone())),
                operation: Some(Some(InstallOperationKind::CleanInstall)),
                checkpoint: Some(None),
                unconsumed_inputs: Some(UnconsumedInstallStageInputs::empty()),
            },
        ));
    let amb_member =
        build_test_install_stage_member_error(crate::error::TestInstallStageMemberErrorOverrides {
            detail: Some("ambiguous in-flight daemon restart".to_owned()),
            ..Default::default()
        });
    let amb_err = InstallStageError::ambiguous_in_flight_member(
        build_install_stage_post_effect_member_error_params(
            InstallStagePostEffectMemberErrorParamsOverrides {
                member_source: Some(Box::new(amb_member.clone())),
                operation: Some(Some(InstallOperationKind::CleanInstall)),
                checkpoint: Some(None),
            },
        ),
    );

    // Act
    let (live_out, live_ops, live_key, _) = run_stage_error_case(live_err);
    let (pre_out, pre_ops, pre_key, pre_tok) = run_stage_error_case(pre_err);
    let (amb_out, amb_ops, amb_key, amb_tok) = run_stage_error_case(amb_err);

    // Assert
    assert_eq!(
        live_ops,
        vec![IdempotencyStoreOperationKind::ResumeStageByKey]
    );
    assert_eq!(
        pre_ops,
        vec![IdempotencyStoreOperationKind::ResumeStageByKey]
    );
    assert_eq!(
        amb_ops,
        vec![IdempotencyStoreOperationKind::ResumeStageByKey]
    );
    assert_eq!(
        live_out.entries,
        vec![InstallStageReconcileEntryOutcome::LiveLeaseSkipped(
            build_live_lease_skipped_entry(LiveLeaseSkippedEntryOverrides {
                stage_key: Some(live_key),
                active_fencing_token: Some(None),
                lease_expires_at_unix_millis: Some(None),
            })
        )]
    );
    let expected_pre_err =
        InstallStageError::pre_effect_member(build_install_stage_member_recovery_error_params(
            InstallStageMemberRecoveryErrorParamsOverrides {
                member_source: Some(Box::new(pre_member.clone())),
                operation: Some(Some(InstallOperationKind::CleanInstall)),
                checkpoint: Some(None),
                unconsumed_inputs: Some(UnconsumedInstallStageInputs::empty()),
            },
        ));
    assert_eq!(
        pre_out.entries,
        vec![InstallStageReconcileEntryOutcome::RetryableFailure(
            Box::new(build_retryable_failure_entry(
                RetryableFailureEntryOverrides {
                    stage_key: Some(pre_key),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    reclaimed_fencing_token: Some(pre_tok),
                    stage_error: Some(expected_pre_err),
                }
            ))
        )]
    );
    assert_eq!(
        expect_retryable_failure(&pre_out.entries[0])
            .stage_error
            .downcast_member_source_ref::<TestInstallStageMemberError>()
            .cloned(),
        Some(pre_member)
    );
    let expected_amb_reason = InstallStageEscalationReason::StageAmbiguousInFlightFailure {
        source: Box::new(InstallStageError::ambiguous_in_flight_member(
            build_install_stage_post_effect_member_error_params(
                InstallStagePostEffectMemberErrorParamsOverrides {
                    member_source: Some(Box::new(amb_member.clone())),
                    operation: Some(Some(InstallOperationKind::CleanInstall)),
                    checkpoint: Some(None),
                },
            ),
        )),
    };
    assert_eq!(
        amb_out.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(amb_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(Some(amb_tok)),
                    reason: Some(expected_amb_reason),
                }
            ))
        )]
    );
    assert_eq!(
        expect_escalation(&amb_out.entries[0])
            .reason
            .install_stage_error()
            .and_then(InstallStageError::downcast_member_source_ref::<TestInstallStageMemberError>)
            .cloned(),
        Some(amb_member)
    );
} // stage_live_lease_and_retryable_errors_skip_settlement_and_preserve_member_source

/// Covers: XA-03@v4, SI-08@v3, SI-14@v3, SI-17@v3, SI-18@v3, IC-07@v4, BRANCH-RECONCILE-STAGE-ERR-KEY-PAYLOAD-MISMATCH@v3, BRANCH-RECONCILE-STAGE-ERR-VALUE-REFUSAL@v3, BRANCH-RECONCILE-STAGE-ERR-POST-EFFECT-FAILURE@v3
/// Contract: stage KeyPayloadMismatch escalates KeyPayloadMismatch, ValueRefusal escalates StageValueRefusal preserving opaque member downcasting, and SettledPostEffectFailure (both MemberSource and mismatched-token ReplayedFailure) escalates StagePostEffectFailure without settling.
/// Arrange: four stage errors covering KeyPayloadMismatch, ValueRefusal(TestInstallStageMemberError), SettledPostEffectFailure(TestInstallStageMemberError), and ReplayedFailure carrying a stale fencing token (token 1 instead of reclaimed token 2).
/// Act: run reconcile_install_stage on all four stage errors.
/// Assert: each maps to its exact EscalationNeeded reason with intact opaque member-source downcasting and zero SettleStageOutcome calls.
#[test]
fn stage_key_mismatch_value_refusal_and_post_effect_errors_escalate_intact() {
    // Arrange
    let kpm_err =
        InstallStageError::key_payload_mismatch(build_install_stage_pre_effect_refusal_params(
            InstallStagePreEffectRefusalParamsOverrides {
                operation: Some(Some(InstallOperationKind::CleanInstall)),
                checkpoint: Some(None),
                unconsumed_inputs: Some(UnconsumedInstallStageInputs::empty()),
            },
        ));
    let val_member =
        build_test_install_stage_member_error(crate::error::TestInstallStageMemberErrorOverrides {
            detail: Some("invalid consent value".to_owned()),
            ..Default::default()
        });
    let val_err =
        InstallStageError::value_refusal_member(build_install_stage_member_recovery_error_params(
            InstallStageMemberRecoveryErrorParamsOverrides {
                member_source: Some(Box::new(val_member.clone())),
                operation: Some(Some(InstallOperationKind::CleanInstall)),
                checkpoint: Some(None),
                unconsumed_inputs: Some(UnconsumedInstallStageInputs::empty()),
            },
        ));
    let post_member =
        build_test_install_stage_member_error(crate::error::TestInstallStageMemberErrorOverrides {
            detail: Some("partial host uninstall post-effect failure".to_owned()),
            ..Default::default()
        });
    let post_err = InstallStageError::settled_post_effect_member(
        build_install_stage_post_effect_member_error_params(
            InstallStagePostEffectMemberErrorParamsOverrides {
                member_source: Some(Box::new(post_member.clone())),
                operation: Some(Some(InstallOperationKind::StatePreservingUninstall)),
                checkpoint: Some(None),
            },
        ),
    );
    let stale_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            observed_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS.saturating_add(1_000_u64)),
            observed_fact_bytes: Some(vec![0x02_u8]),
        });
    let stale_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS.saturating_add(1_000_u64)),
            observation: Some(stale_obs),
            ..Default::default()
        });
    let stale_replayed = InstallStageError::replayed_failure(
        build_install_stage_replayed_failure_params(InstallStageReplayedFailureParamsOverrides {
            outcome: Some(stale_outcome.clone()),
            operation: Some(Some(InstallOperationKind::CleanInstall)),
            checkpoint: Some(None),
        }),
    );

    // Act
    let (kpm_out, kpm_ops, kpm_key, kpm_tok) = run_stage_error_case(kpm_err);
    let (val_out, val_ops, val_key, val_tok) = run_stage_error_case(val_err);
    let (post_out, post_ops, post_key, post_tok) = run_stage_error_case(post_err);
    let (stale_out, stale_ops, stale_key, stale_tok) = run_stage_error_case(stale_replayed);

    // Assert
    assert_eq!(
        kpm_ops,
        vec![IdempotencyStoreOperationKind::ResumeStageByKey]
    );
    assert_eq!(
        val_ops,
        vec![IdempotencyStoreOperationKind::ResumeStageByKey]
    );
    assert_eq!(
        post_ops,
        vec![IdempotencyStoreOperationKind::ResumeStageByKey]
    );
    assert_eq!(
        stale_ops,
        vec![IdempotencyStoreOperationKind::ResumeStageByKey]
    );
    assert_eq!(
        kpm_out.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(kpm_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(Some(kpm_tok)),
                    reason: Some(InstallStageEscalationReason::KeyPayloadMismatch {
                        stage_key: kpm_key.into_stage_idempotency_key(),
                    }),
                }
            ))
        )]
    );
    let expected_val_reason = InstallStageEscalationReason::StageValueRefusal {
        source: Box::new(InstallStageError::value_refusal_member(
            build_install_stage_member_recovery_error_params(
                InstallStageMemberRecoveryErrorParamsOverrides {
                    member_source: Some(Box::new(val_member.clone())),
                    operation: Some(Some(InstallOperationKind::CleanInstall)),
                    checkpoint: Some(None),
                    unconsumed_inputs: Some(UnconsumedInstallStageInputs::empty()),
                },
            ),
        )),
    };
    assert_eq!(
        val_out.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(val_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(Some(val_tok)),
                    reason: Some(expected_val_reason),
                }
            ))
        )]
    );
    assert_eq!(
        expect_escalation(&val_out.entries[0])
            .reason
            .install_stage_error()
            .and_then(InstallStageError::downcast_member_source_ref::<TestInstallStageMemberError>)
            .cloned(),
        Some(val_member)
    );
    let expected_post_reason = InstallStageEscalationReason::StagePostEffectFailure {
        source: Box::new(InstallStageError::settled_post_effect_member(
            build_install_stage_post_effect_member_error_params(
                InstallStagePostEffectMemberErrorParamsOverrides {
                    member_source: Some(Box::new(post_member.clone())),
                    operation: Some(Some(InstallOperationKind::StatePreservingUninstall)),
                    checkpoint: Some(None),
                },
            ),
        )),
    };
    assert_eq!(
        post_out.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(post_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(Some(post_tok)),
                    reason: Some(expected_post_reason),
                }
            ))
        )]
    );
    assert_eq!(
        expect_escalation(&post_out.entries[0])
            .reason
            .install_stage_error()
            .and_then(InstallStageError::downcast_member_source_ref::<TestInstallStageMemberError>)
            .cloned(),
        Some(post_member)
    );
    let expected_stale_reason = InstallStageEscalationReason::StagePostEffectFailure {
        source: Box::new(InstallStageError::replayed_failure(
            build_install_stage_replayed_failure_params(
                InstallStageReplayedFailureParamsOverrides {
                    outcome: Some(stale_outcome),
                    operation: Some(Some(InstallOperationKind::CleanInstall)),
                    checkpoint: Some(None),
                },
            ),
        )),
    };
    assert_eq!(
        stale_out.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(stale_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(Some(stale_tok)),
                    reason: Some(expected_stale_reason),
                }
            ))
        )]
    );
} // stage_key_mismatch_value_refusal_and_post_effect_errors_escalate_intact

/// Covers: XA-03@v4, SI-08@v3, SI-15@v4, SI-17@v3, SI-18@v3, IC-07@v4, BRANCH-RECONCILE-STAGE-OK-SETTLED-OUTPUT@v3
/// Contract: reconcile_install_stage returns a Send future across .await and admits SagaCompensation keys on Compensable stages with zero custody slots.
/// Arrange: IdempotencyStorePortSubstitute seeded with a lapsed SagaCompensation key (zero custody slots) under a Compensable CleanInstall plan.
/// Act: assert the returned future implements Send, advance the virtual clock past checkpoint_lease_ttl_millis, and reconcile the SagaCompensation key.
/// Assert: the Send assertion compiles, and reconciliation returns the exact single-entry ReconciledOutput vector for the SagaCompensation key with settled_count() == 1, observed_at_unix_millis == Some(now), and has_escalations() == false.
#[test]
fn reconcile_future_is_send_and_reconciles_compensable_saga_compensation_scope() {
    fn assert_send<T: Send>(_value: &T) {}

    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let (substitute, store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let comp_key = make_execution_key(
        ExecutionIdempotencyScopeKind::SagaCompensation,
        0xC1_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        comp_key,
        INITIAL_TEST_UNIX_MILLIS,
        Vec::new(),
    );
    let lease_ttl = params
        .stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();
    let now = advance_substitute_clock(&substitute, lease_ttl.saturating_add(1_000_u64));
    let expected_retention = params
        .store_call_params
        .plan_params
        .timing_policy()
        .retention_expires_at_unix_millis(now)
        .expect("retention deadline must not overflow");
    let token2 = FencingToken::initial().advance().expect("token 2");
    let output = make_conformant_output(&params, &input_forms, comp_key, token2, now, None);
    let stage_port = ScriptedInstallStagePort::new(vec![Ok(output.clone())]);
    let deps = make_reconcile_deps(store_deps, stage_port);
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        stage_input_forms: Some(input_forms),
        target: Some(InstallStageReconcileTarget::SingleKey {
            execution_key: comp_key,
            expected_fingerprint: None,
        }),
    });

    // Act
    let fut = reconcile_install_stage(&deps, params, payload);
    assert_send(&fut);
    let outcome = poll_ready(fut).expect("SagaCompensation reconciliation must succeed");

    // Assert
    assert_eq!(
        outcome.entries,
        vec![InstallStageReconcileEntryOutcome::ReconciledOutput(
            Box::new(build_reconciled_output_entry(
                ReconciledOutputEntryOverrides {
                    stage_key: Some(comp_key),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    authoritative_fencing_token: Some(token2),
                    output: Some(output),
                    settled_at_unix_millis: Some(now),
                    retention_expires_at_unix_millis: Some(Some(expected_retention)),
                    already_settled_by_port: Some(false),
                }
            ))
        )]
    );
    assert_eq!(outcome.settled_count(), 1_usize);
    assert_eq!(outcome.observed_at_unix_millis, Some(now));
    assert!(!outcome.has_escalations());
} // reconcile_future_is_send_and_reconciles_compensable_saga_compensation_scope
