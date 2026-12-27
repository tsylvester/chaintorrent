//! Unit tests covering standard mutation settlement, replay/mismatch, pre-effect refusal recovery, post-custody failures, reclaimed lease execution, and cancel-safe lock-free drops on [`MacosFirewallAdapter`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallOperationKind, FirewallPortMappingPolicy,
    FirewallRuleAppliedStatus, FirewallStageEffectMode,
};
use firewall_port::error::{FirewallDisposition, FirewallRefusalKind};
use firewall_port::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortLeaseContext,
    FirewallPortMappingStatus, FirewallPortParams, FirewallPortParamsConstructorParams,
    FirewallPortPayload, FirewallStandardPortParams, IFirewallPort,
};
use subtle::ConstantTimeEq;

use crate::error::{MacosFirewallError, MacosFirewallFailureKind};
use crate::settings::MACOS_PF_ANCHOR_MAX_BYTES;

use super::interface::{MacosFirewallAdapterHealthState, MacosHarnessBehavior};
use super::mock::{
    MacosFirewallAdapterOverrides, build_macos_firewall_adapter, observed_pf_tags_for_adapter,
    set_adapter_harness_behavior,
};
use super::test_invoke::{current_thread_rt, make_nonce, make_plan_and_spec, make_stage_key};

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, RO-05@v2, BRANCH-INVOKE-STANDARD-MUTATION-SETTLE-SUCCESS, BRANCH-INVOKE-STANDARD-STORE-REPLAY-OR-CONFLICT
/// Contract: Standard mutation settles FirewallSettledOutcomeSlot with bounded pf tags (<= 63 bytes) while preserving full long FirewallRuleLabel identity on FirewallOutput, updates health_state to DegradedPortMapping on NAT fallback, replays settled outcomes on duplicate keys, and rejects key-payload mismatches with recovered nonce.
/// Arrange: an adapter with PortMappingUnavailable behavior, a long 90-byte FirewallRuleLabel, an ApplyRule request, a duplicate replay request, and a mismatched-spec request on the same key.
/// Act: invoke ApplyRule fresh, replay on the same key, and invoke with a different port on the same key.
/// Assert: fresh apply settles Provisional with UnavailableFallback and DegradedPortMapping health while observed pf tag length <= 63 bytes and output label preserves all 90 bytes, duplicate key replays identically, and mismatch returns ValueRefusal/KeyPayloadMismatch with recovered nonce.
#[test]
fn standard_mutation_settles_with_bounded_pf_tag_replays_and_detects_mismatch() {
    // Arrange
    let rt = current_thread_rt();
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides::default());
    set_adapter_harness_behavior(&adapter, MacosHarnessBehavior::PortMappingUnavailable);
    let long_label = format!("chaintorrent.macos.{}", "a".repeat(71));
    assert!(long_label.len() > MACOS_PF_ANCHOR_MAX_BYTES);
    let (plan_a, spec_a) = make_plan_and_spec(
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        50_300,
        &long_label,
        FirewallPortMappingPolicy::On,
    );
    let (plan_b, spec_b) = make_plan_and_spec(
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        50_301,
        &long_label,
        FirewallPortMappingPolicy::On,
    );
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 0x61);
    let mismatch_expected_nonce = make_nonce(0x63);

    // Act
    let (fresh_res, replay_res, mismatch_res) = rt.block_on(async {
        let fresh = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan_a,
                }),
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec_a.clone(),
                            presence_authorization: Some(make_nonce(0x61)),
                        },
                    )),
                },
            )
            .await;
        let replay = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan_a,
                }),
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec_a,
                            presence_authorization: Some(make_nonce(0x61)),
                        },
                    )),
                },
            )
            .await;
        let mismatch = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan_b,
                }),
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec_b,
                            presence_authorization: Some(make_nonce(0x63)),
                        },
                    )),
                },
            )
            .await;
        (fresh, replay, mismatch)
    });

    // Assert
    let fresh_out = fresh_res.expect("fresh apply must succeed");
    assert_eq!(fresh_out.rule_label().as_str(), long_label);
    assert_eq!(
        fresh_out.applied_status(),
        FirewallRuleAppliedStatus::Provisional
    );
    assert_eq!(
        fresh_out.port_mapping_status(),
        FirewallPortMappingStatus::UnavailableFallback
    );
    assert!(fresh_out.settled_fencing_token().is_some());
    assert_eq!(
        adapter.health_snapshot().health_state,
        MacosFirewallAdapterHealthState::DegradedPortMapping
    );
    let pf_tags = observed_pf_tags_for_adapter(&adapter);
    assert!(!pf_tags.is_empty());
    for tag in &pf_tags {
        assert!(tag.len() <= MACOS_PF_ANCHOR_MAX_BYTES);
    }

    let replay_out = replay_res.expect("settled replay must succeed");
    assert_eq!(replay_out, fresh_out);

    let mismatch_err = mismatch_res.expect_err("different payload on same key must fail");
    assert_eq!(
        mismatch_err.disposition(),
        FirewallDisposition::ValueRefusal
    );
    assert_eq!(
        mismatch_err.refusal_kind(),
        Some(FirewallRefusalKind::KeyPayloadMismatch)
    );
    let recovered = mismatch_err
        .into_unconsumed_presence_nonce()
        .expect("mismatch must recover unconsumed nonce");
    assert!(bool::from(recovered.ct_eq(&mismatch_expected_nonce)));
}

/// Covers: SI-19, XA-03@v2, XA-04@v2, BRANCH-INVOKE-STANDARD-PRE-EFFECT-MACOS-REFUSAL, BRANCH-INVOKE-STANDARD-POST-CUSTODY-FAILURE
/// Contract: Pre-effect macOS refusals settle NoEffectObserved to recover FirewallPresenceNonce by move, whereas post-custody failures leave zero unconsumed presence nonce and downcast to MacosFirewallError.
/// Arrange: an adapter driven under ConsentDenied, PreEffectMutationExceedsDeadline, AmbiguousAfterLeaseBeforeMutation, and PostEffectRollbackFailed.
/// Act: invoke ApplyRule under each behavior with a fresh key and 32-byte presence nonce.
/// Assert: ConsentDenied returns ValueRefusal + recovered nonce, PreEffectMutationExceedsDeadline returns PreEffectFailure/CallDeadlineElapsed + recovered nonce, AmbiguousAfterLeaseBeforeMutation returns AmbiguousInFlightFailure with zero recovered nonce, and PostEffectRollbackFailed returns SettledPostEffectFailure with zero recovered nonce.
#[test]
fn standard_pre_effect_refusals_recover_nonce_and_post_custody_failures_hold_none() {
    // Arrange
    let rt = current_thread_rt();
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides::default());
    let (plan, spec) = make_plan_and_spec(
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        50_400,
        "chaintorrent.macos.faults",
        FirewallPortMappingPolicy::Off,
    );

    // Act
    let (consent_res, deadline_res, ambig_res, post_res) = rt.block_on(async {
        tokio::time::pause();
        set_adapter_harness_behavior(&adapter, MacosHarnessBehavior::ConsentDenied);
        let consent = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x71),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec.clone(),
                            presence_authorization: Some(make_nonce(0x71)),
                        },
                    )),
                },
            )
            .await;

        set_adapter_harness_behavior(
            &adapter,
            MacosHarnessBehavior::PreEffectMutationExceedsDeadline,
        );
        let deadline = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x72),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec.clone(),
                            presence_authorization: Some(make_nonce(0x72)),
                        },
                    )),
                },
            )
            .await;

        set_adapter_harness_behavior(
            &adapter,
            MacosHarnessBehavior::AmbiguousAfterLeaseBeforeMutation,
        );
        let ambig = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x73),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec.clone(),
                            presence_authorization: Some(make_nonce(0x73)),
                        },
                    )),
                },
            )
            .await;

        set_adapter_harness_behavior(&adapter, MacosHarnessBehavior::PostEffectRollbackFailed);
        let post = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x74),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec,
                            presence_authorization: Some(make_nonce(0x74)),
                        },
                    )),
                },
            )
            .await;
        (consent, deadline, ambig, post)
    });

    // Assert
    let c_err = consent_res.expect_err("consent denied must fail");
    assert_eq!(c_err.disposition(), FirewallDisposition::ValueRefusal);
    assert_eq!(
        c_err
            .downcast_member_source::<MacosFirewallError>()
            .map(MacosFirewallError::failure_kind),
        Some(MacosFirewallFailureKind::ConsentDenied)
    );
    let c_nonce = c_err
        .into_unconsumed_presence_nonce()
        .expect("consent refusal must recover nonce");
    assert!(bool::from(c_nonce.ct_eq(&make_nonce(0x71))));

    let d_err = deadline_res.expect_err("pre-effect deadline must fail");
    assert_eq!(d_err.disposition(), FirewallDisposition::PreEffectFailure);
    assert_eq!(
        d_err
            .downcast_member_source::<MacosFirewallError>()
            .map(MacosFirewallError::failure_kind),
        Some(MacosFirewallFailureKind::CallDeadlineElapsed)
    );
    let d_nonce = d_err
        .into_unconsumed_presence_nonce()
        .expect("pre-effect deadline must recover nonce");
    assert!(bool::from(d_nonce.ct_eq(&make_nonce(0x72))));

    let a_err = ambig_res.expect_err("ambiguous in-flight must fail");
    assert_eq!(
        a_err.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert!(!a_err.has_unconsumed_presence_nonce());
    assert!(
        a_err
            .downcast_member_source::<MacosFirewallError>()
            .is_some()
    );

    let p_err = post_res.expect_err("post-effect rollback failure must fail");
    assert_eq!(
        p_err.disposition(),
        FirewallDisposition::SettledPostEffectFailure
    );
    assert!(!p_err.has_unconsumed_presence_nonce());
    assert!(
        p_err
            .downcast_member_source::<MacosFirewallError>()
            .is_some()
    );
}

/// Covers: XA-03@v2, XA-04@v2, BRANCH-INVOKE-RECLAIMED-LEASE-EXECUTION, BRANCH-INVOKE-CANCEL-SAFE-LOCK-FREE
/// Contract: ReclaimedLease without a staged spec returns PreEffectFailure, and dropping an in-flight invoke future ahead of completion leaves the adapter mutex unlocked and ready for subsequent calls.
/// Arrange: an adapter with no staged spec for a ReclaimedLease ResumeByKey call, plus a future created under QueryExceedsDeadline and dropped immediately without awaiting completion.
/// Act: invoke ReclaimedLease on an unstaged key, then create and drop a pending invoke future, then invoke a healthy QueryRule.
/// Assert: unstaged ReclaimedLease returns PreEffectFailure downcastable to MacosFirewallError, and after dropping the pending future the adapter immediately serves a healthy QueryRule cleanly without deadlock.
#[test]
fn reclaimed_lease_missing_spec_refuses_and_cancelled_future_is_lock_free() {
    // Arrange
    let rt = current_thread_rt();
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides::default());
    let (apply_plan, _) = make_plan_and_spec(
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        50_500,
        "chaintorrent.macos.reclaim_missing",
        FirewallPortMappingPolicy::Off,
    );
    let (query_plan, query_spec) = make_plan_and_spec(
        FirewallOperationKind::QueryRule,
        FirewallStageEffectMode::ReadOnlyInspection,
        50_500,
        "chaintorrent.macos.cancel_probe",
        FirewallPortMappingPolicy::Off,
    );

    // Act
    let (reclaim_res, after_cancel_res) = rt.block_on(async {
        let reclaim = adapter
            .invoke(
                FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                    plan_params: apply_plan,
                    lease_context: FirewallPortLeaseContext::ReclaimedLease {
                        fencing_token: FencingToken::initial(),
                    },
                })
                .expect("valid reclaimed params"),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x81),
                    envelope: FirewallInvocationEnvelope::ResumeByKey,
                },
            )
            .await;

        set_adapter_harness_behavior(&adapter, MacosHarnessBehavior::QueryExceedsDeadline);
        let pending_fut = adapter.invoke(
            FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                plan_params: query_plan,
            }),
            FirewallPortPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x82),
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: query_spec.clone(),
                        presence_authorization: None,
                    },
                )),
            },
        );
        drop(pending_fut);

        set_adapter_harness_behavior(&adapter, MacosHarnessBehavior::Healthy);
        let after_cancel = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: query_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x83),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: query_spec,
                            presence_authorization: None,
                        },
                    )),
                },
            )
            .await;
        (reclaim, after_cancel)
    });

    // Assert
    let r_err = reclaim_res.expect_err("reclaimed lease with no staged spec must fail");
    assert_eq!(r_err.disposition(), FirewallDisposition::PreEffectFailure);
    assert!(
        r_err
            .downcast_member_source::<MacosFirewallError>()
            .is_some()
    );
    let q_out = after_cancel_res.expect("subsequent call after cancellation must succeed");
    assert_eq!(q_out.applied_status(), FirewallRuleAppliedStatus::Absent);
}
