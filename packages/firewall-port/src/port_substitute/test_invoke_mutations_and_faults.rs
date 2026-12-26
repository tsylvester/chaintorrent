//! Unit tests covering `IFirewallPort::invoke` pre-mutation/post-mutation crashes and rollback failure states on [`super::FirewallPortSubstitute`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    FirewallIdentifier, FirewallOperationKind, FirewallRuleAppliedStatus,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpecConstructorParamsOverrides,
    build_firewall_presence_nonce, build_firewall_rule_label, build_firewall_rule_spec,
    build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallError, FirewallPostCustodyDisposition, FirewallPostCustodyMemberParams,
};
use crate::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortLeaseContext,
    FirewallPortParams, FirewallPortParamsConstructorParams, FirewallPortPayload,
    FirewallStandardPortParams, IFirewallPort,
};

use super::super::{
    FirewallPortSubstitute, FirewallSubstituteFromFactoryParams, FirewallSubstituteMemberError,
    FirewallSubstituteState, InspectFirewallSubstituteSnapshotParams,
    InspectFirewallSubstituteSnapshotPayload, OverrideSubstituteHandleStateParams,
    OverrideSubstituteHandleStatePayload, build_firewall_substitute_subject_factory,
};
use super::test_harness::block_on_ready;

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-INVOKE-PRE-MUTATION-CRASH-IN-FLIGHT, BRANCH-INVOKE-POST-MUTATION-CRASH-OR-ROLLBACK-FAILURE
/// Contract: CrashAfterLeaseBeforeHostMutation leaves host rule Absent and lease unsettled; CrashAfterHostMutationBeforeSettlement mutates host rule without settling; PostEffectRollbackFailed reverts to CompensatedRemoved and settles RevertedOnServiceState under StandardExecution.
/// Arrange: a FirewallPortSubstitute with derived handles for all three crash/rollback failure states.
/// Act: invoke ApplyRule across CrashAfterLeaseBeforeHostMutation, CrashAfterHostMutationBeforeSettlement, and PostEffectRollbackFailed (plus ReclaimedLease PostEffectRollbackFailed).
/// Assert: exact FirewallDisposition, downcast FirewallSubstituteMemberError, zero single-use nonce recovery, and exact host-rule snapshot states.
#[test]
fn invoke_handles_pre_mutation_post_mutation_and_rollback_failure_states() {
    // Arrange
    let factory = build_firewall_substitute_subject_factory(Default::default());
    let sub = FirewallPortSubstitute::from_subject_factory(FirewallSubstituteFromFactoryParams {
        initial_unix_millis: NonZeroU64::new(1_700_000_000_000).expect("nonzero"),
        factory,
        initial_state: FirewallSubstituteState::Healthy,
    });
    let pre_crash = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let post_crash = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let rollback_fail = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::PostEffectRollbackFailed),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let plan = build_firewall_stage_plan_params(Default::default());
    let std_params = FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
        plan_params: plan,
    });
    let label_pre = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
        label: Some("crash.pre".to_owned()),
    });
    let label_post = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
        label: Some("crash.post".to_owned()),
    });
    let label_rb = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
        label: Some("crash.rollback".to_owned()),
    });
    let spec_pre = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(label_pre.clone()),
        ..Default::default()
    });
    let spec_post = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(label_post.clone()),
        ..Default::default()
    });
    let spec_rb = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(label_rb.clone()),
        ..Default::default()
    });
    let key_pre = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x51_u8; 32]),
        ..Default::default()
    });
    let key_post = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x52_u8; 32]),
        ..Default::default()
    });
    let key_rb = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x53_u8; 32]),
        ..Default::default()
    });

    // Act
    let pre_err = block_on_ready(pre_crash.invoke(
        std_params,
        FirewallPortPayload {
            idempotency_key: key_pre,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_pre,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("pre-mutation crash fails");
    let snap_pre_before_reclaim = sub.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: Some(label_pre.clone()),
        },
        InspectFirewallSubstituteSnapshotPayload,
    );
    let post_err = block_on_ready(post_crash.invoke(
        std_params,
        FirewallPortPayload {
            idempotency_key: key_post,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_post,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("post-mutation crash fails");
    let rb_err = block_on_ready(rollback_fail.invoke(
        std_params,
        FirewallPortPayload {
            idempotency_key: key_rb,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_rb,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("rollback failure fails");
    let reclaimed_rb_err = block_on_ready(
        rollback_fail.invoke(
            FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                plan_params: plan,
                lease_context: FirewallPortLeaseContext::ReclaimedLease {
                    fencing_token: FencingToken::initial(),
                },
            })
            .expect("reclaimed params valid"),
            FirewallPortPayload {
                idempotency_key: key_pre,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        ),
    )
    .expect_err("reclaimed rollback failure fails");
    let snap_pre = sub.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: Some(label_pre),
        },
        InspectFirewallSubstituteSnapshotPayload,
    );
    let snap_post = sub.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: Some(label_post),
        },
        InspectFirewallSubstituteSnapshotPayload,
    );
    let snap_rb = sub.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: Some(label_rb),
        },
        InspectFirewallSubstituteSnapshotPayload,
    );

    // Assert
    assert_eq!(
        pre_err,
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(
                FirewallSubstituteMemberError::InterruptedBeforeHostMutation {
                    identifier: FirewallIdentifier::Linux,
                    operation: FirewallOperationKind::ApplyRule,
                },
            ),
        })
    );
    assert_eq!(
        pre_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::InterruptedBeforeHostMutation {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
            }
        )
    );
    assert!(!pre_err.has_unconsumed_presence_nonce());
    assert!(snap_pre_before_reclaim.rules.is_empty());

    assert_eq!(
        post_err,
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(
                FirewallSubstituteMemberError::InterruptedAfterHostMutation {
                    identifier: FirewallIdentifier::Linux,
                    operation: FirewallOperationKind::ApplyRule,
                },
            ),
        })
    );
    assert_eq!(
        post_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::InterruptedAfterHostMutation {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
            }
        )
    );
    assert!(!post_err.has_unconsumed_presence_nonce());
    assert_eq!(snap_post.rules.len(), 1);
    assert_eq!(
        snap_post.rules[0].applied_status,
        FirewallRuleAppliedStatus::Provisional
    );

    assert_eq!(
        rb_err,
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            member_source: Box::new(
                FirewallSubstituteMemberError::PostEffectVerificationFailed {
                    identifier: FirewallIdentifier::Linux,
                    operation: FirewallOperationKind::ApplyRule,
                },
            ),
        })
    );
    assert_eq!(
        rb_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::PostEffectVerificationFailed {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
            }
        )
    );
    assert!(!rb_err.has_unconsumed_presence_nonce());
    assert_eq!(snap_rb.rules.len(), 1);
    assert_eq!(
        snap_rb.rules[0].applied_status,
        FirewallRuleAppliedStatus::CompensatedRemoved
    );

    assert_eq!(
        reclaimed_rb_err,
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            member_source: Box::new(
                FirewallSubstituteMemberError::PostEffectVerificationFailed {
                    identifier: FirewallIdentifier::Linux,
                    operation: FirewallOperationKind::ApplyRule,
                },
            ),
        })
    );
    assert_eq!(
        reclaimed_rb_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::PostEffectVerificationFailed {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
            }
        )
    );
    assert!(!reclaimed_rb_err.has_unconsumed_presence_nonce());
    assert_eq!(snap_pre.rules.len(), 1);
    assert_eq!(
        snap_pre.rules[0].applied_status,
        FirewallRuleAppliedStatus::CompensatedRemoved
    );
} // invoke_handles_pre_mutation_post_mutation_and_rollback_failure_states
