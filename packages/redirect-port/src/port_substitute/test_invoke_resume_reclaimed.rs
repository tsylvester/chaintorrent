//! Unit tests for `IRedirectPort::invoke` reclaimed-lease fenced `ResumeByKey`.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteState,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectExecutionPayload, RedirectInvocationEnvelope,
    RedirectOperationKind,
};
use crate::error::{
    RedirectError, RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
};
use crate::port::{IRedirectPort, RedirectPortParams, RedirectSettlementObservation};

use super::test::{make_execution_key, make_user_plan, poll_ready};
use super::test_observe::build_user_observe;
use super::*;

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-INVOKE-RESUME-RECLAIMED-LEASE-CONTEXT-OR-TOKEN-REFUSED@v3, BRANCH-INVOKE-RESUME-RECLAIMED-LEASE-FENCED-EXECUTION@v3
/// Contract: Fenced ResumeByKey refuses missing execution contexts and superseded fencing tokens with PreEffectFailure without mutating host configs, and executes cached UnappliedOnHost reclaimed contexts strictly under the reclaimed token without calling idempotency-store-port.
/// Arrange: healthy RedirectPortSubstitute over an idempotency store in PreCustodyUnavailable, queried via observe_settlement (caching an UnappliedOnHost context under token 3), plus an uncached key and a stale token 2.
/// Act: invoke fenced ResumeByKey on missing context, valid token 3, and superseded token 2.
/// Assert: missing context yields UnknownReclaimedExecutionContext leaving host configs empty, observe_settlement returns UnappliedOnHost caching 1 reclaimed context, valid token 3 succeeds against the unavailable store and commits host state, and stale token 2 yields SupersededReclaimedLeaseToken against active token 3 leaving host configs unchanged.
#[test]
fn invoke_resume_reclaimed_lease_enforces_context_and_monotonic_fencing_without_store_calls() {
    // Arrange
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_state: Some(IdempotencyStoreSubstituteState::PreCustodyUnavailable),
            ..Default::default()
        },
    );
    let store_member =
        build_idempotency_store_registered_member(Arc::new(store_sub.clone()), Default::default());
    let sub = build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    store_member.declaration.identifier(),
                    store_member,
                )])),
            },
        )),
        backing_store_substitute: Some(Some(store_sub)),
        ..Default::default()
    });
    let plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let tok_2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let tok_3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let missing_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x71);
    let cached_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x72);
    let (obs_params, obs_payload) = build_user_observe(cached_key, tok_3);

    // Act
    let unknown_err = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: Some(tok_3),
        },
        RedirectExecutionPayload {
            idempotency_key: missing_key,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("missing reclaimed context must refuse");
    let unknown_snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );
    let obs = poll_ready(sub.observe_settlement(obs_params, obs_payload))
        .expect("observe_settlement must return UnappliedOnHost");
    let cached_count = sub
        .inspect_snapshot(
            build_inspect_redirect_substitute_snapshot_params(Default::default()),
            build_inspect_redirect_substitute_snapshot_payload(Default::default()),
        )
        .reclaimed_context_count;
    let out = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: Some(tok_3),
        },
        RedirectExecutionPayload {
            idempotency_key: cached_key,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("fenced ResumeByKey with cached reclaimed context must succeed");
    let committed_snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );
    let stale_err = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: Some(tok_2),
        },
        RedirectExecutionPayload {
            idempotency_key: cached_key,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("superseded fencing token must refuse");
    let stale_snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        unknown_err,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(
                RedirectSubstituteMemberError::UnknownReclaimedExecutionContext {
                    operation: RedirectOperationKind::BackupAndApply,
                    fencing_token: tok_3,
                },
            ),
            unconsumed_single_use: None,
        })
    );
    assert_eq!(
        unknown_err.downcast_member_source::<RedirectSubstituteMemberError>(),
        Some(
            &RedirectSubstituteMemberError::UnknownReclaimedExecutionContext {
                operation: RedirectOperationKind::BackupAndApply,
                fencing_token: tok_3,
            }
        )
    );
    assert!(unknown_snap.host_configs.is_empty());
    assert_eq!(obs, RedirectSettlementObservation::UnappliedOnHost);
    assert_eq!(cached_count, 1);
    assert_eq!(out.backup_snapshot.originating_key(), cached_key);
    assert_eq!(committed_snap.host_configs.len(), 1);
    assert!(committed_snap.host_configs[0].present);
    assert_eq!(
        stale_err,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(
                RedirectSubstituteMemberError::SupersededReclaimedLeaseToken {
                    presented_token: tok_2,
                    active_token: tok_3,
                },
            ),
            unconsumed_single_use: None,
        })
    );
    assert_eq!(
        stale_err.downcast_member_source::<RedirectSubstituteMemberError>(),
        Some(
            &RedirectSubstituteMemberError::SupersededReclaimedLeaseToken {
                presented_token: tok_2,
                active_token: tok_3,
            }
        )
    );
    assert_eq!(stale_snap.host_configs, committed_snap.host_configs);
} // invoke_resume_reclaimed_lease_enforces_context_and_monotonic_fencing_without_store_calls
