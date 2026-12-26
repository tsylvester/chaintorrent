//! Unit tests for `IRedirectPort::invoke` `ResumeByKey` (unfenced and reclaimed-lease fenced).

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingTokenConstructorParamsOverrides,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, build_fencing_token,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMember,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition, PostCustodyMemberErrorParams,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreInput,
    IdempotencyStorePayload, IdempotencyStorePortParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayload,
    RedirectInvocationEnvelope, RedirectOperationKind,
};
use crate::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
    RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams, RedirectReplayDisposition,
    RedirectReplayedFailureParams,
};
use crate::port::{IRedirectPort, RedirectPortParams, RedirectSettlementObservation};

use super::test::{
    make_execution_key, make_presence_nonce, make_user_fresh_payload, make_user_plan, poll_ready,
};
use super::test_observe::build_user_observe;
use super::*;

struct FailSettleStorePort(IdempotencyStorePortSubstitute);

impl IIdempotencyStorePort for FailSettleStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        if matches!(payload.input, IdempotencyStoreInput::SettleStageOutcome(_)) {
            return Box::pin(std::future::ready(Err(
                IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                    disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(
                        IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                        },
                    ),
                }),
            )));
        }
        self.0.invoke(params, payload)
    }
}

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-INVOKE-RESUME-UNFENCED-STORE-MEDIATED@v3
/// Contract: Unfenced ResumeByKey refuses unrecorded keys with UnrecordedResumeKey, replays settled outputs after PostSettlementNotificationLost, reclaims/settles lapsed in-flight CrashBeforeHostMutation and ExternalDriftDuringInFlight executions, and propagates SettleStageOutcome store failures as AmbiguousInFlightFailure.
/// Arrange: substitutes with unrecorded key, PostSettlementNotificationLost settled key, lapsed CrashBeforeHostMutation key, and lapsed ExternalDriftDuringInFlight keys (healthy and fail-settle stores).
/// Act: invoke ResumeByKey (reclaimed_lease_token: None) in Healthy state after advancing virtual time past lease_duration_millis where lapsed.
/// Assert: unrecorded key yields ValueRefusal(UnrecordedResumeKey), settled key replays identically, lapsed CrashBeforeHostMutation settles cleanly, healthy ExternalDriftDuringInFlight settles to ReplayedFailure, and failing SettleStageOutcome returns AmbiguousInFlightFailure with StoreOperationFailed.
#[test]
fn invoke_resume_unfenced_store_mediated_handles_unrecorded_replay_and_reclaim() {
    // Arrange
    let plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );

    // Act
    let sub_empty = build_redirect_port_substitute(Default::default());
    let unrec_err = poll_ready(sub_empty.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        RedirectExecutionPayload {
            idempotency_key: make_execution_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                0x61,
            ),
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("unrecorded ResumeByKey must fail");

    let sub_lost =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::PostSettlementNotificationLost),
            ..Default::default()
        });
    let lost_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x62);
    let _ = poll_ready(sub_lost.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            lost_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x62, 32),
            },
            None,
        ),
    ))
    .expect_err("PostSettlementNotificationLost must return Err");
    let _ = sub_lost.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let replayed = poll_ready(sub_lost.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        RedirectExecutionPayload {
            idempotency_key: lost_key,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("unfenced ResumeByKey must replay already-settled output");

    let sub_crash =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::CrashBeforeHostMutation),
            ..Default::default()
        });
    let crash_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x63);
    let _ = poll_ready(sub_crash.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            crash_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x63, 32),
            },
            None,
        ),
    ))
    .expect_err("CrashBeforeHostMutation must return AmbiguousInFlightFailure");
    let _ = sub_crash.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let _ = sub_crash
        .advance_virtual_clock(
            AdvanceRedirectSubstituteClockParams {
                delta_millis: 10_000,
            },
            AdvanceRedirectSubstituteClockPayload,
        )
        .expect("clock advance must succeed");
    let recovered = poll_ready(sub_crash.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        RedirectExecutionPayload {
            idempotency_key: crash_key,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("unfenced ResumeByKey after lease lapse must execute and settle");

    // ExternalDriftDuringInFlight -> healthy SettleStageOutcome settles to ReplayedFailure
    let sub_obs_healthy =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::ExternalDriftDuringInFlight),
            ..Default::default()
        });
    let obs_healthy_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x65);
    let _ = poll_ready(sub_obs_healthy.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            obs_healthy_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x65, 32),
            },
            None,
        ),
    ))
    .expect_err("ExternalDriftDuringInFlight leaves unsettled lease");
    let _ = sub_obs_healthy.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let _ = sub_obs_healthy
        .advance_virtual_clock(
            AdvanceRedirectSubstituteClockParams {
                delta_millis: 10_000,
            },
            AdvanceRedirectSubstituteClockPayload,
        )
        .expect("clock advance must succeed");
    let obs_healthy_err = poll_ready(sub_obs_healthy.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        RedirectExecutionPayload {
            idempotency_key: obs_healthy_key,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("healthy ObservedServiceState settlement must return ReplayedFailure");

    // ExternalDriftDuringInFlight -> failing SettleStageOutcome must propagate AmbiguousInFlightFailure
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let store_decl = build_idempotency_store_declaration(Default::default());
    let fail_settle_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            store_decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(FailSettleStorePort(store_sub.clone())),
            },
        )]),
    };
    let sub_obs_fail =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::ExternalDriftDuringInFlight),
            idempotency_store: Some(fail_settle_deps),
            backing_store_substitute: Some(Some(store_sub)),
            ..Default::default()
        });
    let obs_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x64);
    let _ = poll_ready(sub_obs_fail.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            obs_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x64, 32),
            },
            None,
        ),
    ))
    .expect_err("ExternalDriftDuringInFlight leaves unsettled lease");
    let _ = sub_obs_fail.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let _ = sub_obs_fail
        .advance_virtual_clock(
            AdvanceRedirectSubstituteClockParams {
                delta_millis: 10_000,
            },
            AdvanceRedirectSubstituteClockPayload,
        )
        .expect("clock advance must succeed");
    let obs_settle_err = poll_ready(sub_obs_fail.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        RedirectExecutionPayload {
            idempotency_key: obs_key,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err(
        "failed SettleStageOutcome on ObservedServiceState must return AmbiguousInFlightFailure",
    );

    // Assert
    assert_eq!(
        unrec_err,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(RedirectSubstituteMemberError::UnrecordedResumeKey {
                operation: RedirectOperationKind::BackupAndApply,
            }),
            unconsumed_single_use: None,
        })
    );
    assert_eq!(
        unrec_err.downcast_member_source::<RedirectSubstituteMemberError>(),
        Some(&RedirectSubstituteMemberError::UnrecordedResumeKey {
            operation: RedirectOperationKind::BackupAndApply,
        })
    );
    assert_eq!(replayed.backup_snapshot.originating_key(), lost_key);
    assert_eq!(recovered.backup_snapshot.originating_key(), crash_key);

    let expected_obs_settlement =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: 1_700_000_000_000,
            observed_fact_bytes: Vec::new(),
        })
        .expect("observed settlement valid");
    let expected_obs_env =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(2),
            }),
            settled_at_unix_millis: 1_700_000_010_000,
            payload: SettlementOutcomePayload::ObservedSettlement(expected_obs_settlement),
        })
        .expect("observed envelope valid");
    let expected_obs_outcome = match expected_obs_env.into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(obs) => obs,
        SettlementOutcomeNarrowing::OutputProducts(_) => unreachable!(),
    };
    assert_eq!(
        obs_healthy_err,
        RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
            disposition: RedirectReplayDisposition::SettledPostEffectFailure,
            outcome: expected_obs_outcome,
        })
    );
    assert!(!obs_healthy_err.has_unconsumed_single_use());

    let expected_store_err =
        IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
            disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                },
            ),
        });
    assert_eq!(
        obs_settle_err,
        RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                Box::new(IdempotencyStoreError::from_post_custody_member(
                    PostCustodyMemberErrorParams {
                        disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                        source: Box::new(
                            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                            },
                        ),
                    },
                )),
            )),
        })
    );
    let Some(RedirectSubstituteMemberError::StoreOperationFailed(actual_store_err)) =
        obs_settle_err.downcast_member_source::<RedirectSubstituteMemberError>()
    else {
        panic!("expected StoreOperationFailed member source");
    };
    assert_eq!(actual_store_err.as_ref(), &expected_store_err);
    assert_eq!(
        actual_store_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            }
        )
    );
    assert!(!obs_settle_err.has_unconsumed_single_use());
} // invoke_resume_unfenced_store_mediated_handles_unrecorded_replay_and_reclaim

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-INVOKE-RESUME-RECLAIMED-LEASE-CONTEXT-OR-TOKEN-REFUSED@v3, BRANCH-INVOKE-RESUME-RECLAIMED-LEASE-FENCED-EXECUTION@v3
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
