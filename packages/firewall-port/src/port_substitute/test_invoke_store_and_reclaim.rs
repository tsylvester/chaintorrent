//! Unit tests covering `StandardExecution` store replays/conflicts and `ReclaimedLease` fencing/staging checks on [`super::FirewallPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKeyNarrowing, build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyMemberErrorParams, PreCustodyRefusalErrorParams,
    SupersededFencingTokenContext, SupersededFencingTokenContextConstructorParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
};

use crate::declaration::{
    FirewallFinalityMode, FirewallOperationKind, FirewallRuleAppliedStatus,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpecConstructorParamsOverrides,
    build_firewall_presence_nonce, build_firewall_rule_label, build_firewall_rule_spec,
    build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallDisposition, FirewallError, FirewallPreEffectDisposition,
    FirewallPreEffectMemberParams, FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams,
    FirewallReplayedFailureParams,
};
use crate::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortLeaseContext,
    FirewallPortParams, FirewallPortParamsConstructorParams, FirewallPortPayload,
    FirewallStandardPortParams, IFirewallPort,
};
use crate::reconcile::{FirewallObservedFactEncodeParams, FirewallSettledOutcomeSlot};

use super::super::{
    FirewallPortSubstituteConstructorParamsOverrides, FirewallSubstituteMemberError,
    FirewallSubstituteState, OverrideSubstituteHandleStateParams,
    OverrideSubstituteHandleStatePayload, build_firewall_port_substitute,
};
use super::test_harness::{block_on_ready, build_wired_store_substitute};

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-INVOKE-STANDARD-STORE-PRE-EFFECT-OR-REPLAY, BRANCH-INVOKE-RECLAIMED-LEASE-FENCE-OR-MISSING-STAGED-SPEC
/// Contract: StandardExecution handles SettledReplay (via Fresh duplicate and ResumeByKey), ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, and store member failures with single-use recovery; ReclaimedLease enforces RenewStageLease fencing and rejects missing staged specs.
/// Arrange: a FirewallPortSubstitute backed by a wired IdempotencyStorePortSubstitute and derived crash/privilege/healthy handles.
/// Act: execute settled replay (Fresh & ResumeByKey), ReplayedFailure after PrivilegeRefused, LiveLeaseConflict & KeyPayloadMismatch on in-flight crash, store unavailable failure, superseded ReclaimedLease token, and MissingStagedRuleSpecForResume.
/// Assert: each path yields exact FirewallOutput or FirewallError disposition/refusal/member-source downcast and preserves single-use FirewallPresenceNonce on pre-effect refusals.
#[test]
fn invoke_coordinates_store_replays_conflicts_and_reclaimed_lease_fencing() {
    // Arrange
    let wired = build_wired_store_substitute(1_700_000_000_000);
    let sub = build_firewall_port_substitute(
        wired.store_deps,
        FirewallPortSubstituteConstructorParamsOverrides {
            store_plan_params: Some(wired.store_plan_params),
            ..Default::default()
        },
    );
    let plan = build_firewall_stage_plan_params(Default::default());
    let port_params = FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
        plan_params: plan,
    });
    let spec_a = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("sub.replay.a".to_owned()),
            },
        )),
        ..Default::default()
    });
    let spec_b = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("sub.replay.b".to_owned()),
            },
        )),
        ..Default::default()
    });
    let key_settled = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x11_u8; 32]),
        ..Default::default()
    });
    let key_priv = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x22_u8; 32]),
        ..Default::default()
    });
    let key_crash = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x33_u8; 32]),
        ..Default::default()
    });
    let key_store_down =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x44_u8; 32]),
            ..Default::default()
        });

    // Act: SettledReplay on duplicate Fresh and ResumeByKey
    let first_out = block_on_ready(sub.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_settled,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_a.clone(),
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect("initial apply settles");
    let dup_fresh_out = block_on_ready(sub.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_settled,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_a.clone(),
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect("duplicate Fresh replays settled output");
    let resume_out = block_on_ready(sub.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_settled,
            envelope: FirewallInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("ResumeByKey replays settled output");

    // Act: ReplayedFailure after PrivilegeRefused settles NoEffectObserved
    let priv_handle = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::PrivilegeRefused),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let _ = block_on_ready(priv_handle.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_priv,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_b.clone(),
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("privilege refusal settles NoEffectObserved");
    let replayed_failure = block_on_ready(sub.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_priv,
            envelope: FirewallInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("ResumeByKey returns ReplayedFailure");

    // Act: LiveLeaseConflict & KeyPayloadMismatch on in-flight crash
    let crash_handle = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let _ = block_on_ready(crash_handle.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_crash,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_b.clone(),
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("pre-mutation crash leaves lease in flight");
    let live_conflict = block_on_ready(sub.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_crash,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_b.clone(),
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("live lease conflict refused");
    let key_mismatch = block_on_ready(sub.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_crash,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_a,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("key payload mismatch refused");

    // Act: ReclaimedLease with ahead-of-grant / non-current fencing token refused via RenewStageLease
    let superseded_err = block_on_ready(
        sub.invoke(
            FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                plan_params: plan,
                lease_context: FirewallPortLeaseContext::ReclaimedLease {
                    fencing_token: FencingToken::initial()
                        .advance()
                        .expect("fencing token advances"),
                },
            })
            .expect("reclaimed params valid"),
            FirewallPortPayload {
                idempotency_key: key_crash,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        ),
    )
    .expect_err("non-current fencing token refused by RenewStageLease");

    // Act: MissingStagedRuleSpecForResume on a separate handle sharing the store without staged spec
    let separate_sub = build_firewall_port_substitute(
        sub.idempotency_store().clone(),
        FirewallPortSubstituteConstructorParamsOverrides {
            store_plan_params: Some(sub.store_plan_params().clone()),
            ..Default::default()
        },
    );
    let missing_staged_err = block_on_ready(
        separate_sub.invoke(
            FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                plan_params: plan,
                lease_context: FirewallPortLeaseContext::ReclaimedLease {
                    fencing_token: FencingToken::initial(),
                },
            })
            .expect("reclaimed params valid"),
            FirewallPortPayload {
                idempotency_key: key_crash,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        ),
    )
    .expect_err("missing staged spec refused");

    // Act: Store member failure preserves unconsumed presence nonce
    let _ = wired.store_substitute.transition_service_state(
        TransitionSubstituteStateParams {
            target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
        },
        TransitionSubstituteStatePayload,
    );
    let store_down_err = block_on_ready(sub.invoke(
        port_params,
        FirewallPortPayload {
            idempotency_key: key_store_down,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_b.clone(),
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("store unavailable surfaces wrapped IdempotencyStoreError");

    // Assert
    let expected_nonce = || build_firewall_presence_nonce(Default::default());
    assert_eq!(dup_fresh_out, first_out);
    assert_eq!(resume_out, first_out);
    let expected_observed_bytes =
        FirewallSettledOutcomeSlot::encode_observed_fact(FirewallObservedFactEncodeParams {
            planned_operation: FirewallOperationKind::ApplyRule,
            finality_mode: FirewallFinalityMode::Compensable,
            observed_status: FirewallRuleAppliedStatus::Absent,
            port_range: spec_b.port_range(),
            rule_label: spec_b.rule_label().clone(),
        })
        .expect("observed fact encodes");
    let expected_observed_ts = 1_700_000_000_000_u64.max(key_priv.issued_at_unix_millis());
    let expected_observed_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: expected_observed_ts,
            observation: ObservedServiceSettlement::try_new(
                ObservedServiceSettlementConstructorParams {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    observed_at_unix_millis: expected_observed_ts,
                    observed_fact_bytes: expected_observed_bytes,
                },
            )
            .expect("observed service settlement valid"),
        })
        .expect("observed settlement outcome valid");
    assert_eq!(
        replayed_failure,
        FirewallError::from_replayed_failure(FirewallReplayedFailureParams {
            disposition: FirewallDisposition::ValueRefusal,
            outcome: expected_observed_outcome,
        })
    );
    assert!(!replayed_failure.has_unconsumed_presence_nonce());

    assert_eq!(
        live_conflict,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
            unconsumed_presence_nonce: Some(expected_nonce()),
        })
    );
    assert_eq!(
        live_conflict.into_unconsumed_presence_nonce(),
        Some(expected_nonce())
    );

    assert_eq!(
        key_mismatch,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::KeyPayloadMismatch,
            unconsumed_presence_nonce: Some(expected_nonce()),
        })
    );
    assert_eq!(
        key_mismatch.into_unconsumed_presence_nonce(),
        Some(expected_nonce())
    );

    let expected_superseded_ctx =
        SupersededFencingTokenContext::try_new(SupersededFencingTokenContextConstructorParams {
            namespace: sub.store_plan_params().namespace().clone(),
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            stage_key: key_crash,
            presented_token: FencingToken::initial()
                .advance()
                .expect("fencing token advances"),
            current_grant: FencingToken::initial(),
        })
        .expect("superseded context valid");
    let expected_superseded_store_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                expected_superseded_ctx,
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    assert_eq!(
        superseded_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(FirewallSubstituteMemberError::IdempotencyStore(Box::new(
                idempotency_store_port::error::build_idempotency_store_error(Default::default()),
            ))),
            unconsumed_presence_nonce: None,
        })
    );
    assert_eq!(
        superseded_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(&FirewallSubstituteMemberError::IdempotencyStore(Box::new(
            expected_superseded_store_err,
        )))
    );

    let expected_exec_key = match key_crash.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(k) => k,
        StageIdempotencyKeyNarrowing::SagaRun(_) => panic!("expected stage execution key"),
    };
    assert_eq!(
        missing_staged_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(
                FirewallSubstituteMemberError::MissingStagedRuleSpecForResume(Box::new(
                    expected_exec_key
                )),
            ),
            unconsumed_presence_nonce: None,
        })
    );
    assert_eq!(
        missing_staged_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::MissingStagedRuleSpecForResume(Box::new(
                expected_exec_key
            ))
        )
    );

    let expected_store_down_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        });
    assert_eq!(
        store_down_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(FirewallSubstituteMemberError::IdempotencyStore(Box::new(
                idempotency_store_port::error::build_idempotency_store_error(Default::default()),
            ))),
            unconsumed_presence_nonce: Some(expected_nonce()),
        })
    );
    let Some(FirewallSubstituteMemberError::IdempotencyStore(inner_store_err)) =
        store_down_err.downcast_member_source::<FirewallSubstituteMemberError>()
    else {
        panic!("expected wrapped IdempotencyStoreError member source");
    };
    assert_eq!(inner_store_err.as_ref(), &expected_store_down_err);
    assert_eq!(
        inner_store_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            }
        )
    );
    assert_eq!(
        store_down_err.into_unconsumed_presence_nonce(),
        Some(expected_nonce())
    );
    assert_eq!(
        key_store_down.scope_kind(),
        IdempotencyScopeKind::StageExecution
    );
} // invoke_coordinates_store_replays_conflicts_and_reclaimed_lease_fencing
