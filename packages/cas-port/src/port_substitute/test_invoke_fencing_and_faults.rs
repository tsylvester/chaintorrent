//! Unit tests for mutating stage-key fencing, live-lease reclamation, and post-custody ambiguous/settled faults in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedSettlementFactKind,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    CasEvictionFormDescriptor, CasFinalityMode, CasOperationKind, CasPinFormDescriptor,
    CasQuotaFormDescriptor,
};
use crate::error::{CasDisposition, CasRefusalDetail};
use crate::port::{
    CasCallPayload, CasInput, CasInvocationEnvelope, CasPortParams, CasProjectPinSlot, ICasPort,
};

use super::interface::{
    AdvanceCasSubstituteClockParams, AdvanceCasSubstituteClockPayload,
    CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS, CasSubstituteMemberError, CasSubstituteState,
    TransitionCasSubstituteStateParams, TransitionCasSubstituteStatePayload,
};
use super::mock::{CasPortSubstituteConstructorParamsOverrides, build_cas_port_substitute};
use super::test::{
    TEST_BASE_TS, corpus_fixtures, invoke_with_telemetry, make_commit_input, make_plan,
    make_public_ticket, make_stage_key, poll_ready,
};

/// Covers: PR-04, XA-03, BRANCH-INVOKE-MUTATING-STAGE-KEY-FENCING-CONFLICT-OR-REPLAY, BRANCH-INVOKE-POST-CUSTODY-AMBIGUOUS-OR-SETTLED-FAULT
/// Contract: Mutating keys enforce UnknownResumeKey, LiveLeaseConflict, SupersededRecoveryFencingToken, KeyPayloadMismatch, settled replay, AmbiguousAfterCustodyCommit lease expiry reclamation, PostCommitResponseDropped settlement, and SettledPostEffectFault data-only ReplayedFailure.
/// Arrange: Healthy substitute transitioning across AmbiguousAfterCustodyCommit, Healthy, PostCommitResponseDropped, and SettledPostEffectFault.
/// Act: probe unknown key, interrupt commit in flight, verify live lease conflict, advance clock past lease and reclaim via ResumeByKey, replay with superseding token, reject stale token and payload mismatch, and execute PostCommitResponseDropped & SettledPostEffectFault.
/// Assert: every disposition, opaque CasSubstituteMemberError, ticket consumption/recovery, and settled fencing token matches XA-03.
#[test]
fn stage_key_fencing_live_lease_reclamation_and_post_custody_faults_hold() {
    // Arrange
    let fixtures = corpus_fixtures();
    let f1 = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_096)
        .expect("f1");
    let f2 = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::EvmAbi && f.tarball_byte_length == 4_096)
        .expect("f2");
    let sub = build_cas_port_substitute(CasPortSubstituteConstructorParamsOverrides {
        initial_unix_millis: Some(TEST_BASE_TS),
        lease_duration_millis: Some(CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS),
        ..Default::default()
    });
    let commit_plan = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );
    let inflight_key = make_stage_key(IdempotencyScopeKind::StageExecution, 0x52);
    let dropped_key = make_stage_key(IdempotencyScopeKind::StageExecution, 0x53);
    let fault_key = make_stage_key(IdempotencyScopeKind::StageExecution, 0x54);

    // Act
    let unknown_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x51),
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("unseen key must return UnknownResumeKey");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::AmbiguousAfterCustodyCommit,
        },
        TransitionCasSubstituteStatePayload,
    );
    let ambig_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: inflight_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: make_commit_input(
                    f1,
                    None,
                    CasProjectPinSlot {
                        pin_form: CasPinFormDescriptor::Unpinned,
                        project_pin_id: None,
                    },
                ),
                single_use_ticket: Some(make_public_ticket(b"consumed-inflight")),
            })),
        },
    ))
    .expect_err("AmbiguousAfterCustodyCommit returns AmbiguousInFlightFailure");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::Healthy,
        },
        TransitionCasSubstituteStatePayload,
    );
    let live_conflict = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: inflight_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("unexpired lease without superseding token conflicts");
    let _ = sub
        .advance_virtual_clock(
            AdvanceCasSubstituteClockParams {
                delta_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
            },
            AdvanceCasSubstituteClockPayload,
        )
        .expect("advance clock to lease expiry");
    let reclaim_cap = invoke_with_telemetry(
        &sub,
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: inflight_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    );
    let reclaimed_out = reclaim_cap
        .value
        .expect("lapsed lease reclaims via ResumeByKey");
    let settled_tok = reclaimed_out
        .settled_fencing_token()
        .expect("mutating token");
    let stale_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: inflight_key,
            recovery_fencing_token: Some(FencingToken::initial()),
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("stale recovery token refused");
    let next_tok = settled_tok.advance().expect("next token");
    let replayed = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: inflight_key,
            recovery_fencing_token: Some(next_tok),
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("superseding token advances settled replay token");
    let mismatch_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: inflight_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: make_commit_input(
                    f2,
                    None,
                    CasProjectPinSlot {
                        pin_form: CasPinFormDescriptor::Unpinned,
                        project_pin_id: None,
                    },
                ),
                single_use_ticket: Some(make_public_ticket(b"mismatch-ticket")),
            })),
        },
    ))
    .expect_err("divergent payload on settled key refuses KeyPayloadMismatch");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::PostCommitResponseDropped,
        },
        TransitionCasSubstituteStatePayload,
    );
    let dropped_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: dropped_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: make_commit_input(
                    f2,
                    None,
                    CasProjectPinSlot {
                        pin_form: CasPinFormDescriptor::Unpinned,
                        project_pin_id: None,
                    },
                ),
                single_use_ticket: None,
            })),
        },
    ))
    .expect_err("PostCommitResponseDropped returns AmbiguousInFlightFailure after commit");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::Healthy,
        },
        TransitionCasSubstituteStatePayload,
    );
    let dropped_replayed = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: dropped_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("dropped response committed state replays cleanly via ResumeByKey");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::SettledPostEffectFault,
        },
        TransitionCasSubstituteStatePayload,
    );
    let fault_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: fault_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: make_commit_input(
                    f1,
                    None,
                    CasProjectPinSlot {
                        pin_form: CasPinFormDescriptor::Unpinned,
                        project_pin_id: None,
                    },
                ),
                single_use_ticket: Some(make_public_ticket(b"consumed-fault")),
            })),
        },
    ))
    .expect_err("SettledPostEffectFault returns SettledPostEffectFailure");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::Healthy,
        },
        TransitionCasSubstituteStatePayload,
    );
    let replayed_fault = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: fault_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("settled fault replays as data-only ReplayedFailure");

    // Assert
    assert!(matches!(
        unknown_err.refusal_detail(),
        Some(CasRefusalDetail::UnknownResumeKey { .. })
    ));
    assert_eq!(
        ambig_err.disposition(),
        CasDisposition::AmbiguousInFlightFailure
    );
    assert!(ambig_err.unconsumed_single_use_ticket().is_none());
    assert_eq!(
        ambig_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::InFlightCommitInterrupted {
            operation: CasOperationKind::CommitArtifact,
        })
    );
    assert_eq!(
        live_conflict.refusal_detail(),
        Some(&CasRefusalDetail::LiveLeaseConflict)
    );
    assert!(reclaim_cap.telemetry.events.iter().any(|ev| {
        ev.fields.get("setting").map(String::as_str) == Some("lease_duration_millis")
    }));
    assert_eq!(stale_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        stale_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::SupersededRecoveryFencingToken {
            presented: FencingToken::initial(),
            current_grant: settled_tok,
        })
    );
    assert_eq!(replayed.settled_fencing_token(), Some(next_tok));
    assert_eq!(
        mismatch_err.refusal_detail(),
        Some(&CasRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(
        mismatch_err
            .into_recovery_split()
            .unconsumed_single_use_ticket,
        Some(make_public_ticket(b"mismatch-ticket"))
    );
    assert_eq!(
        dropped_err.disposition(),
        CasDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        dropped_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::PostCommitResponseDropped {
            operation: CasOperationKind::CommitArtifact,
        })
    );
    assert_eq!(
        dropped_replayed.operation_kind(),
        CasOperationKind::CommitArtifact
    );
    assert_eq!(
        fault_err.disposition(),
        CasDisposition::SettledPostEffectFailure
    );
    assert!(fault_err.unconsumed_single_use_ticket().is_none());
    assert_eq!(
        fault_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::PostEffectSettlementFault {
            operation: CasOperationKind::CommitArtifact,
        })
    );
    assert_eq!(replayed_fault.disposition(), CasDisposition::ValueRefusal);
    assert!(matches!(
        replayed_fault.refusal_detail(),
        Some(CasRefusalDetail::ReplayedFailure { outcome })
            if outcome.observation().fact_kind()
                == ObservedSettlementFactKind::RevertedOnServiceState
    ));
} // stage_key_fencing_live_lease_reclamation_and_post_custody_faults_hold
