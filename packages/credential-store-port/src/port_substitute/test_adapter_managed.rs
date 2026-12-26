//! Unit tests covering `AdapterManagedLease` stage-lease custody, replay, interruption faults, and data-only no-effect settlement on [`super::CredentialStorePortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WrappingKeyWidthClass,
    build_credential_store_declaration,
};
use crate::error::{CredentialStoreDisposition, CredentialStoreRefusalDetail};
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    ICredentialStorePort,
};

use super::interface::{
    AdvanceCredentialStoreSubstituteClockParams, AdvanceCredentialStoreSubstituteClockPayload,
    CredentialStoreSubstituteMemberError, CredentialStoreSubstituteState,
    TransitionCredentialStoreSubstituteStateParams,
    TransitionCredentialStoreSubstituteStatePayload,
};
use super::interface_contract::SubstituteUnitTestReturn;
use super::mock::{
    CredentialStorePortSubstituteConstructorParamsOverrides, build_credential_store_port_substitute,
};
use super::test::{make_principal, make_single_use_key, make_slot_id, poll_ready};

fn make_stage_key(
    scope: ExecutionIdempotencyScopeKind,
    byte: u8,
) -> Result<ExecutionStageIdempotencyKey, Box<dyn std::error::Error>> {
    Ok(ExecutionStageIdempotencyKey::try_new(
        ExecutionStageIdempotencyKeyConstructorParams {
            scope_kind: scope,
            correlation_id: [byte; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [byte.wrapping_add(7); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_000,
        },
    )?)
}

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-INVOKE-ADAPTER-MANAGED-STORE-ACQUIRE-OR-RESUME-REFUSAL, BRANCH-INVOKE-ADAPTER-MANAGED-SETTLED-REPLAY, BRANCH-INVOKE-ADAPTER-MANAGED-AMBIGUOUS-BEFORE-KEYSTORE-MUTATION@v2, BRANCH-INVOKE-ADAPTER-MANAGED-COMMIT-AND-SETTLEMENT@v2
/// Contract: AmbiguousBeforeKeystoreMutation leaves custody unsettled for lapsed ResumeByKey, live retry returns LiveLeaseConflict preserving SingleUseWrapper by move, AmbiguousAfterKeystoreMutation commits slot before failing, ResumeByKey settles after lease lapse, and subsequent ResumeByKey replays deterministically.
/// Arrange: healthy substitute for p1 and slot s1.
/// Act: transition to AmbiguousBeforeKeystoreMutation and invoke StoreWrappingKey; while lease is live retry Fresh with same key to observe LiveLeaseConflict; advance clock past lease expiry, transition to AmbiguousAfterKeystoreMutation, invoke ResumeByKey; advance clock past lease expiry, transition to Healthy, invoke ResumeByKey to settle; invoke ResumeByKey again to verify SettledReplay.
/// Assert: each stage matches exact disposition, fencing token progression, constant-time single-use recovery, and idempotent replay output.
#[test]
fn adapter_managed_store_handles_ambiguous_faults_replay_and_live_lease_conflict()
-> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let s1 = make_slot_id(0x71)?;
    let scope = CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
        keystore_namespace: "ns.adapter".to_owned(),
        authorized_principals: BTreeSet::from([p1.clone()]),
    })?;
    let decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(scope),
            ..Default::default()
        });
    let sub = build_credential_store_port_substitute(
        CredentialStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        },
    );
    let lease_ms = sub
        .idempotency_store_params()
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let store_plan =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: s1,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
            admits_crash_repetition: false,
        })?;
    let stage_key = make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x40)?;
    let key_bytes = b"ADAPTER_MANAGED_CUSTODY_KEY_0001".to_vec();

    // Act 1: AmbiguousBeforeKeystoreMutation
    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::AmbiguousBeforeKeystoreMutation,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let before_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: stage_key,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        key_bytes.clone(),
                    )?),
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected ambiguous before err")?;

    // Act 2: Live retry returns LiveLeaseConflict and recovers Fresh key by move
    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::Healthy,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let live_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: stage_key,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1,
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        key_bytes.clone(),
                    )?),
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected live lease conflict")?;
    let live_disp = live_err.disposition();
    let live_detail = live_err.refusal_detail().cloned();
    let live_recovered = live_err.into_unconsumed_inputs();

    // Act 3: Advance past lease expiry, AmbiguousAfterKeystoreMutation commits slot then fails
    let _ = sub.advance_virtual_clock(
        AdvanceCredentialStoreSubstituteClockParams {
            delta_millis: lease_ms.saturating_add(1),
        },
        AdvanceCredentialStoreSubstituteClockPayload {},
    )?;
    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::AmbiguousAfterKeystoreMutation,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let after_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: stage_key,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
        },
    ))?
    .err()
    .ok_or("expected ambiguous after err")?;

    // Act 4: Advance past lease expiry, Healthy ResumeByKey observes already applied and settles
    let _ = sub.advance_virtual_clock(
        AdvanceCredentialStoreSubstituteClockParams {
            delta_millis: lease_ms.saturating_add(1),
        },
        AdvanceCredentialStoreSubstituteClockPayload {},
    )?;
    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::Healthy,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let settled = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: stage_key,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
        },
    ))??;

    // Act 5: Subsequent ResumeByKey replays identical settled output
    let replayed = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan,
        },
        CredentialStorePortPayload {
            idempotency_key: stage_key,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
        },
    ))??;

    // Assert
    assert_eq!(
        before_err.disposition(),
        CredentialStoreDisposition::AmbiguousInFlightFailure
    );
    assert!(!before_err.has_unconsumed_inputs());
    assert_eq!(
        before_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(
            &CredentialStoreSubstituteMemberError::InFlightMutationInterrupted {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            }
        )
    );
    let expected_live_key = make_single_use_key(WrappingKeyWidthClass::Bits256, key_bytes)?;
    assert_eq!(live_disp, CredentialStoreDisposition::PreEffectFailure);
    assert_eq!(
        live_detail,
        Some(CredentialStoreRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        live_recovered.single_use_wrapping_key.as_ref(),
        Some(&expected_live_key)
    );
    assert_eq!(
        after_err.disposition(),
        CredentialStoreDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        settled.slot_receipt().settled_fencing_token(),
        replayed.slot_receipt().settled_fencing_token()
    );
    assert_eq!(settled.slot_receipt(), replayed.slot_receipt());
    Ok(())
} // adapter_managed_store_handles_ambiguous_faults_replay_and_live_lease_conflict

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-INVOKE-ADAPTER-MANAGED-SLOT-REFUSAL-SETTLES-NO-EFFECT, BRANCH-INVOKE-ADAPTER-MANAGED-STORE-ACQUIRE-OR-RESUME-REFUSAL
/// Contract: When AdapterManagedLease StoreWrappingKey encounters an already-occupied slot, it settles data-only NoEffectObserved, releases the SingleUseWrapper once by move, and replays ReplayedFailure with zero wrapper on retry.
/// Arrange: healthy substitute with slot s1 already occupied in Provisional state.
/// Act: invoke AdapterManagedLease StoreWrappingKey on s1 under a fresh stage key, extract recovered SingleUseWrapper, then retry ResumeByKey under the same stage key.
/// Assert: first call returns ValueRefusal with SlotAlreadyOccupied and constant-time equal SingleUseWrapper; second call returns ValueRefusal with ReplayedFailure and zero unconsumed inputs.
#[test]
fn adapter_managed_slot_refusal_settles_no_effect_releases_key_once_and_replays_failure()
-> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let s1 = make_slot_id(0x72)?;
    let scope = CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
        keystore_namespace: "ns.noeffect".to_owned(),
        authorized_principals: BTreeSet::from([p1.clone()]),
    })?;
    let decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(scope),
            ..Default::default()
        });
    let sub = build_credential_store_port_substitute(
        CredentialStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        },
    );
    let store_plan =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: s1,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
            admits_crash_repetition: false,
        })?;
    let _ = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x50)?,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        vec![0x11; 32],
                    )?),
                },
            )),
        },
    ))??;
    let conflict_key = make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x51)?;
    let conflict_bytes = b"RELEASED_ONCE_ON_NO_EFFECT_00001".to_vec();

    // Act 1: Second StoreWrappingKey on occupied s1 settles NoEffectObserved and releases key once
    let first_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: conflict_key,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1,
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        conflict_bytes.clone(),
                    )?),
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected occupied slot refusal")?;
    let first_disp = first_err.disposition();
    let first_is_occupied = matches!(
        first_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(CredentialStoreSubstituteMemberError::SlotAlreadyOccupied { .. })
    );
    let recovered = first_err.into_unconsumed_inputs();

    // Act 2: ResumeByKey replays ReplayedFailure with zero unconsumed inputs
    let replay_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan,
        },
        CredentialStorePortPayload {
            idempotency_key: conflict_key,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
        },
    ))?
    .err()
    .ok_or("expected replayed failure")?;

    // Assert
    let expected_conflict_key =
        make_single_use_key(WrappingKeyWidthClass::Bits256, conflict_bytes)?;
    assert_eq!(first_disp, CredentialStoreDisposition::ValueRefusal);
    assert!(first_is_occupied);
    assert_eq!(
        recovered.single_use_wrapping_key.as_ref(),
        Some(&expected_conflict_key)
    );
    assert_eq!(
        replay_err.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert!(!replay_err.has_unconsumed_inputs());
    assert!(matches!(
        replay_err.refusal_detail(),
        Some(CredentialStoreRefusalDetail::ReplayedFailure { .. })
    ));
    Ok(())
} // adapter_managed_slot_refusal_settles_no_effect_releases_key_once_and_replays_failure
