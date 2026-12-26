//! Unit tests covering `LoadWrappingKey` sealing verification and `CallerFencedLease` lifecycle transitions on [`super::CredentialStorePortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, FencingTokenConstructorParams,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, build_credential_store_declaration,
};
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    ICredentialStorePort,
};

use super::interface::{
    CredentialStoreSubstituteMemberError, InspectCredentialStoreSubstituteSnapshotParams,
    InspectCredentialStoreSubstituteSnapshotPayload,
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
            stage_identity_digest: [byte.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_000,
        },
    )?)
}

/// Covers: IW-04@v2, CR-07@v2, BRANCH-INVOKE-LOAD-WRAPPING-KEY, BRANCH-INVOKE-CALLER-FENCED-EXECUTION
/// Contract: CallerFencedLease executes Store, Finalize, Rotate, and Retire with monotonic fencing and sealed-key erasure, and LoadWrappingKey unseals only Active slots matching width and authenticated tag.
/// Arrange: healthy substitute for p1 with distinct slots s1 and s2 and distinct 256-bit wrapping keys.
/// Act: Store s1 under token 2, probe Load on Provisional, probe stale token 1 Finalize, Finalize s1 under token 2, Load s1, Rotate s1->s2 under token 2, probe premature Retire, Finalize s2, Retire s1, and inspect snapshot.
/// Assert: stored receipt carries token 2, provisional Load and stale Finalize and premature Retire return exact member sources, loaded key matches expected SecretWrapper in constant time, and snapshot reports 1 active and 1 erased sealed key.
#[test]
fn load_wrapping_key_and_caller_fenced_lifecycle_enforce_sealing_and_fencing()
-> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let s1 = make_slot_id(0x61)?;
    let s2 = make_slot_id(0x62)?;
    let scope = CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
        keystore_namespace: "ns.fenced".to_owned(),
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
    let t1 = FencingToken::initial();
    let t2 = FencingToken::try_new(FencingTokenConstructorParams { sequence: 2 })?;
    let key1_bytes = b"ACTIVE_WRAPPING_KEY_SLOT_ONE_001".to_vec();
    let key2_bytes = b"ACTIVE_WRAPPING_KEY_SLOT_TWO_002".to_vec();
    let expected_key1_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
        secret_bytes: key1_bytes.clone(),
    })?;

    // Act
    let store_s1 =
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
    let stored = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_s1,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x30)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token: t2 },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        key1_bytes,
                    )?),
                },
            )),
        },
    ))??;

    let load_s1 =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            operation_input: CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: s1,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
            admits_crash_repetition: false,
        })?;
    let load_prov_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: load_s1.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x31)?,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected provisional load refusal")?;

    let finalize_s1 =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
            operation_input: CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: s1,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
            admits_crash_repetition: false,
        })?;
    let stale_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: finalize_s1.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x32)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token: t1 },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected superseded fencing err")?;

    let _ = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: finalize_s1,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x33)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token: t2 },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        },
    ))??;
    let loaded = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: load_s1,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x34)?,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        },
    ))??;

    let rotate_plan =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            operation_input: CredentialStoreOperationPlanInput::RotateWrappingKey {
                prior_active_slot_id: s1,
                target_slot_id: s2,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
            admits_crash_repetition: false,
        })?;
    let _ = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: rotate_plan,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x35)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token: t2 },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        key2_bytes,
                    )?),
                },
            )),
        },
    ))??;
    let retire_plan =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            operation_input: CredentialStoreOperationPlanInput::RetireWrappingKey {
                retired_slot_id: s1,
                active_replacement_slot_id: s2,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
            admits_crash_repetition: false,
        })?;
    let premature_retire = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: retire_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x36)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token: t2 },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected premature retire refusal")?;

    let finalize_s2 =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
            operation_input: CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: s2,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
            admits_crash_repetition: false,
        })?;
    let _ = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: finalize_s2,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x37)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token: t2 },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        },
    ))??;
    let _ = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: retire_plan,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x38)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token: t2 },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1,
                    single_use_wrapping_key: None,
                },
            )),
        },
    ))??;
    let snap = sub.inspect_snapshot(
        InspectCredentialStoreSubstituteSnapshotParams {
            principal_filter: None,
        },
        InspectCredentialStoreSubstituteSnapshotPayload {},
    );

    // Assert
    assert_eq!(stored.slot_receipt().settled_fencing_token(), Some(t2));
    assert_eq!(
        load_prov_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(
            &CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                slot_id: Box::new(s1),
                actual_state: WrappingKeySlotLifecycleState::Provisional,
            }
        )
    );
    assert_eq!(
        stale_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(
            &CredentialStoreSubstituteMemberError::SupersededSlotFencingToken {
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                slot_id: Box::new(s1),
                presented_token: t1,
                recorded_token: t2,
            }
        )
    );
    assert_eq!(loaded.loaded_wrapping_key(), Some(&expected_key1_secret));
    assert_eq!(
        premature_retire.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(
            &CredentialStoreSubstituteMemberError::ReplacementSlotNotActive {
                retired_slot_id: Box::new(s1),
                replacement_slot_id: Box::new(s2),
                replacement_state: Some(WrappingKeySlotLifecycleState::Provisional),
            }
        )
    );
    assert_eq!(snap.active_slot_count, 1);
    assert_eq!(snap.retired_slot_count, 1);
    assert_eq!(snap.active_sealed_key_count, 1);
    assert_eq!(snap.erased_sealed_key_count, 1);
    Ok(())
} // load_wrapping_key_and_caller_fenced_lifecycle_enforce_sealing_and_fencing
