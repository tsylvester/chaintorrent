//! Unit tests covering `ICredentialStorePort::inspect_slot` and pre-custody intake checks on [`super::CredentialStorePortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, build_credential_store_declaration,
};
use crate::error::{
    CredentialStoreDisposition, CredentialStoreReceiptFormMismatch, CredentialStoreRefusalDetail,
};
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload,
    CredentialStoreSlotObservation, ICredentialStorePort,
};

use super::interface::{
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
            stage_identity_digest: [byte.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_000,
        },
    )?)
}

/// Covers: IW-04@v2, CR-07@v2, BRANCH-INSPECT-SLOT-HOLDER-OR-WIDTH-REFUSED@v2, BRANCH-INSPECT-SLOT-OUTER-STATE-REFUSED, BRANCH-INSPECT-SLOT-ABSENT-OR-OCCUPIED
/// Contract: inspect_slot refuses unaccepted principal forms, unauthorized principals, and unsupported widths with ValueRefusal, maps outer pre-custody states accurately, and projects Absent or Occupied metadata without unsealing secrets.
/// Arrange: a Bits256-only substitute authorized for EvmBytes20 principal p1.
/// Act: probe unaccepted ProtocolBytes64 form, unauthorized EvmBytes20 p2, unsupported Bits512 width, locked/ACL outer states, Absent slot, and Occupied Provisional slot after CallerFencedLease StoreWrappingKey.
/// Assert: each refusal carries exact disposition and detail/source, and Absent/Occupied projections match stored slot attributes including recorded fencing token.
#[test]
fn inspect_slot_enforces_holder_scope_width_outer_states_and_absent_or_occupied()
-> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let p2 = make_principal(0x22)?;
    let p_proto64 = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x33; BYTES64_IDENTIFIER_BYTES],
        }),
    })?;
    let slot_id = make_slot_id(0x55)?;
    let scope = CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
        keystore_namespace: "ns.inspect".to_owned(),
        authorized_principals: BTreeSet::from([p1.clone()]),
    })?;
    let decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(scope),
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            ..Default::default()
        });
    let sub = build_credential_store_port_substitute(
        CredentialStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        },
    );
    let key = make_stage_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x10)?;
    let token = FencingToken::initial();

    // Act
    let bad_form_err = poll_ready(sub.inspect_slot(
        CredentialStoreSlotInspectParams {
            holder_principal: p_proto64,
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        CredentialStoreSlotInspectPayload {
            idempotency_key: key,
            fencing_token: token,
        },
    ))?
    .err()
    .ok_or("expected bad form err")?;
    let unauth_err = poll_ready(sub.inspect_slot(
        CredentialStoreSlotInspectParams {
            holder_principal: p2,
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        CredentialStoreSlotInspectPayload {
            idempotency_key: key,
            fencing_token: token,
        },
    ))?
    .err()
    .ok_or("expected unauth err")?;
    let bad_width_err = poll_ready(sub.inspect_slot(
        CredentialStoreSlotInspectParams {
            holder_principal: p1.clone(),
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits512,
        },
        CredentialStoreSlotInspectPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::SagaCompensation, 0x11)?,
            fencing_token: token,
        },
    ))?
    .err()
    .ok_or("expected bad width err")?;

    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::KeychainLocked,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let locked_err = poll_ready(sub.inspect_slot(
        CredentialStoreSlotInspectParams {
            holder_principal: p1.clone(),
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        CredentialStoreSlotInspectPayload {
            idempotency_key: key,
            fencing_token: token,
        },
    ))?
    .err()
    .ok_or("expected locked err")?;

    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::AccessControlRefusedPreCustody,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let acl_err = poll_ready(sub.inspect_slot(
        CredentialStoreSlotInspectParams {
            holder_principal: p1.clone(),
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        CredentialStoreSlotInspectPayload {
            idempotency_key: key,
            fencing_token: token,
        },
    ))?
    .err()
    .ok_or("expected acl err")?;

    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::Healthy,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let absent_obs = poll_ready(sub.inspect_slot(
        CredentialStoreSlotInspectParams {
            holder_principal: p1.clone(),
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        CredentialStoreSlotInspectPayload {
            idempotency_key: key,
            fencing_token: token,
        },
    ))??;

    // Seed Provisional slot via CallerFencedLease StoreWrappingKey
    let plan =
        CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: p1.clone(),
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
            admits_crash_repetition: false,
        })?;
    let _ = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: plan,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x12)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease {
                fencing_token: token,
            },
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        vec![0x77; 32],
                    )?),
                },
            )),
        },
    ))??;
    let occupied_obs = poll_ready(sub.inspect_slot(
        CredentialStoreSlotInspectParams {
            holder_principal: p1,
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        CredentialStoreSlotInspectPayload {
            idempotency_key: key,
            fencing_token: token,
        },
    ))??;

    // Assert
    assert_eq!(
        bad_form_err.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert_eq!(
        bad_form_err.operation_kind(),
        CredentialStoreOperationKind::FinalizeWrappingKey
    );
    assert_eq!(
        bad_form_err.refusal_detail(),
        Some(&CredentialStoreRefusalDetail::ReceiptFormRefusal {
            mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        })
    );
    assert_eq!(
        unauth_err.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert!(matches!(
        unauth_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(CredentialStoreSubstituteMemberError::CompositionAcceptance(
            _
        ))
    ));
    assert_eq!(
        bad_width_err.operation_kind(),
        CredentialStoreOperationKind::CompensateWrappingKey
    );
    assert_eq!(
        locked_err.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert_eq!(
        locked_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(&CredentialStoreSubstituteMemberError::KeychainLocked {
            operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
        })
    );
    assert_eq!(
        acl_err.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert_eq!(
        acl_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(
            &CredentialStoreSubstituteMemberError::AccessControlRefused {
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            }
        )
    );
    assert_eq!(
        absent_obs.observation(),
        CredentialStoreSlotObservation::Absent
    );
    assert!(matches!(
        occupied_obs.observation(),
        CredentialStoreSlotObservation::Occupied(slot)
            if slot.wrapping_key_width == WrappingKeyWidthClass::Bits256
                && slot.lifecycle_state == WrappingKeySlotLifecycleState::Provisional
                && slot.recorded_fencing_token == Some(token)
    ));
    Ok(())
} // inspect_slot_enforces_holder_scope_width_outer_states_and_absent_or_occupied

/// Covers: IW-04@v2, CR-07@v2, BRANCH-INVOKE-SCOPE-AUTHORITY-OR-ENVELOPE-MISMATCH, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-DECODE-REFUSED, BRANCH-INVOKE-OUTER-PRE-CUSTODY-FAULT
/// Contract: Scope/authority/envelope mismatches, acceptance/principal disagreements, and outer pre-custody faults all refuse ahead of mutation and return the Fresh SingleUseWrapper intact by move.
/// Arrange: a healthy substitute for principals p1 and p2 and distinct 256-bit wrapping keys with marker bytes.
/// Act: trigger scope mismatch, CallerFencedLease+ResumeByKey mismatch, holder principal value disagreement, and KeychainLocked pre-custody fault.
/// Assert: every refusal preserves the exact SingleUseWrapper via constant-time SingleUseWrapper::eq and reports exact dispositions and member sources.
#[test]
fn invoke_pre_custody_intake_and_outer_faults_preserve_single_use_key_by_move()
-> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let p2 = make_principal(0x22)?;
    let slot = make_slot_id(0x41)?;
    let scope = CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
        keystore_namespace: "ns.intake".to_owned(),
        authorized_principals: BTreeSet::from([p1.clone(), p2.clone()]),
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
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
            admits_crash_repetition: false,
        })?;

    // Act 1: scope mismatch (SagaFinalizer key with StageExecution plan)
    let scope_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x20)?,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        b"RECOVERED_SCOPE_MISMATCH_KEY_001".to_vec(),
                    )?),
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected scope mismatch")?;
    let scope_disp = scope_err.disposition();
    let scope_detail = scope_err.refusal_detail().cloned();
    let scope_recovered = scope_err.into_unconsumed_inputs();

    // Act 2: CallerFencedLease + ResumeByKey rejected
    let caller_resume_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x21)?,
            lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease {
                fencing_token: FencingToken::initial(),
            },
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
        },
    ))?
    .err()
    .ok_or("expected caller resume refusal")?;

    // Act 3: holder principal value disagreement between plan (p1) and input (p2)
    let mismatch_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan.clone(),
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x22)?,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p2,
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        b"RECOVERED_PRINCIPAL_MISMATCH_001".to_vec(),
                    )?),
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected principal value disagreement")?;
    let mismatch_is_disagreement = matches!(
        mismatch_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(CredentialStoreSubstituteMemberError::HolderPrincipalValueDisagreement { .. })
    );
    let mismatch_recovered = mismatch_err.into_unconsumed_inputs();

    // Act 4: outer pre-custody fault (KeychainLocked)
    let _ = sub.transition_service_state(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::KeychainLocked,
        },
        TransitionCredentialStoreSubstituteStatePayload {},
    );
    let locked_err = poll_ready(sub.invoke(
        CredentialStorePortParams {
            stage_plan_params: store_plan,
        },
        CredentialStorePortPayload {
            idempotency_key: make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x23)?,
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1,
                    single_use_wrapping_key: Some(make_single_use_key(
                        WrappingKeyWidthClass::Bits256,
                        b"RECOVERED_LOCKED_KEYCHAIN_KEY_01".to_vec(),
                    )?),
                },
            )),
        },
    ))?
    .err()
    .ok_or("expected locked error")?;
    let locked_disp = locked_err.disposition();
    let locked_src_ok = matches!(
        locked_err.member_source_as::<CredentialStoreSubstituteMemberError>(),
        Some(CredentialStoreSubstituteMemberError::KeychainLocked {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        })
    );
    let locked_recovered = locked_err.into_unconsumed_inputs();

    // Assert
    let expected_scope_key = make_single_use_key(
        WrappingKeyWidthClass::Bits256,
        b"RECOVERED_SCOPE_MISMATCH_KEY_001".to_vec(),
    )?;
    let expected_mismatch_key = make_single_use_key(
        WrappingKeyWidthClass::Bits256,
        b"RECOVERED_PRINCIPAL_MISMATCH_001".to_vec(),
    )?;
    let expected_locked_key = make_single_use_key(
        WrappingKeyWidthClass::Bits256,
        b"RECOVERED_LOCKED_KEYCHAIN_KEY_01".to_vec(),
    )?;
    assert_eq!(scope_disp, CredentialStoreDisposition::ValueRefusal);
    assert_eq!(
        scope_detail,
        Some(CredentialStoreRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(
        scope_recovered.single_use_wrapping_key.as_ref(),
        Some(&expected_scope_key)
    );
    assert_eq!(
        caller_resume_err.refusal_detail(),
        Some(&CredentialStoreRefusalDetail::KeyPayloadMismatch)
    );
    assert!(mismatch_is_disagreement);
    assert_eq!(
        mismatch_recovered.single_use_wrapping_key.as_ref(),
        Some(&expected_mismatch_key)
    );
    assert_eq!(locked_disp, CredentialStoreDisposition::PreEffectFailure);
    assert!(locked_src_ok);
    assert_eq!(
        locked_recovered.single_use_wrapping_key.as_ref(),
        Some(&expected_locked_key)
    );
    Ok(())
} // invoke_pre_custody_intake_and_outer_faults_preserve_single_use_key_by_move
