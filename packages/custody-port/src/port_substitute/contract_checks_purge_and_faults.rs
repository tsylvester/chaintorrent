//! Checks 8–9 (`RevokedDeviceLocalPurge` and `OuterEdgeFaultHandling`) for [`super::contract_runner`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{CustodyOperationKind, DeviceRole};
use crate::error::{
    CustodyDisposition, CustodyRefusalDetailKind, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope, CustodyReadQuery,
    PurgeRevokedDeviceCustodyRequest, ReadCustodiedMaterialRequest,
};

use super::contract_helpers::{
    ExpectedRefusalSpec, checked_inc_u32, contract_key, empty_unconsumed, invoke_expect_refusal,
    invoke_ok, make_root_provision_fresh, plan_for_declaration, prepare_subject, set_fault_state,
};
use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortContractParams, CustodySubstituteState,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_revoked_device_local_purge(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> InternalContractCheckReturn {
    let check = CustodyPortContractCheck::RevokedDeviceLocalPurge;
    let subject = prepare_subject(
        deps,
        check,
        CustodySubstituteState::Healthy,
        params.initial_unix_millis,
    )?;
    let decl = &subject.member.declaration;
    let root_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ProvisionRootAuthority,
        check,
    )?;
    let purge_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::PurgeRevokedDeviceCustody,
        check,
    )?;
    let read_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ReadCustodiedMaterial,
        check,
    )?;
    let mut cases = 0_u32;

    let Some((fresh_root, _)) = make_root_provision_fresh(0x81) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let CustodyFamilyOutput::ProvisionRootAuthority(root_resp) = invoke_ok(
        &subject,
        check,
        root_plan,
        contract_key(
            params.seed,
            801,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(fresh_root)),
    )
    .await?
    else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };

    let targets = BTreeSet::from([
        root_resp.holder_seed_header,
        root_resp.identity_signing_header,
        root_resp.pq_anchor_header,
    ]);
    let CustodyFamilyOutput::PurgeRevokedDeviceCustody(purge_resp) = invoke_ok(
        &subject,
        check,
        purge_plan,
        contract_key(
            params.seed,
            802,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::PurgeRevokedDeviceCustody(
            PurgeRevokedDeviceCustodyRequest {
                principal_id: root_resp.principal_id.clone(),
                target_blob_headers: targets,
                entitlement_scope_filter: None,
                presence_confirmation_nonce: None,
            },
        ))),
    )
    .await?
    else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
        });
    };
    if !purge_resp.wrapping_key_retired || purge_resp.purged_record_count != 3 {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
        });
    }
    checked_inc_u32(&mut cases);

    let _ = invoke_expect_refusal(
        &subject,
        read_plan,
        contract_key(
            params.seed,
            803,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ReadCustodiedMaterial(
            Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: root_resp.principal_id.form_descriptor(),
                expected_blob_header: None,
                query: CustodyReadQuery::HolderSeed,
            }),
        ))),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: None,
            expected_unconsumed: empty_unconsumed(),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    Ok(cases)
}

pub(super) async fn check_outer_edge_fault_handling(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> Result<(u32, bool), CustodyPortContractError> {
    let check = CustodyPortContractCheck::OuterEdgeFaultHandling;
    let subject = prepare_subject(
        deps,
        check,
        CustodySubstituteState::Healthy,
        params.initial_unix_millis,
    )?;
    let decl = &subject.member.declaration;
    let root_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ProvisionRootAuthority,
        check,
    )?;
    let verify_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
        check,
    )?;
    let recover_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::RecoverRootFromHolderSeed,
        check,
    )?;
    let mut cases = 0_u32;

    let key_km = contract_key(
        params.seed,
        901,
        IdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
    );
    let Some((fresh_a, _)) = make_root_provision_fresh(0x91) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let _ = invoke_ok(
        &subject,
        check,
        root_plan,
        key_km,
        CustodyInvocationEnvelope::Fresh(Box::new(fresh_a)),
    )
    .await?;
    let Some((fresh_b, twin_b)) = make_root_provision_fresh(0x92) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let _ = invoke_expect_refusal(
        &subject,
        root_plan,
        key_km,
        CustodyInvocationEnvelope::Fresh(Box::new(fresh_b)),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: Some(CustodyRefusalDetailKind::KeyPayloadMismatch),
            expected_unconsumed: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                        holder_seed: Some(twin_b),
                        signing_secret: None,
                        pq_anchor_secret: None,
                        publisher_seed: None,
                    },
                },
            ),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    let Some(controller) = &subject.fault_controller else {
        return Ok((cases, false));
    };

    for (idx, (state, expected_disp, expected_kind)) in [
        (
            CustodySubstituteState::LockedKeyring,
            CustodyDisposition::PreEffectFailure,
            None,
        ),
        (
            CustodySubstituteState::BackingStoreOffline,
            CustodyDisposition::PreEffectFailure,
            None,
        ),
        (
            CustodySubstituteState::ContendedLease,
            CustodyDisposition::PreEffectFailure,
            Some(CustodyRefusalDetailKind::LiveLeaseConflict),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = set_fault_state(
            controller,
            check,
            CustodyOperationKind::ProvisionRootAuthority,
            state,
        )?;
        let fill = u8::try_from(idx.saturating_add(0x93)).unwrap_or(0x93);
        let Some((fresh, twin)) = make_root_provision_fresh(fill) else {
            return Err(CustodyPortContractError::StateInvariantBroken {
                check,
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            });
        };
        let _ = invoke_expect_refusal(
            &subject,
            root_plan,
            contract_key(
                params.seed,
                910_u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
                IdempotencyScopeKind::StageExecution,
                params.initial_unix_millis,
            ),
            CustodyInvocationEnvelope::Fresh(Box::new(fresh)),
            ExpectedRefusalSpec {
                check,
                expected_disposition: expected_disp,
                expected_detail_kind: expected_kind,
                expected_unconsumed: CustodyUnconsumedInputs::new(
                    CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                            holder_seed: Some(twin),
                            signing_secret: None,
                            pq_anchor_secret: None,
                            publisher_seed: None,
                        },
                    },
                ),
            },
        )
        .await?;
        checked_inc_u32(&mut cases);
    }

    let _ = set_fault_state(
        controller,
        check,
        CustodyOperationKind::ProvisionRootAuthority,
        CustodySubstituteState::InterruptedInFlight,
    )?;
    let Some((fresh_int, _)) = make_root_provision_fresh(0x98) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let _ = invoke_expect_refusal(
        &subject,
        root_plan,
        contract_key(
            params.seed,
            920,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(fresh_int)),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::AmbiguousInFlightFailure,
            expected_detail_kind: None,
            expected_unconsumed: empty_unconsumed(),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    for (idx, (state, plan, expected_kind)) in [
        (
            CustodySubstituteState::UpgradeIdentityMismatch,
            verify_plan,
            CustodyRefusalDetailKind::UpgradeIdentityBindingMismatch,
        ),
        (
            CustodySubstituteState::HeldEnvelopeDecryptionFailed,
            verify_plan,
            CustodyRefusalDetailKind::HeldEnvelopeUpgradeVerificationFailed,
        ),
        (
            CustodySubstituteState::RecoveryPrincipalConflict,
            recover_plan,
            CustodyRefusalDetailKind::RootRecoveryBindingMismatch,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let key = contract_key(
            params.seed,
            930_u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        );
        let _ = set_fault_state(controller, check, plan.operation_kind(), state)?;
        let _ = invoke_expect_refusal(
            &subject,
            plan,
            key,
            CustodyInvocationEnvelope::ResumeByKey,
            ExpectedRefusalSpec {
                check,
                expected_disposition: CustodyDisposition::SettledPostEffectFailure,
                expected_detail_kind: Some(expected_kind),
                expected_unconsumed: empty_unconsumed(),
            },
        )
        .await?;
        let _ = set_fault_state(
            controller,
            check,
            plan.operation_kind(),
            CustodySubstituteState::Healthy,
        )?;
        let _ = invoke_expect_refusal(
            &subject,
            plan,
            key,
            CustodyInvocationEnvelope::ResumeByKey,
            ExpectedRefusalSpec {
                check,
                expected_disposition: CustodyDisposition::ValueRefusal,
                expected_detail_kind: Some(CustodyRefusalDetailKind::ReplayedFailure),
                expected_unconsumed: empty_unconsumed(),
            },
        )
        .await?;
        checked_inc_u32(&mut cases);
    }

    Ok((cases, true))
}
