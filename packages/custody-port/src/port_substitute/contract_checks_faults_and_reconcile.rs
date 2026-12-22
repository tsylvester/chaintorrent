//! Check 10 (`LapsedLeaseReconciliation`) for [`super::contract_runner`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordFormOverrides, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
    build_idempotency_outcome_record_form,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyInputFormDescriptor, CustodyOperationKind, DeviceRole,
};
use crate::port::{
    CustodyInvocationEnvelope, VerifyAndStageInPlaceUpgradeRequestOverrides,
    build_verify_and_stage_in_place_upgrade_request,
};
use crate::reconcile::{
    CustodyReconcileDeps, CustodyReconcileError, CustodyReconcileMember, CustodyReconcileParams,
    CustodyReconcilePayload, CustodyReconcileSuccessReturn,
    CustodyReconcileVerificationExpectation, CustodyUnresolvableCause,
    FinalizeUpgradeReconcileExpectation, reconcile_custody,
};

use super::contract_helpers::{
    checked_inc_u32, contract_key, invoke_ok, make_presence_nonce, make_root_provision_fresh,
    plan_for_declaration, prepare_subject, set_fault_state,
};
use super::contract_reconcile_store::{acquire_lapsed_lease, build_store_harness};
use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortContractParams, CustodySubstituteState,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_lapsed_lease_reconciliation(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> InternalContractCheckReturn {
    let check = CustodyPortContractCheck::LapsedLeaseReconciliation;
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
    let finalize_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::FinalizeVerifiedUpgrade,
        check,
    )?;
    let harness = build_store_harness(params.initial_unix_millis, check)?;
    let store_params = harness.store_params.clone();
    let reconcile_deps = CustodyReconcileDeps {
        custody_members: BTreeMap::from([(
            decl.identifier(),
            CustodyReconcileMember {
                declaration: decl.clone(),
                port: subject.member.port.clone(),
            },
        )]),
        idempotency_store: harness.store_deps.clone(),
    };
    let run_key = contract_key(
        params.seed,
        1_000,
        IdempotencyScopeKind::SagaRun,
        params.initial_unix_millis,
    );
    let root_input_form = CustodyInputFormDescriptor::ProvisionRootAuthority {
        blob_version: decl.emitted_blob_version(),
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        signing_scheme: SignatureSchemeId::MlDsa87,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    };
    let mut cases = 0_u32;

    // 1. ReconciledCommit + AlreadySettledReplay (unconditional).
    let k_commit = contract_key(
        params.seed,
        1_001,
        IdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
    );
    let Some((fresh_root, _)) = make_root_provision_fresh(0xA1) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let _ = invoke_ok(
        &subject,
        check,
        root_plan,
        k_commit,
        CustodyInvocationEnvelope::Fresh(Box::new(fresh_root)),
    )
    .await?;
    let ts_commit = acquire_lapsed_lease(&harness, run_key, k_commit, Vec::new(), check).await?;
    let reconcile_params = CustodyReconcileParams {
        custody_identifier: decl.identifier(),
        custody_plan_params: root_plan,
        store_params: store_params.clone(),
    };
    let make_root_reconcile_payload = |stage_key, started_at| CustodyReconcilePayload {
        run_key,
        stage_key,
        reconcile_started_at_unix_millis: started_at,
        expected_input_form: root_input_form.clone(),
        custodied_input_slots: Vec::new(),
        expected_fingerprint: None,
        expected_deduplication: None,
        expected_outcome_form: build_idempotency_outcome_record_form(
            IdempotencyOutcomeRecordFormOverrides::default(),
        ),
        verification_expectation: CustodyReconcileVerificationExpectation::Unconstrained,
    };
    let commit_res = reconcile_custody(
        &reconcile_deps,
        reconcile_params.clone(),
        make_root_reconcile_payload(k_commit, ts_commit),
    )
    .await
    .map_err(|source| CustodyPortContractError::ReconcileCall {
        check,
        source: Box::new(source),
    })?;
    if !matches!(
        commit_res,
        CustodyReconcileSuccessReturn::ReconciledCommit(_)
    ) {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    }
    checked_inc_u32(&mut cases);

    let replay_res = reconcile_custody(
        &reconcile_deps,
        reconcile_params.clone(),
        make_root_reconcile_payload(k_commit, ts_commit),
    )
    .await
    .map_err(|source| CustodyPortContractError::ReconcileCall {
        check,
        source: Box::new(source),
    })?;
    if !matches!(
        replay_res,
        CustodyReconcileSuccessReturn::AlreadySettledReplay(_)
    ) {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    }
    checked_inc_u32(&mut cases);

    // 2. DefinitiveNoEffectSettled with single-use move release (unconditional).
    let k_no_effect = contract_key(
        params.seed,
        1_002,
        IdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
    );
    let Some(nonce_wrapper) = make_presence_nonce(0xA2) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
        });
    };
    let nonce_slot_form =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        });
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 0,
        slot_form: nonce_slot_form,
        value: SingleUseCustodyValue::RawWrapper(nonce_wrapper),
    })
    .map_err(|_| CustodyPortContractError::StateInvariantBroken {
        check,
        operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
    })?;
    let ts_no_effect =
        acquire_lapsed_lease(&harness, run_key, k_no_effect, vec![custody_slot], check).await?;
    let no_effect_res = reconcile_custody(
        &reconcile_deps,
        CustodyReconcileParams {
            custody_identifier: decl.identifier(),
            custody_plan_params: finalize_plan,
            store_params: store_params.clone(),
        },
        CustodyReconcilePayload {
            run_key,
            stage_key: k_no_effect,
            reconcile_started_at_unix_millis: ts_no_effect,
            expected_input_form: CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
                device_role: DeviceRole::Root,
                source_blob_version: CustodyBlobVersion::V1,
                target_blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            custodied_input_slots: vec![nonce_slot_form],
            expected_fingerprint: None,
            expected_deduplication: None,
            expected_outcome_form: build_idempotency_outcome_record_form(
                IdempotencyOutcomeRecordFormOverrides::default(),
            ),
            verification_expectation: CustodyReconcileVerificationExpectation::FinalizeUpgrade(
                FinalizeUpgradeReconcileExpectation {
                    expected_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
                        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
                        }),
                    })
                    .map_err(|_| {
                        CustodyPortContractError::StateInvariantBroken {
                            check,
                            operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
                        }
                    })?,
                    expected_active_blob_version: CustodyBlobVersion::V1,
                },
            ),
        },
    )
    .await;
    match no_effect_res {
        Err(CustodyReconcileError::DefinitiveNoEffectSettled(err))
            if err.released_single_use_inputs.total_slot_count() == 1 => {}
        _ => {
            return Err(CustodyPortContractError::StateInvariantBroken {
                check,
                operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
            });
        }
    }
    checked_inc_u32(&mut cases);

    // 3. OutputConformance UnresolvableInFlight (unconditional: settled ProvisionRootAuthority resumed with wrong expected_input_form? No: expected_input_form with ProtocolBytes64 while settled output has EvmBytes20).
    let k_conf = contract_key(
        params.seed,
        1_003,
        IdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
    );
    let Some((fresh_conf, _)) = make_root_provision_fresh(0xA3) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let _ = invoke_ok(
        &subject,
        check,
        root_plan,
        k_conf,
        CustodyInvocationEnvelope::Fresh(Box::new(fresh_conf)),
    )
    .await?;
    let ts_conf = acquire_lapsed_lease(&harness, run_key, k_conf, Vec::new(), check).await?;
    let conf_res = reconcile_custody(
        &reconcile_deps,
        reconcile_params.clone(),
        CustodyReconcilePayload {
            run_key,
            stage_key: k_conf,
            reconcile_started_at_unix_millis: ts_conf,
            expected_input_form: CustodyInputFormDescriptor::ProvisionRootAuthority {
                blob_version: decl.emitted_blob_version(),
                principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                signing_scheme: SignatureSchemeId::MlDsa87,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            custodied_input_slots: Vec::new(),
            expected_fingerprint: None,
            expected_deduplication: None,
            expected_outcome_form: build_idempotency_outcome_record_form(
                IdempotencyOutcomeRecordFormOverrides::default(),
            ),
            verification_expectation: CustodyReconcileVerificationExpectation::Unconstrained,
        },
    )
    .await;
    if !matches!(
        conf_res,
        Err(CustodyReconcileError::UnresolvableInFlight(ref err))
            if matches!(err.cause, CustodyUnresolvableCause::OutputConformance(_))
    ) {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    }
    checked_inc_u32(&mut cases);

    // 4–6. Fault-injected reconciliation outcomes when fault_controller is Some.
    if let Some(controller) = &subject.fault_controller {
        let verify_req_sample = build_verify_and_stage_in_place_upgrade_request(
            VerifyAndStageInPlaceUpgradeRequestOverrides::default(),
        );
        let k_post = contract_key(
            params.seed,
            1_004,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        );
        let ts_post = acquire_lapsed_lease(&harness, run_key, k_post, Vec::new(), check).await?;
        let _ = set_fault_state(
            controller,
            check,
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            CustodySubstituteState::UpgradeIdentityMismatch,
        )?;
        let post_res = reconcile_custody(
            &reconcile_deps,
            CustodyReconcileParams {
                custody_identifier: decl.identifier(),
                custody_plan_params: verify_plan,
                store_params: store_params.clone(),
            },
            CustodyReconcilePayload {
                run_key,
                stage_key: k_post,
                reconcile_started_at_unix_millis: ts_post,
                expected_input_form: CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
                    verify_req_sample.upgrade_form,
                ),
                custodied_input_slots: Vec::new(),
                expected_fingerprint: None,
                expected_deduplication: None,
                expected_outcome_form: build_idempotency_outcome_record_form(
                    IdempotencyOutcomeRecordFormOverrides::default(),
                ),
                verification_expectation: CustodyReconcileVerificationExpectation::InPlaceUpgrade(
                    Box::new(crate::reconcile::build_upgrade_reconcile_expectation(
                        crate::reconcile::UpgradeReconcileExpectationOverrides::default(),
                    )),
                ),
            },
        )
        .await;
        if !matches!(
            post_res,
            Err(CustodyReconcileError::SettledPostEffectObserved(_))
        ) {
            return Err(CustodyPortContractError::StateInvariantBroken {
                check,
                operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            });
        }
        checked_inc_u32(&mut cases);

        let k_lease = contract_key(
            params.seed,
            1_005,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        );
        let ts_lease = acquire_lapsed_lease(&harness, run_key, k_lease, Vec::new(), check).await?;
        let _ = set_fault_state(
            controller,
            check,
            CustodyOperationKind::ProvisionRootAuthority,
            CustodySubstituteState::ContendedLease,
        )?;
        let lease_res = reconcile_custody(
            &reconcile_deps,
            reconcile_params.clone(),
            make_root_reconcile_payload(k_lease, ts_lease),
        )
        .await;
        if !matches!(
            lease_res,
            Err(CustodyReconcileError::CustodyLiveLeaseConflict(_))
        ) {
            return Err(CustodyPortContractError::StateInvariantBroken {
                check,
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            });
        }
        checked_inc_u32(&mut cases);

        let k_amb = contract_key(
            params.seed,
            1_006,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        );
        let ts_amb = acquire_lapsed_lease(&harness, run_key, k_amb, Vec::new(), check).await?;
        let _ = set_fault_state(
            controller,
            check,
            CustodyOperationKind::ProvisionRootAuthority,
            CustodySubstituteState::InterruptedInFlight,
        )?;
        let amb_res = reconcile_custody(
            &reconcile_deps,
            reconcile_params,
            make_root_reconcile_payload(k_amb, ts_amb),
        )
        .await;
        if !matches!(
            amb_res,
            Err(CustodyReconcileError::UnresolvableInFlight(ref err))
                if matches!(err.cause, CustodyUnresolvableCause::PortAmbiguous(_))
        ) {
            return Err(CustodyPortContractError::StateInvariantBroken {
                check,
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            });
        }
        let _ = set_fault_state(
            controller,
            check,
            CustodyOperationKind::ProvisionRootAuthority,
            CustodySubstituteState::Healthy,
        )?;
        checked_inc_u32(&mut cases);
    }

    Ok(cases)
}
