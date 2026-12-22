//! Check 6 (`InPlaceUpgradeRollbackAndFinalization`) for [`super::contract_runner`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyOperationKind, DeviceRole, UpgradeVerificationFormConstructorParams,
    UpgradeVerificationFormDescriptor,
};
use crate::error::{
    CustodyDisposition, CustodyRefusalDetailKind, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope, CustodyReadQuery,
    FinalizeVerifiedUpgradeRequest, HeldEnvelopeUpgradeTarget,
    PersistEntitlementEnvelopeRequestOverrides, ProvisionDeviceAndEnvelopeSecretsRequestOverrides,
    ReadCustodiedMaterialRequest, VerifyAndStageInPlaceUpgradeRequest,
    build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request,
};

use super::contract_helpers::{
    ExpectedRefusalSpec, checked_inc_u32, contract_key, empty_unconsumed, invoke_expect_refusal,
    invoke_ok, make_presence_nonce, make_root_provision_fresh, plan_for_declaration,
    prepare_subject, set_fault_state,
};
use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortContractParams, CustodySubstituteState,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_in_place_upgrade_rollback_and_finalization(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> InternalContractCheckReturn {
    let check = CustodyPortContractCheck::InPlaceUpgradeRollbackAndFinalization;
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
    let dev_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
        check,
    )?;
    let persist_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::PersistEntitlementEnvelope,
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
    let read_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ReadCustodiedMaterial,
        check,
    )?;
    let mut cases = 0_u32;

    let Some((fresh_root, _)) = make_root_provision_fresh(0x61) else {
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
            601,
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

    let CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(dev_resp) = invoke_ok(
        &subject,
        check,
        dev_plan,
        contract_key(
            params.seed,
            602,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_request(
                    ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
                        principal_id: Some(root_resp.principal_id.clone()),
                        ..Default::default()
                    },
                ),
            )),
        )),
    )
    .await?
    else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
        });
    };

    let persist_req = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let held_target = HeldEnvelopeUpgradeTarget {
        entitlement_id: persist_req.entitlement_id.clone(),
        interval_index: persist_req.interval_index.clone(),
        credential_form: CredentialForm::C12MpCat5Asset,
        parameter_set_digest: persist_req.parameter_set_digest.clone(),
        envelope: persist_req.envelope.clone(),
    };
    let CustodyFamilyOutput::PersistEntitlementEnvelope(persist_resp) = invoke_ok(
        &subject,
        check,
        persist_plan,
        contract_key(
            params.seed,
            603,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::PersistEntitlementEnvelope(
            Box::new(persist_req),
        ))),
    )
    .await?
    else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::PersistEntitlementEnvelope,
        });
    };

    let retained_headers = BTreeSet::from([
        root_resp.holder_seed_header,
        root_resp.identity_signing_header,
        root_resp.pq_anchor_header,
        dev_resp.device_signer_header,
        persist_resp.blob_header,
    ]);
    let expected_pks: BTreeMap<_, _> = dev_resp
        .recipient_envelope_keys
        .iter()
        .map(|(&alg, entry)| (alg, entry.public_key.clone()))
        .collect();
    let upgrade_form =
        UpgradeVerificationFormDescriptor::try_new(UpgradeVerificationFormConstructorParams {
            source_blob_version: decl.emitted_blob_version(),
            target_blob_version: decl.emitted_blob_version(),
            device_role: DeviceRole::Root,
            wrapping_key_protection: verify_plan.wrapping_key_protection(),
            kdf_profile: verify_plan.kdf_profile(),
            principal_id_form: root_resp.principal_id.form_descriptor(),
            handshake_commitment_form: root_resp.handshake_commitment.form_descriptor(),
            signing_scheme: root_resp.signing_scheme,
            pq_anchor_commitment_form: Some(root_resp.pq_anchor_commitment.form_descriptor()),
            envelope_algebras: expected_pks
                .keys()
                .map(|a| a.into_envelope_algebra())
                .collect(),
            held_envelope_suites: BTreeSet::from([held_target.credential_form]),
        })
        .map_err(|_| CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
        })?;

    // 1. Unconditional mismatched-principal upgrade check must refuse and leave active blobs unretired.
    let wrong_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xFE_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .map_err(|_| CustodyPortContractError::StateInvariantBroken {
        check,
        operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
    })?;
    let Some(nonce_live) = make_presence_nonce(0x62) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
        });
    };
    let Some(nonce_twin) = make_presence_nonce(0x62) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
        });
    };
    let _ = invoke_expect_refusal(
        &subject,
        verify_plan,
        contract_key(
            params.seed,
            604,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                VerifyAndStageInPlaceUpgradeRequest {
                    upgrade_form: upgrade_form.clone(),
                    expected_principal: wrong_principal,
                    expected_handshake_commitment: root_resp.handshake_commitment.clone(),
                    expected_pq_anchor_commitment: Some(root_resp.pq_anchor_commitment.clone()),
                    expected_envelope_public_keys: expected_pks.clone(),
                    retained_blob_headers: retained_headers.clone(),
                    held_envelopes_to_verify: vec![held_target.clone()],
                    presence_confirmation_nonce: Some(nonce_live),
                },
            )),
        )),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: Some(CustodyRefusalDetailKind::UpgradeIdentityBindingMismatch),
            expected_unconsumed: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::SingleUseOnly {
                        primary_single_use: nonce_twin,
                        accompanying_single_use: None,
                    },
                },
            ),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    // 2. When fault_controller is present, exercise HeldEnvelopeDecryptionFailed rollback as well.
    if let Some(controller) = &subject.fault_controller {
        let _ = set_fault_state(
            controller,
            check,
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            CustodySubstituteState::HeldEnvelopeDecryptionFailed,
        )?;
        let _ = invoke_expect_refusal(
            &subject,
            verify_plan,
            contract_key(
                params.seed,
                605,
                IdempotencyScopeKind::StageExecution,
                params.initial_unix_millis,
            ),
            CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                    VerifyAndStageInPlaceUpgradeRequest {
                        upgrade_form: upgrade_form.clone(),
                        expected_principal: root_resp.principal_id.clone(),
                        expected_handshake_commitment: root_resp.handshake_commitment.clone(),
                        expected_pq_anchor_commitment: Some(root_resp.pq_anchor_commitment.clone()),
                        expected_envelope_public_keys: expected_pks.clone(),
                        retained_blob_headers: retained_headers.clone(),
                        held_envelopes_to_verify: vec![held_target.clone()],
                        presence_confirmation_nonce: None,
                    },
                )),
            )),
            ExpectedRefusalSpec {
                check,
                expected_disposition: CustodyDisposition::ValueRefusal,
                expected_detail_kind: Some(
                    CustodyRefusalDetailKind::HeldEnvelopeUpgradeVerificationFailed,
                ),
                expected_unconsumed: empty_unconsumed(),
            },
        )
        .await?;
        let _ = set_fault_state(
            controller,
            check,
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            CustodySubstituteState::Healthy,
        )?;
        checked_inc_u32(&mut cases);
    }

    // Active holder_seed blob must remain readable after failed upgrade checks.
    let _ = invoke_ok(
        &subject,
        check,
        read_plan,
        contract_key(
            params.seed,
            606,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ReadCustodiedMaterial(
            Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: root_resp.principal_id.form_descriptor(),
                expected_blob_header: Some(root_resp.holder_seed_header),
                query: CustodyReadQuery::HolderSeed,
            }),
        ))),
    )
    .await?;
    checked_inc_u32(&mut cases);

    // 3. Verified upgrade staging + finalization retires superseded blobs and advances generation.
    let CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(staged) = invoke_ok(
        &subject,
        check,
        verify_plan,
        contract_key(
            params.seed,
            607,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                VerifyAndStageInPlaceUpgradeRequest {
                    upgrade_form,
                    expected_principal: root_resp.principal_id.clone(),
                    expected_handshake_commitment: root_resp.handshake_commitment,
                    expected_pq_anchor_commitment: Some(root_resp.pq_anchor_commitment),
                    expected_envelope_public_keys: expected_pks,
                    retained_blob_headers: retained_headers.clone(),
                    held_envelopes_to_verify: vec![held_target],
                    presence_confirmation_nonce: None,
                },
            )),
        )),
    )
    .await?
    else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
        });
    };
    checked_inc_u32(&mut cases);

    let CustodyFamilyOutput::FinalizeVerifiedUpgrade(finalized) = invoke_ok(
        &subject,
        check,
        finalize_plan,
        contract_key(
            params.seed,
            608,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::FinalizeVerifiedUpgrade(
            FinalizeVerifiedUpgradeRequest {
                source_blob_version: CustodyBlobVersion::V1,
                target_blob_version: CustodyBlobVersion::V1,
                principal_id: root_resp.principal_id,
                staged_blob_headers: staged.staged_blob_headers.clone(),
                superseded_blob_headers: retained_headers,
                presence_confirmation_nonce: None,
            },
        ))),
    )
    .await?
    else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
        });
    };
    if finalized.retired_blob_count == 0
        || finalized.retired_wrapping_key_generation == 0
        || finalized.active_blob_headers != staged.staged_blob_headers
    {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
        });
    }
    checked_inc_u32(&mut cases);

    Ok(cases)
}
