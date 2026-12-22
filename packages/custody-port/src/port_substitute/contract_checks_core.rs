//! Checks 3–5 (`RootRoleConfinement`, `SingleUseIssuanceStorage`, `EntitlementEnvelopePersistence`) for [`super::contract_runner`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmUint256EntitlementView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_secret_key_product,
};

use crate::declaration::{CustodyOperationKind, DeviceRole};
use crate::error::{
    CustodyDisposition, CustodyRefusalDetailKind, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodiedMaterialView, CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    CustodyReadQuery, PersistEntitlementEnvelopeRequestOverrides,
    ProvisionDeviceAndEnvelopeSecretsRequestOverrides, ProvisionRootAuthorityRequestOverrides,
    ReadCustodiedMaterialRequest, StoreErasedRzIssuanceSecretRequestOverrides,
    build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
    build_store_erased_rz_issuance_secret_request,
};

use super::contract_helpers::{
    ExpectedRefusalSpec, checked_inc_u32, contract_key, empty_unconsumed, invoke_expect_refusal,
    invoke_ok, make_root_provision_fresh, make_secret, plan_for_declaration, prepare_subject,
};
use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortContractParams, CustodySubstituteState,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_root_role_confinement(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> InternalContractCheckReturn {
    let check = CustodyPortContractCheck::RootRoleConfinement;
    let subject = prepare_subject(
        deps,
        check,
        CustodySubstituteState::Healthy,
        params.initial_unix_millis,
    )?;
    let decl = &subject.member.declaration;
    let mut cases = 0_u32;

    // 1. Valid Root ProvisionRootAuthority succeeds.
    let root_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ProvisionRootAuthority,
        check,
    )?;
    let Some((fresh_root, _)) = make_root_provision_fresh(0x31) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let root_out = invoke_ok(
        &subject,
        check,
        root_plan,
        contract_key(
            params.seed,
            301,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(fresh_root)),
    )
    .await?;
    let CustodyFamilyOutput::ProvisionRootAuthority(root_resp) = root_out else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    checked_inc_u32(&mut cases);

    // 2. Reader attempting Root-confined HolderSeed read refuses with RoleConfinementViolation.
    if decl.supported_device_roles().contains(&DeviceRole::Reader) {
        let reader_read_plan = plan_for_declaration(
            decl,
            DeviceRole::Reader,
            CustodyOperationKind::ReadCustodiedMaterial,
            check,
        )?;
        let _ = invoke_expect_refusal(
            &subject,
            reader_read_plan,
            contract_key(
                params.seed,
                302,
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
                expected_detail_kind: Some(CustodyRefusalDetailKind::RoleConfinementViolation),
                expected_unconsumed: empty_unconsumed(),
            },
        )
        .await?;
        checked_inc_u32(&mut cases);
    }

    // 3. MemoryOnly DecryptedCredential secret is refused with MemoryOnlySecretPersistenceForbidden and moved recovery.
    let Some(mem_only_live) = make_secret(
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
        0x32,
    ) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let Some(mem_only_twin) = make_secret(
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
        0x32,
    ) else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        });
    };
    let mem_req = build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
        holder_seed: Some(mem_only_live),
        ..Default::default()
    });
    let _ = invoke_expect_refusal(
        &subject,
        root_plan,
        contract_key(
            params.seed,
            303,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ProvisionRootAuthority(
            Box::new(mem_req),
        ))),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: Some(
                CustodyRefusalDetailKind::MemoryOnlySecretPersistenceForbidden,
            ),
            expected_unconsumed: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                        holder_seed: Some(mem_only_twin),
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

    // 4. Q17g pairwise ephemeral secret is refused with PairwisePairingMaterialForbidden and moved recovery.
    let dev_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
        check,
    )?;
    let pairwise_sk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
            view: None,
        });
    let pairwise_req = build_provision_device_and_envelope_secrets_request(
        ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
            principal_id: Some(root_resp.principal_id),
            primary_envelope_secret: Some(pairwise_sk.clone()),
            ..Default::default()
        },
    );
    let _ = invoke_expect_refusal(
        &subject,
        dev_plan,
        contract_key(
            params.seed,
            304,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(pairwise_req)),
        )),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: Some(CustodyRefusalDetailKind::PairwisePairingMaterialForbidden),
            expected_unconsumed: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                        device_signing_secret: None,
                        primary_envelope_secret: pairwise_sk,
                        additional_envelope_secrets: [None, None, None, None],
                    },
                },
            ),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    Ok(cases)
}

pub(super) async fn check_single_use_issuance_storage(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> InternalContractCheckReturn {
    let check = CustodyPortContractCheck::SingleUseIssuanceStorage;
    let subject = prepare_subject(
        deps,
        check,
        CustodySubstituteState::Healthy,
        params.initial_unix_millis,
    )?;
    let decl = &subject.member.declaration;
    let store_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::StoreErasedRzIssuanceSecret,
        check,
    )?;
    let read_plan = plan_for_declaration(
        decl,
        DeviceRole::Root,
        CustodyOperationKind::ReadCustodiedMaterial,
        check,
    )?;
    let mut cases = 0_u32;

    // 1. Mismatched parameter_set_digest refuses with IssuanceParameterSetDigestMismatch and returns the single-use wrapper intact.
    let wrong_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .map_err(|_| CustodyPortContractError::StateInvariantBroken {
        check,
        operation_kind: CustodyOperationKind::StoreErasedRzIssuanceSecret,
    })?;
    let bad_live = build_store_erased_rz_issuance_secret_request(
        StoreErasedRzIssuanceSecretRequestOverrides {
            expected_parameter_set_digest: Some(wrong_digest.clone()),
            ..Default::default()
        },
    );
    let bad_twin = build_store_erased_rz_issuance_secret_request(
        StoreErasedRzIssuanceSecretRequestOverrides {
            expected_parameter_set_digest: Some(wrong_digest),
            ..Default::default()
        },
    );
    let _ = invoke_expect_refusal(
        &subject,
        store_plan,
        contract_key(
            params.seed,
            401,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(bad_live)),
        )),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: Some(
                CustodyRefusalDetailKind::IssuanceParameterSetDigestMismatch,
            ),
            expected_unconsumed: CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                bad_twin,
            ))
            .into_unconsumed_inputs(),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    // 2. Valid matching StoreErasedRzIssuanceSecret emits DurableStoreCustody receipt and reads back intact.
    let valid_req = build_store_erased_rz_issuance_secret_request(
        StoreErasedRzIssuanceSecretRequestOverrides::default(),
    );
    let expected_dep = valid_req.deployment_id.clone();
    let expected_form = valid_req.credential_form;
    let expected_digest = valid_req.expected_parameter_set_digest.clone();
    let store_out = invoke_ok(
        &subject,
        check,
        store_plan,
        contract_key(
            params.seed,
            402,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(valid_req)),
        )),
    )
    .await?;
    let CustodyFamilyOutput::StoreErasedRzIssuanceSecret(store_resp) = store_out else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::StoreErasedRzIssuanceSecret,
        });
    };
    if store_resp.commit_receipt.commit_mode != SingleUseCommitMode::DurableStoreCustody {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::StoreErasedRzIssuanceSecret,
        });
    }
    checked_inc_u32(&mut cases);

    let read_out = invoke_ok(
        &subject,
        check,
        read_plan,
        contract_key(
            params.seed,
            403,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ReadCustodiedMaterial(
            Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                expected_blob_header: Some(store_resp.blob_header),
                query: CustodyReadQuery::ErasedRzIssuanceSecret {
                    deployment_id: expected_dep.clone(),
                    credential_form: expected_form,
                },
            }),
        ))),
    )
    .await?;
    let CustodyFamilyOutput::ReadCustodiedMaterial(read_resp) = read_out else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
        });
    };
    let matches = matches!(
        read_resp.material,
        CustodiedMaterialView::ErasedRzIssuanceSecret(ref mat)
            if mat.deployment_id == expected_dep
                && mat.credential_form == expected_form
                && mat.parameter_set_digest == expected_digest
    );
    if !matches {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
        });
    }
    checked_inc_u32(&mut cases);

    Ok(cases)
}

pub(super) async fn check_entitlement_envelope_persistence(
    deps: &CustodyPortContractDeps,
    params: CustodyPortContractParams,
) -> InternalContractCheckReturn {
    let check = CustodyPortContractCheck::EntitlementEnvelopePersistence;
    let subject = prepare_subject(
        deps,
        check,
        CustodySubstituteState::Healthy,
        params.initial_unix_millis,
    )?;
    let decl = &subject.member.declaration;
    let role = if decl.supported_device_roles().contains(&DeviceRole::Reader) {
        DeviceRole::Reader
    } else {
        DeviceRole::Root
    };
    let persist_plan = plan_for_declaration(
        decl,
        role,
        CustodyOperationKind::PersistEntitlementEnvelope,
        check,
    )?;
    let read_plan = plan_for_declaration(
        decl,
        role,
        CustodyOperationKind::ReadCustodiedMaterial,
        check,
    )?;
    let mut cases = 0_u32;

    let persist_req = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let ent_id = persist_req.entitlement_id.clone();
    let interval = persist_req.interval_index.clone();
    let expected_envelope = persist_req.envelope.clone();

    let persist_out = invoke_ok(
        &subject,
        check,
        persist_plan,
        contract_key(
            params.seed,
            501,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::PersistEntitlementEnvelope(
            Box::new(persist_req),
        ))),
    )
    .await?;
    let CustodyFamilyOutput::PersistEntitlementEnvelope(persist_resp) = persist_out else {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::PersistEntitlementEnvelope,
        });
    };
    checked_inc_u32(&mut cases);

    let read_out = invoke_ok(
        &subject,
        check,
        read_plan,
        contract_key(
            params.seed,
            502,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ReadCustodiedMaterial(
            Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                expected_blob_header: Some(persist_resp.blob_header),
                query: CustodyReadQuery::EntitlementEnvelopeRecord {
                    entitlement_id: ent_id.clone(),
                    expected_interval: Some(interval.clone()),
                },
            }),
        ))),
    )
    .await?;
    let read_ok = matches!(
        read_out,
        CustodyFamilyOutput::ReadCustodiedMaterial(ref resp)
            if matches!(
                resp.material,
                CustodiedMaterialView::EntitlementEnvelopeRecord {
                    ref entitlement_id,
                    ref interval_index,
                    ref envelope,
                    ..
                } if *entitlement_id == ent_id
                    && *interval_index == interval
                    && *envelope == expected_envelope
            )
    );
    if !read_ok {
        return Err(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
        });
    }
    checked_inc_u32(&mut cases);

    let missing_id = EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
            bytes: [0xAB_u8; 32],
        }),
    })
    .map_err(|_| CustodyPortContractError::StateInvariantBroken {
        check,
        operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
    })?;
    let _ = invoke_expect_refusal(
        &subject,
        read_plan,
        contract_key(
            params.seed,
            503,
            IdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
        ),
        CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ReadCustodiedMaterial(
            Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                expected_blob_header: None,
                query: CustodyReadQuery::EntitlementEnvelopeRecord {
                    entitlement_id: missing_id,
                    expected_interval: None,
                },
            }),
        ))),
        ExpectedRefusalSpec {
            check,
            expected_disposition: CustodyDisposition::ValueRefusal,
            expected_detail_kind: Some(
                CustodyRefusalDetailKind::MissingCustodiedEntitlementEnvelope,
            ),
            expected_unconsumed: empty_unconsumed(),
        },
    )
    .await?;
    checked_inc_u32(&mut cases);

    Ok(cases)
}
