//! Unit tests for `ProvisionRootAuthority`, `ProvisionDeviceAndEnvelopeSecrets`, `StoreErasedRzIssuanceSecret`, `PersistEntitlementEnvelope`, and `ReadCustodiedMaterial` on [`super::CustodyPortSubstitute`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmUint256EntitlementView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
    PrincipalIdFormDescriptor,
};

use crate::declaration::{
    CustodyOperationKind, CustodyRecordKind, CustodyStagePlanParamsOverrides, DeviceRole,
    RecipientEnvelopeAlgebra, build_custody_stage_plan_params,
};
use crate::error::{CustodyDisposition, CustodyRefusalDetail, CustodyRefusalDetailKind};
use crate::port::{
    CustodiedMaterialView, CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    CustodyPortParams, CustodyPortPayload, CustodyReadQuery, ICustodyPort,
    PersistEntitlementEnvelopeRequestOverrides, ProvisionDeviceAndEnvelopeSecretsRequestOverrides,
    ProvisionRootAuthorityRequestOverrides, ReadCustodiedMaterialRequest,
    StoreErasedRzIssuanceSecretRequestOverrides, build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
    build_store_erased_rz_issuance_secret_request,
};

use super::interface::CustodySubstituteMemberError;
use super::mock::{
    CustodyPortSubstituteConstructorParamsOverrides,
    InspectCustodySubstituteSnapshotParamsOverrides,
    InspectCustodySubstituteSnapshotPayloadOverrides, build_custody_port_substitute,
    build_inspect_custody_substitute_snapshot_params,
    build_inspect_custody_substitute_snapshot_payload,
};
use super::test::{keyed_stage_idempotency_key, poll_ready};

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, BRANCH-INVOKE-PROVISION-ROOT-AND-DEVICE-SECRETS@v3, BRANCH-INVOKE-READ-CUSTODIED-MATERIAL-AND-MISSING-RECORD@v3
/// Contract: ProvisionRootAuthority and ProvisionDeviceAndEnvelopeSecrets derive deterministic public bindings, encrypt secrets at rest via KMAC256, decrypt custody-protected material cleanly on ReadCustodiedMaterial, and refuse absent records with MissingCustodiedRecord.
/// Arrange: Healthy substitute, Root ProvisionRootAuthority with publisher seed, Root ProvisionDeviceAndEnvelopeSecrets, and Reader ReadCustodiedMaterial queries.
/// Act: provision Root authority and device/envelope secrets, read back every non-entitlement record, and read an absent Reader signer record.
/// Assert: all derived headers and decrypted CustodyProtected secrets match inputs, and absent Reader read returns ValueRefusal with downcastable MissingCustodiedRecord.
#[test]
fn invoke_provisions_root_and_device_secrets_and_reads_encrypted_material() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let root_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let dev_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
        ..Default::default()
    });
    let read_root_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let read_reader_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Reader),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0xA1_u8; 32],
    })
    .expect("seed");
    let pub_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0xB2_u8; 32],
    })
    .expect("publisher seed");

    // Act
    let root_out = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x41,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                    build_provision_root_authority_request(
                        ProvisionRootAuthorityRequestOverrides {
                            holder_seed: Some(seed),
                            publisher_derivation_seed: Some(Some(pub_seed)),
                            ..Default::default()
                        },
                    ),
                )),
            )),
        },
    ))
    .expect("root provision succeeds");
    let CustodyFamilyOutput::ProvisionRootAuthority(root_resp) = root_out else {
        panic!("expected ProvisionRootAuthority response");
    };
    let dev_out = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: dev_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x42,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                    build_provision_device_and_envelope_secrets_request(
                        ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
                            principal_id: Some(root_resp.principal_id.clone()),
                            ..Default::default()
                        },
                    ),
                )),
            )),
        },
    ))
    .expect("device provision succeeds");
    let CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(dev_resp) = dev_out else {
        panic!("expected ProvisionDeviceAndEnvelopeSecrets response");
    };
    let read_seed = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_root_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x43,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: Some(root_resp.holder_seed_header),
                    query: CustodyReadQuery::HolderSeed,
                })),
            )),
        },
    ))
    .expect("read holder_seed succeeds");
    let read_pub = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_root_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x44,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: root_resp.publisher_seed_header,
                    query: CustodyReadQuery::PublisherDerivationSeed,
                })),
            )),
        },
    ))
    .expect("read publisher seed succeeds");
    let read_env_sk = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_root_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x45,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: None,
                    query: CustodyReadQuery::RecipientEnvelopeSecret {
                        recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
                    },
                })),
            )),
        },
    ))
    .expect("read recipient envelope secret succeeds");
    let missing_reader = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_reader_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x46,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: None,
                    query: CustodyReadQuery::DeviceMlDsa87SignerKey,
                })),
            )),
        },
    ))
    .expect_err("absent reader signer must refuse");

    // Assert
    assert!(root_resp.publisher_seed_header.is_some());
    assert!(
        dev_resp
            .recipient_envelope_keys
            .contains_key(&RecipientEnvelopeAlgebra::ModuleLweCat5)
    );
    let CustodyFamilyOutput::ReadCustodiedMaterial(seed_view) = read_seed else {
        panic!("expected ReadCustodiedMaterial");
    };
    let CustodiedMaterialView::HolderSeed { holder_seed, .. } = seed_view.material else {
        panic!("expected HolderSeed view");
    };
    assert_eq!(
        holder_seed.form_descriptor().custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(holder_seed.expose_secret_bytes(), &[0xA1_u8; 32]);
    let CustodyFamilyOutput::ReadCustodiedMaterial(pub_view) = read_pub else {
        panic!("expected ReadCustodiedMaterial");
    };
    let CustodiedMaterialView::PublisherDerivationSeed { publisher_seed, .. } = pub_view.material
    else {
        panic!("expected PublisherDerivationSeed view");
    };
    assert_eq!(publisher_seed.expose_secret_bytes(), &[0xB2_u8; 32]);
    assert!(matches!(
        read_env_sk,
        CustodyFamilyOutput::ReadCustodiedMaterial(resp)
            if matches!(resp.material, CustodiedMaterialView::RecipientEnvelopeSecret { .. })
    ));
    assert_eq!(
        missing_reader.disposition(),
        CustodyDisposition::ValueRefusal
    );
    assert_eq!(
        missing_reader.downcast_member_source::<CustodySubstituteMemberError>(),
        Some(&CustodySubstituteMemberError::MissingCustodiedRecord {
            device_role: DeviceRole::Reader,
            record_kind: CustodyRecordKind::DeviceMlDsa87SignerKey,
        })
    );
} // invoke_provisions_root_and_device_secrets_and_reads_encrypted_material

/// Covers: IW-02@v3, IW-04@v3, CR-07@v3, BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-DIGEST-MISMATCH@v3, BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-COMMITTED@v3
/// Contract: StoreErasedRzIssuanceSecret refuses digest mismatches with IssuanceParameterSetDigestMismatch and moved single-use inputs, and commits matching secrets under DurableStoreCustody with encrypted read-back.
/// Arrange: Healthy substitute, one mismatched-digest StoreErasedRzIssuanceSecretRequest, and one valid matching request.
/// Act: invoke the mismatched request, then invoke the valid request, then read back ErasedRzIssuanceSecret and inspect snapshot.
/// Assert: mismatch returns ValueRefusal + IssuanceParameterSetDigestMismatch + intact IssuanceSecretProduct; valid commit emits DurableStoreCustody receipt, increments encrypted_issuance_secret_count, and reads back cleanly.
#[test]
fn invoke_guards_issuance_digest_mismatch_and_commits_encrypted_issuance_secret() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let store_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
        ..Default::default()
    });
    let read_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let wrong_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0xFD_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("wrong digest");
    let bad_req = build_store_erased_rz_issuance_secret_request(
        StoreErasedRzIssuanceSecretRequestOverrides {
            expected_parameter_set_digest: Some(wrong_digest),
            ..Default::default()
        },
    );
    let good_req = build_store_erased_rz_issuance_secret_request(
        StoreErasedRzIssuanceSecretRequestOverrides::default(),
    );
    let expected_deployment = good_req.deployment_id.clone();
    let expected_form = good_req.credential_form;

    // Act
    let mismatch_err = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: store_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x51,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(bad_req)),
            )),
        },
    ))
    .expect_err("digest mismatch must refuse");
    let committed = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: store_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x52,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(good_req)),
            )),
        },
    ))
    .expect("matching issuance store succeeds");
    let CustodyFamilyOutput::StoreErasedRzIssuanceSecret(store_resp) = committed else {
        panic!("expected StoreErasedRzIssuanceSecret response");
    };
    let read_back = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x53,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: Some(store_resp.blob_header),
                    query: CustodyReadQuery::ErasedRzIssuanceSecret {
                        deployment_id: expected_deployment.clone(),
                        credential_form: expected_form,
                    },
                })),
            )),
        },
    ))
    .expect("read back issuance secret succeeds");
    let snap = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(mismatch_err.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        mismatch_err.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::IssuanceParameterSetDigestMismatch)
    );
    assert!(
        mismatch_err
            .into_unconsumed_inputs()
            .erased_rz_issuance_secret()
            .is_some()
    );
    assert_eq!(
        store_resp.commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(snap.encrypted_issuance_secret_count, 1);
    assert!(matches!(
        read_back,
        CustodyFamilyOutput::ReadCustodiedMaterial(resp)
            if matches!(
                resp.material,
                CustodiedMaterialView::ErasedRzIssuanceSecret(ref mat)
                    if mat.deployment_id == expected_deployment && mat.credential_form == expected_form
            )
    ));
} // invoke_guards_issuance_digest_mismatch_and_commits_encrypted_issuance_secret

/// Covers: IW-04@v3, IW-05@v3, CR-07@v3, BRANCH-INVOKE-PERSIST-AND-READ-ENTITLEMENT-OR-MISSING-ENVELOPE@v3
/// Contract: PersistEntitlementEnvelope stores entitlement envelopes for read-back, and absent entitlement reads refuse with MissingCustodiedEntitlementEnvelope so callers recover from chain history.
/// Arrange: Healthy substitute, one valid PersistEntitlementEnvelopeRequest, and one absent EntitlementId.
/// Act: persist the envelope, read it back with expected_interval and expected_blob_header, and query the absent entitlement.
/// Assert: persisted record reads back identically, snapshot counts 1 envelope, and missing entitlement refuses with ValueRefusal + MissingCustodiedEntitlementEnvelope.
#[test]
fn invoke_persists_reads_and_signals_missing_entitlement_envelopes() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let persist_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Reader),
        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
        ..Default::default()
    });
    let read_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Reader),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let persist_req = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let ent_id = persist_req.entitlement_id.clone();
    let interval = persist_req.interval_index.clone();
    let absent_id = EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
            bytes: [0x99_u8; 32],
        }),
    })
    .expect("absent entitlement id");

    // Act
    let persist_out = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: persist_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x55,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(persist_req)),
            )),
        },
    ))
    .expect("persist entitlement succeeds");
    let CustodyFamilyOutput::PersistEntitlementEnvelope(persist_resp) = persist_out else {
        panic!("expected PersistEntitlementEnvelope response");
    };
    let read_present = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x56,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: Some(persist_resp.blob_header),
                    query: CustodyReadQuery::EntitlementEnvelopeRecord {
                        entitlement_id: ent_id.clone(),
                        expected_interval: Some(interval.clone()),
                    },
                })),
            )),
        },
    ))
    .expect("present entitlement read succeeds");
    let missing_err = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x57,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: None,
                    query: CustodyReadQuery::EntitlementEnvelopeRecord {
                        entitlement_id: absent_id.clone(),
                        expected_interval: None,
                    },
                })),
            )),
        },
    ))
    .expect_err("absent entitlement must refuse");
    let snap = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );

    // Assert
    assert!(matches!(
        read_present,
        CustodyFamilyOutput::ReadCustodiedMaterial(resp)
            if matches!(
                resp.material,
                CustodiedMaterialView::EntitlementEnvelopeRecord { ref entitlement_id, ref interval_index, .. }
                    if *entitlement_id == ent_id && *interval_index == interval
            )
    ));
    assert_eq!(snap.entitlement_envelope_count, 1);
    assert_eq!(missing_err.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        missing_err.refusal_detail(),
        Some(&CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            entitlement_id: absent_id,
            expected_interval: None,
        })
    );
    assert!(missing_err.into_unconsumed_inputs().is_empty());
} // invoke_persists_reads_and_signals_missing_entitlement_envelopes
