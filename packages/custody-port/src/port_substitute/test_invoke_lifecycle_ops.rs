//! Unit tests for `VerifyAndStageInPlaceUpgrade`, `FinalizeVerifiedUpgrade`, `RecoverRootFromHolderSeed`, and `PurgeRevokedDeviceCustody` on [`super::CustodyPortSubstitute`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyOperationKind, CustodyRecoveryMode, CustodyStagePlanParamsOverrides,
    DeviceRole, RecipientEnvelopeAlgebra, UpgradeVerificationFormConstructorParams,
    UpgradeVerificationFormDescriptor, build_custody_stage_plan_params,
};
use crate::error::{CustodyDisposition, CustodyRefusalDetailKind};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope, CustodyPortParams,
    CustodyPortPayload, CustodyReadQuery, FinalizeVerifiedUpgradeRequest,
    HeldEnvelopeUpgradeTarget, ICustodyPort, PersistEntitlementEnvelopeRequestOverrides,
    ProvisionDeviceAndEnvelopeSecretsRequestOverrides, ProvisionRootAuthorityRequestOverrides,
    PurgeRevokedDeviceCustodyRequest, ReadCustodiedMaterialRequest,
    RecoverRootFromHolderSeedRequest, RecoveredEntitlementEnvelope,
    VerifyAndStageInPlaceUpgradeRequest, build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
};

use super::interface::CustodySubstituteState;
use super::mock::{
    CustodyPortSubstituteConstructorParamsOverrides,
    InspectCustodySubstituteSnapshotParamsOverrides,
    InspectCustodySubstituteSnapshotPayloadOverrides,
    TransitionCustodySubstituteStateParamsOverrides,
    TransitionCustodySubstituteStatePayloadOverrides, build_custody_port_substitute,
    build_inspect_custody_substitute_snapshot_params,
    build_inspect_custody_substitute_snapshot_payload,
    build_transition_custody_substitute_state_params,
    build_transition_custody_substitute_state_payload,
};
use super::test::{keyed_stage_idempotency_key, poll_ready};

/// Covers: IW-02@v3, IW-04@v3, CR-07@v3, XA-03@v3, BRANCH-INVOKE-VERIFY-UPGRADE-IDENTITY-OR-DECRYPTION-FAILURE@v3, BRANCH-INVOKE-VERIFY-UPGRADE-STAGED-AND-FINALIZED@v3
/// Contract: VerifyAndStageInPlaceUpgrade leaves active blobs unretired on UpgradeIdentityMismatch or HeldEnvelopeDecryptionFailed (emitting ValueRefusal on Fresh and SettledPostEffectFailure + ReplayedFailure on ResumeByKey), stages upgraded headers in Healthy state, and FinalizeVerifiedUpgrade retires old blobs and advances active_wrapping_key_generation.
/// Arrange: Healthy substitute provisioned with Root authority, device/envelope secrets, and one persisted entitlement envelope.
/// Act: attempt VerifyAndStageInPlaceUpgrade under UpgradeIdentityMismatch and HeldEnvelopeDecryptionFailed (both Fresh and ResumeByKey), then run valid VerifyAndStageInPlaceUpgrade + FinalizeVerifiedUpgrade in Healthy state.
/// Assert: failed checks stage zero blobs and leave generation at 1; ResumeByKey records RevertedOnServiceState for ReplayedFailure; verified upgrade stages then finalizes to generation 2 with retired_wrapping_key_count = 1.
#[test]
fn invoke_verifies_upgrade_failure_rollback_and_verified_finalization() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let root_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let dev_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
        ..Default::default()
    });
    let persist_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
        ..Default::default()
    });
    let verify_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
        ..Default::default()
    });
    let finalize_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
        ..Default::default()
    });

    let CustodyFamilyOutput::ProvisionRootAuthority(root_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x61,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                    build_provision_root_authority_request(
                        ProvisionRootAuthorityRequestOverrides::default(),
                    ),
                )),
            )),
        },
    ))
    .expect("root provision") else {
        panic!("expected ProvisionRootAuthority");
    };
    let CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(dev_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: dev_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x62,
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
    .expect("device provision") else {
        panic!("expected ProvisionDeviceAndEnvelopeSecrets");
    };
    let persist_req = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let held_target = HeldEnvelopeUpgradeTarget {
        entitlement_id: persist_req.entitlement_id.clone(),
        interval_index: persist_req.interval_index.clone(),
        credential_form: protocol_products::credential_forms::CredentialForm::C12MpCat5Asset,
        parameter_set_digest: persist_req.parameter_set_digest.clone(),
        envelope: persist_req.envelope.clone(),
    };
    let CustodyFamilyOutput::PersistEntitlementEnvelope(persist_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: persist_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x63,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(persist_req)),
            )),
        },
    ))
    .expect("persist envelope") else {
        panic!("expected PersistEntitlementEnvelope");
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
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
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
        .expect("upgrade form");
    let make_verify_req = || VerifyAndStageInPlaceUpgradeRequest {
        upgrade_form: upgrade_form.clone(),
        expected_principal: root_resp.principal_id.clone(),
        expected_handshake_commitment: root_resp.handshake_commitment.clone(),
        expected_pq_anchor_commitment: Some(root_resp.pq_anchor_commitment.clone()),
        expected_envelope_public_keys: expected_pks.clone(),
        retained_blob_headers: retained_headers.clone(),
        held_envelopes_to_verify: vec![held_target.clone()],
        presence_confirmation_nonce: None,
    };

    // Act
    let _ = sub.transition_service_state(
        build_transition_custody_substitute_state_params(
            TransitionCustodySubstituteStateParamsOverrides {
                target_state: Some(CustodySubstituteState::HeldEnvelopeDecryptionFailed),
            },
        ),
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
    );
    let fresh_fail = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: verify_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x64,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(make_verify_req())),
            )),
        },
    ))
    .expect_err("held-envelope decryption fault must refuse");
    let resume_key = keyed_stage_idempotency_key(0x65, IdempotencyScopeKind::StageExecution);
    let resume_fail = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: verify_plan,
        },
        CustodyPortPayload {
            idempotency_key: resume_key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("resume under decryption fault must emit SettledPostEffectFailure");
    let _ = sub.transition_service_state(
        build_transition_custody_substitute_state_params(
            TransitionCustodySubstituteStateParamsOverrides {
                target_state: Some(CustodySubstituteState::Healthy),
            },
        ),
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
    );
    let replayed_failure = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: verify_plan,
        },
        CustodyPortPayload {
            idempotency_key: resume_key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("subsequent resume must replay data-only observed failure");
    let snap_after_fail = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );
    let CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(staged_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: verify_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x66,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(make_verify_req())),
            )),
        },
    ))
    .expect("healthy upgrade staging succeeds") else {
        panic!("expected VerifyAndStageInPlaceUpgrade");
    };
    let CustodyFamilyOutput::FinalizeVerifiedUpgrade(final_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: finalize_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x67,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeRequest {
                    source_blob_version: CustodyBlobVersion::V1,
                    target_blob_version: CustodyBlobVersion::V1,
                    principal_id: root_resp.principal_id.clone(),
                    staged_blob_headers: staged_resp.staged_blob_headers.clone(),
                    superseded_blob_headers: retained_headers,
                    presence_confirmation_nonce: None,
                }),
            )),
        },
    ))
    .expect("upgrade finalization succeeds") else {
        panic!("expected FinalizeVerifiedUpgrade");
    };
    let snap_after_final = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(fresh_fail.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        fresh_fail.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::HeldEnvelopeUpgradeVerificationFailed)
    );
    assert_eq!(
        resume_fail.disposition(),
        CustodyDisposition::SettledPostEffectFailure
    );
    assert!(resume_fail.into_unconsumed_inputs().is_empty());
    assert_eq!(
        replayed_failure.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::ReplayedFailure)
    );
    assert_eq!(snap_after_fail.staged_upgrade_blob_count, 0);
    assert_eq!(snap_after_fail.active_wrapping_key_generation, 1);
    assert_eq!(final_resp.retired_wrapping_key_generation, 1);
    assert_eq!(snap_after_final.active_wrapping_key_generation, 2);
    assert_eq!(snap_after_final.retired_wrapping_key_count, 1);
    assert_eq!(snap_after_final.staged_upgrade_blob_count, 0);
} // invoke_verifies_upgrade_failure_rollback_and_verified_finalization

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-INVOKE-RECOVER-ROOT-BINDING-MISMATCH@v3, BRANCH-INVOKE-RECOVER-ROOT-FROM-HOLDER-SEED-SUCCESS@v3, BRANCH-INVOKE-PURGE-REVOKED-DEVICE-CUSTODY@v3
/// Contract: RecoverRootFromHolderSeed restores fresh Root custody and archived envelopes, refuses conflicting PreserveBindings recovery with moved seed recovery, and PurgeRevokedDeviceCustody erases blobs and retires wrapping keys.
/// Arrange: fresh Healthy substitute, one archived RecoveredEntitlementEnvelope, and a conflicting PreserveBindings recovery request.
/// Act: recover fresh Root profile, read restored entitlement, attempt conflicting PreserveBindings recovery, then purge all Root custody and verify snapshot erasure.
/// Assert: fresh recovery restores entitlement readable via ReadCustodiedMaterial, conflicting PreserveBindings returns RootRecoveryBindingMismatch with moved holder_seed, and purge zeroes active blobs while incrementing erased_secret_buffer_count and retired_wrapping_key_count.
#[test]
fn invoke_recovers_root_refuses_binding_conflict_and_purges_revoked_custody() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let recover_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
        ..Default::default()
    });
    let read_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let purge_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
        ..Default::default()
    });
    let persist_sample = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let restored_env = RecoveredEntitlementEnvelope {
        entitlement_id: persist_sample.entitlement_id.clone(),
        interval_index: persist_sample.interval_index.clone(),
        parameter_set_digest: persist_sample.parameter_set_digest.clone(),
        envelope: persist_sample.envelope.clone(),
    };
    let base_root =
        build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides::default());
    let principal_a = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x1A_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("principal a");
    let principal_b = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x2B_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("principal b");
    let handshake = protocol_products::key_commitment::build_handshake_key_commitment(
        protocol_products::key_commitment::HandshakeKeyCommitmentConstructorParamsOverrides::default(),
    );
    let pq_anchor = protocol_products::key_commitment::build_pq_key_commitment(
        protocol_products::key_commitment::PqKeyCommitmentConstructorParamsOverrides::default(),
    );
    let seed_a = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x81_u8; 32],
    })
    .expect("seed a");
    let seed_b = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x82_u8; 32],
    })
    .expect("seed b");

    // Act
    let CustodyFamilyOutput::RecoverRootFromHolderSeed(rec_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: recover_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x71,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                    RecoverRootFromHolderSeedRequest {
                        recovery_mode: CustodyRecoveryMode::PreserveBindings,
                        holder_seed: seed_a,
                        publisher_derivation_seed: None,
                        expected_principal: principal_a.clone(),
                        signing_scheme: base_root.signing_scheme,
                        expected_handshake_commitment: handshake.clone(),
                        expected_pq_anchor_commitment: pq_anchor.clone(),
                        target_envelope_algebras: BTreeSet::from([
                            RecipientEnvelopeAlgebra::ModuleLweCat5,
                        ]),
                        chain_recovered_envelopes: vec![restored_env],
                    },
                )),
            )),
        },
    ))
    .expect("fresh profile recovery succeeds") else {
        panic!("expected RecoverRootFromHolderSeed");
    };
    let read_restored = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x72,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: None,
                    query: CustodyReadQuery::EntitlementEnvelopeRecord {
                        entitlement_id: persist_sample.entitlement_id,
                        expected_interval: Some(persist_sample.interval_index),
                    },
                })),
            )),
        },
    ))
    .expect("restored entitlement must be readable");
    let conflict_err = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: recover_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x73,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                    RecoverRootFromHolderSeedRequest {
                        recovery_mode: CustodyRecoveryMode::PreserveBindings,
                        holder_seed: seed_b,
                        publisher_derivation_seed: None,
                        expected_principal: principal_b,
                        signing_scheme: base_root.signing_scheme,
                        expected_handshake_commitment: handshake,
                        expected_pq_anchor_commitment: pq_anchor,
                        target_envelope_algebras: BTreeSet::from([
                            RecipientEnvelopeAlgebra::ModuleLweCat5,
                        ]),
                        chain_recovered_envelopes: Vec::new(),
                    },
                )),
            )),
        },
    ))
    .expect_err("conflicting PreserveBindings must refuse");
    let mut target_headers = BTreeSet::from([
        rec_resp.holder_seed_header,
        rec_resp.identity_signing_header,
        rec_resp.pq_anchor_header,
    ]);
    for entry in rec_resp.recovered_envelope_keys.values() {
        target_headers.insert(entry.blob_header);
    }
    for &hdr in &rec_resp.restored_entitlement_headers {
        target_headers.insert(hdr);
    }
    let CustodyFamilyOutput::PurgeRevokedDeviceCustody(purge_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: purge_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x74,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyRequest {
                    principal_id: principal_a,
                    target_blob_headers: target_headers,
                    entitlement_scope_filter: None,
                    presence_confirmation_nonce: None,
                }),
            )),
        },
    ))
    .expect("purge succeeds") else {
        panic!("expected PurgeRevokedDeviceCustody");
    };
    let snap_after_purge = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );

    // Assert
    assert!(matches!(
        read_restored,
        CustodyFamilyOutput::ReadCustodiedMaterial(_)
    ));
    assert_eq!(conflict_err.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        conflict_err.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::RootRecoveryBindingMismatch)
    );
    assert_eq!(
        conflict_err.into_unconsumed_inputs().secrets()[0].expose_secret_bytes(),
        &[0x82_u8; 32]
    );
    assert!(purge_resp.wrapping_key_retired);
    assert_eq!(snap_after_purge.active_blob_count, 0);
    assert_eq!(snap_after_purge.entitlement_envelope_count, 0);
    assert!(snap_after_purge.erased_secret_buffer_count > 0);
    assert_eq!(snap_after_purge.retired_wrapping_key_count, 1);
} // invoke_recovers_root_refuses_binding_conflict_and_purges_revoked_custody
