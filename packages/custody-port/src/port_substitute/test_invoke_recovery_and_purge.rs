//! Unit tests for filtered `PurgeRevokedDeviceCustody` scoping and `PreserveBindings` `RecoverRootFromHolderSeed` retention/admission in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmUint256EntitlementView, PrincipalIdConstructorParamsOverrides, build_entitlement_id,
    build_principal_id,
};

use crate::declaration::{
    CustodyIdentifier, CustodyInputSlot, CustodyOperationKind, CustodyStagePlanParamsOverrides,
    DeviceRole, build_custody_stage_plan_params,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyRefusedSlot,
    PreCustodyDisposition, PreCustodyRefusalDetail,
};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope, CustodyPortParams,
    CustodyPortPayload, ICustodyPort, PersistEntitlementEnvelopeRequestOverrides,
    ProvisionDeviceAndEnvelopeSecretsRequestOverrides, ProvisionRootAuthorityRequestOverrides,
    PurgeRevokedDeviceCustodyRequest, PurgeRevokedDeviceCustodyResponse,
    RecoverRootFromHolderSeedRequestOverrides, StoreErasedRzIssuanceSecretRequestOverrides,
    build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
    build_recover_root_from_holder_seed_request, build_store_erased_rz_issuance_secret_request,
};

use super::mock::{
    CustodyPortSubstituteConstructorParamsOverrides,
    InspectCustodySubstituteSnapshotParamsOverrides,
    InspectCustodySubstituteSnapshotPayloadOverrides, build_custody_port_substitute,
    build_inspect_custody_substitute_snapshot_params,
    build_inspect_custody_substitute_snapshot_payload,
};
use super::test::{empty_unconsumed_inputs, keyed_stage_idempotency_key, poll_ready};

/// Covers: IW-05@v3, CR-07@v3, BRANCH-INVOKE-PURGE-REVOKED-DEVICE-CUSTODY@v3
/// Contract: a filtered purge refuses a target header that is not a custodied envelope of the filtered entitlement.
/// Arrange: Root custody with one persisted envelope, and a filter naming another entitlement.
/// Act: invoke PurgeRevokedDeviceCustody over the persisted envelope header.
/// Assert: the whole outer error equals ReceiptFormRefusal on the blob header and the snapshot still counts the envelope.
#[test]
fn invoke_purge_refuses_target_outside_entitlement_filter() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let root_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let persist_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
        ..Default::default()
    });
    let purge_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
        ..Default::default()
    });
    let CustodyFamilyOutput::ProvisionRootAuthority(root_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x75,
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
    let CustodyFamilyOutput::PersistEntitlementEnvelope(persist_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: persist_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x76,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                    build_persist_entitlement_envelope_request(
                        PersistEntitlementEnvelopeRequestOverrides::default(),
                    ),
                )),
            )),
        },
    ))
    .expect("persist envelope") else {
        panic!("expected PersistEntitlementEnvelope");
    };
    let other_entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
        view: Some(EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
            bytes: [0x99_u8; 32],
        })),
    });

    // Act
    let purged = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: purge_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x77,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyRequest {
                    principal_id: root_resp.principal_id,
                    target_blob_headers: BTreeSet::from([persist_resp.blob_header]),
                    entitlement_scope_filter: Some(other_entitlement),
                    presence_confirmation_nonce: None,
                }),
            )),
        },
    ));

    // Assert
    assert_eq!(
        purged,
        Err(CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
            spec: CustodyErrorSpec::PreCustodyRefusal {
                disposition: PreCustodyDisposition::ValueRefusal,
                detail: PreCustodyRefusalDetail::ReceiptFormRefusal {
                    refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                    operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
                },
                unconsumed_inputs: empty_unconsumed_inputs(),
            },
        }))
    );
    let snapshot = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );
    assert_eq!(snapshot.entitlement_envelope_count, 1);
} // invoke_purge_refuses_target_outside_entitlement_filter

/// Covers: IW-05@v3, CR-07@v3, BRANCH-INVOKE-PURGE-REVOKED-DEVICE-CUSTODY@v3
/// Contract: a filtered purge removes the matching envelope and keeps the active wrapping key.
/// Arrange: Root custody with one persisted envelope, and a filter naming its entitlement.
/// Act: invoke PurgeRevokedDeviceCustody over the persisted envelope header.
/// Assert: the whole output names the one purged header with the wrapping key not retired, and the snapshot counts no envelope.
#[test]
fn invoke_purge_removes_the_envelope_matching_the_entitlement_filter() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let root_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let persist_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
        ..Default::default()
    });
    let purge_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
        ..Default::default()
    });
    let CustodyFamilyOutput::ProvisionRootAuthority(root_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x78,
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
    let persist_req = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let entitlement_id = persist_req.entitlement_id.clone();
    let CustodyFamilyOutput::PersistEntitlementEnvelope(persist_resp) = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: persist_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x79,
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

    // Act
    let purged = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: purge_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x7A,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyRequest {
                    principal_id: root_resp.principal_id.clone(),
                    target_blob_headers: BTreeSet::from([persist_resp.blob_header]),
                    entitlement_scope_filter: Some(entitlement_id),
                    presence_confirmation_nonce: None,
                }),
            )),
        },
    ));

    // Assert
    assert_eq!(
        purged,
        Ok(CustodyFamilyOutput::PurgeRevokedDeviceCustody(
            PurgeRevokedDeviceCustodyResponse {
                device_role: DeviceRole::Root,
                blob_version: purge_plan.expected_blob_version(),
                principal_id: root_resp.principal_id,
                purged_blob_headers: BTreeSet::from([persist_resp.blob_header]),
                purged_record_count: 1,
                wrapping_key_retired: false,
            }
        ))
    );
    let snapshot = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );
    assert_eq!(snapshot.entitlement_envelope_count, 0);
} // invoke_purge_removes_the_envelope_matching_the_entitlement_filter

/// Covers: IW-04@v3, IW-05@v3, CR-07@v3, BRANCH-INVOKE-RECOVER-ROOT-FROM-HOLDER-SEED-SUCCESS@v3
/// Contract: a matching PreserveBindings recovery retains every custodied issuance secret.
/// Arrange: recovered Root custody holding one stored issuance secret.
/// Act: invoke a second matching recovery under a new key.
/// Assert: the recovery commits and the snapshot still counts the issuance secret.
#[test]
fn invoke_recover_root_retains_custodied_issuance_secrets() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let recover_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
        ..Default::default()
    });
    let store_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
        ..Default::default()
    });
    let _ = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: recover_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x7B,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                    build_recover_root_from_holder_seed_request(
                        RecoverRootFromHolderSeedRequestOverrides::default(),
                    ),
                )),
            )),
        },
    ))
    .expect("first recovery commits");
    let _ = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: store_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x7C,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                    build_store_erased_rz_issuance_secret_request(
                        StoreErasedRzIssuanceSecretRequestOverrides::default(),
                    ),
                )),
            )),
        },
    ))
    .expect("issuance store commits");

    // Act
    let recovered = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: recover_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x7D,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                    build_recover_root_from_holder_seed_request(
                        RecoverRootFromHolderSeedRequestOverrides::default(),
                    ),
                )),
            )),
        },
    ));

    // Assert
    assert!(matches!(
        recovered,
        Ok(CustodyFamilyOutput::RecoverRootFromHolderSeed(_))
    ));
    let snapshot = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );
    assert_eq!(snapshot.encrypted_issuance_secret_count, 1);
} // invoke_recover_root_retains_custodied_issuance_secrets

/// Covers: IW-05@v3, BRANCH-INVOKE-RECOVER-ROOT-BINDING-MISMATCH@v3
/// Contract: a Root binding with the expected principal and no holder_seed fingerprint is not a conflict.
/// Arrange: Root custody holding only per-device secrets for the principal the recovery expects.
/// Act: invoke a PreserveBindings recovery.
/// Assert: the recovery commits.
#[test]
fn invoke_recover_root_admits_binding_without_holder_seed_fingerprint() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let device_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
        ..Default::default()
    });
    let recover_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
        ..Default::default()
    });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let _ = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: device_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x7E,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                    build_provision_device_and_envelope_secrets_request(
                        ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
                            principal_id: Some(principal.clone()),
                            ..Default::default()
                        },
                    ),
                )),
            )),
        },
    ))
    .expect("device provision commits");

    // Act
    let recovered = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: recover_plan,
        },
        CustodyPortPayload {
            idempotency_key: keyed_stage_idempotency_key(
                0x7F,
                IdempotencyScopeKind::StageExecution,
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                    build_recover_root_from_holder_seed_request(
                        RecoverRootFromHolderSeedRequestOverrides {
                            expected_principal: Some(principal),
                            ..Default::default()
                        },
                    ),
                )),
            )),
        },
    ));

    // Assert
    assert!(matches!(
        recovered,
        Ok(CustodyFamilyOutput::RecoverRootFromHolderSeed(_))
    ));
} // invoke_recover_root_admits_binding_without_holder_seed_fingerprint
