//! Unit tests for valid [`CustodyFamilyOutput::project_output_form`] projection across all nine custody operations.

use std::collections::BTreeSet;

use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyOperationKind, CustodyOutputFormDescriptor, CustodyRecordKind,
    CustodyStagePlanParamsOverrides, DeviceRole, RecipientEnvelopeAlgebra,
    build_custody_stage_plan_params,
};

use super::interface::{CustodyFamilyOutput, CustodyOutputFormProjectionParams};
use super::mock::{
    CustodyOutputFormProjectionParamsOverrides, ProvisionDeviceAndEnvelopeSecretsResponseOverrides,
    ReadCustodiedMaterialResponseOverrides, build_custody_output_form_projection_params,
    build_finalize_verified_upgrade_response, build_persist_entitlement_envelope_response,
    build_provision_device_and_envelope_secrets_response, build_provision_root_authority_response,
    build_purge_revoked_device_custody_response, build_read_custodied_material_response,
    build_recover_root_from_holder_seed_response, build_store_erased_rz_issuance_secret_response,
    build_verify_and_stage_in_place_upgrade_response,
};

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-PROJECT-OUTPUT-FORM-VALID
/// Contract: project_output_form constructs the canonical CustodyOutputFormDescriptor across all nine valid response arms (including Reader-shared read and provision responses).
/// Arrange: valid built responses for all nine operations plus a Reader ReadCustodiedMaterial response.
/// Act: evaluate project_output_form on every valid output.
/// Assert: every call returns Ok(CustodyOutputFormDescriptor) matching its exact expected canonical output descriptor.
#[test]
fn project_output_form_succeeds_across_all_nine_valid_operations() {
    // Arrange
    let cases: Vec<(
        &str,
        CustodyFamilyOutput,
        CustodyOutputFormProjectionParams,
        CustodyOutputFormDescriptor,
    )> = vec![
        (
            "Root ProvisionRootAuthority projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_response(Default::default()),
            )),
            build_custody_output_form_projection_params(Default::default()),
            CustodyOutputFormDescriptor::ProvisionRootAuthority {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        (
            "Reader ProvisionDeviceAndEnvelopeSecrets projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_response(
                    ProvisionDeviceAndEnvelopeSecretsResponseOverrides {
                        device_role: Some(DeviceRole::Reader),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            device_role: Some(DeviceRole::Reader),
                            operation_kind: Some(
                                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
                            ),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
            },
        ),
        (
            "Root StoreErasedRzIssuanceSecret projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::StoreErasedRzIssuanceSecret(Box::new(
                build_store_erased_rz_issuance_secret_response(Default::default()),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret {
                blob_version: CustodyBlobVersion::V1,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            },
        ),
        (
            "Root PersistEntitlementEnvelope projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_response(Default::default()),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::PersistEntitlementEnvelope {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
                interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "Root VerifyAndStageInPlaceUpgrade projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
                build_verify_and_stage_in_place_upgrade_response(Default::default()),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            operation_kind: Some(
                                CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
                            ),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade {
                device_role: DeviceRole::Root,
                target_blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                verified_suites: BTreeSet::from([CredentialForm::C12MpCat5Asset]),
            },
        ),
        (
            "Root FinalizeVerifiedUpgrade projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_response(
                Default::default(),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::FinalizeVerifiedUpgrade {
                device_role: DeviceRole::Root,
                target_blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "Root RecoverRootFromHolderSeed projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
                build_recover_root_from_holder_seed_response(Default::default()),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::RecoverRootFromHolderSeed {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        (
            "Root PurgeRevokedDeviceCustody projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::PurgeRevokedDeviceCustody(
                build_purge_revoked_device_custody_response(Default::default()),
            ),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
                device_role: DeviceRole::Root,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "Root ReadCustodiedMaterial projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(Default::default()),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::ReadCustodiedMaterial {
                device_role: DeviceRole::Root,
                record_kind: CustodyRecordKind::HolderSeed,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "Reader ReadCustodiedMaterial projected (BRANCH-PROJECT-OUTPUT-FORM-VALID)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
                    device_role: Some(DeviceRole::Reader),
                    material: None,
                }),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            device_role: Some(DeviceRole::Reader),
                            operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyOutputFormDescriptor::ReadCustodiedMaterial {
                device_role: DeviceRole::Reader,
                record_kind: CustodyRecordKind::DeviceMlDsa87SignerKey,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(case_name, output, params, expected)| {
            (*case_name, output.project_output_form(*params), expected)
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in results {
        assert_eq!(actual.as_ref(), Ok(expected), "{case_name}");
    }
} // project_output_form_succeeds_across_all_nine_valid_operations
