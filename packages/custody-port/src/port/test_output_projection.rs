//! Unit tests for refusal branches of [`CustodyFamilyOutput::project_output_form`] across operation, role, memory-only, pairwise, header, and bound checks.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    build_entitlement_id, build_interval_index, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
};

use crate::declaration::{
    CustodyBlobHeaderOverrides, CustodyDerivationBranch, CustodyInputSlot, CustodyOperationKind,
    CustodyOutputSlot, CustodyRecordKind, CustodyStagePlanParamsOverrides, DeviceRole,
    RecipientEnvelopeAlgebra, build_custody_blob_header, build_custody_stage_plan_params,
};
use crate::error::{CustodyRefusalDetail, CustodyRefusedSlot};

use super::interface::{
    CustodiedMaterialView, CustodyFamilyOutput, CustodyOutputFormProjectionParams,
    MAX_CUSTODY_OPERATION_BLOB_HEADERS,
};
use super::mock::{
    CustodyOutputFormProjectionParamsOverrides, FinalizeVerifiedUpgradeResponseOverrides,
    PersistEntitlementEnvelopeResponseOverrides,
    ProvisionDeviceAndEnvelopeSecretsResponseOverrides, ProvisionedRecipientEnvelopeKeyOverrides,
    PurgeRevokedDeviceCustodyResponseOverrides, ReadCustodiedMaterialResponseOverrides,
    build_custody_output_form_projection_params, build_finalize_verified_upgrade_response,
    build_persist_entitlement_envelope_response,
    build_provision_device_and_envelope_secrets_response, build_provisioned_recipient_envelope_key,
    build_purge_revoked_device_custody_response, build_read_custodied_material_response,
};

fn assert_output_refusal_cases(
    cases: Vec<(
        &str,
        CustodyFamilyOutput,
        CustodyOutputFormProjectionParams,
        CustodyRefusalDetail,
    )>,
) {
    for (case_name, output, params, expected) in cases {
        // Act
        let actual = output.project_output_form(params).expect_err(case_name);

        // Assert
        assert_eq!(actual, Box::new(expected), "{case_name}");
    }
}

/// Covers: IW-04, IW-05, BRANCH-PROJECT-OUTPUT-FORM-OPERATION-OR-ROLE-REFUSED
/// Contract: project_output_form refuses emitted operation mismatches with ReceiptFormRefusal and refuses emitted device_role, record_kind, or blob-header role-confinement violations with RoleConfinementViolation.
/// Arrange: mismatched ReadCustodiedMaterial output on ProvisionRootAuthority plan, Reader ReadCustodiedMaterial emitting HolderSeed, and Reader PersistEntitlementEnvelope emitting a Root-owned blob header.
/// Act: evaluate project_output_form on all three outputs.
/// Assert: operation mismatch returns ReceiptFormRefusal on Output(BlobHeader), and both role violations return exact RoleConfinementViolation details.
#[test]
fn project_output_form_refuses_operation_mismatch_and_role_violations() {
    // Arrange
    let cases = vec![
        (
            "operation mismatch refused (BRANCH-PROJECT-OUTPUT-FORM-OPERATION-OR-ROLE-REFUSED)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(Default::default()),
            )),
            build_custody_output_form_projection_params(Default::default()),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(CustodyOutputSlot::BlobHeader),
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            },
        ),
        (
            "Reader emitting HolderSeed refused (BRANCH-PROJECT-OUTPUT-FORM-OPERATION-OR-ROLE-REFUSED)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
                    device_role: Some(DeviceRole::Reader),
                    material: Some(CustodiedMaterialView::HolderSeed {
                        blob_header: build_custody_blob_header(CustodyBlobHeaderOverrides {
                            device_role: Some(DeviceRole::Root),
                            record_kind: Some(CustodyRecordKind::HolderSeed),
                            derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
                            ..Default::default()
                        }),
                        holder_seed: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                    declared_byte_length: 32,
                                }),
                                secret_bytes: None,
                            },
                        ),
                    }),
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
            CustodyRefusalDetail::RoleConfinementViolation {
                actual_role: DeviceRole::Reader,
                operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
                record_kind: Some(CustodyRecordKind::HolderSeed),
                derivation_branch: None,
            },
        ),
        (
            "Reader emitting Root blob header refused (BRANCH-PROJECT-OUTPUT-FORM-OPERATION-OR-ROLE-REFUSED)",
            CustodyFamilyOutput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_response(
                    PersistEntitlementEnvelopeResponseOverrides {
                        blob_header: Some(build_custody_blob_header(CustodyBlobHeaderOverrides {
                            device_role: Some(DeviceRole::Root),
                            record_kind: Some(CustodyRecordKind::EntitlementEnvelopeRecord),
                            derivation_branch: Some(CustodyDerivationBranch::DirectWrap),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_output_form_projection_params(
                CustodyOutputFormProjectionParamsOverrides {
                    plan_params: Some(build_custody_stage_plan_params(
                        CustodyStagePlanParamsOverrides {
                            device_role: Some(DeviceRole::Reader),
                            operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                            ..Default::default()
                        },
                    )),
                },
            ),
            CustodyRefusalDetail::RoleConfinementViolation {
                actual_role: DeviceRole::Reader,
                operation_kind: CustodyOperationKind::PersistEntitlementEnvelope,
                record_kind: Some(CustodyRecordKind::EntitlementEnvelopeRecord),
                derivation_branch: Some(CustodyDerivationBranch::DirectWrap),
            },
        ),
    ];

    // Act & Assert
    assert_output_refusal_cases(cases);
} // project_output_form_refuses_operation_mismatch_and_role_violations

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED
/// Contract: project_output_form refuses MemoryOnly secrets, mismatched SecretMaterialKind in CustodiedMaterialView, Q17g pairwise keys/envelopes, wrong blob-header record kinds, and empty or over-bound output collections.
/// Arrange: ReadCustodiedMaterial with MemoryOnly DecryptedCredential, ReadCustodiedMaterial with wrong CustodyProtected kind, ProvisionDeviceAndEnvelopeSecrets with pairwise public key, ReadCustodiedMaterial with pairwise secret key and pairwise envelope, empty FinalizeVerifiedUpgrade active_blob_headers, and >MAX_CUSTODY_OPERATION_BLOB_HEADERS PurgeRevokedDeviceCustody headers.
/// Act: evaluate project_output_form across every violation.
/// Assert: each returns its exact MemoryOnlySecretPersistenceForbidden, PairwisePairingMaterialForbidden, or ReceiptFormRefusal detail.
#[test]
fn project_output_form_refuses_memory_only_pairwise_header_and_bound_violations() {
    // Arrange
    let dec_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let root_read_params =
        build_custody_output_form_projection_params(CustodyOutputFormProjectionParamsOverrides {
            plan_params: Some(build_custody_stage_plan_params(
                CustodyStagePlanParamsOverrides {
                    operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                    ..Default::default()
                },
            )),
        });
    let reader_read_params =
        build_custody_output_form_projection_params(CustodyOutputFormProjectionParamsOverrides {
            plan_params: Some(build_custody_stage_plan_params(
                CustodyStagePlanParamsOverrides {
                    device_role: Some(DeviceRole::Reader),
                    operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                    ..Default::default()
                },
            )),
        });
    let reader_env_header = build_custody_blob_header(CustodyBlobHeaderOverrides {
        device_role: Some(DeviceRole::Reader),
        record_kind: Some(CustodyRecordKind::RecipientEnvelopeSecret),
        derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
        ..Default::default()
    });
    let over_max_purged: BTreeSet<_> = (1_u64..=257_u64)
        .map(|generation| {
            build_custody_blob_header(CustodyBlobHeaderOverrides {
                device_role: Some(DeviceRole::Root),
                record_kind: Some(CustodyRecordKind::DeviceMlDsa87SignerKey),
                derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
                wrapping_key_generation: Some(generation),
                ..Default::default()
            })
        })
        .collect();
    assert_eq!(
        over_max_purged.len(),
        MAX_CUSTODY_OPERATION_BLOB_HEADERS.saturating_add(1)
    );
    let cases = vec![
        (
            "MemoryOnly read view refused (BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
                    device_role: Some(DeviceRole::Root),
                    material: Some(CustodiedMaterialView::HolderSeed {
                        blob_header: build_custody_blob_header(
                            CustodyBlobHeaderOverrides::default(),
                        ),
                        holder_seed: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(dec_form),
                                secret_bytes: None,
                            },
                        ),
                    }),
                }),
            )),
            root_read_params,
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot: CustodyInputSlot::HolderSeedMaterial,
                secret_form: dec_form,
            },
        ),
        (
            "mismatched secret material kind refused (BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
                    device_role: Some(DeviceRole::Root),
                    material: Some(CustodiedMaterialView::HolderSeed {
                        blob_header: build_custody_blob_header(
                            CustodyBlobHeaderOverrides::default(),
                        ),
                        holder_seed: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                                    declared_byte_length: 32,
                                }),
                                secret_bytes: None,
                            },
                        ),
                    }),
                }),
            )),
            root_read_params,
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(CustodyOutputSlot::CustodiedMaterialView),
                operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
            },
        ),
        (
            "pairwise public key refused (BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED)",
            CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_response(
                    ProvisionDeviceAndEnvelopeSecretsResponseOverrides {
                        device_role: Some(DeviceRole::Reader),
                        recipient_envelope_keys: Some(BTreeMap::from([(
                            RecipientEnvelopeAlgebra::ModuleLweCat5,
                            build_provisioned_recipient_envelope_key(
                                ProvisionedRecipientEnvelopeKeyOverrides {
                                    blob_header: Some(reader_env_header),
                                    public_key: Some(build_envelope_public_key_product(
                                        EnvelopePublicKeyProductConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                                            ),
                                            view: None,
                                        },
                                    )),
                                },
                            ),
                        )])),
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
            CustodyRefusalDetail::PairwisePairingMaterialForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            "pairwise secret key refused (BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
                    device_role: Some(DeviceRole::Reader),
                    material: Some(CustodiedMaterialView::RecipientEnvelopeSecret {
                        blob_header: reader_env_header,
                        recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
                        secret_key: build_envelope_secret_key_product(
                            EnvelopeSecretKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                                ),
                                view: None,
                            },
                        ),
                        public_key: build_envelope_public_key_product(
                            EnvelopePublicKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                                ),
                                view: None,
                            },
                        ),
                    }),
                }),
            )),
            reader_read_params,
            CustodyRefusalDetail::PairwisePairingMaterialForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            },
        ),
        (
            "pairwise sync envelope refused (BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED)",
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
                    device_role: Some(DeviceRole::Reader),
                    material: Some(CustodiedMaterialView::EntitlementEnvelopeRecord {
                        blob_header: build_custody_blob_header(CustodyBlobHeaderOverrides {
                            device_role: Some(DeviceRole::Reader),
                            record_kind: Some(CustodyRecordKind::EntitlementEnvelopeRecord),
                            derivation_branch: Some(CustodyDerivationBranch::DirectWrap),
                            ..Default::default()
                        }),
                        entitlement_id: build_entitlement_id(Default::default()),
                        interval_index: build_interval_index(Default::default()),
                        parameter_set_digest: build_parameter_set_digest(Default::default()),
                        credential_form: CredentialForm::C12MpCat5Asset,
                        envelope: build_envelope_product(
                            EnvelopeProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                                ),
                                view: None,
                            },
                        ),
                    }),
                }),
            )),
            reader_read_params,
            CustodyRefusalDetail::PairwisePairingMaterialForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            "empty active_blob_headers refused (BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED)",
            CustodyFamilyOutput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_response(
                FinalizeVerifiedUpgradeResponseOverrides {
                    active_blob_headers: Some(BTreeSet::new()),
                    ..Default::default()
                },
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
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(
                    CustodyOutputSlot::UpgradeOrLifecycleReceipt,
                ),
                operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
            },
        ),
        (
            ">MAX_CUSTODY_OPERATION_BLOB_HEADERS refused (BRANCH-PROJECT-OUTPUT-FORM-SECRET-PAIRWISE-OR-BOUND-REFUSED)",
            CustodyFamilyOutput::PurgeRevokedDeviceCustody(
                build_purge_revoked_device_custody_response(
                    PurgeRevokedDeviceCustodyResponseOverrides {
                        purged_blob_headers: Some(over_max_purged),
                        ..Default::default()
                    },
                ),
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
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(
                    CustodyOutputSlot::UpgradeOrLifecycleReceipt,
                ),
                operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
            },
        ),
    ];

    // Act & Assert
    assert_output_refusal_cases(cases);
} // project_output_form_refuses_memory_only_pairwise_header_and_bound_violations
