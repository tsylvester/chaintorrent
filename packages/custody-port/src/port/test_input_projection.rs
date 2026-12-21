//! Unit tests for operation mismatch, role confinement, declaration-relation refusals, and valid projection across all nine operations in [`CustodyFamilyInput::project_input_form`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobHeaderOverrides, CustodyBlobVersion, CustodyDeclarationError,
    CustodyDerivationBranch, CustodyInputFormDescriptor, CustodyInputSlot, CustodyOperationKind,
    CustodyRecordKind, CustodyRecoveryMode, CustodyStagePlanParamsOverrides, DeviceRole,
    IssuanceCustodyOrigin, RecipientEnvelopeAlgebra, UpgradeVerificationFormOverrides,
    build_custody_blob_header, build_custody_stage_plan_params,
    build_upgrade_verification_form_descriptor,
};
use crate::error::{CustodyRefusalDetail, CustodyRefusedSlot};

use super::interface::{CustodyFamilyInput, CustodyInputFormProjectionParams, CustodyReadQuery};
use super::mock::{
    CustodyInputFormProjectionParamsOverrides, ProvisionRootAuthorityRequestOverrides,
    PurgeRevokedDeviceCustodyRequestOverrides, ReadCustodiedMaterialRequestOverrides,
    RecoverRootFromHolderSeedRequestOverrides, StoreErasedRzIssuanceSecretRequestOverrides,
    VerifyAndStageInPlaceUpgradeRequestOverrides, build_custody_input_form_projection_params,
    build_finalize_verified_upgrade_request, build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
    build_purge_revoked_device_custody_request, build_read_custodied_material_request,
    build_recover_root_from_holder_seed_request, build_store_erased_rz_issuance_secret_request,
    build_verify_and_stage_in_place_upgrade_request,
};

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-PROJECT-INPUT-FORM-OPERATION-MISMATCH
/// Contract: project_input_form refuses requests whose operation_kind disagrees with plan_params.operation_kind, attributing the first declared input slot of plan_params.operation_kind.
/// Arrange: ReadCustodiedMaterial input paired with ProvisionRootAuthority plan params and ProvisionRootAuthority input paired with FinalizeVerifiedUpgrade plan params.
/// Act: evaluate project_input_form on both mismatched pairs.
/// Assert: both return exact ReceiptFormRefusal naming the first declared input slot of plan_params.operation_kind.
#[test]
fn project_input_form_refuses_operation_kind_mismatch() {
    // Arrange
    let read_input = CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
        build_read_custodied_material_request(Default::default()),
    ));
    let prov_input = CustodyFamilyInput::ProvisionRootAuthority(Box::new(
        build_provision_root_authority_request(Default::default()),
    ));

    // Act
    let err_a = read_input
        .project_input_form(build_custody_input_form_projection_params(
            Default::default(),
        ))
        .expect_err("mismatched read vs provision must fail");
    let err_b = prov_input
        .project_input_form(build_custody_input_form_projection_params(
            CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        device_role: Some(DeviceRole::Reader),
                        operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                        ..Default::default()
                    },
                )),
            },
        ))
        .expect_err("mismatched provision vs finalize must fail");

    // Assert
    assert_eq!(
        err_a,
        Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::HolderSeedMaterial),
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        })
    );
    assert_eq!(
        err_b,
        Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
            operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
        })
    );
} // project_input_form_refuses_operation_kind_mismatch

/// Covers: IW-04, IW-05, BRANCH-PROJECT-INPUT-FORM-ROLE-CONFINEMENT-REFUSED
/// Contract: project_input_form enforces DeviceRole::Root confinement across ReadCustodiedMaterial queries, VerifyAndStageInPlaceUpgrade upgrade_form roles, and supplied CustodyBlobHeader roles/records/branches.
/// Arrange: Reader ReadCustodiedMaterial targeting HolderSeed, Reader VerifyAndStageInPlaceUpgrade carrying a Root upgrade_form, and Reader PurgeRevokedDeviceCustody carrying a Root HolderSeed blob header.
/// Act: evaluate project_input_form on all three role-violating inputs.
/// Assert: every call returns its exact RoleConfinementViolation refusal detail.
#[test]
fn project_input_form_refuses_role_confinement_violations() {
    // Arrange
    let reader_read_seed = CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
        build_read_custodied_material_request(ReadCustodiedMaterialRequestOverrides {
            query: Some(CustodyReadQuery::HolderSeed),
            ..Default::default()
        }),
    ));
    let reader_upgrade_with_root_form = CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
        build_verify_and_stage_in_place_upgrade_request(Default::default()),
    ));
    let root_header = build_custody_blob_header(CustodyBlobHeaderOverrides {
        device_role: Some(DeviceRole::Root),
        record_kind: Some(CustodyRecordKind::HolderSeed),
        derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
        ..Default::default()
    });
    let reader_purge_with_root_header = CustodyFamilyInput::PurgeRevokedDeviceCustody(
        build_purge_revoked_device_custody_request(PurgeRevokedDeviceCustodyRequestOverrides {
            target_blob_headers: Some(BTreeSet::from([root_header])),
            ..Default::default()
        }),
    );

    // Act
    let err_read = reader_read_seed
        .project_input_form(build_custody_input_form_projection_params(
            CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        device_role: Some(DeviceRole::Reader),
                        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                        ..Default::default()
                    },
                )),
            },
        ))
        .expect_err("Reader read of HolderSeed must fail");
    let err_upgrade = reader_upgrade_with_root_form
        .project_input_form(build_custody_input_form_projection_params(
            CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        device_role: Some(DeviceRole::Reader),
                        operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                        ..Default::default()
                    },
                )),
            },
        ))
        .expect_err("Reader upgrade with Root upgrade_form must fail");
    let err_purge = reader_purge_with_root_header
        .project_input_form(build_custody_input_form_projection_params(
            CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        device_role: Some(DeviceRole::Reader),
                        operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                        ..Default::default()
                    },
                )),
            },
        ))
        .expect_err("Reader purge of Root header must fail");

    // Assert
    assert_eq!(
        err_read,
        Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: DeviceRole::Reader,
            operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
            record_kind: Some(CustodyRecordKind::HolderSeed),
            derivation_branch: None,
        })
    );
    assert_eq!(
        err_upgrade,
        Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: DeviceRole::Reader,
            operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            record_kind: None,
            derivation_branch: None,
        })
    );
    assert_eq!(
        err_purge,
        Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: DeviceRole::Reader,
            operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
            record_kind: Some(CustodyRecordKind::HolderSeed),
            derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
        })
    );
} // project_input_form_refuses_role_confinement_violations

/// Covers: IW-02, IW-04, IW-05, BRANCH-PROJECT-INPUT-FORM-DECLARATION-RELATION-REFUSED
/// Contract: project_input_form surfaces CustodyDeclarationError intact inside CustodyRefusalDetail::Declaration when admit_erased_rz_single_use_issuance or validate_slot_relations rejects cross-slot relations.
/// Arrange: ProvisionRootAuthority with Ed25519 under PostQuantumOrHybridHandshake, StoreErasedRzIssuanceSecret with EntitlementScoped accompanying_single_use on an Asset suite, and RecoverRootFromHolderSeed ExplicitRotation with InitialMlDsa87Anchor.
/// Act: evaluate project_input_form on all three inputs.
/// Assert: every call returns CustodyRefusalDetail::Declaration carrying the exact CustodyDeclarationError variant.
#[test]
fn project_input_form_surfaces_declaration_relation_errors_intact() {
    // Arrange
    let bad_scheme = CustodyFamilyInput::ProvisionRootAuthority(Box::new(
        build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
            signing_scheme: Some(SignatureSchemeId::Ed25519),
            handshake_commitment_form: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            ..Default::default()
        }),
    ));
    let bad_iss_scope = CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
        build_store_erased_rz_issuance_secret_request(
            StoreErasedRzIssuanceSecretRequestOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                accompanying_single_use: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                            secret_form: SecretFormDescriptor::IssuanceSecret {
                                declared_byte_length: 32,
                            },
                        }),
                        material: None,
                    },
                ))),
                ..Default::default()
            },
        ),
    ));
    let bad_rotation_anchor = CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
        build_recover_root_from_holder_seed_request(RecoverRootFromHolderSeedRequestOverrides {
            recovery_mode: Some(CustodyRecoveryMode::ExplicitRotation),
            expected_pq_anchor_commitment: Some(build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                    view: None,
                },
            )),
            ..Default::default()
        }),
    ));

    // Act
    let err_scheme = bad_scheme
        .project_input_form(build_custody_input_form_projection_params(
            Default::default(),
        ))
        .expect_err("disallowed signing scheme refused");
    let err_scope = bad_iss_scope
        .project_input_form(build_custody_input_form_projection_params(
            CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                        ..Default::default()
                    },
                )),
            },
        ))
        .expect_err("single-use scope mismatch refused");
    let err_rot = bad_rotation_anchor
        .project_input_form(build_custody_input_form_projection_params(
            CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                        ..Default::default()
                    },
                )),
            },
        ))
        .expect_err("ExplicitRotation without RotationGuardedMlDsa87 refused");

    // Assert
    assert_eq!(
        err_scheme,
        Box::new(CustodyRefusalDetail::Declaration(
            CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                scheme_id: SignatureSchemeId::Ed25519,
            }
        ))
    );
    assert_eq!(
        err_scope,
        Box::new(CustodyRefusalDetail::Declaration(
            CustodyDeclarationError::IssuanceSingleUseScopeMismatch {
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::EntitlementScope,
            }
        ))
    );
    assert_eq!(
        err_rot,
        Box::new(CustodyRefusalDetail::Declaration(
            CustodyDeclarationError::ExplicitRotationRecoveryRequiresRotationGuardedAnchor {
                actual_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }
        ))
    );
} // project_input_form_surfaces_declaration_relation_errors_intact

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-PROJECT-INPUT-FORM-VALID
/// Contract: project_input_form assembles the canonical validated CustodyInputFormDescriptor across all nine operations (including both Root and Reader roles where shared).
/// Arrange: valid default inputs for all nine operations plus a Reader VerifyAndStageInPlaceUpgrade input.
/// Act: evaluate project_input_form on every valid input.
/// Assert: every call returns Ok(CustodyInputFormDescriptor) with matching operation_kind, blob_version, role, and descriptor fields.
#[test]
fn project_input_form_succeeds_across_all_nine_valid_operations() {
    // Arrange
    let cases: Vec<(
        &str,
        CustodyFamilyInput,
        CustodyInputFormProjectionParams,
        CustodyInputFormDescriptor,
    )> = vec![
        (
            "Root ProvisionRootAuthority projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(Default::default()),
            )),
            build_custody_input_form_projection_params(Default::default()),
            CustodyInputFormDescriptor::ProvisionRootAuthority {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                signing_scheme: SignatureSchemeId::MlDsa87,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        (
            "Reader ProvisionDeviceAndEnvelopeSecrets projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_request(Default::default()),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        device_role: Some(DeviceRole::Reader),
                        operation_kind: Some(
                            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
                        ),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
            },
        ),
        (
            "Root StoreErasedRzIssuanceSecret projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                build_store_erased_rz_issuance_secret_request(Default::default()),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
                blob_version: CustodyBlobVersion::V1,
                issuance_origin: IssuanceCustodyOrigin::PublisherSeedDerived,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            },
        ),
        (
            "Reader PersistEntitlementEnvelope projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_request(Default::default()),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        device_role: Some(DeviceRole::Reader),
                        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::PersistEntitlementEnvelope {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
                interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            },
        ),
        (
            "Root VerifyAndStageInPlaceUpgrade projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                build_verify_and_stage_in_place_upgrade_request(Default::default()),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
                build_upgrade_verification_form_descriptor(
                    UpgradeVerificationFormOverrides::default(),
                ),
            ),
        ),
        (
            "Reader VerifyAndStageInPlaceUpgrade projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                build_verify_and_stage_in_place_upgrade_request(
                    VerifyAndStageInPlaceUpgradeRequestOverrides {
                        upgrade_form: Some(build_upgrade_verification_form_descriptor(
                            UpgradeVerificationFormOverrides {
                                device_role: Some(DeviceRole::Reader),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        device_role: Some(DeviceRole::Reader),
                        operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
                build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides {
                    device_role: Some(DeviceRole::Reader),
                    ..Default::default()
                }),
            ),
        ),
        (
            "Root FinalizeVerifiedUpgrade projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_request(
                Default::default(),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
                device_role: DeviceRole::Root,
                source_blob_version: CustodyBlobVersion::V1,
                target_blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "Root RecoverRootFromHolderSeed projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                build_recover_root_from_holder_seed_request(Default::default()),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                recovery_mode: CustodyRecoveryMode::PreserveBindings,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                signing_scheme: SignatureSchemeId::MlDsa87,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        (
            "Root PurgeRevokedDeviceCustody projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::PurgeRevokedDeviceCustody(
                build_purge_revoked_device_custody_request(Default::default()),
            ),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "Root ReadCustodiedMaterial projected (BRANCH-PROJECT-INPUT-FORM-VALID)",
            CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_request(Default::default()),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                        ..Default::default()
                    },
                )),
            }),
            CustodyInputFormDescriptor::ReadCustodiedMaterial {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                record_kind: CustodyRecordKind::HolderSeed,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(case_name, input, params, expected)| {
            (*case_name, input.project_input_form(*params), expected)
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in results {
        assert_eq!(actual.as_ref(), Ok(expected), "{case_name}");
    }
} // project_input_form_succeeds_across_all_nine_valid_operations
