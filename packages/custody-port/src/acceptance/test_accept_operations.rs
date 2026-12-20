//! Unit tests covering all nine accepted operation output-form projections for [`super::accept_custody`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyInputFormDescriptor,
    CustodyMemberDeclarationOverrides, CustodyOperationKind, CustodyOutputFormDescriptor,
    CustodyRecordKind, CustodyRecoveryMode, CustodyStagePlanParamsOverrides, DeviceRole,
    IssuanceCustodyOrigin, RecipientEnvelopeAlgebra, UpgradeVerificationFormOverrides,
    build_custody_member_declaration, build_custody_stage_plan_params,
    build_upgrade_verification_form_descriptor,
};

use super::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceParamsOverrides,
    CustodyAcceptancePayloadOverrides, accept_custody, build_custody_acceptance_deps,
    build_custody_acceptance_params, build_custody_acceptance_payload,
};

/// Covers: IC-05, IW-02, IW-04, IW-05, BRANCH-ACCEPT-PROVISION-ROOT-AUTHORITY
/// Contract: accept_custody admits ProvisionRootAuthority on Root under Compensable finality with valid secret slots and matching key scope, projecting ProvisionRootAuthority output form and inheritance rules.
/// Arrange: default Root ProvisionRootAuthority params with HolderSeed, IdentitySigningKey, and PublisherDerivationSeed secret_slot_forms and observed StageExecution scope.
/// Act: call accept_custody.
/// Assert: returns Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority) with emitted_blob_version Some(V1) and ProvisionRootAuthority output_inheritance_rules.
#[test]
fn accepts_provision_root_authority_with_secret_slots_and_matching_scope() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            signing_scheme: SignatureSchemeId::Ed25519,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        observed_key_scope: Some(Some(IdempotencyScopeKind::StageExecution)),
        secret_slot_forms: Some(BTreeSet::from([
            SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 64,
            },
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 32,
            },
        ])),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    let expected = CustodyOutputFormDescriptor::ProvisionRootAuthority {
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    };
    assert_eq!(result, Ok(expected.clone()));
    assert_eq!(
        expected.emitted_blob_version(),
        Some(CustodyBlobVersion::V1)
    );
    assert_eq!(
        expected.inherited_properties(),
        CustodyOperationKind::ProvisionRootAuthority.output_inheritance_rules()
    );
} // accepts_provision_root_authority_with_secret_slots_and_matching_scope

/// Covers: IC-05, IW-02, IW-04, IW-05, BRANCH-ACCEPT-PROVISION-DEVICE-AND-ENVELOPE-SECRETS
/// Contract: accept_custody admits ProvisionDeviceAndEnvelopeSecrets on Root and Reader with valid device signer and non-pairwise envelope secret key forms, projecting ProvisionDeviceAndEnvelopeSecrets output with mapped public key algebra.
/// Arrange: Reader ProvisionDeviceAndEnvelopeSecrets params and payload with DualModuleLweBls12_381, PostQuantumAnchorKey secret slot, and AlternativeDDualRecipient envelope secret key form.
/// Act: call accept_custody.
/// Assert: returns Ok(CustodyOutputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets) inheriting Reader, V1, EvmBytes20, PostQuantumOrHybridHandshake, and DualModuleLweBls12_381 whose public_key_form is AlternativeDDualRecipient.
#[test]
fn accepts_provision_device_and_envelope_secrets_on_reader() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(
            CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::DualModuleLweBls12_381,
            },
        ),
        secret_slot_forms: Some(BTreeSet::from([
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: 4_896,
            },
        ])),
        envelope_secret_key_forms: Some(BTreeSet::from([
            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
        ])),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(
            CustodyOutputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::DualModuleLweBls12_381,
            }
        )
    );
    assert_eq!(
        RecipientEnvelopeAlgebra::DualModuleLweBls12_381.public_key_form(),
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient
    );
} // accepts_provision_device_and_envelope_secrets_on_reader

/// Covers: IC-05, IW-02, IW-04, IW-05, CR-07, BRANCH-ACCEPT-STORE-ERASED-RZ-ISSUANCE-SECRET
/// Contract: accept_custody admits StoreErasedRzIssuanceSecret on Root for both PublisherSeedDerived and RandomEscrowCustodian with matching scoped single-use IssuanceSecret descriptors.
/// Arrange: Root StoreErasedRzIssuanceSecret payloads for PublisherSeedDerived C12MpCat5Asset (AssetScoped) and RandomEscrowCustodian AlternativeDDualEntitlement (EntitlementScoped).
/// Act: call accept_custody on both payloads.
/// Assert: both return Ok(CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret) inheriting V1 and their respective IssuanceSecretFormDescriptor.
#[test]
fn accepts_store_erased_rz_issuance_secret_for_asset_and_entitlement_suites() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let asset_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_origin: IssuanceCustodyOrigin::PublisherSeedDerived,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        }),
        single_use_issuance_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 2_048,
            },
        })),
        ..Default::default()
    });
    let entitlement_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_origin: IssuanceCustodyOrigin::RandomEscrowCustodian,
            issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
        }),
        single_use_issuance_form: Some(Some(SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 2_048,
            },
        })),
        ..Default::default()
    });

    // Act
    let asset_res = accept_custody(&deps, params.clone(), asset_payload);
    let entitlement_res = accept_custody(&deps, params, entitlement_payload);

    // Assert
    assert_eq!(
        asset_res,
        Ok(CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        })
    );
    assert_eq!(
        entitlement_res,
        Ok(CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
        })
    );
} // accepts_store_erased_rz_issuance_secret_for_asset_and_entitlement_suites

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-PERSIST-ENTITLEMENT-ENVELOPE
/// Contract: accept_custody admits PersistEntitlementEnvelope on Root and Reader, narrowing EnvelopeProductFormDescriptor onto its recipient CredentialForm.
/// Arrange: Reader PersistEntitlementEnvelope with AlternativeDDualEntitlement envelope form, ProtocolBytes64 entitlement ID, and PostGenesisPositive interval index.
/// Act: call accept_custody.
/// Assert: returns Ok(CustodyOutputFormDescriptor::PersistEntitlementEnvelope) carrying narrowed CredentialForm::AlternativeDDualEntitlement.
#[test]
fn accepts_persist_entitlement_envelope_and_narrows_credential_form() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::PersistEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            interval_index_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            envelope_form: EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(CustodyOutputFormDescriptor::PersistEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            interval_index_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
        })
    );
} // accepts_persist_entitlement_envelope_and_narrows_credential_form

/// Covers: IC-05, IW-02, IW-04, CR-07, BRANCH-ACCEPT-VERIFY-AND-STAGE-IN-PLACE-UPGRADE
/// Contract: accept_custody admits VerifyAndStageInPlaceUpgrade on Root and Reader, projecting all held_envelope_suites through held_suite_verification_forms into verified_suites with emitted_blob_version.
/// Arrange: Root and Reader VerifyAndStageInPlaceUpgrade forms covering C12MpCat5Asset and BonehBoyenBls12_381Entitlement.
/// Act: call accept_custody on both payloads.
/// Assert: both return Ok(CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade) carrying target_blob_version V1 and both held suites in verified_suites.
#[test]
fn accepts_verify_and_stage_in_place_upgrade_on_root_and_reader() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let suites = BTreeSet::from([
        CredentialForm::C12MpCat5Asset,
        CredentialForm::BonehBoyenBls12_381Entitlement,
    ]);
    let algebras = BTreeSet::from([
        EnvelopeAlgebraIdentifier::ModuleLweCat5,
        EnvelopeAlgebraIdentifier::ElGamalBls12_381,
    ]);

    let root_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let root_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
            build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides {
                device_role: Some(DeviceRole::Root),
                envelope_algebras: Some(algebras.clone()),
                held_envelope_suites: Some(suites.clone()),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    let reader_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let reader_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
            build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides {
                device_role: Some(DeviceRole::Reader),
                principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                envelope_algebras: Some(algebras),
                held_envelope_suites: Some(suites.clone()),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let root_res = accept_custody(&deps, root_params, root_payload);
    let reader_res = accept_custody(&deps, reader_params, reader_payload);

    // Assert
    assert_eq!(
        root_res,
        Ok(CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade {
            device_role: DeviceRole::Root,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            verified_suites: suites.clone(),
        })
    );
    assert_eq!(
        reader_res,
        Ok(CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade {
            device_role: DeviceRole::Reader,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            verified_suites: suites,
        })
    );
} // accepts_verify_and_stage_in_place_upgrade_on_root_and_reader

/// Covers: IC-05, IW-02, IW-04, BRANCH-ACCEPT-FINALIZE-VERIFIED-UPGRADE
/// Contract: accept_custody admits FinalizeVerifiedUpgrade under Resumable finality on Root and Reader, projecting target_blob_version V1.
/// Arrange: Reader FinalizeVerifiedUpgrade plan and matching V1 -> V1 input form with observed StageExecution scope.
/// Act: call accept_custody.
/// Assert: returns Ok(CustodyOutputFormDescriptor::FinalizeVerifiedUpgrade { device_role: Reader, target_blob_version: V1, principal_id_form: EvmBytes20 }).
#[test]
fn accepts_finalize_verified_upgrade_under_resumable_finality() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
            device_role: DeviceRole::Reader,
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        observed_key_scope: Some(Some(IdempotencyScopeKind::StageExecution)),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(CustodyOutputFormDescriptor::FinalizeVerifiedUpgrade {
            device_role: DeviceRole::Reader,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
} // accepts_finalize_verified_upgrade_under_resumable_finality

/// Covers: IC-05, IW-02, IW-05, BRANCH-ACCEPT-RECOVER-ROOT-FROM-HOLDER-SEED
/// Contract: accept_custody admits RecoverRootFromHolderSeed on Root for both PreserveBindings and ExplicitRotation (with MlDsa87 and RotationGuardedMlDsa87), including when MayRepeatRequiresPlanAdmission is explicitly admitted by plan_params.
/// Arrange: MayRepeatRequiresPlanAdmission declaration with admits_crash_repetition = true, paired with PreserveBindings and ExplicitRotation recovery payloads.
/// Act: call accept_custody on both payloads.
/// Assert: both return Ok(CustodyOutputFormDescriptor::RecoverRootFromHolderSeed) inheriting V1, principal_id_form, handshake_commitment_form, and pq_anchor_form.
#[test]
fn accepts_recover_root_from_holder_seed_for_preserve_and_explicit_rotation() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        crash_repetition_behavior: Some(
            CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
        ),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                admits_crash_repetition: Some(true),
                ..Default::default()
            },
        )),
    });
    let preserve_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        secret_slot_forms: Some(BTreeSet::from([SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }])),
        ..Default::default()
    });
    let rotate_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            recovery_mode: CustodyRecoveryMode::ExplicitRotation,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        }),
        secret_slot_forms: Some(BTreeSet::from([
            SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 32,
            },
        ])),
        ..Default::default()
    });

    // Act
    let preserve_res = accept_custody(&deps, params.clone(), preserve_payload);
    let rotate_res = accept_custody(&deps, params, rotate_payload);

    // Assert
    assert_eq!(
        preserve_res,
        Ok(CustodyOutputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
    );
    assert_eq!(
        rotate_res,
        Ok(CustodyOutputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
} // accepts_recover_root_from_holder_seed_for_preserve_and_explicit_rotation

/// Covers: IC-05, IW-05, CR-07, BRANCH-ACCEPT-PURGE-REVOKED-DEVICE-CUSTODY
/// Contract: accept_custody admits PurgeRevokedDeviceCustody under Resumable finality on Root and Reader, projecting PurgeRevokedDeviceCustody with emitted_blob_version == None.
/// Arrange: Reader PurgeRevokedDeviceCustody plan and matching input form.
/// Act: call accept_custody.
/// Assert: returns Ok(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody) whose emitted_blob_version() is None.
#[test]
fn accepts_purge_revoked_device_custody_with_no_emitted_blob() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    let expected = CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
        device_role: DeviceRole::Reader,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    assert_eq!(result, Ok(expected.clone()));
    assert_eq!(expected.emitted_blob_version(), None);
} // accepts_purge_revoked_device_custody_with_no_emitted_blob

/// Covers: IC-05, IW-02, IW-04, IW-05, BRANCH-ACCEPT-READ-CUSTODIED-MATERIAL
/// Contract: accept_custody admits ReadCustodiedMaterial on Root and Reader under ReadOnlyNoIrreversibleEffect with emitted_blob_version == None.
/// Arrange: Root reading PublisherDerivationSeed and Reader reading DeviceMlDsa87SignerKey under ReadCustodiedMaterial plans with observed_key_scope = None.
/// Act: call accept_custody on both payloads.
/// Assert: both return Ok(CustodyOutputFormDescriptor::ReadCustodiedMaterial) with matching role, record_kind, principal_id_form, and emitted_blob_version() == None.
#[test]
fn accepts_read_custodied_material_on_root_and_reader() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let root_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let root_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            record_kind: CustodyRecordKind::PublisherDerivationSeed,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        ..Default::default()
    });

    let reader_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let reader_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            record_kind: CustodyRecordKind::DeviceMlDsa87SignerKey,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        }),
        ..Default::default()
    });

    // Act
    let root_res = accept_custody(&deps, root_params, root_payload);
    let reader_res = accept_custody(&deps, reader_params, reader_payload);

    // Assert
    let expected_root = CustodyOutputFormDescriptor::ReadCustodiedMaterial {
        device_role: DeviceRole::Root,
        record_kind: CustodyRecordKind::PublisherDerivationSeed,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let expected_reader = CustodyOutputFormDescriptor::ReadCustodiedMaterial {
        device_role: DeviceRole::Reader,
        record_kind: CustodyRecordKind::DeviceMlDsa87SignerKey,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    assert_eq!(root_res, Ok(expected_root.clone()));
    assert_eq!(reader_res, Ok(expected_reader.clone()));
    assert_eq!(expected_root.emitted_blob_version(), None);
    assert_eq!(expected_reader.emitted_blob_version(), None);
} // accepts_read_custodied_material_on_root_and_reader
