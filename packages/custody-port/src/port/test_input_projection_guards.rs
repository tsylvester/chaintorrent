//! Unit tests for memory-only secret, `Q17g` pairwise algebra, and slot/consistency/collection-bound refusals in [`CustodyFamilyInput::project_input_form`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
};

use crate::declaration::{
    CustodyBlobHeaderOverrides, CustodyDeclarationError, CustodyDerivationBranch, CustodyInputSlot,
    CustodyOperationKind, CustodyRecordKind, CustodyStagePlanParamsOverrides, DeviceRole,
    RecipientEnvelopeAlgebra, build_custody_blob_header, build_custody_stage_plan_params,
};
use crate::error::{CustodyRefusalDetail, CustodyRefusedSlot};

use super::interface::{
    CustodyFamilyInput, CustodyInputFormProjectionParams, MAX_CUSTODY_OPERATION_BLOB_HEADERS,
    MAX_CUSTODY_RECOVERY_ENVELOPES, MAX_CUSTODY_UPGRADE_HELD_ENVELOPES,
};
use super::mock::{
    CustodyInputFormProjectionParamsOverrides, FinalizeVerifiedUpgradeRequestOverrides,
    HeldEnvelopeUpgradeTargetOverrides, PersistEntitlementEnvelopeRequestOverrides,
    ProvisionDeviceAndEnvelopeSecretsRequestOverrides, ProvisionRootAuthorityRequestOverrides,
    PurgeRevokedDeviceCustodyRequestOverrides, RecoverRootFromHolderSeedRequestOverrides,
    StoreErasedRzIssuanceSecretRequestOverrides, VerifyAndStageInPlaceUpgradeRequestOverrides,
    build_custody_input_form_projection_params, build_finalize_verified_upgrade_request,
    build_held_envelope_upgrade_target, build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
    build_purge_revoked_device_custody_request, build_recover_root_from_holder_seed_request,
    build_recovered_entitlement_envelope, build_store_erased_rz_issuance_secret_request,
    build_verify_and_stage_in_place_upgrade_request,
};

fn assert_input_refusal_cases(
    cases: Vec<(
        &str,
        CustodyFamilyInput,
        CustodyInputFormProjectionParams,
        CustodyRefusalDetail,
    )>,
) {
    for (case_name, input, params, expected) in cases {
        // Act
        let actual = input.project_input_form(params).expect_err(case_name);

        // Assert
        assert_eq!(actual, Box::new(expected), "{case_name}");
    }
}

/// Covers: IW-04, IW-05, CR-07, BRANCH-PROJECT-INPUT-FORM-MEMORY-ONLY-SECRET-REFUSED
/// Contract: project_input_form refuses every MemoryOnly SecretWrapper or secret-backed MemoryOnly SingleUseWrapper across custody input slots.
/// Arrange: ProvisionRootAuthority with DecryptedCredential holder_seed, ProvisionDeviceAndEnvelopeSecrets with PieceGroupKey device_signing_secret, StoreErasedRzIssuanceSecret with TrapdoorSetupIntermediate accompanying_single_use, and PersistEntitlementEnvelope with EphemeralPairingSecret presence_confirmation_nonce.
/// Act: evaluate project_input_form on all four inputs.
/// Assert: every call returns MemoryOnlySecretPersistenceForbidden carrying the exact input_slot and secret_form.
#[test]
fn project_input_form_refuses_memory_only_secrets_and_single_use_wrappers() {
    // Arrange
    let dec_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let pgk_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let rz_form = SecretFormDescriptor::TrapdoorSetupIntermediate {
        declared_byte_length: 32,
    };
    let pair_form = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: 32,
    };
    let cases = vec![
        (
            "DecryptedCredential holder_seed refused (BRANCH-PROJECT-INPUT-FORM-MEMORY-ONLY-SECRET-REFUSED)",
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(dec_form),
                            secret_bytes: None,
                        },
                    )),
                    ..Default::default()
                }),
            )),
            build_custody_input_form_projection_params(Default::default()),
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot: CustodyInputSlot::HolderSeedMaterial,
                secret_form: dec_form,
            },
        ),
        (
            "PieceGroupKey device signer refused (BRANCH-PROJECT-INPUT-FORM-MEMORY-ONLY-SECRET-REFUSED)",
            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_request(
                    ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
                        device_signing_secret: Some(Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(pgk_form),
                                secret_bytes: None,
                            },
                        ))),
                        ..Default::default()
                    },
                ),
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
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot: CustodyInputSlot::SigningSecretMaterial,
                secret_form: pgk_form,
            },
        ),
        (
            "TrapdoorSetupIntermediate R_Z refused (BRANCH-PROJECT-INPUT-FORM-MEMORY-ONLY-SECRET-REFUSED)",
            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                build_store_erased_rz_issuance_secret_request(
                    StoreErasedRzIssuanceSecretRequestOverrides {
                        accompanying_single_use: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                                    secret_form: rz_form,
                                }),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot: CustodyInputSlot::ErasedRzIssuanceSecret,
                secret_form: rz_form,
            },
        ),
        (
            "EphemeralPairingSecret nonce refused (BRANCH-PROJECT-INPUT-FORM-MEMORY-ONLY-SECRET-REFUSED)",
            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_request(
                    PersistEntitlementEnvelopeRequestOverrides {
                        presence_confirmation_nonce: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                    secret_form: pair_form,
                                }),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                ),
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
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot: CustodyInputSlot::EntitlementEnvelope,
                secret_form: pair_form,
            },
        ),
    ];

    // Act & Assert
    assert_input_refusal_cases(cases);
} // project_input_form_refuses_memory_only_secrets_and_single_use_wrappers

/// Covers: IW-04, IW-05, CR-07, BRANCH-PROJECT-INPUT-FORM-PAIRWISE-ALGEBRA-REFUSED
/// Contract: project_input_form refuses ephemeral Q17g pairwise ML-KEM-1024 and ML-KEM-1024+P-384 secret keys, public keys, and sync envelopes across all envelope-carrying input variants.
/// Arrange: ProvisionDeviceAndEnvelopeSecrets with MlKem1024PairwiseEphemeral secret key, PersistEntitlementEnvelope with MlKem1024P384PairwiseSecretSync envelope, and VerifyAndStageInPlaceUpgrade with MlKem1024PairwiseEphemeral expected public key.
/// Act: evaluate project_input_form on all three inputs.
/// Assert: every call returns PairwisePairingMaterialForbidden naming the exact pairwise EnvelopeAlgebraIdentifier.
#[test]
fn project_input_form_refuses_q17g_pairwise_algebras() {
    // Arrange
    let cases = vec![
        (
            "pairwise secret key refused (BRANCH-PROJECT-INPUT-FORM-PAIRWISE-ALGEBRA-REFUSED)",
            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_request(
                    ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
                        primary_envelope_secret: Some(build_envelope_secret_key_product(
                            EnvelopeSecretKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                                ),
                                view: None,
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
                        operation_kind: Some(
                            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
                        ),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::PairwisePairingMaterialForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            "pairwise sync envelope refused (BRANCH-PROJECT-INPUT-FORM-PAIRWISE-ALGEBRA-REFUSED)",
            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_request(
                    PersistEntitlementEnvelopeRequestOverrides {
                        envelope: Some(build_envelope_product(
                            EnvelopeProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
                                ),
                                view: None,
                            },
                        )),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::PairwisePairingMaterialForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            },
        ),
        (
            "pairwise public key refused (BRANCH-PROJECT-INPUT-FORM-PAIRWISE-ALGEBRA-REFUSED)",
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                build_verify_and_stage_in_place_upgrade_request(
                    VerifyAndStageInPlaceUpgradeRequestOverrides {
                        expected_envelope_public_keys: Some(BTreeMap::from([(
                            RecipientEnvelopeAlgebra::ModuleLweCat5,
                            build_envelope_public_key_product(
                                EnvelopePublicKeyProductConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                                    ),
                                    view: None,
                                },
                            ),
                        )])),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::PairwisePairingMaterialForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
    ];

    // Act & Assert
    assert_input_refusal_cases(cases);
} // project_input_form_refuses_q17g_pairwise_algebras

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED
/// Contract: project_input_form refuses WrappingKey with Declaration(WrappingKeyManagedByCredentialStore) and refuses mismatched slot material kinds, non-presence single-use nonces, duplicate recipient algebras, credential-form mismatches, and empty or over-bound collections with ReceiptFormRefusal.
/// Arrange: inputs exercising WrappingKey, wrong CustodyProtected slot kind, wrong presence nonce kind, duplicate recipient algebra, issuance credential_form mismatch, empty staged headers, and >MAX_CUSTODY_* over-bound collections.
/// Act: evaluate project_input_form across every violation.
/// Assert: WrappingKey returns Declaration(WrappingKeyManagedByCredentialStore) and every other slot, consistency, or bound violation returns its exact ReceiptFormRefusal.
#[test]
fn project_input_form_refuses_slot_material_consistency_and_collection_bound_violations() {
    // Arrange
    let over_max_headers: BTreeSet<_> = (1_u64..=257_u64)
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
        over_max_headers.len(),
        MAX_CUSTODY_OPERATION_BLOB_HEADERS.saturating_add(1)
    );
    let cases = vec![
        (
            "WrappingKey refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: None,
                        },
                    )),
                    ..Default::default()
                }),
            )),
            build_custody_input_form_projection_params(Default::default()),
            CustodyRefusalDetail::Declaration(
                CustodyDeclarationError::WrappingKeyManagedByCredentialStore,
            ),
        ),
        (
            "wrong CustodyProtected slot refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    identity_signing_secret: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: None,
                        },
                    ))),
                    ..Default::default()
                }),
            )),
            build_custody_input_form_projection_params(Default::default()),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::SigningSecretMaterial),
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            },
        ),
        (
            "duplicate algebra refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_request(
                    ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
                        additional_envelope_secrets: Some([
                            Some(build_envelope_secret_key_product(
                                EnvelopeSecretKeyProductConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                                    ),
                                    view: None,
                                },
                            )),
                            None,
                            None,
                            None,
                        ]),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(
                            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
                        ),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::RecipientEnvelopeSecret),
                operation_kind: CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
            },
        ),
        (
            "credential_form mismatch refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                build_store_erased_rz_issuance_secret_request(
                    StoreErasedRzIssuanceSecretRequestOverrides {
                        credential_form: Some(CredentialForm::C12MpCat5Asset),
                        erased_rz_issuance_secret: Some(build_issuance_secret_product(
                            IssuanceSecretProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                                ),
                                view: None,
                            },
                        )),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::ErasedRzIssuanceSecret),
                operation_kind: CustodyOperationKind::StoreErasedRzIssuanceSecret,
            },
        ),
        (
            "non-presence nonce refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_request(
                    PersistEntitlementEnvelopeRequestOverrides {
                        presence_confirmation_nonce: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                                    declared_byte_length: 32,
                                }),
                                material: Some(SingleUseMaterial::Public(vec![0x42_u8; 32])),
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::EntitlementEnvelope),
                operation_kind: CustodyOperationKind::PersistEntitlementEnvelope,
            },
        ),
        (
            "empty staged_blob_headers refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_request(
                FinalizeVerifiedUpgradeRequestOverrides {
                    staged_blob_headers: Some(BTreeSet::new()),
                    ..Default::default()
                },
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
            },
        ),
        (
            ">MAX_CUSTODY_OPERATION_BLOB_HEADERS refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::PurgeRevokedDeviceCustody(
                build_purge_revoked_device_custody_request(
                    PurgeRevokedDeviceCustodyRequestOverrides {
                        target_blob_headers: Some(over_max_headers),
                        ..Default::default()
                    },
                ),
            ),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
            },
        ),
        (
            ">MAX_CUSTODY_UPGRADE_HELD_ENVELOPES refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                build_verify_and_stage_in_place_upgrade_request(
                    VerifyAndStageInPlaceUpgradeRequestOverrides {
                        held_envelopes_to_verify: Some(
                            (0_usize..MAX_CUSTODY_UPGRADE_HELD_ENVELOPES.saturating_add(1))
                                .map(|_| {
                                    build_held_envelope_upgrade_target(
                                        HeldEnvelopeUpgradeTargetOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::EntitlementEnvelope),
                operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            },
        ),
        (
            ">MAX_CUSTODY_RECOVERY_ENVELOPES refused (BRANCH-PROJECT-INPUT-FORM-SLOT-OR-BOUND-REFUSED)",
            CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                build_recover_root_from_holder_seed_request(
                    RecoverRootFromHolderSeedRequestOverrides {
                        chain_recovered_envelopes: Some(
                            (0_usize..MAX_CUSTODY_RECOVERY_ENVELOPES.saturating_add(1))
                                .map(|_| build_recovered_entitlement_envelope(Default::default()))
                                .collect(),
                        ),
                        ..Default::default()
                    },
                ),
            )),
            build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                        ..Default::default()
                    },
                )),
            }),
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(
                    CustodyInputSlot::OnChainBindingExpectation,
                ),
                operation_kind: CustodyOperationKind::RecoverRootFromHolderSeed,
            },
        ),
    ];

    // Act & Assert
    assert_input_refusal_cases(cases);
} // project_input_form_refuses_slot_material_consistency_and_collection_bound_violations
