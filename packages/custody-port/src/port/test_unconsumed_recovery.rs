//! Unit tests for all five by-move unconsumed-wrapper recovery branches across [`CustodyFamilyInput`], [`CustodyInvocationEnvelope`], and [`CustodyPortPayload`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_secret_key_product,
};

use crate::error::{
    CustodyUnconsumedInputParts, CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams,
    CustodyUnconsumedSlotSet,
};

use super::interface::{CustodyFamilyInput, CustodyInvocationEnvelope};
use super::mock::{
    CustodyPortPayloadOverrides, FinalizeVerifiedUpgradeRequestOverrides,
    PersistEntitlementEnvelopeRequestOverrides, ProvisionDeviceAndEnvelopeSecretsRequestOverrides,
    ProvisionRootAuthorityRequestOverrides, PurgeRevokedDeviceCustodyRequestOverrides,
    RecoverRootFromHolderSeedRequestOverrides, StoreErasedRzIssuanceSecretRequestOverrides,
    VerifyAndStageInPlaceUpgradeRequestOverrides, build_custody_port_payload,
    build_finalize_verified_upgrade_request, build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
    build_purge_revoked_device_custody_request, build_read_custodied_material_request,
    build_recover_root_from_holder_seed_request, build_store_erased_rz_issuance_secret_request,
    build_verify_and_stage_in_place_upgrade_request,
};

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-RECOVER-UNCONSUMED-HOLDER-AND-AUTHORITY-SECRETS
/// Contract: into_unconsumed_inputs moves all present SecretWrapper authority slots from ProvisionRootAuthority and RecoverRootFromHolderSeed into CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets by move.
/// Arrange: a ProvisionRootAuthority CustodyPortPayload with all four secrets populated and a RecoverRootFromHolderSeed CustodyFamilyInput with holder_seed and publisher_derivation_seed populated.
/// Act: consume both through into_unconsumed_inputs() and decompose via into_parts().
/// Assert: ProvisionRootAuthority yields all four SecretWrappers in order and RecoverRootFromHolderSeed yields holder_seed and publisher_derivation_seed with zero envelope or single-use wrappers.
#[test]
fn into_unconsumed_inputs_recovers_holder_and_authority_secrets_by_move() {
    // Arrange
    let holder_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x11_u8; 32]),
    });
    let id_sig = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x22_u8; 32]),
    });
    let pq_anchor = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x33_u8; 32]),
    });
    let pub_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x44_u8; 32]),
    });

    let prov_payload = build_custody_port_payload(CustodyPortPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(holder_seed.clone()),
                    identity_signing_secret: Some(Some(id_sig.clone())),
                    pq_anchor_secret: Some(Some(pq_anchor.clone())),
                    publisher_derivation_seed: Some(Some(pub_seed.clone())),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let recover_input = CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
        build_recover_root_from_holder_seed_request(RecoverRootFromHolderSeedRequestOverrides {
            holder_seed: Some(holder_seed.clone()),
            publisher_derivation_seed: Some(Some(pub_seed.clone())),
            ..Default::default()
        }),
    ));

    // Act
    let prov_recovered = prov_payload.into_unconsumed_inputs();
    let recover_recovered = recover_input.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        prov_recovered.into_parts(),
        CustodyUnconsumedInputParts {
            secrets: vec![holder_seed.clone(), id_sig, pq_anchor, pub_seed.clone()],
            recipient_envelope_secrets: Vec::new(),
            erased_rz_issuance_secret: None,
            single_use_wrappers: Vec::new(),
        }
    );
    assert_eq!(
        recover_recovered.into_parts(),
        CustodyUnconsumedInputParts {
            secrets: vec![holder_seed, pub_seed],
            recipient_envelope_secrets: Vec::new(),
            erased_rz_issuance_secret: None,
            single_use_wrappers: Vec::new(),
        }
    );
} // into_unconsumed_inputs_recovers_holder_and_authority_secrets_by_move

/// Covers: IW-04, CR-07, BRANCH-RECOVER-UNCONSUMED-DEVICE-AND-ENVELOPE-SECRETS
/// Contract: into_unconsumed_inputs moves device_signing_secret, primary_envelope_secret, and all present additional_envelope_secrets from ProvisionDeviceAndEnvelopeSecrets into CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets.
/// Arrange: a ProvisionDeviceAndEnvelopeSecrets CustodyFamilyInput carrying device_signing_secret, primary ModuleLweCat5 secret, and two additional ElGamal secrets.
/// Act: consume via into_unconsumed_inputs() and decompose via into_parts().
/// Assert: returned parts hold the device_signing_secret and all three EnvelopeSecretKeyProducts intact in order.
#[test]
fn into_unconsumed_inputs_recovers_device_and_envelope_secrets_by_move() {
    // Arrange
    let dev_sig = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x55_u8; 32]),
    });
    let primary =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
            view: None,
        });
    let extra_bls =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: None,
        });
    let extra_bn =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
            view: None,
        });
    let input = CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
        build_provision_device_and_envelope_secrets_request(
            ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
                device_signing_secret: Some(Some(dev_sig.clone())),
                primary_envelope_secret: Some(primary.clone()),
                additional_envelope_secrets: Some([
                    Some(extra_bls.clone()),
                    None,
                    Some(extra_bn.clone()),
                    None,
                ]),
                ..Default::default()
            },
        ),
    ));

    // Act
    let recovered = input.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        recovered.into_parts(),
        CustodyUnconsumedInputParts {
            secrets: vec![dev_sig],
            recipient_envelope_secrets: vec![primary, extra_bls, extra_bn],
            erased_rz_issuance_secret: None,
            single_use_wrappers: Vec::new(),
        }
    );
} // into_unconsumed_inputs_recovers_device_and_envelope_secrets_by_move

/// Covers: IW-04, CR-07, BRANCH-RECOVER-UNCONSUMED-ERASED-RZ-ISSUANCE
/// Contract: into_unconsumed_inputs moves the single-use IssuanceSecretProduct and optional accompanying SingleUseWrapper from StoreErasedRzIssuanceSecret into CustodyUnconsumedSlotSet::ErasedRzIssuance.
/// Arrange: a StoreErasedRzIssuanceSecret CustodyFamilyInput carrying an Asset-scoped IssuanceSecretProduct and an accompanying AssetScoped IssuanceSecret SingleUseWrapper, plus expected clones of their constructed equivalents.
/// Act: consume via into_unconsumed_inputs() and inspect into_parts().
/// Assert: erased_rz_issuance_secret and single_use_wrappers match the expected moved wrappers intact while secrets and recipient_envelope_secrets remain empty.
#[test]
fn into_unconsumed_inputs_recovers_erased_rz_issuance_and_accompanying_single_use() {
    // Arrange
    let expected_issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: None,
        });
    let actual_issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: None,
        });
    let accompanying_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 32,
        },
    };
    let expected_accompanying =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(accompanying_form),
            material: None,
        });
    let input = CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
        build_store_erased_rz_issuance_secret_request(
            StoreErasedRzIssuanceSecretRequestOverrides {
                erased_rz_issuance_secret: Some(actual_issuance),
                accompanying_single_use: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(accompanying_form),
                        material: None,
                    },
                ))),
                ..Default::default()
            },
        ),
    ));

    // Act
    let recovered = input.into_unconsumed_inputs();

    // Assert
    assert!(recovered.has_single_use_material());
    assert_eq!(
        recovered.into_parts(),
        CustodyUnconsumedInputParts {
            secrets: Vec::new(),
            recipient_envelope_secrets: Vec::new(),
            erased_rz_issuance_secret: Some(expected_issuance),
            single_use_wrappers: vec![expected_accompanying],
        }
    );
} // into_unconsumed_inputs_recovers_erased_rz_issuance_and_accompanying_single_use

/// Covers: CR-07, BRANCH-RECOVER-UNCONSUMED-SINGLE-USE-NONCE
/// Contract: into_unconsumed_inputs moves presence_confirmation_nonce: Some(nonce) from PersistEntitlementEnvelope, VerifyAndStageInPlaceUpgrade, FinalizeVerifiedUpgrade, and PurgeRevokedDeviceCustody into CustodyUnconsumedSlotSet::SingleUseOnly.
/// Arrange: all four nonce-carrying CustodyFamilyInput variants, each populated with a distinct 32-byte PresenceConfirmationNonce SingleUseWrapper.
/// Act: consume each input via into_unconsumed_inputs().
/// Assert: each returns CustodyUnconsumedInputs containing its exact single-use presence nonce intact.
#[test]
fn into_unconsumed_inputs_recovers_presence_confirmation_nonce_across_all_four_operations() {
    // Arrange
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let cases = [
        (
            "PersistEntitlementEnvelope presence nonce recovered (BRANCH-RECOVER-UNCONSUMED-SINGLE-USE-NONCE)",
            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_request(
                    PersistEntitlementEnvelopeRequestOverrides {
                        presence_confirmation_nonce: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(nonce_form),
                                material: Some(SingleUseMaterial::Public(vec![0xA1; 32])),
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            )),
            CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::SingleUseOnly {
                    primary_single_use: build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0xA1; 32])),
                        },
                    ),
                    accompanying_single_use: None,
                },
            }),
        ),
        (
            "VerifyAndStageInPlaceUpgrade presence nonce recovered (BRANCH-RECOVER-UNCONSUMED-SINGLE-USE-NONCE)",
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                build_verify_and_stage_in_place_upgrade_request(
                    VerifyAndStageInPlaceUpgradeRequestOverrides {
                        presence_confirmation_nonce: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(nonce_form),
                                material: Some(SingleUseMaterial::Public(vec![0xA2; 32])),
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            )),
            CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::SingleUseOnly {
                    primary_single_use: build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0xA2; 32])),
                        },
                    ),
                    accompanying_single_use: None,
                },
            }),
        ),
        (
            "FinalizeVerifiedUpgrade presence nonce recovered (BRANCH-RECOVER-UNCONSUMED-SINGLE-USE-NONCE)",
            CustodyFamilyInput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_request(
                FinalizeVerifiedUpgradeRequestOverrides {
                    presence_confirmation_nonce: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0xA3; 32])),
                        },
                    ))),
                    ..Default::default()
                },
            )),
            CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::SingleUseOnly {
                    primary_single_use: build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0xA3; 32])),
                        },
                    ),
                    accompanying_single_use: None,
                },
            }),
        ),
        (
            "PurgeRevokedDeviceCustody presence nonce recovered (BRANCH-RECOVER-UNCONSUMED-SINGLE-USE-NONCE)",
            CustodyFamilyInput::PurgeRevokedDeviceCustody(
                build_purge_revoked_device_custody_request(
                    PurgeRevokedDeviceCustodyRequestOverrides {
                        presence_confirmation_nonce: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(nonce_form),
                                material: Some(SingleUseMaterial::Public(vec![0xA4; 32])),
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            ),
            CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::SingleUseOnly {
                    primary_single_use: build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0xA4; 32])),
                        },
                    ),
                    accompanying_single_use: None,
                },
            }),
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .into_iter()
        .map(|(case_name, input, expected)| (case_name, input.into_unconsumed_inputs(), expected))
        .collect();

    // Assert
    for (case_name, recovered, expected) in actual {
        assert_eq!(recovered, expected, "{case_name}");
    }
} // into_unconsumed_inputs_recovers_presence_confirmation_nonce_across_all_four_operations

/// Covers: CR-07, BRANCH-RECOVER-UNCONSUMED-EMPTY
/// Contract: into_unconsumed_inputs returns empty CustodyUnconsumedInputs for nonce-free Persist/Verify/Finalize/Purge inputs, ReadCustodiedMaterial, and ResumeByKey payloads.
/// Arrange: all four nonce-free operations, ReadCustodiedMaterial, and a ResumeByKey CustodyPortPayload.
/// Act: consume every item via into_unconsumed_inputs().
/// Assert: every result equals CustodyUnconsumedSlotSet::Empty and reports is_empty() == true.
#[test]
fn into_unconsumed_inputs_returns_empty_for_wrapper_free_operations_and_resume_by_key() {
    // Arrange
    let empty_expected = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    });
    let inputs = [
        CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
            build_persist_entitlement_envelope_request(Default::default()),
        )),
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
            build_verify_and_stage_in_place_upgrade_request(Default::default()),
        )),
        CustodyFamilyInput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_request(
            Default::default(),
        )),
        CustodyFamilyInput::PurgeRevokedDeviceCustody(build_purge_revoked_device_custody_request(
            Default::default(),
        )),
        CustodyFamilyInput::ReadCustodiedMaterial(Box::new(build_read_custodied_material_request(
            Default::default(),
        ))),
    ];
    let resume_payload = build_custody_port_payload(CustodyPortPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let mut recovered_all: Vec<_> = inputs
        .into_iter()
        .map(CustodyFamilyInput::into_unconsumed_inputs)
        .collect();
    recovered_all.push(resume_payload.into_unconsumed_inputs());

    // Assert
    for recovered in recovered_all {
        assert!(recovered.is_empty());
        assert_eq!(recovered, empty_expected);
    }
} // into_unconsumed_inputs_returns_empty_for_wrapper_free_operations_and_resume_by_key
