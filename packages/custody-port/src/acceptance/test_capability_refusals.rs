//! Unit tests covering cross-parameter protection/KDF mismatches and per-capability member refusals for [`super::accept_custody`].

use std::collections::BTreeSet;

use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor, CustodyKdfProfile,
    CustodyMemberDeclarationOverrides, CustodyOperationKind, CustodyRecoveryMode,
    CustodyStagePlanParamsOverrides, DeviceAdmissionCapability, DeviceRole, MultiDeviceCustodyMode,
    RecipientEnvelopeAlgebra, UpgradeVerificationFormOverrides, WrappingKeyProtectionKind,
    build_custody_member_declaration, build_custody_stage_plan_params,
    build_upgrade_verification_form_descriptor,
};

use super::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceParamsOverrides,
    CustodyAcceptancePayloadOverrides, CustodyCompositionRefusal, accept_custody,
    build_custody_acceptance_deps, build_custody_acceptance_params,
    build_custody_acceptance_payload,
};

/// Covers: IC-05, IW-02, BRANCH-REFUSE-WRAPPING-PROTECTION-OR-KDF-MISMATCH
/// Contract: accept_custody returns WrappingProtectionMismatch or KdfProfileMismatch when VerifyAndStageInPlaceUpgrade's protection or KDF profile disagrees with plan_params.
/// Arrange: VerifyAndStageInPlaceUpgrade plan with OsNativeKeystore and Kmac256Sp800_185 paired with (1) HardwareSecurityModule upgrade form and (2) Blake3Keyed upgrade form.
/// Act: call accept_custody on both payloads.
/// Assert: returns Err(WrappingProtectionMismatch) and Err(KdfProfileMismatch) with exact planned and input values.
#[test]
fn refuses_wrapping_protection_and_kdf_mismatches_on_upgrade_form() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let bad_protection_payload =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            input_form: Some(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
                build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides {
                    wrapping_key_protection: Some(
                        WrappingKeyProtectionKind::HardwareSecurityModule,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let bad_kdf_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
            build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides {
                kdf_profile: Some(CustodyKdfProfile::Blake3Keyed),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let protection_res = accept_custody(&deps, params.clone(), bad_protection_payload);
    let kdf_res = accept_custody(&deps, params, bad_kdf_payload);

    // Assert
    assert_eq!(
        protection_res,
        Err(CustodyCompositionRefusal::WrappingProtectionMismatch {
            planned_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            input_protection: WrappingKeyProtectionKind::HardwareSecurityModule,
        })
    );
    assert_eq!(
        kdf_res,
        Err(CustodyCompositionRefusal::KdfProfileMismatch {
            planned_kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            input_kdf_profile: CustodyKdfProfile::Blake3Keyed,
        })
    );
} // refuses_wrapping_protection_and_kdf_mismatches_on_upgrade_form

/// Covers: IC-05, IW-02, BRANCH-REFUSE-UNSUPPORTED-PRINCIPAL-ID-FORM
/// Contract: accept_custody returns UnsupportedPrincipalIdForm when a required PrincipalIdFormDescriptor is absent from supported_principal_id_forms.
/// Arrange: declaration supporting only EvmBytes20 paired with ProvisionRootAuthority requiring ProtocolBytes64.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedPrincipalIdForm { identifier: Keyring, principal_id_form: ProtocolBytes64 }).
#[test]
fn refuses_unsupported_principal_id_form() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_principal_id_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedPrincipalIdForm {
            identifier: CustodyIdentifier::Keyring,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
} // refuses_unsupported_principal_id_form

/// Covers: IC-05, IW-02, IW-05, BRANCH-REFUSE-UNSUPPORTED-SIGNING-SCHEME
/// Contract: accept_custody returns UnsupportedSigningScheme when a required SignatureSchemeId (including MlDsa87 for per-device provisioning) is absent from supported_signing_schemes.
/// Arrange: (1) declaration supporting only MlDsa87 paired with ProvisionRootAuthority requesting Ed25519 under LaunchStageHandshake, and (2) SingleRootOnly declaration supporting only Ed25519 paired with ProvisionDeviceAndEnvelopeSecrets requiring MlDsa87.
/// Act: call accept_custody on both payloads.
/// Assert: returns Err(UnsupportedSigningScheme) for Ed25519 and MlDsa87 respectively.
#[test]
fn refuses_unsupported_signing_scheme_on_root_and_device_provisioning() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let ml_dsa_only_decl = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
        ..Default::default()
    });
    let root_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(ml_dsa_only_decl),
        ..Default::default()
    });
    let ed25519_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            signing_scheme: SignatureSchemeId::Ed25519,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        ..Default::default()
    });

    let ed25519_only_root_decl =
        build_custody_member_declaration(CustodyMemberDeclarationOverrides {
            supported_device_roles: Some(BTreeSet::from([DeviceRole::Root])),
            multi_device_mode: Some(MultiDeviceCustodyMode::SingleRootOnly),
            device_admission: Some(DeviceAdmissionCapability::Disabled),
            supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::Ed25519])),
            supported_recovery_modes: Some(BTreeSet::from([CustodyRecoveryMode::PreserveBindings])),
            ..Default::default()
        });
    let device_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(ed25519_only_root_decl),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
                ..Default::default()
            },
        )),
    });
    let device_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(
            CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
            },
        ),
        ..Default::default()
    });

    // Act
    let root_res = accept_custody(&deps, root_params, ed25519_payload);
    let device_res = accept_custody(&deps, device_params, device_payload);

    // Assert
    assert_eq!(
        root_res,
        Err(CustodyCompositionRefusal::UnsupportedSigningScheme {
            identifier: CustodyIdentifier::Keyring,
            signing_scheme: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        device_res,
        Err(CustodyCompositionRefusal::UnsupportedSigningScheme {
            identifier: CustodyIdentifier::Keyring,
            signing_scheme: SignatureSchemeId::MlDsa87,
        })
    );
} // refuses_unsupported_signing_scheme_on_root_and_device_provisioning

/// Covers: IC-05, IW-02, BRANCH-REFUSE-UNSUPPORTED-HANDSHAKE-COMMITMENT-FORM
/// Contract: accept_custody returns UnsupportedHandshakeCommitmentForm when a required HandshakeKeyCommitmentFormDescriptor is absent from supported_handshake_commitment_forms.
/// Arrange: declaration supporting only PostQuantumOrHybridHandshake paired with ProvisionRootAuthority requiring LaunchStageHandshake.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedHandshakeCommitmentForm { identifier: Keyring, handshake_commitment_form: LaunchStageHandshake }).
#[test]
fn refuses_unsupported_handshake_commitment_form() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_handshake_commitment_forms: Some(BTreeSet::from([
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            CustodyCompositionRefusal::UnsupportedHandshakeCommitmentForm {
                identifier: CustodyIdentifier::Keyring,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            }
        )
    );
} // refuses_unsupported_handshake_commitment_form

/// Covers: IC-05, IW-02, IW-05, BRANCH-REFUSE-UNSUPPORTED-PQ-ANCHOR-FORM
/// Contract: accept_custody returns UnsupportedPqAnchorForm when a required PqKeyCommitmentFormDescriptor is absent from supported_pq_anchor_forms.
/// Arrange: declaration supporting only InitialMlDsa87Anchor paired with ProvisionRootAuthority requiring RotationGuardedMlDsa87.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedPqAnchorForm { identifier: Keyring, pq_anchor_form: RotationGuardedMlDsa87 }).
#[test]
fn refuses_unsupported_pq_anchor_form() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_pq_anchor_forms: Some(BTreeSet::from([
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ])),
        supported_recovery_modes: Some(BTreeSet::from([CustodyRecoveryMode::PreserveBindings])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedPqAnchorForm {
            identifier: CustodyIdentifier::Keyring,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
} // refuses_unsupported_pq_anchor_form

/// Covers: IC-05, IW-02, IW-04, BRANCH-REFUSE-UNSUPPORTED-RECIPIENT-ENVELOPE-ALGEBRA
/// Contract: accept_custody returns UnsupportedRecipientEnvelopeAlgebra when a required RecipientEnvelopeAlgebra from input_form or narrowed envelope_secret_key_forms is absent from supported_recipient_envelope_algebras.
/// Arrange: declaration supporting only ModuleLweCat5 and C12MpCat5Asset paired with (1) ProvisionDeviceAndEnvelopeSecrets carrying ElGamalBn254 in envelope_secret_key_forms, (2) PersistEntitlementEnvelope carrying BonehBoyenBn254AssetElGamal, and (3) VerifyAndStageInPlaceUpgrade declaring ElGamalBls12_381.
/// Act: call accept_custody on all three payloads.
/// Assert: each returns Err(UnsupportedRecipientEnvelopeAlgebra) naming the exact unsupported RecipientEnvelopeAlgebra.
#[test]
fn refuses_unsupported_recipient_envelope_algebra_across_forms_and_slot_observations() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let limited_decl = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_recipient_envelope_algebras: Some(BTreeSet::from([
            RecipientEnvelopeAlgebra::ModuleLweCat5,
        ])),
        supported_upgrade_verification_suites: Some(BTreeSet::from([
            CredentialForm::C12MpCat5Asset,
        ])),
        ..Default::default()
    });

    let device_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(limited_decl.clone()),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
                ..Default::default()
            },
        )),
    });
    let device_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(
            CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
            },
        ),
        envelope_secret_key_forms: Some(BTreeSet::from([
            EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
        ])),
        ..Default::default()
    });

    let persist_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(limited_decl.clone()),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                ..Default::default()
            },
        )),
    });
    let persist_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::PersistEntitlementEnvelope {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
            interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
            envelope_form: EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
        }),
        ..Default::default()
    });

    let upgrade_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(limited_decl),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                ..Default::default()
            },
        )),
    });
    let upgrade_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
            build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides {
                envelope_algebras: Some(BTreeSet::from([
                    EnvelopeAlgebraIdentifier::ModuleLweCat5,
                    EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                ])),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let device_res = accept_custody(&deps, device_params, device_payload);
    let persist_res = accept_custody(&deps, persist_params, persist_payload);
    let upgrade_res = accept_custody(&deps, upgrade_params, upgrade_payload);

    // Assert
    assert_eq!(
        device_res,
        Err(
            CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra {
                identifier: CustodyIdentifier::Keyring,
                recipient_algebra: RecipientEnvelopeAlgebra::ElGamalBn254,
            }
        )
    );
    assert_eq!(
        persist_res,
        Err(
            CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra {
                identifier: CustodyIdentifier::Keyring,
                recipient_algebra: RecipientEnvelopeAlgebra::ElGamalBn254,
            }
        )
    );
    assert_eq!(
        upgrade_res,
        Err(
            CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra {
                identifier: CustodyIdentifier::Keyring,
                recipient_algebra: RecipientEnvelopeAlgebra::ElGamalBls12_381,
            }
        )
    );
} // refuses_unsupported_recipient_envelope_algebra_across_forms_and_slot_observations
