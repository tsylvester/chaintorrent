//! Unit tests covering issuance-secret, publisher-seed, upgrade-verification-suite, and recovery-mode capability refusals for [`super::accept_custody`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor,
    CustodyMemberDeclarationOverrides, CustodyOperationKind, CustodyRecordKind,
    CustodyRecoveryMode, CustodyStagePlanParamsOverrides, DeviceRole, IssuanceCustodyOrigin,
    RecipientEnvelopeAlgebra, UpgradeVerificationFormOverrides, build_custody_member_declaration,
    build_custody_stage_plan_params, build_upgrade_verification_form_descriptor,
};

use super::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceParamsOverrides,
    CustodyAcceptancePayloadOverrides, CustodyCompositionRefusal, accept_custody,
    build_custody_acceptance_deps, build_custody_acceptance_params,
    build_custody_acceptance_payload,
};

/// Covers: IC-05, IW-02, IW-04, BRANCH-REFUSE-UNSUPPORTED-ISSUANCE-SECRET-FORM
/// Contract: accept_custody returns UnsupportedIssuanceSecretForm when StoreErasedRzIssuanceSecret requests an IssuanceSecretFormDescriptor absent from supported_erased_rz_issuance_forms.
/// Arrange: declaration supporting only C12MpCat5Asset issuance paired with StoreErasedRzIssuanceSecret requesting BonehBoyenBls12_381Entitlement.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedIssuanceSecretForm { identifier: Keyring, issuance_secret_form: BonehBoyenBls12_381Entitlement }).
#[test]
fn refuses_unsupported_issuance_secret_form() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_erased_rz_issuance_forms: Some(BTreeSet::from([
            IssuanceSecretFormDescriptor::C12MpCat5Asset,
        ])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                ..Default::default()
            },
        )),
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_origin: IssuanceCustodyOrigin::RandomEscrowCustodian,
            issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedIssuanceSecretForm {
            identifier: CustodyIdentifier::Keyring,
            issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
        })
    );
} // refuses_unsupported_issuance_secret_form

/// Covers: IC-05, IW-02, IW-04, BRANCH-REFUSE-UNSUPPORTED-PUBLISHER-SEED
/// Contract: accept_custody returns PublisherSeedUnsupported when supports_root_publisher_seed is false and StoreErasedRzIssuanceSecret, ReadCustodiedMaterial, ProvisionRootAuthority, or RecoverRootFromHolderSeed requests publisher-seed custody.
/// Arrange: declaration with supports_root_publisher_seed = false paired with all four publisher-seed-requesting payloads.
/// Act: call accept_custody on each payload.
/// Assert: all four return Err(CustodyCompositionRefusal::PublisherSeedUnsupported { identifier: Keyring }).
#[test]
fn refuses_publisher_seed_across_all_requesting_operations_when_unsupported() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let no_pub_decl = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supports_root_publisher_seed: Some(false),
        ..Default::default()
    });
    let pub_secret = BTreeSet::from([SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    }]);

    let store_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(no_pub_decl.clone()),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                ..Default::default()
            },
        )),
    });
    let store_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: CustodyBlobVersion::V1,
            issuance_origin: IssuanceCustodyOrigin::PublisherSeedDerived,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        }),
        ..Default::default()
    });

    let read_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(no_pub_decl.clone()),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
    });
    let read_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            record_kind: CustodyRecordKind::PublisherDerivationSeed,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        ..Default::default()
    });

    let provision_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(no_pub_decl.clone()),
        ..Default::default()
    });
    let provision_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        secret_slot_forms: Some(pub_secret.clone()),
        ..Default::default()
    });

    let recover_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(no_pub_decl),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                ..Default::default()
            },
        )),
    });
    let recover_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        secret_slot_forms: Some(pub_secret),
        ..Default::default()
    });

    // Act
    let results = [
        accept_custody(&deps, store_params, store_payload),
        accept_custody(&deps, read_params, read_payload),
        accept_custody(&deps, provision_params, provision_payload),
        accept_custody(&deps, recover_params, recover_payload),
    ];

    // Assert
    for result in results {
        assert_eq!(
            result,
            Err(CustodyCompositionRefusal::PublisherSeedUnsupported {
                identifier: CustodyIdentifier::Keyring,
            })
        );
    }
} // refuses_publisher_seed_across_all_requesting_operations_when_unsupported

/// Covers: IC-05, IW-02, IW-04, BRANCH-REFUSE-UNSUPPORTED-UPGRADE-VERIFICATION-SUITE
/// Contract: accept_custody returns UnsupportedUpgradeVerificationSuite when a held CredentialForm suite on VerifyAndStageInPlaceUpgrade or PersistEntitlementEnvelope is absent from supported_upgrade_verification_suites.
/// Arrange: declaration supporting ElGamalBls12_381 algebra and BonehBoyenBls12_381Asset suite (excluding BonehBoyenBls12_381Entitlement) paired with both VerifyAndStageInPlaceUpgrade and PersistEntitlementEnvelope targeting BonehBoyenBls12_381Entitlement.
/// Act: call accept_custody on both payloads.
/// Assert: both return Err(CustodyCompositionRefusal::UnsupportedUpgradeVerificationSuite { identifier: Keyring, credential_form: BonehBoyenBls12_381Entitlement }).
#[test]
fn refuses_unsupported_upgrade_verification_suite_on_upgrade_and_entitlement_persist() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_recipient_envelope_algebras: Some(BTreeSet::from([
            RecipientEnvelopeAlgebra::ModuleLweCat5,
            RecipientEnvelopeAlgebra::ElGamalBls12_381,
        ])),
        supported_upgrade_verification_suites: Some(BTreeSet::from([
            CredentialForm::C12MpCat5Asset,
            CredentialForm::BonehBoyenBls12_381Asset,
        ])),
        ..Default::default()
    });

    let upgrade_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration.clone()),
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
                    EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                ])),
                held_envelope_suites: Some(BTreeSet::from([
                    CredentialForm::BonehBoyenBls12_381Entitlement,
                ])),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    let persist_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
                ..Default::default()
            },
        )),
    });
    let persist_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::PersistEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            blob_version: CustodyBlobVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            interval_index_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            envelope_form: EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
        }),
        ..Default::default()
    });

    // Act
    let upgrade_res = accept_custody(&deps, upgrade_params, upgrade_payload);
    let persist_res = accept_custody(&deps, persist_params, persist_payload);

    // Assert
    let expected = Err(
        CustodyCompositionRefusal::UnsupportedUpgradeVerificationSuite {
            identifier: CustodyIdentifier::Keyring,
            credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        },
    );
    assert_eq!(upgrade_res, expected);
    assert_eq!(persist_res, expected);
} // refuses_unsupported_upgrade_verification_suite_on_upgrade_and_entitlement_persist

/// Covers: IC-05, IW-02, IW-05, BRANCH-REFUSE-UNSUPPORTED-RECOVERY-MODE
/// Contract: accept_custody returns UnsupportedRecoveryMode when RecoverRootFromHolderSeed requests a CustodyRecoveryMode absent from supported_recovery_modes.
/// Arrange: declaration supporting only PreserveBindings paired with an ExplicitRotation recovery form carrying MlDsa87 and RotationGuardedMlDsa87.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedRecoveryMode { identifier: Keyring, recovery_mode: ExplicitRotation }).
#[test]
fn refuses_unsupported_recovery_mode() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_recovery_modes: Some(BTreeSet::from([CustodyRecoveryMode::PreserveBindings])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                ..Default::default()
            },
        )),
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            recovery_mode: CustodyRecoveryMode::ExplicitRotation,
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
        Err(CustodyCompositionRefusal::UnsupportedRecoveryMode {
            identifier: CustodyIdentifier::Keyring,
            recovery_mode: CustodyRecoveryMode::ExplicitRotation,
        })
    );
} // refuses_unsupported_recovery_mode
