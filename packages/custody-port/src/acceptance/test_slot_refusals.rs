//! Unit tests covering pre-decode secret custody/role, secret/single-use byte-length bounds, and pairwise envelope secret-key refusals for [`super::accept_custody`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyInputFormDescriptor, CustodyOperationKind,
    CustodyStagePlanParamsOverrides, DeviceRole, IssuanceCustodyOrigin, RecipientEnvelopeAlgebra,
    build_custody_stage_plan_params,
};

use super::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceParamsOverrides,
    CustodyAcceptancePayloadOverrides, CustodyCompositionRefusal, accept_custody,
    build_custody_acceptance_deps, build_custody_acceptance_params,
    build_custody_acceptance_payload,
};

/// Covers: IW-04, IW-05, CR-07, BRANCH-REFUSE-SECRET-CUSTODY-CLASS-OR-ROLE
/// Contract: accept_custody refuses MemoryOnly secret forms, keystore-managed WrappingKey forms, and Root-only secrets on Reader via DeviceRole::admit_secret_form.
/// Arrange: ProvisionRootAuthority with DecryptedCredential, PieceGroupKey, TrapdoorSetupIntermediate, EphemeralPairingSecret, and WrappingKey forms, plus Reader ProvisionDeviceAndEnvelopeSecrets with HolderSeed.
/// Act: call accept_custody on each payload.
/// Assert: each returns Err(CustodyCompositionRefusal::Declaration) carrying the exact custody-class, wrapping-key, or reader-confinement CustodyDeclarationError.
#[test]
fn refuses_memory_only_wrapping_key_and_root_only_secrets_on_reader() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let root_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let memory_only_cases = [
        (
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 64,
            },
            SecretMaterialKind::DecryptedCredential,
        ),
        (
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::PieceGroupKey,
        ),
        (
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 128,
            },
            SecretMaterialKind::TrapdoorSetupIntermediate,
        ),
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 32,
            },
            SecretMaterialKind::EphemeralPairingSecret,
        ),
    ];
    let wrapping_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        secret_slot_forms: Some(BTreeSet::from([SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }])),
        ..Default::default()
    });
    let reader_params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let reader_seed_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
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
        secret_slot_forms: Some(BTreeSet::from([SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }])),
        ..Default::default()
    });

    // Act
    let memory_only_results: Vec<_> = memory_only_cases
        .into_iter()
        .map(|(secret_form, material_kind)| {
            let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
                secret_slot_forms: Some(BTreeSet::from([secret_form])),
                ..Default::default()
            });
            (
                accept_custody(&deps, root_params.clone(), payload),
                material_kind,
            )
        })
        .collect();
    let wrapping_res = accept_custody(&deps, root_params, wrapping_payload);
    let reader_res = accept_custody(&deps, reader_params, reader_seed_payload);

    // Assert
    for (result, material_kind) in memory_only_results {
        assert_eq!(
            result,
            Err(CustodyCompositionRefusal::Declaration(
                CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden { material_kind }
            ))
        );
    }
    assert_eq!(
        wrapping_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::WrappingKeyManagedByCredentialStore
        ))
    );
    assert_eq!(
        reader_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::RootOnlyMaterialRefusedOnReader {
                material_kind: SecretMaterialKind::HolderSeed,
            }
        ))
    );
} // refuses_memory_only_wrapping_key_and_root_only_secrets_on_reader

/// Covers: IC-05, CR-07, BRANCH-REFUSE-SECRET-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_custody returns SecretByteLengthOutOfBounds when an admitted SecretFormDescriptor declares 0 bytes or more than MAX_SECRET_BYTE_LENGTH bytes.
/// Arrange: ProvisionRootAuthority with HolderSeed of declared_byte_length 0 and MAX_SECRET_BYTE_LENGTH + 1.
/// Act: call accept_custody on both payloads.
/// Assert: both return Err(CustodyCompositionRefusal::SecretByteLengthOutOfBounds) carrying exact form and bounds.
#[test]
fn refuses_secret_byte_length_out_of_bounds() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let zero_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 0,
    };
    let oversized_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: MAX_SECRET_BYTE_LENGTH.saturating_add(1),
    };
    let zero_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        secret_slot_forms: Some(BTreeSet::from([zero_form])),
        ..Default::default()
    });
    let oversized_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        secret_slot_forms: Some(BTreeSet::from([oversized_form])),
        ..Default::default()
    });

    // Act
    let zero_res = accept_custody(&deps, params.clone(), zero_payload);
    let oversized_res = accept_custody(&deps, params, oversized_payload);

    // Assert
    assert_eq!(
        zero_res,
        Err(CustodyCompositionRefusal::SecretByteLengthOutOfBounds {
            secret_form: zero_form,
            min_bytes: MIN_SECRET_BYTE_LENGTH,
            max_bytes: MAX_SECRET_BYTE_LENGTH,
        })
    );
    assert_eq!(
        oversized_res,
        Err(CustodyCompositionRefusal::SecretByteLengthOutOfBounds {
            secret_form: oversized_form,
            min_bytes: MIN_SECRET_BYTE_LENGTH,
            max_bytes: MAX_SECRET_BYTE_LENGTH,
        })
    );
} // refuses_secret_byte_length_out_of_bounds

/// Covers: IW-04, IW-05, CR-07, BRANCH-REFUSE-SINGLE-USE-ISSUANCE-CUSTODY-OR-SCOPE
/// Contract: on StoreErasedRzIssuanceSecret, accept_custody refuses PublicUnscoped, scope-mismatched, and non-IssuanceSecret SingleUseFormDescriptors via admit_erased_rz_single_use_issuance.
/// Arrange: StoreErasedRzIssuanceSecret for Asset-scoped C12MpCat5Asset paired with (1) PublicUnscoped, (2) EntitlementScoped IssuanceSecret, and (3) AssetScoped TrapdoorSetupIntermediate.
/// Act: call accept_custody on all three payloads.
/// Assert: each returns Err(CustodyCompositionRefusal::Declaration) with the exact CustodyDeclarationError variant.
#[test]
fn refuses_invalid_single_use_issuance_custody_or_scope() {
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
    let base_form = CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
        blob_version: CustodyBlobVersion::V1,
        issuance_origin: IssuanceCustodyOrigin::PublisherSeedDerived,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
    };
    let public_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(base_form.clone()),
        single_use_issuance_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 64,
        })),
        ..Default::default()
    });
    let wrong_scope_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(base_form.clone()),
        single_use_issuance_form: Some(Some(SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 1_024,
            },
        })),
        ..Default::default()
    });
    let trapdoor_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(base_form),
        single_use_issuance_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 1_024,
            },
        })),
        ..Default::default()
    });

    // Act
    let public_res = accept_custody(&deps, params.clone(), public_payload);
    let scope_res = accept_custody(&deps, params.clone(), wrong_scope_payload);
    let trapdoor_res = accept_custody(&deps, params, trapdoor_payload);

    // Assert
    assert_eq!(
        public_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::NonSecretSingleUseIssuanceRefused
        ))
    );
    assert_eq!(
        scope_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::IssuanceSingleUseScopeMismatch {
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::EntitlementScope,
            }
        ))
    );
    assert_eq!(
        trapdoor_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::NonIssuanceSecretMaterialInIssuanceSlot {
                actual_kind: SecretMaterialKind::TrapdoorSetupIntermediate,
            }
        ))
    );
} // refuses_invalid_single_use_issuance_custody_or_scope

/// Covers: IC-05, CR-07, BRANCH-REFUSE-SINGLE-USE-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: on StoreErasedRzIssuanceSecret, accept_custody returns SingleUseByteLengthOutOfBounds when an admitted SingleUseFormDescriptor declares 0 bytes or more than MAX_SINGLE_USE_BYTE_LENGTH bytes.
/// Arrange: StoreErasedRzIssuanceSecret with AssetScoped IssuanceSecret of declared_byte_length 0 and MAX_SINGLE_USE_BYTE_LENGTH + 1.
/// Act: call accept_custody on both payloads.
/// Assert: both return Err(CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds) carrying exact form and bounds.
#[test]
fn refuses_single_use_byte_length_out_of_bounds() {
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
    let base_form = CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
        blob_version: CustodyBlobVersion::V1,
        issuance_origin: IssuanceCustodyOrigin::RandomEscrowCustodian,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
    };
    let zero_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 0,
        },
    };
    let oversized_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
        },
    };
    let zero_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(base_form.clone()),
        single_use_issuance_form: Some(Some(zero_form)),
        ..Default::default()
    });
    let oversized_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(base_form),
        single_use_issuance_form: Some(Some(oversized_form)),
        ..Default::default()
    });

    // Act
    let zero_res = accept_custody(&deps, params.clone(), zero_payload);
    let oversized_res = accept_custody(&deps, params, oversized_payload);

    // Assert
    assert_eq!(
        zero_res,
        Err(CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds {
            single_use_form: zero_form,
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
        })
    );
    assert_eq!(
        oversized_res,
        Err(CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds {
            single_use_form: oversized_form,
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
        })
    );
} // refuses_single_use_byte_length_out_of_bounds

/// Covers: IW-04, IW-05, CR-07, BRANCH-REFUSE-PAIRWISE-ENVELOPE-SECRET-KEY-FORM
/// Contract: accept_custody refuses Q17g pairwise ML-KEM decapsulation key forms in envelope_secret_key_forms via RecipientEnvelopeAlgebra::try_from_secret_key_form.
/// Arrange: ProvisionDeviceAndEnvelopeSecrets payloads carrying MlKem1024PairwiseEphemeral and MlKem1024P384PairwiseEphemeral in envelope_secret_key_forms.
/// Act: call accept_custody on both payloads.
/// Assert: both return Err(CustodyCompositionRefusal::Declaration(PairwisePairingAlgebraPersistenceForbidden)) for MlKem1024Pairwise and MlKem1024P384Pairwise.
#[test]
fn refuses_pairwise_envelope_secret_key_forms() {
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
    let base_form = CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
        device_role: DeviceRole::Reader,
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
    };
    let pure_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(base_form.clone()),
        envelope_secret_key_forms: Some(BTreeSet::from([
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        ])),
        ..Default::default()
    });
    let hybrid_payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(base_form),
        envelope_secret_key_forms: Some(BTreeSet::from([
            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
        ])),
        ..Default::default()
    });

    // Act
    let pure_res = accept_custody(&deps, params.clone(), pure_payload);
    let hybrid_res = accept_custody(&deps, params, hybrid_payload);

    // Assert
    assert_eq!(
        pure_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            }
        ))
    );
    assert_eq!(
        hybrid_res,
        Err(CustodyCompositionRefusal::Declaration(
            CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            }
        ))
    );
} // refuses_pairwise_envelope_secret_key_forms
