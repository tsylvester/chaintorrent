//! Unit tests proving non-wire-coded and parameterized closed-set ordering, role confinement, record/branch projections and narrowings, `admit_secret_form`, and `admit_erased_rz_single_use_issuance` in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    AdmittedHandshakeSchemePair, CompensableRefusalTiming, CustodyBlobVersionProgression,
    CustodyDeclarationConformanceCheck, CustodyDeclarationError, CustodyDerivationBranch,
    CustodyDerivationBranchRoleNarrowing, CustodyOperationEffectProfile, CustodyOperationKind,
    CustodyOutputSlot, CustodyRecordKind, CustodyRecordKindRoleNarrowing, CustodyRecoveryMode,
    CustodyRoleTopologySpec, DeviceAdmissionCapability, DeviceRole, IdentifierNameOfFn,
    LaunchStageHandshakeScheme, PqOrHybridHandshakeScheme, ReaderCustodyRecordKind,
    ReaderDerivationBranch, RoleAndFinalityScopedOperationPlan, RoleScopedRecordAndBranch,
    RootOnlyCompensableOperation, SharedCompensableOperation, SharedResumableOperation,
    VerifiedUpgradeRoleBindings, WrappingKeyProtectionKind,
};
use super::mock::{
    CustodyBlobHeaderOverrides, CustodyOutputInheritanceRuleOverrides,
    HeldEnvelopeSuiteFormsOverrides, UpgradeVerificationFormOverrides, build_custody_blob_header,
    build_custody_output_inheritance_rule, build_held_envelope_suite_forms,
    build_upgrade_verification_form_descriptor,
};
use super::mock_plan_and_conformance::{
    CustodyMemberDeclarationOverrides, CustodyStagePlanParamsOverrides,
    build_custody_member_declaration, build_custody_stage_plan_params,
};
use super::test::assert_strictly_ascending_unit_set;

fn assert_strictly_ascending_and_btreeset<T: Clone + Ord + std::fmt::Debug>(ordered: &[T]) {
    assert!(ordered.len() >= 2);
    for pair in ordered.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{:?} must sort before {:?}",
            pair[0],
            pair[1]
        );
    }
    let reversed: Vec<T> = ordered.iter().rev().cloned().collect();
    let collected: Vec<T> = BTreeSet::from_iter(reversed).into_iter().collect();
    assert_eq!(collected.as_slice(), ordered);
}

fn assert_distinct_names<T: Copy>(all: &[T], name_of: IdentifierNameOfFn<T>) {
    let mut seen = BTreeSet::new();
    for &variant in all {
        let spelling = name_of(variant);
        assert!(!spelling.is_empty());
        assert!(seen.insert(spelling));
    }
}

fn secret_form_for_kind(kind: SecretMaterialKind) -> SecretFormDescriptor {
    let declared_byte_length = 32;
    match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

/// Covers: IW-04, IW-05, CR-07, BRANCH-ROLE-ADMITS-HOLDER-SEED-ROOT, BRANCH-ROLE-REFUSES-HOLDER-SEED-READER, BRANCH-RECORD-AND-BRANCH-PROJECTIONS-AND-NARROWINGS
/// Contract: DeviceRole::Root admits holder_seed and all 8 record kinds while DeviceRole::Reader refuses holder_seed and the 5 root-only record kinds; record/branch projections and narrowings match every variant exhaustively.
/// Arrange: all DeviceRole, CustodyRecordKind, ReaderCustodyRecordKind, CustodyDerivationBranch, and ReaderDerivationBranch variants.
/// Act: evaluate admits_holder_seed_and_root_authority, admits_record_kind, requires_root_role, secret_material_kind, is_single_use_material, into_record_kind, into_derivation_branch, and into_role_narrowing.
/// Assert: exact boolean, Option<SecretMaterialKind>, widened identifier, and narrowing arms hold for every variant.
#[test]
fn role_confinement_and_record_branch_projections_hold_exhaustively() {
    // Arrange
    let root = DeviceRole::Root;
    let reader = DeviceRole::Reader;

    // Act & Assert
    assert!(root.admits_holder_seed_and_root_authority());
    assert!(!reader.admits_holder_seed_and_root_authority());
    for record in CustodyRecordKind::ALL {
        assert!(root.admits_record_kind(record));
        assert_eq!(
            reader.admits_record_kind(record),
            !record.requires_root_role()
        );
        assert_eq!(
            record.is_single_use_material(),
            record == CustodyRecordKind::ErasedRzIssuanceSecret
        );
        let expected_material = match record {
            CustodyRecordKind::HolderSeed => Some(SecretMaterialKind::HolderSeed),
            CustodyRecordKind::RootIdentitySigningKey => {
                Some(SecretMaterialKind::IdentitySigningKey)
            }
            CustodyRecordKind::RootPqAnchorKey | CustodyRecordKind::DeviceMlDsa87SignerKey => {
                Some(SecretMaterialKind::PostQuantumAnchorKey)
            }
            CustodyRecordKind::PublisherDerivationSeed => {
                Some(SecretMaterialKind::PublisherDerivationSeed)
            }
            CustodyRecordKind::ErasedRzIssuanceSecret => Some(SecretMaterialKind::IssuanceSecret),
            CustodyRecordKind::RecipientEnvelopeSecret => {
                Some(SecretMaterialKind::RecipientEnvelopeSecret)
            }
            CustodyRecordKind::EntitlementEnvelopeRecord => None,
        };
        assert_eq!(record.secret_material_kind(), expected_material);
        match record.into_role_narrowing() {
            CustodyRecordKindRoleNarrowing::RootOnly(inner) => {
                assert!(inner.requires_root_role());
                assert_eq!(inner, record);
            }
            CustodyRecordKindRoleNarrowing::SharedWithReader(narrowed) => {
                assert!(!record.requires_root_role());
                assert_eq!(narrowed.into_record_kind(), record);
            }
        }
    }
    for reader_record in ReaderCustodyRecordKind::ALL {
        assert!(reader.admits_record_kind(reader_record.into_record_kind()));
    }
    for branch in CustodyDerivationBranch::ALL {
        match branch.into_role_narrowing() {
            CustodyDerivationBranchRoleNarrowing::RootOnly(inner) => {
                assert!(inner.requires_root_role());
                assert_eq!(inner, branch);
            }
            CustodyDerivationBranchRoleNarrowing::SharedWithReader(narrowed) => {
                assert!(!branch.requires_root_role());
                assert_eq!(narrowed.into_derivation_branch(), branch);
            }
        }
    }
} // role_confinement_and_record_branch_projections_hold_exhaustively

/// Covers: IW-04, IW-05, CR-07, BRANCH-ADMIT-SECRET-FORM-REFUSE-MEMORY-ONLY, BRANCH-ADMIT-SECRET-FORM-REFUSE-WRAPPING-KEY-IN-BLOB, BRANCH-ADMIT-SECRET-FORM-REFUSE-ROOT-ONLY-ON-READER, BRANCH-ADMIT-SECRET-FORM-ADMITTED
/// Contract: DeviceRole::admit_secret_form refuses all MemoryOnly material kinds, refuses WrappingKey in blobs, refuses Root-only materials on Reader, and maps admitted CustodyProtected forms to their owning CustodyRecordKind.
/// Arrange: every SecretMaterialKind variant wrapped in a 32-byte SecretFormDescriptor across Root and Reader.
/// Act: invoke DeviceRole::admit_secret_form on every (DeviceRole, SecretMaterialKind) pair.
/// Assert: MemoryOnly kinds return MemoryOnlySecretPersistenceForbidden, WrappingKey returns WrappingKeyManagedByCredentialStore, Root-only kinds on Reader return RootOnlyMaterialRefusedOnReader, and admitted kinds return the exact CustodyRecordKind.
#[test]
fn admit_secret_form_enforces_custody_class_and_role_confinement() {
    // Arrange & Act & Assert
    for kind in SecretMaterialKind::ALL {
        let form = secret_form_for_kind(kind);
        for role in DeviceRole::ALL {
            let outcome = role.admit_secret_form(form);
            if kind.custody_class() == SecretCustodyClass::MemoryOnly {
                assert_eq!(
                    outcome,
                    Err(
                        CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden {
                            material_kind: kind,
                        }
                    )
                );
            } else {
                let expected = match (role, kind) {
                    (_, SecretMaterialKind::WrappingKey) => {
                        Err(CustodyDeclarationError::WrappingKeyManagedByCredentialStore)
                    }
                    (DeviceRole::Root, SecretMaterialKind::HolderSeed) => {
                        Ok(CustodyRecordKind::HolderSeed)
                    }
                    (DeviceRole::Root, SecretMaterialKind::IdentitySigningKey) => {
                        Ok(CustodyRecordKind::RootIdentitySigningKey)
                    }
                    (DeviceRole::Root, SecretMaterialKind::PostQuantumAnchorKey) => {
                        Ok(CustodyRecordKind::RootPqAnchorKey)
                    }
                    (DeviceRole::Root, SecretMaterialKind::PublisherDerivationSeed) => {
                        Ok(CustodyRecordKind::PublisherDerivationSeed)
                    }
                    (DeviceRole::Root, SecretMaterialKind::IssuanceSecret) => {
                        Ok(CustodyRecordKind::ErasedRzIssuanceSecret)
                    }
                    (
                        DeviceRole::Root | DeviceRole::Reader,
                        SecretMaterialKind::RecipientEnvelopeSecret,
                    ) => Ok(CustodyRecordKind::RecipientEnvelopeSecret),
                    (DeviceRole::Reader, SecretMaterialKind::PostQuantumAnchorKey) => {
                        Ok(CustodyRecordKind::DeviceMlDsa87SignerKey)
                    }
                    (
                        DeviceRole::Reader,
                        SecretMaterialKind::HolderSeed
                        | SecretMaterialKind::IdentitySigningKey
                        | SecretMaterialKind::PublisherDerivationSeed
                        | SecretMaterialKind::IssuanceSecret,
                    ) => Err(CustodyDeclarationError::RootOnlyMaterialRefusedOnReader {
                        material_kind: kind,
                    }),
                    (
                        _,
                        SecretMaterialKind::DecryptedCredential
                        | SecretMaterialKind::PieceGroupKey
                        | SecretMaterialKind::VerificationSecret
                        | SecretMaterialKind::CipherState
                        | SecretMaterialKind::EphemeralPairingSecret
                        | SecretMaterialKind::TrapdoorSetupIntermediate
                        | SecretMaterialKind::ProtocolWitness
                        | SecretMaterialKind::DerivedKeyMaterial
                        | SecretMaterialKind::EntropyDraw,
                    ) => Err(
                        CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden {
                            material_kind: kind,
                        },
                    ),
                };
                assert_eq!(outcome, expected);
            }
        }
    }
} // admit_secret_form_enforces_custody_class_and_role_confinement

/// Covers: IW-04, IW-05, CR-07, BRANCH-ADMIT-ERASED-RZ-ISSUANCE-REFUSE-READER, BRANCH-ADMIT-ERASED-RZ-ISSUANCE-REFUSE-NON-SECRET, BRANCH-ADMIT-ERASED-RZ-ISSUANCE-REFUSE-SCOPE-MISMATCH, BRANCH-ADMIT-ERASED-RZ-ISSUANCE-REFUSE-NON-ISSUANCE-MATERIAL, BRANCH-ADMIT-ERASED-RZ-ISSUANCE-ADMITTED
/// Contract: CustodyRecordKind::admit_erased_rz_single_use_issuance refuses Reader role, PublicUnscoped forms, mismatched scopes, and non-IssuanceSecret material (including TrapdoorSetupIntermediate R_Z), admitting only matching Root IssuanceSecret forms.
/// Arrange: asset-scoped and entitlement-scoped IssuanceSecretFormDescriptors paired with Reader, PublicUnscoped, wrong-scope, TrapdoorSetupIntermediate, and valid IssuanceSecret SingleUseFormDescriptors.
/// Act: evaluate CustodyRecordKind::admit_erased_rz_single_use_issuance on each case.
/// Assert: each invalid case returns its exact typed CustodyDeclarationError variant and valid Root cases return Ok(secret_form).
#[test]
fn admit_erased_rz_single_use_issuance_enforces_role_scope_and_material_kind() {
    // Arrange
    let asset_issuance = IssuanceSecretFormDescriptor::C12MpCat5Asset;
    let entitlement_issuance = IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement;
    let valid_secret = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: 64,
    };
    let trapdoor_secret = SecretFormDescriptor::TrapdoorSetupIntermediate {
        declared_byte_length: 64,
    };

    // Act
    let reader_refused = CustodyRecordKind::admit_erased_rz_single_use_issuance(
        DeviceRole::Reader,
        SingleUseFormDescriptor::AssetScoped {
            secret_form: valid_secret,
        },
        asset_issuance,
    );
    let public_refused = CustodyRecordKind::admit_erased_rz_single_use_issuance(
        DeviceRole::Root,
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
        asset_issuance,
    );
    let scope_mismatch = CustodyRecordKind::admit_erased_rz_single_use_issuance(
        DeviceRole::Root,
        SingleUseFormDescriptor::AssetScoped {
            secret_form: valid_secret,
        },
        entitlement_issuance,
    );
    let trapdoor_refused = CustodyRecordKind::admit_erased_rz_single_use_issuance(
        DeviceRole::Root,
        SingleUseFormDescriptor::AssetScoped {
            secret_form: trapdoor_secret,
        },
        asset_issuance,
    );
    let admitted = CustodyRecordKind::admit_erased_rz_single_use_issuance(
        DeviceRole::Root,
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: valid_secret,
        },
        entitlement_issuance,
    );

    // Assert
    assert_eq!(
        reader_refused,
        Err(CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
            record_kind: CustodyRecordKind::ErasedRzIssuanceSecret,
        })
    );
    assert_eq!(
        public_refused,
        Err(CustodyDeclarationError::NonSecretSingleUseIssuanceRefused)
    );
    assert_eq!(
        scope_mismatch,
        Err(CustodyDeclarationError::IssuanceSingleUseScopeMismatch {
            expected_scope: SingleUseScope::EntitlementScope,
            actual_scope: SingleUseScope::AssetScope,
        })
    );
    assert_eq!(
        trapdoor_refused,
        Err(
            CustodyDeclarationError::NonIssuanceSecretMaterialInIssuanceSlot {
                actual_kind: SecretMaterialKind::TrapdoorSetupIntermediate,
            }
        )
    );
    assert_eq!(admitted, Ok(valid_secret));
} // admit_erased_rz_single_use_issuance_enforces_role_scope_and_material_kind

/// Covers: IW-02, IW-04, IW-05, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING
/// Contract: non-wire-coded unit closed sets and parameterized sums/records sort deterministically across all variants, single-field differences, and BTreeSet insertion, and expose distinct spellings on all seven non-wire-coded sets.
/// Arrange: ALL arrays for all seven non-wire-coded unit closed sets plus variant-ordered and single-field-differing sequences across parameterized sums and value structs.
/// Act: compare adjacent items, insert reversed sequences into BTreeSet, and check distinct name() spellings across all seven non-wire-coded unit closed sets.
/// Assert: every non-wire-coded ALL slice and parameterized sequence matches BTreeSet order strictly and every non-wire-coded set exposes distinct spellings.
#[test]
fn non_wire_coded_sets_and_parameterized_records_order_deterministically() {
    // Arrange
    let header_a = build_custody_blob_header(CustodyBlobHeaderOverrides::default());
    let header_b = build_custody_blob_header(CustodyBlobHeaderOverrides {
        wrapping_key_generation: Some(2),
        ..Default::default()
    });
    let upgrade_a =
        build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides::default());
    let upgrade_b = build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides {
        wrapping_key_protection: Some(WrappingKeyProtectionKind::HardwareSecurityModule),
        ..Default::default()
    });
    let plan_a = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let plan_b = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        admits_crash_repetition: Some(true),
        ..Default::default()
    });
    let decl_a = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supports_root_publisher_seed: Some(false),
        ..Default::default()
    });
    let decl_b = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supports_root_publisher_seed: Some(true),
        ..Default::default()
    });

    // Act & Assert
    assert_strictly_ascending_unit_set(&PqOrHybridHandshakeScheme::ALL);
    assert_distinct_names(
        &PqOrHybridHandshakeScheme::ALL,
        PqOrHybridHandshakeScheme::name,
    );
    assert_strictly_ascending_unit_set(&LaunchStageHandshakeScheme::ALL);
    assert_distinct_names(
        &LaunchStageHandshakeScheme::ALL,
        LaunchStageHandshakeScheme::name,
    );
    assert_strictly_ascending_unit_set(&RootOnlyCompensableOperation::ALL);
    assert_distinct_names(
        &RootOnlyCompensableOperation::ALL,
        RootOnlyCompensableOperation::name,
    );
    assert_strictly_ascending_unit_set(&SharedCompensableOperation::ALL);
    assert_distinct_names(
        &SharedCompensableOperation::ALL,
        SharedCompensableOperation::name,
    );
    assert_strictly_ascending_unit_set(&SharedResumableOperation::ALL);
    assert_distinct_names(
        &SharedResumableOperation::ALL,
        SharedResumableOperation::name,
    );
    assert_strictly_ascending_unit_set(&CustodyBlobVersionProgression::ALL);
    assert_eq!(
        CustodyBlobVersionProgression::ALL.map(CustodyBlobVersionProgression::name),
        ["v1_to_v1"]
    );
    assert_strictly_ascending_unit_set(&CustodyDeclarationConformanceCheck::ALL);
    assert_eq!(
        CustodyDeclarationConformanceCheck::ALL.map(CustodyDeclarationConformanceCheck::name),
        [
            "blob_header_valid_round_trip",
            "blob_header_deterministic_reencode",
            "blob_header_malformed_rejected",
            "identifier_boundary_round_trip",
            "role_and_memory_only_confinement",
        ]
    );
    assert_strictly_ascending_and_btreeset(&[
        CustodyRecordKindRoleNarrowing::RootOnly(CustodyRecordKind::HolderSeed),
        CustodyRecordKindRoleNarrowing::RootOnly(CustodyRecordKind::RootIdentitySigningKey),
        CustodyRecordKindRoleNarrowing::SharedWithReader(
            ReaderCustodyRecordKind::DeviceMlDsa87Signer,
        ),
    ]);
    assert_strictly_ascending_and_btreeset(&[
        CustodyDerivationBranchRoleNarrowing::RootOnly(CustodyDerivationBranch::ControlAuthority),
        CustodyDerivationBranchRoleNarrowing::RootOnly(CustodyDerivationBranch::PublisherIssuance),
        CustodyDerivationBranchRoleNarrowing::SharedWithReader(
            ReaderDerivationBranch::EnvelopeSecrets,
        ),
    ]);
    assert_strictly_ascending_and_btreeset(&[
        RoleScopedRecordAndBranch::Root {
            record_kind: CustodyRecordKind::HolderSeed,
            derivation_branch: CustodyDerivationBranch::ControlAuthority,
        },
        RoleScopedRecordAndBranch::Root {
            record_kind: CustodyRecordKind::HolderSeed,
            derivation_branch: CustodyDerivationBranch::EnvelopeSecrets,
        },
        RoleScopedRecordAndBranch::Reader {
            record_kind: ReaderCustodyRecordKind::DeviceMlDsa87Signer,
            derivation_branch: ReaderDerivationBranch::EnvelopeSecrets,
        },
    ]);
    assert_strictly_ascending_and_btreeset(&[
        AdmittedHandshakeSchemePair::PostQuantumOrHybrid(PqOrHybridHandshakeScheme::MlDsa87),
        AdmittedHandshakeSchemePair::PostQuantumOrHybrid(PqOrHybridHandshakeScheme::MlDsa65),
        AdmittedHandshakeSchemePair::LaunchStage(LaunchStageHandshakeScheme::Ed25519),
        AdmittedHandshakeSchemePair::AnySigner(SignatureSchemeId::Secp256k1),
    ]);
    assert_strictly_ascending_and_btreeset(&[
        CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect,
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::PreEffectOnly,
        },
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::MayFollowProvisionalEffect,
        },
        CustodyOperationEffectProfile::IrreversibleResumable,
    ]);
    assert_strictly_ascending_and_btreeset(&[
        RoleAndFinalityScopedOperationPlan::ReadOnly {
            device_role: DeviceRole::Root,
        },
        RoleAndFinalityScopedOperationPlan::ReadOnly {
            device_role: DeviceRole::Reader,
        },
        RoleAndFinalityScopedOperationPlan::RootCompensable {
            operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        RoleAndFinalityScopedOperationPlan::SharedCompensable {
            device_role: DeviceRole::Reader,
            operation: SharedCompensableOperation::PersistEntitlementEnvelope,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        RoleAndFinalityScopedOperationPlan::SharedResumable {
            device_role: DeviceRole::Reader,
            operation: SharedResumableOperation::FinalizeVerifiedUpgrade,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
    ]);
    assert_strictly_ascending_and_btreeset(&[
        VerifiedUpgradeRoleBindings::Root {
            handshake_scheme: AdmittedHandshakeSchemePair::PostQuantumOrHybrid(
                PqOrHybridHandshakeScheme::MlDsa87,
            ),
            pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
        VerifiedUpgradeRoleBindings::Root {
            handshake_scheme: AdmittedHandshakeSchemePair::PostQuantumOrHybrid(
                PqOrHybridHandshakeScheme::MlDsa87,
            ),
            pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        VerifiedUpgradeRoleBindings::Reader {
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        },
    ]);
    assert_strictly_ascending_and_btreeset(&[
        CustodyRoleTopologySpec::RootSingleDevice {
            device_admission: DeviceAdmissionCapability::Disabled,
            primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            additional_issuance_forms: BTreeSet::new(),
            primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            additional_pq_anchor_forms: BTreeSet::new(),
            primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
            additional_recovery_modes: BTreeSet::new(),
            supports_root_publisher_seed: false,
            primary_operation: CustodyOperationKind::ProvisionRootAuthority,
            additional_operations: BTreeSet::new(),
        },
        CustodyRoleTopologySpec::RootSingleDevice {
            device_admission: DeviceAdmissionCapability::Disabled,
            primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            additional_issuance_forms: BTreeSet::new(),
            primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            additional_pq_anchor_forms: BTreeSet::new(),
            primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
            additional_recovery_modes: BTreeSet::new(),
            supports_root_publisher_seed: true,
            primary_operation: CustodyOperationKind::ProvisionRootAuthority,
            additional_operations: BTreeSet::new(),
        },
        CustodyRoleTopologySpec::RootAndPairedReaders {
            primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            additional_issuance_forms: BTreeSet::new(),
            primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            additional_pq_anchor_forms: BTreeSet::new(),
            primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
            additional_recovery_modes: BTreeSet::new(),
            supports_root_publisher_seed: false,
            primary_operation: CustodyOperationKind::ProvisionRootAuthority,
            additional_operations: BTreeSet::new(),
        },
        CustodyRoleTopologySpec::ReaderOnly {
            primary_shared_compensable:
                SharedCompensableOperation::ProvisionDeviceAndEnvelopeSecrets,
            additional_shared_compensable: BTreeSet::new(),
            shared_resumable_operations: BTreeSet::new(),
            supports_read_operation: true,
        },
    ]);
    assert_strictly_ascending_and_btreeset(&[
        build_held_envelope_suite_forms(HeldEnvelopeSuiteFormsOverrides::default()),
        build_held_envelope_suite_forms(HeldEnvelopeSuiteFormsOverrides {
            transient_memory_only_credential_form: Some(
                CredentialProductFormDescriptor::C12MpCat3Asset,
            ),
            ..Default::default()
        }),
    ]);
    assert_strictly_ascending_and_btreeset(&[
        build_custody_output_inheritance_rule(CustodyOutputInheritanceRuleOverrides::default()),
        build_custody_output_inheritance_rule(CustodyOutputInheritanceRuleOverrides {
            output_slot: Some(CustodyOutputSlot::HandshakeCommitment),
            ..Default::default()
        }),
    ]);
    assert_strictly_ascending_and_btreeset(&[header_a, header_b]);
    assert_strictly_ascending_and_btreeset(&[upgrade_a, upgrade_b]);
    assert_strictly_ascending_and_btreeset(&[plan_a, plan_b]);
    assert_strictly_ascending_and_btreeset(&[decl_a, decl_b]);
} // non_wire_coded_sets_and_parameterized_records_order_deterministically
