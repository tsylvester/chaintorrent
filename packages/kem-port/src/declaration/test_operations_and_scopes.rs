//! Unit tests covering `KemOperation`, `KemSupportedScopes`, `KemCollaboratorSet`, `KemCollaboratorProfile`, and `KemOutputSlot` projections.

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{IdentityScope, WitnessOrigin};
use protocol_products::delivery_statements::DeliveryPurpose;

use super::interface::{
    KemCollaboratorProfile, KemCollaboratorSet, KemOperation, KemOutputSlot, KemSupportedScopes,
};

/// Covers: CD-08, CR-08, BRANCH-KEM-OPERATION-PURPOSE-AND-WITNESS-PROJECTIONS, BRANCH-KEM-OPERATION-SINGLE-USE-COMMIT-MODE
/// Contract: KemOperation projects purpose requirements, witness origins, single-use input consumption, purpose admissions, and single-use commit modes across all five operations and four delivery purposes.
/// Arrange: all five closed KemOperation variants and all four closed DeliveryPurpose variants.
/// Act: evaluate requires_delivery_purpose, expected_witness_origin, consumes_single_use_input, admits_delivery_purpose, and single_use_commit_mode_for_purpose across all (operation, purpose) pairs.
/// Assert: Issue admits solely Mint/Replacement under OutputEmission with MintIssuance origin, Reissue admits Resale under OutputEmission and Grant under HolderAssistedGrantEmission with TransferReissue origin, and Setup/Encapsulate/Decapsulate require no purpose and return None commit modes.
#[test]
fn kem_operation_projects_purpose_requirements_witness_origins_and_single_use_commit_modes() {
    // Arrange
    let non_purpose_ops = [
        KemOperation::Setup,
        KemOperation::Encapsulate,
        KemOperation::Decapsulate,
    ];

    // Act
    let grant_commit_mode =
        KemOperation::Reissue.single_use_commit_mode_for_purpose(DeliveryPurpose::Grant);
    let resale_commit_mode =
        KemOperation::Reissue.single_use_commit_mode_for_purpose(DeliveryPurpose::Resale);

    // Assert
    for op in non_purpose_ops {
        assert!(!op.requires_delivery_purpose());
        assert_eq!(op.expected_witness_origin(), None);
        assert!(!op.consumes_single_use_input());
        for purpose in DeliveryPurpose::ALL {
            assert!(!op.admits_delivery_purpose(purpose));
            assert_eq!(op.single_use_commit_mode_for_purpose(purpose), None);
        }
    }

    assert!(KemOperation::Issue.requires_delivery_purpose());
    assert_eq!(
        KemOperation::Issue.expected_witness_origin(),
        Some(WitnessOrigin::MintIssuance)
    );
    assert!(KemOperation::Issue.consumes_single_use_input());
    assert!(KemOperation::Issue.admits_delivery_purpose(DeliveryPurpose::Mint));
    assert!(KemOperation::Issue.admits_delivery_purpose(DeliveryPurpose::Replacement));
    assert!(!KemOperation::Issue.admits_delivery_purpose(DeliveryPurpose::Resale));
    assert!(!KemOperation::Issue.admits_delivery_purpose(DeliveryPurpose::Grant));
    assert_eq!(
        KemOperation::Issue.single_use_commit_mode_for_purpose(DeliveryPurpose::Mint),
        Some(SingleUseCommitMode::OutputEmission)
    );
    assert_eq!(
        KemOperation::Issue.single_use_commit_mode_for_purpose(DeliveryPurpose::Replacement),
        Some(SingleUseCommitMode::OutputEmission)
    );
    assert_eq!(
        KemOperation::Issue.single_use_commit_mode_for_purpose(DeliveryPurpose::Resale),
        None
    );
    assert_eq!(
        KemOperation::Issue.single_use_commit_mode_for_purpose(DeliveryPurpose::Grant),
        None
    );

    assert!(KemOperation::Reissue.requires_delivery_purpose());
    assert_eq!(
        KemOperation::Reissue.expected_witness_origin(),
        Some(WitnessOrigin::TransferReissue)
    );
    assert!(KemOperation::Reissue.consumes_single_use_input());
    assert!(!KemOperation::Reissue.admits_delivery_purpose(DeliveryPurpose::Mint));
    assert!(!KemOperation::Reissue.admits_delivery_purpose(DeliveryPurpose::Replacement));
    assert!(KemOperation::Reissue.admits_delivery_purpose(DeliveryPurpose::Resale));
    assert!(KemOperation::Reissue.admits_delivery_purpose(DeliveryPurpose::Grant));
    assert_eq!(
        KemOperation::Reissue.single_use_commit_mode_for_purpose(DeliveryPurpose::Mint),
        None
    );
    assert_eq!(
        KemOperation::Reissue.single_use_commit_mode_for_purpose(DeliveryPurpose::Replacement),
        None
    );
    assert_eq!(
        resale_commit_mode,
        Some(SingleUseCommitMode::OutputEmission)
    );
    assert_eq!(
        grant_commit_mode,
        Some(SingleUseCommitMode::HolderAssistedGrantEmission)
    );
} // kem_operation_projects_purpose_requirements_witness_origins_and_single_use_commit_modes

/// Covers: CD-08, S32, BRANCH-SUPPORTED-SCOPES-SLICE-AND-ADMISSION, BRANCH-SUPPORTED-SCOPES-HOLDER-GRANT-ADMITTED, BRANCH-SUPPORTED-SCOPES-HOLDER-GRANT-REFUSED
/// Contract: KemSupportedScopes projects static IdentityScope slices, admits only member scopes, and admits holder-assisted grants solely for IdentityScope::Asset on Asset-supporting profiles.
/// Arrange: AssetOnly, EntitlementOnly, and AssetAndEntitlement alongside IdentityScope::Asset and IdentityScope::Entitlement.
/// Act: evaluate as_slice, admits_scope, and admits_holder_assisted_grant_for_scope across all six (profile, scope) pairs.
/// Assert: slices and scope admissions match each profile, Asset grants succeed on AssetOnly and AssetAndEntitlement, and Entitlement or unsupported-scope grants return false.
#[test]
fn kem_supported_scopes_projects_slices_scope_admission_and_holder_grant_gating() {
    // Arrange
    let asset_only = KemSupportedScopes::AssetOnly;
    let entitlement_only = KemSupportedScopes::EntitlementOnly;
    let both = KemSupportedScopes::AssetAndEntitlement;

    // Act
    let asset_only_slice = asset_only.as_slice();
    let entitlement_only_slice = entitlement_only.as_slice();
    let both_slice = both.as_slice();

    // Assert
    assert_eq!(asset_only_slice, &[IdentityScope::Asset]);
    assert_eq!(entitlement_only_slice, &[IdentityScope::Entitlement]);
    assert_eq!(
        both_slice,
        &[IdentityScope::Asset, IdentityScope::Entitlement]
    );

    assert!(asset_only.admits_scope(IdentityScope::Asset));
    assert!(!asset_only.admits_scope(IdentityScope::Entitlement));
    assert!(!entitlement_only.admits_scope(IdentityScope::Asset));
    assert!(entitlement_only.admits_scope(IdentityScope::Entitlement));
    assert!(both.admits_scope(IdentityScope::Asset));
    assert!(both.admits_scope(IdentityScope::Entitlement));

    assert!(asset_only.admits_holder_assisted_grant_for_scope(IdentityScope::Asset));
    assert!(!asset_only.admits_holder_assisted_grant_for_scope(IdentityScope::Entitlement));
    assert!(!entitlement_only.admits_holder_assisted_grant_for_scope(IdentityScope::Asset));
    assert!(!entitlement_only.admits_holder_assisted_grant_for_scope(IdentityScope::Entitlement));
    assert!(both.admits_holder_assisted_grant_for_scope(IdentityScope::Asset));
    assert!(!both.admits_holder_assisted_grant_for_scope(IdentityScope::Entitlement));
} // kem_supported_scopes_projects_slices_scope_admission_and_holder_grant_gating

/// Covers: CR-08, S32, BRANCH-COLLABORATOR-SET-AND-PROFILE-PROJECTIONS
/// Contract: KemCollaboratorSet and KemCollaboratorProfile project lattice/pairing collaborator usage and carry pairing hash-to-scalar and Fp12 target-group identifiers strictly on pairing-backed variants.
/// Arrange: all three KemCollaboratorSet variants and LatticeXofOnly, ClassicalPairing, and DualCombiner KemCollaboratorProfile variants.
/// Act: evaluate uses_lattice_xof, uses_pairing_and_hash_to_scalar, collaborator_set, hash_to_scalar, and target_group_encoding.
/// Assert: LatticeXofOnly returns None for pairing collaborators while ClassicalPairing and DualCombiner return their exact Some(hash_to_scalar) and Some(target_group_encoding) identifiers.
#[test]
fn kem_collaborator_set_and_profile_project_lattice_and_pairing_collaborators() {
    // Arrange
    let lattice_profile = KemCollaboratorProfile::LatticeXofOnly;
    let classical_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
    };
    let dual_profile = KemCollaboratorProfile::DualCombiner {
        hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };

    // Act
    let lattice_hash = lattice_profile.hash_to_scalar();
    let classical_hash = classical_profile.hash_to_scalar();
    let dual_hash = dual_profile.hash_to_scalar();

    // Assert
    assert!(KemCollaboratorSet::LatticeXof.uses_lattice_xof());
    assert!(!KemCollaboratorSet::LatticeXof.uses_pairing_and_hash_to_scalar());
    assert!(!KemCollaboratorSet::PairingAndHashToScalar.uses_lattice_xof());
    assert!(KemCollaboratorSet::PairingAndHashToScalar.uses_pairing_and_hash_to_scalar());
    assert!(KemCollaboratorSet::DualLatticeAndPairing.uses_lattice_xof());
    assert!(KemCollaboratorSet::DualLatticeAndPairing.uses_pairing_and_hash_to_scalar());

    assert_eq!(
        lattice_profile.collaborator_set(),
        KemCollaboratorSet::LatticeXof
    );
    assert_eq!(lattice_hash, None);
    assert_eq!(lattice_profile.target_group_encoding(), None);

    assert_eq!(
        classical_profile.collaborator_set(),
        KemCollaboratorSet::PairingAndHashToScalar
    );
    assert_eq!(classical_hash, Some(SuiteHashToScalarIdentifier::Keccak256));
    assert_eq!(
        classical_profile.target_group_encoding(),
        Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197)
    );

    assert_eq!(
        dual_profile.collaborator_set(),
        KemCollaboratorSet::DualLatticeAndPairing
    );
    assert_eq!(dual_hash, Some(SuiteHashToScalarIdentifier::CShake256Wide));
    assert_eq!(
        dual_profile.target_group_encoding(),
        Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537)
    );
} // kem_collaborator_set_and_profile_project_lattice_and_pairing_collaborators

/// Covers: CR-08, BRANCH-OUTPUT-SLOT-CUSTODY-AND-SINGLE-USE-PROJECTIONS
/// Contract: KemOutputSlot classifies every closed output slot's SecretMaterialKind, SecretCustodyClass, and single-use wrapper custody requirement.
/// Arrange: independent expected classification table across all nine closed KemOutputSlot variants.
/// Act: evaluate secret_material_kind, secret_custody_class, and carries_single_use_wrapper on every KemOutputSlot variant.
/// Assert: public outputs map to (None, None, false), issuance secrets map to (IssuanceSecret, CustodyProtected, true), credentials map to (DecryptedCredential, MemoryOnly, false), and witness/encapsulated-key outputs map to MemoryOnly single-use secrets.
#[test]
fn kem_output_slot_projects_secret_material_kind_custody_class_and_single_use_wrapping() {
    // Arrange
    let cases = [
        (KemOutputSlot::ParameterSet, None, None, false),
        (
            KemOutputSlot::IssuanceSecret,
            Some(SecretMaterialKind::IssuanceSecret),
            Some(SecretCustodyClass::CustodyProtected),
            true,
        ),
        (KemOutputSlot::ParameterSetDigest, None, None, false),
        (
            KemOutputSlot::RetainedIssuanceSecret,
            Some(SecretMaterialKind::IssuanceSecret),
            Some(SecretCustodyClass::CustodyProtected),
            true,
        ),
        (
            KemOutputSlot::IssuedCredential,
            Some(SecretMaterialKind::DecryptedCredential),
            Some(SecretCustodyClass::MemoryOnly),
            false,
        ),
        (
            KemOutputSlot::ReissuedCredential,
            Some(SecretMaterialKind::DecryptedCredential),
            Some(SecretCustodyClass::MemoryOnly),
            false,
        ),
        (
            KemOutputSlot::ReissueWitness,
            Some(SecretMaterialKind::ProtocolWitness),
            Some(SecretCustodyClass::MemoryOnly),
            true,
        ),
        (KemOutputSlot::Capsule, None, None, false),
        (
            KemOutputSlot::EncapsulatedKey,
            Some(SecretMaterialKind::DerivedKeyMaterial),
            Some(SecretCustodyClass::MemoryOnly),
            true,
        ),
    ];

    // Act
    let count = cases.len();

    // Assert
    assert_eq!(count, KemOutputSlot::ALL.len());
    for (slot, expected_kind, expected_class, expected_single_use) in cases {
        let label = slot.name();
        assert_eq!(slot.secret_material_kind(), expected_kind, "{label}");
        assert_eq!(slot.secret_custody_class(), expected_class, "{label}");
        assert_eq!(
            slot.carries_single_use_wrapper(),
            expected_single_use,
            "{label}"
        );
    }
} // kem_output_slot_projects_secret_material_kind_custody_class_and_single_use_wrapping
