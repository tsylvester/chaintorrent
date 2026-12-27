//! Fixed protocol/posture constants, inner-family expectations, declaration bundle, four-slot declaration and inner-verification signature types, and secret-free error surface for [`super`].

use cas_port::declaration::{
    CasCiphertextIsolationForm, CasHitAccessBoundaryForm, CasIdentifier, CasMemberDeclaration,
    CasOperationKind, CasRootFormDescriptor, CasSymlinkPolicyForm,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingIdentifier, HashingMemberDeclaration, HashingSecurityTier,
};
use package_host_port::declaration::{
    DistTagsTrustClass, MetadataStorePolicy, PackageHostAuthorityScope, PackageHostCrashRepetition,
    PackageHostDeclarationError, PackageHostEffectPosture, PackageHostIdentifier,
    PackageHostInnerSelection, PackageHostMemberDeclaration, PackageNamespaceIdentifier,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use storage_port::declaration::{
    StorageDeclaration, StorageIdentifier, StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::NpmPackageHostSettings;

/// Fixed package-host family member identifier for `adapter-package-host-npm` (`PR-01`).
pub const NPM_PACKAGE_HOST_MEMBER_IDENTIFIER: PackageHostIdentifier = PackageHostIdentifier::Npm;

/// Fixed package namespace served by `adapter-package-host-npm` (`PR-01`).
pub const NPM_PACKAGE_HOST_NAMESPACE: PackageNamespaceIdentifier = PackageNamespaceIdentifier::Npm;

/// Fixed read-only least-authority capability scope for `adapter-package-host-npm` (`XA-02`).
pub const NPM_PACKAGE_HOST_AUTHORITY_SCOPE: PackageHostAuthorityScope =
    PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe;

/// Fixed zero local metadata-store portability policy for `adapter-package-host-npm` (`PR-09`).
pub const NPM_PACKAGE_HOST_METADATA_STORE_POLICY: MetadataStorePolicy =
    MetadataStorePolicy::ZeroLocalMetadataStore;

/// Fixed mutable upstream `dist-tags` trust classification for `adapter-package-host-npm` (`PR-09`).
pub const NPM_PACKAGE_HOST_DIST_TAGS_TRUST: DistTagsTrustClass =
    DistTagsTrustClass::BestEffortMutableSourceState;

/// Fixed read-only non-irreversible effect posture for `adapter-package-host-npm` (`XA-02`).
pub const NPM_PACKAGE_HOST_EFFECT_POSTURE: PackageHostEffectPosture =
    PackageHostEffectPosture::ReadOnlyNonIrreversible;

/// Fixed safe read-only repeatable crash-repetition posture for `adapter-package-host-npm` (`XA-02`).
pub const NPM_PACKAGE_HOST_CRASH_REPETITION: PackageHostCrashRepetition =
    PackageHostCrashRepetition::SafeReadOnlyRepeatable;

/// Fixed acyclic upstream inner family selections wired into `adapter-package-host-npm` (`XA-01`, `XA-02`).
pub const NPM_PACKAGE_HOST_INNER_SELECTIONS: [PackageHostInnerSelection; 3] = [
    PackageHostInnerSelection::Hashing,
    PackageHostInnerSelection::Storage,
    PackageHostInnerSelection::Cas,
];

/// Fixed inner-family capability expectations required of `hashing-port`, `storage-port`, and `cas-port` ahead of DAG fold admission (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-INNER-EXPECTATIONS-FIXED-AND-ACCESSORS
/// // Contract: NpmPackageHostInnerExpectations::fixed() fixes Option C1 hashing, Resolutions V1 ReadSnapshot storage, and zero-symlink local CAS expectations.
/// // Arrange: none.
/// // Act: construct NpmPackageHostInnerExpectations::fixed() and read all eleven accessors.
/// // Assert: every accessor matches the declared fixed protocol descriptor.
/// use adapter_package_host_npm::declaration::NpmPackageHostInnerExpectations;
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasHitAccessBoundaryForm, CasOperationKind,
///     CasRootFormDescriptor, CasSymlinkPolicyForm,
/// };
/// use hashing_port::declaration::{HashingByteInputRole, HashingSecurityTier};
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
/// };
/// use storage_port::declaration::{
///     StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
/// };
///
/// // Arrange
/// let expected_table = StorageTableSchemaForm::Resolutions {
///     schema_version: StorageSchemaVersion::V1,
/// };
///
/// // Act
/// let expectations = NpmPackageHostInnerExpectations::fixed();
///
/// // Assert
/// assert_eq!(
///     expectations.required_hashing_commitment_scheme(),
///     CommitmentSchemeId::CtMerkle512_4kV1
/// );
/// assert_eq!(
///     expectations.required_hashing_disclosure_mode(),
///     PlaintextRootDisclosureMode::Public
/// );
/// assert_eq!(
///     expectations.required_hashing_byte_input_role(),
///     HashingByteInputRole::AsServedPlaintext
/// );
/// assert_eq!(
///     expectations.required_hashing_security_tier(),
///     HashingSecurityTier::PostQuantumCategory5
/// );
/// assert_eq!(expectations.required_storage_table_schema(), expected_table);
/// assert_eq!(
///     expectations.required_storage_transaction_form(),
///     StorageTransactionForm::ReadSnapshot {
///         table_schema: expected_table,
///     }
/// );
/// assert_eq!(
///     expectations.required_cas_root_form(),
///     CasRootFormDescriptor::CtMerkle512PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }
/// );
/// assert_eq!(expectations.required_cas_operation(), CasOperationKind::ServeHit);
/// assert_eq!(
///     expectations.required_cas_symlink_policy(),
///     CasSymlinkPolicyForm::ZeroSymlinks
/// );
/// assert_eq!(
///     expectations.required_cas_ciphertext_isolation(),
///     CasCiphertextIsolationForm::IndependentFromSeedHostObligations
/// );
/// assert_eq!(
///     expectations.required_cas_hit_access_boundary(),
///     CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmPackageHostInnerExpectations {
    pub(super) required_hashing_commitment_scheme: CommitmentSchemeId,
    pub(super) required_hashing_disclosure_mode: PlaintextRootDisclosureMode,
    pub(super) required_hashing_byte_input_role: HashingByteInputRole,
    pub(super) required_hashing_security_tier: HashingSecurityTier,
    pub(super) required_storage_table_schema: StorageTableSchemaForm,
    pub(super) required_storage_transaction_form: StorageTransactionForm,
    pub(super) required_cas_root_form: CasRootFormDescriptor,
    pub(super) required_cas_operation: CasOperationKind,
    pub(super) required_cas_symlink_policy: CasSymlinkPolicyForm,
    pub(super) required_cas_ciphertext_isolation: CasCiphertextIsolationForm,
    pub(super) required_cas_hit_access_boundary: CasHitAccessBoundaryForm,
}

/// Owned validated pre-fold declaration bundle sealing the static [`PackageHostMemberDeclaration`], fixed [`NpmPackageHostInnerExpectations`], and admitted [`NpmPackageHostSettings`] (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmPackageHostDeclarationBundle {
    pub(super) member_declaration: PackageHostMemberDeclaration,
    pub(super) inner_expectations: NpmPackageHostInnerExpectations,
    pub(super) admitted_settings: NpmPackageHostSettings,
}

/// Fieldless dependency bag for [`super::declare_npm_package_host_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareNpmPackageHostMemberDeps {}

/// Fieldless parameter bag for [`super::declare_npm_package_host_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareNpmPackageHostMemberParams {}

/// Two-arm return type for [`super::declare_npm_package_host_member`].
pub type DeclareNpmPackageHostMemberReturn =
    Result<NpmPackageHostDeclarationBundle, NpmPackageHostDeclarationError>;

/// Function pointer alias for [`super::declare_npm_package_host_member`].
pub type DeclareNpmPackageHostMemberFn = fn(
    &DeclareNpmPackageHostMemberDeps,
    DeclareNpmPackageHostMemberParams,
    NpmPackageHostSettings,
) -> DeclareNpmPackageHostMemberReturn;

/// Fieldless dependency bag for [`super::verify_npm_package_host_inner_declarations`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyNpmPackageHostInnerDeclarationsDeps {}

/// Fieldless parameter bag for [`super::verify_npm_package_host_inner_declarations`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyNpmPackageHostInnerDeclarationsParams {}

/// Borrowed payload carrying the three declared upstream inner family member declarations (`Hashing`, `Storage`, `Cas`) verified ahead of DAG fold admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmPackageHostInnerDeclarationsPayload<'a> {
    /// Declared inner `hashing-port` member declaration.
    pub hashing: &'a HashingMemberDeclaration,
    /// Declared inner `storage-port` member declaration.
    pub storage: &'a StorageDeclaration,
    /// Declared inner `cas-port` member declaration.
    pub cas: &'a CasMemberDeclaration,
}

/// Two-arm return type for [`super::verify_npm_package_host_inner_declarations`].
pub type VerifyNpmPackageHostInnerDeclarationsReturn =
    Result<NpmPackageHostInnerExpectations, NpmPackageHostDeclarationError>;

/// Function pointer alias for [`super::verify_npm_package_host_inner_declarations`].
pub type VerifyNpmPackageHostInnerDeclarationsFn =
    for<'a> fn(
        &VerifyNpmPackageHostInnerDeclarationsDeps,
        VerifyNpmPackageHostInnerDeclarationsParams,
        NpmPackageHostInnerDeclarationsPayload<'a>,
    ) -> VerifyNpmPackageHostInnerDeclarationsReturn;

/// Secret-free uniquely owned thread-safe error surface for pre-fold member declaration construction and inner-family compatibility verification (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmPackageHostDeclarationError {
    /// Underlying [`PackageHostDeclarationError`] surfaced unchanged via `std::error::Error::source`.
    PackageHostDeclaration(PackageHostDeclarationError),
    /// Declared inner `hashing-port` member failed Option C1 `CtMerkle512_4kV1` / `PostQuantumCategory5` / `Public` / `AsServedPlaintext` expectations.
    IncompatibleHashingMember {
        /// Actual declared hashing member identifier.
        actual_identifier: HashingIdentifier,
        /// Actual declared hashing commitment scheme.
        actual_commitment_scheme: CommitmentSchemeId,
        /// Actual declared hashing security tier.
        actual_security_tier: HashingSecurityTier,
    },
    /// Declared inner `storage-port` member lacked `Resolutions` `V1` `ReadSnapshot` capability.
    IncompatibleStorageMember {
        /// Actual declared storage member identifier.
        actual_identifier: StorageIdentifier,
    },
    /// Declared inner `cas-port` member violated Option C1 `FieldFrame` `PlaintextPublic`, `ZeroSymlinks`, ciphertext isolation, local hit access boundary, or read-only `ServeHit` expectations.
    IncompatibleCasMember {
        /// Actual declared CAS member identifier.
        actual_identifier: CasIdentifier,
    },
}
