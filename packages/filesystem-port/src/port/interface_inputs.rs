//! Validated relative-path, target-path, secret-preserving write-payload, single-use token, fresh and key-resume input, and invocation-envelope types for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::{DeploymentId, PrincipalId, SingleUseDeploymentId};
use protocol_products::merkle_commitment::{
    MerkleObjectRole, MerkleRoot, MerkleRootForm, MerkleRootProduct,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, ContentShardingLayout,
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};

use super::interface_error::{FilesystemFreshInputError, FilesystemPortError};
use super::interface_identifiers::{
    CompensableRollbackMode, ContentAddressedArtifactKind, FilesystemMissingEntryPolicy,
    StagingArtifactRole,
};

/// Constructor parameters for [`ScopedRelativePath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScopedRelativePathParams {
    /// Raw UTF-8 relative path string using canonical `'/'` segment separators.
    pub raw_relative_path: String,
}

/// Validated canonical relative path confined strictly within a holder scope (`SI-05`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-RELATIVE-PATH-VALID-AND-INSPECTORS, BRANCH-RELATIVE-PATH-RESERVED-STAGING-ROOT-REFUSED
/// // Contract: ScopedRelativePath::try_new admits canonical '/'-separated relative segments and refuses leading "tmp" staging segments.
/// // Arrange: one canonical relative path "configs/daemon.toml" and one reserved staging collision "TMP/staged.bin".
/// // Act: validate both paths through ScopedRelativePath::try_new.
/// // Assert: "configs/daemon.toml" succeeds with depth 2 and matching Display output, while "TMP/staged.bin" returns RelativePathCollidesWithStagingDirectory.
/// use filesystem_port::port::{
///     FilesystemPortError, ScopedRelativePath, ScopedRelativePathParams,
/// };
///
/// // Arrange
/// let valid_params = ScopedRelativePathParams {
///     raw_relative_path: "configs/daemon.toml".to_owned(),
/// };
/// let staging_collision = ScopedRelativePathParams {
///     raw_relative_path: "TMP/staged.bin".to_owned(),
/// };
///
/// // Act
/// let path = ScopedRelativePath::try_new(valid_params)?;
/// let refused = ScopedRelativePath::try_new(staging_collision);
///
/// // Assert
/// assert_eq!(path.as_str(), "configs/daemon.toml");
/// assert_eq!(path.depth(), 2_u8);
/// assert_eq!(path.segments(), &["configs".to_owned(), "daemon.toml".to_owned()]);
/// assert_eq!(path.to_string(), "configs/daemon.toml");
/// assert_eq!(refused, Err(FilesystemPortError::RelativePathCollidesWithStagingDirectory));
/// Ok::<(), FilesystemPortError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScopedRelativePath {
    /// Validated canonical relative UTF-8 path string.
    pub(super) raw_relative_path: String,
    /// Non-empty validated single-component path segments.
    pub(super) segments: Vec<String>,
    /// Validated segment count (`MIN_RELATIVE_PATH_DEPTH..=MAX_RELATIVE_PATH_DEPTH`).
    pub(super) depth: u8,
}

/// Two-arm validation return type for [`ScopedRelativePath::try_new`].
pub type ScopedRelativePathReturn = Result<ScopedRelativePath, FilesystemPortError>;

/// Closed five-arm holder-scoped target specification in bijection with [`FilesystemPathFormDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FilesystemTargetPathSpec {
    /// Holder's scoped root directory and optional `{holder_root}/tmp/` same-volume staging directory (`SI-05`).
    RootDirectory {
        /// Least-authority holder scope owning the root directory.
        holder_scope: FilesystemHolderScope,
        /// Whether `{holder_root}/tmp/` same-volume staging directory creation/verification is included.
        includes_same_volume_staging_dir: bool,
    },
    /// Bounded relative entry beneath `holder_scope`.
    NamedRelativeEntry {
        /// Least-authority holder scope confining the relative entry.
        holder_scope: FilesystemHolderScope,
        /// Declared maximum relative path depth (`MIN_RELATIVE_PATH_DEPTH..=MAX_RELATIVE_PATH_DEPTH`).
        max_relative_depth: u8,
        /// Validated relative path within `1..=max_relative_depth`.
        relative_path: ScopedRelativePath,
    },
    /// Identity-partitioned entry keyed by [`PrincipalId`] and optional [`DeploymentId`] (`SI-05`).
    IdentityPartitioned {
        /// Least-authority holder scope (`CustodyKeyringStore`, `ConfigurationStore`, or `JobAndIdempotencyStore`).
        holder_scope: FilesystemHolderScope,
        /// Validated principal identifier partitioning the path.
        principal_id: PrincipalId,
        /// Optional validated deployment identifier further partitioning the path.
        optional_deployment_id: Option<DeploymentId>,
        /// Declared maximum relative path depth beneath the identity partition.
        max_relative_depth: u8,
        /// Validated relative path within `1..=max_relative_depth`.
        relative_path: ScopedRelativePath,
    },
    /// Content-addressed Merkle hex-sharded artifact path on `PlaintextCasStore` (`PR-04`) or `CiphertextStore`.
    ContentAddressedMerkle {
        /// Least-authority holder scope (`PlaintextCasStore` or `CiphertextStore`).
        holder_scope: FilesystemHolderScope,
        /// Committed Merkle object role.
        object_role: MerkleObjectRole,
        /// Deterministic hex directory sharding layout.
        sharding_layout: ContentShardingLayout,
        /// Primary artifact or companion Bao outboard selection inside `{root_hex}/`.
        artifact_kind: ContentAddressedArtifactKind,
        /// Validated 64-byte Merkle commitment root.
        merkle_root: MerkleRoot,
    },
    /// Same-volume `{holder_root}/tmp/` temporary staging (`.tmp`) or provisional backup (`.bak`) path.
    SameVolumeStagingTemp {
        /// Least-authority holder scope owning `{holder_root}/tmp/`.
        holder_scope: FilesystemHolderScope,
        /// Non-`SagaRun` execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Lease-fenced separator-free staging filename descriptor.
        staging_key: StagingTempKeyDescriptor,
        /// `.tmp` staging file vs `.bak` provisional backup selection.
        artifact_role: StagingArtifactRole,
    },
}

/// Constructor parameters for [`FilesystemTargetPath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FilesystemTargetPathParams {
    /// Target path specification to validate against [`FilesystemPathFormDescriptor`] and depth/scope bounds.
    pub spec: FilesystemTargetPathSpec,
}

/// Validated holder-scoped target path pairing [`FilesystemTargetPathSpec`] with its payload-independent [`FilesystemPathFormDescriptor`].
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v2, BRANCH-TARGET-PATH-VALID-AND-PROJECTIONS
/// // Contract: FilesystemTargetPath::try_new validates PlaintextCasStore ContentAddressedMerkle paths and derives their two-level hex shard path.
/// // Arrange: CtMerkle512_4kV1 MerkleRoot starting with [0xAB, 0xCD, ...] and PlaintextCasStore TwoPrefixLevels ContentAddressedMerkle spec.
/// // Act: construct FilesystemTargetPath via try_new and call derive_merkle_shard_path.
/// // Assert: holder_scope is PlaintextCasStore, optional_merkle_root matches the root, and derive_merkle_shard_path yields ("ab", Some("cd")).
/// use filesystem_port::declaration::{ContentShardingLayout, FilesystemHolderScope};
/// use filesystem_port::port::{
///     ContentAddressedArtifactKind, FilesystemPortError, FilesystemTargetPath,
///     FilesystemTargetPathParams, FilesystemTargetPathSpec,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleObjectRole, MerkleRoot,
///     MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let mut root_bytes = [0x11_u8; MERKLE_ROOT_BYTE_LENGTH];
/// root_bytes[0] = 0xAB;
/// root_bytes[1] = 0xCD;
/// let merkle_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: root_bytes,
/// }).expect("non-zero 64-byte root is valid CtMerkle512_4kV1");
///
/// // Act
/// let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
///     spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
///         holder_scope: FilesystemHolderScope::PlaintextCasStore,
///         object_role: MerkleObjectRole::Plaintext,
///         sharding_layout: ContentShardingLayout::TwoPrefixLevels,
///         artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
///         merkle_root,
///     },
/// })?;
/// let shard = target_path.derive_merkle_shard_path();
///
/// // Assert
/// assert_eq!(target_path.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
/// assert_eq!(target_path.optional_merkle_root(), Some(merkle_root));
/// let shard = shard.expect("ContentAddressedMerkle derives MerkleShardRelativePath");
/// assert_eq!(shard.first_prefix_str(), "ab");
/// assert_eq!(shard.second_prefix_str(), Some("cd"));
/// Ok::<(), FilesystemPortError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FilesystemTargetPath {
    /// Validated five-arm target path specification.
    pub(super) spec: FilesystemTargetPathSpec,
    /// Projected and validated payload-independent path form descriptor.
    pub(super) path_form_descriptor: FilesystemPathFormDescriptor,
}

/// Two-arm validation return type for [`FilesystemTargetPath::try_new`].
pub type FilesystemTargetPathReturn = Result<FilesystemTargetPath, FilesystemPortError>;

/// Closed atomic-write payload content pairing public/at-rest-ciphertext buffers with custody-protected secret wrappers.
#[derive(Clone)]
pub enum FilesystemWriteContent {
    /// Public non-secret bytes or already-authenticated at-rest ciphertext.
    PublicOrAtRestCiphertext(Vec<u8>),
    /// Secret material held in zeroize-on-drop [`SecretWrapper`] custody.
    CustodyProtectedSecret(SecretWrapper),
}

/// Constructor parameters for [`FilesystemWritePayload::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemWritePayloadParams {
    /// Atomic-write form descriptor governing target scope, permissions, replacement policy, persistence class, and byte ceiling.
    pub write_form: AtomicWriteFormDescriptor,
    /// Public/ciphertext byte buffer or secret wrapper content.
    pub content: FilesystemWriteContent,
}

/// Validated secret-preserving atomic-write payload bounded within `MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
#[derive(Clone)]
pub struct FilesystemWritePayload {
    /// Declared atomic-write form descriptor.
    pub(super) write_form: AtomicWriteFormDescriptor,
    /// Secret-preserving write content.
    pub(super) content: FilesystemWriteContent,
    /// Checked payload byte length within `0..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
    pub(super) payload_byte_length: u64,
}

/// Two-arm validation return type for [`FilesystemWritePayload::try_new`].
pub type FilesystemWritePayloadReturn = Result<FilesystemWritePayload, FilesystemPortError>;

/// Move-only single-use token carried across the filesystem port boundary (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
pub enum FilesystemSingleUseToken {
    /// Move-only [`SingleUseWrapper`] from [`boundary_wrappers::single_use_wrapper`].
    Wrapper(SingleUseWrapper),
    /// Move-only [`SingleUseDeploymentId`] allocation from [`protocol_products::deployment_identity`].
    DeploymentAllocation(SingleUseDeploymentId),
}

/// Closed operation-specific control directive for a [`FilesystemFreshInput`] invocation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FilesystemFreshOperationDirective {
    /// Create or verify a holder-scoped directory and its intended-principal permissions (`SI-05`).
    EnsureDirectory,
    /// Read a committed entry under explicit missing-entry policy and optional expected [`SecretFormDescriptor`].
    ReadEntry {
        /// Policy governing absent target entries (`ReportAbsent` vs `RefuseWhenMissing`).
        missing_entry_policy: FilesystemMissingEntryPolicy,
        /// Optional expected custody-protected secret form for wrapping read file bytes.
        optional_expected_secret_form: Option<SecretFormDescriptor>,
    },
    /// Stage file bytes in `{holder_root}/tmp/`, verify invariants, sync, and atomically rename into place (`PR-04`).
    AtomicWrite,
    /// Retire `{holder_root}/tmp/<provisional_staging_key>.bak` on saga finalization.
    FinalizeProvisional {
        /// Lease-fenced staging key of the provisional write being finalized.
        provisional_staging_key: StagingTempKeyDescriptor,
    },
    /// Restore `.bak` snapshot or remove a newly created target on saga compensation.
    CompensateProvisional {
        /// Lease-fenced staging key of the provisional write being rolled back.
        provisional_staging_key: StagingTempKeyDescriptor,
        /// Explicit rollback mode preventing silent deletion when `.bak` is missing on a pre-existing target.
        rollback_mode: CompensableRollbackMode,
    },
    /// Remove a holder-scoped committed or orphaned staging entry.
    RemoveEntry,
}

/// Payload-independent closed-set projection of received slot form descriptors on a [`FilesystemFreshInput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemReceivedSlotDescriptors {
    /// Projected `TargetPath` slot form descriptor.
    pub target_path_form: FilesystemPathFormDescriptor,
    /// Projected `PrincipalPermission` slot form descriptor.
    pub principal_permission_form: PrincipalPermissionFormDescriptor,
    /// Projected optional `AtomicWritePayload` slot form descriptor.
    pub atomic_write_form: Option<AtomicWriteFormDescriptor>,
    /// Projected optional `SingleUseToken` slot form descriptor.
    pub single_use_input_form: Option<SingleUseFormDescriptor>,
    /// Projected optional `MerkleCommitmentRoot` slot form descriptor.
    pub merkle_root_form: Option<MerkleRootForm>,
}

/// Move-only constructor parameters for [`FilesystemFreshInput::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemFreshInputParams {
    /// Closed operation directive carrying operation-specific control metadata.
    pub directive: FilesystemFreshOperationDirective,
    /// Validated holder-scoped target path.
    pub target_path: FilesystemTargetPath,
    /// Intended-principal permission posture (`SI-05`).
    pub principal_permission: PrincipalPermissionFormDescriptor,
    /// Optional validated atomic-write payload.
    pub optional_write_payload: Option<FilesystemWritePayload>,
    /// Optional move-only single-use token.
    pub optional_single_use_token: Option<FilesystemSingleUseToken>,
    /// Optional verified Merkle commitment root product (`PR-04`).
    pub optional_merkle_root: Option<MerkleRootProduct>,
}

/// Move-only decomposed fields returned by [`FilesystemFreshInput::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemFreshInputParts {
    /// Extracted operation directive.
    pub directive: FilesystemFreshOperationDirective,
    /// Extracted validated target path.
    pub target_path: FilesystemTargetPath,
    /// Extracted intended-principal permission posture.
    pub principal_permission: PrincipalPermissionFormDescriptor,
    /// Extracted optional atomic-write payload.
    pub optional_write_payload: Option<FilesystemWritePayload>,
    /// Extracted optional move-only single-use token.
    pub optional_single_use_token: Option<FilesystemSingleUseToken>,
    /// Extracted optional Merkle commitment root product.
    pub optional_merkle_root: Option<MerkleRootProduct>,
}

/// Move-only fresh stage invocation input preserving single-use and secret custody (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-FRESH-INPUT-READ-MEMORY-ONLY-SECRET-FORM-REFUSED@v2
/// // Contract: FilesystemFreshInput::try_new refuses ReadEntry requesting a MemoryOnly secret form while preserving passed single-use tokens unconsumed inside FilesystemFreshInputError.
/// // Arrange: ConfigurationStore target path, PublicUnscoped SingleUseWrapper token, and ReadEntry directive requesting MemoryOnly DecryptedCredential.
/// // Act: call FilesystemFreshInput::try_new and extract optional_recovered_inputs from the returned FilesystemFreshInputError.
/// // Assert: reason is MemoryOnlyReadSecretFormRefused(DecryptedCredential) and into_recovered_inputs recovers the 1 unconsumed single-use wrapper.
/// use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     FilesystemHolderScope, PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::port::{
///     FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
///     FilesystemMissingEntryPolicy, FilesystemPortError, FilesystemSingleUseToken,
///     FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
///     ScopedRelativePath, ScopedRelativePathParams,
/// };
///
/// // Arrange
/// let rel = ScopedRelativePath::try_new(ScopedRelativePathParams {
///     raw_relative_path: "credentials.enc".to_owned(),
/// })?;
/// let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
///     spec: FilesystemTargetPathSpec::NamedRelativeEntry {
///         holder_scope: FilesystemHolderScope::ConfigurationStore,
///         max_relative_depth: 2,
///         relative_path: rel,
///     },
/// })?;
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 4,
///     },
///     material: SingleUseMaterial::Public(vec![1, 2, 3, 4]),
/// }).expect("4-byte public single-use wrapper is valid");
///
/// // Act
/// let err = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
///     directive: FilesystemFreshOperationDirective::ReadEntry {
///         missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
///         optional_expected_secret_form: Some(SecretFormDescriptor::DecryptedCredential {
///             declared_byte_length: 16,
///         }),
///     },
///     target_path,
///     principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
///     optional_write_payload: None,
///     optional_single_use_token: Some(FilesystemSingleUseToken::Wrapper(wrapper)),
///     optional_merkle_root: None,
/// }).expect_err("MemoryOnly read secret form must be refused");
///
/// // Assert
/// assert_eq!(
///     err.reason(),
///     &FilesystemPortError::MemoryOnlyReadSecretFormRefused {
///         material_kind: SecretMaterialKind::DecryptedCredential,
///     }
/// );
/// let recovered = err
///     .into_recovered_inputs()
///     .expect("single-use wrapper must be recovered unconsumed");
/// assert_eq!(recovered.single_use_input_count(), 1);
/// Ok::<(), FilesystemPortError>(())
/// ```
pub struct FilesystemFreshInput {
    /// Validated operation directive.
    pub(super) directive: FilesystemFreshOperationDirective,
    /// Validated holder-scoped target path.
    pub(super) target_path: FilesystemTargetPath,
    /// Intended-principal permission posture.
    pub(super) principal_permission: PrincipalPermissionFormDescriptor,
    /// Optional validated atomic-write payload.
    pub(super) optional_write_payload: Option<FilesystemWritePayload>,
    /// Optional move-only single-use token.
    pub(super) optional_single_use_token: Option<FilesystemSingleUseToken>,
    /// Optional Merkle commitment root product.
    pub(super) optional_merkle_root: Option<MerkleRootProduct>,
}

/// Two-arm validation return type for [`FilesystemFreshInput::try_new`].
pub type FilesystemFreshInputReturn = Result<FilesystemFreshInput, FilesystemFreshInputError>;

/// Two-arm cross-slot validation return type for [`FilesystemFreshInput::validate_received_slot_forms`].
pub type FilesystemReceivedSlotFormsReturn = Result<FilesystemInputSlotForms, FilesystemPortError>;

/// Closed operation directive for key-only [`FilesystemResumeInput`] execution (omitting `ReadCommittedEntry` by construction).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FilesystemResumeOperationDirective {
    /// Re-converge or verify a holder-scoped directory by key.
    EnsureDirectory,
    /// Reconcile or promote a previously staged atomic write by key without re-supplying consumed single-use inputs.
    AtomicWrite {
        /// Prior lease-fenced staging key under `{holder_root}/tmp/`.
        prior_staging_key: StagingTempKeyDescriptor,
        /// Target replacement or provisional backup-swap policy.
        replacement_policy: AtomicTargetReplacementPolicy,
        /// Settled durable output-slot custody classification.
        settled_output_custody: OutputSlotCustodyMode,
        /// Optional expected byte length of the staged or committed artifact (`<= MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
        optional_expected_byte_length: Option<u64>,
    },
    /// Resume retirement of `{holder_root}/tmp/<provisional_staging_key>.bak` on saga finalization.
    FinalizeProvisional {
        /// Lease-fenced staging key of the provisional write being finalized.
        provisional_staging_key: StagingTempKeyDescriptor,
    },
    /// Resume rollback of a provisional write on saga compensation.
    CompensateProvisional {
        /// Lease-fenced staging key of the provisional write being compensated.
        provisional_staging_key: StagingTempKeyDescriptor,
        /// Explicit rollback mode (`RestoreProvisionalBackup` vs `RemoveNewlyCreatedTarget`).
        rollback_mode: CompensableRollbackMode,
    },
    /// Resume idempotent removal of a holder-scoped entry.
    RemoveEntry,
}

/// Constructor parameters for [`FilesystemResumeInput::try_new`] carrying zero single-use wrappers and zero raw secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemResumeInputParams {
    /// Key-resume operation directive for an irreversible stage.
    pub directive: FilesystemResumeOperationDirective,
    /// Validated holder-scoped target path.
    pub target_path: FilesystemTargetPath,
    /// Intended-principal permission posture (`SI-05`).
    pub principal_permission: PrincipalPermissionFormDescriptor,
    /// Optional verified Merkle commitment root product (mandatory on `PlaintextCasStore` and `CiphertextStore` `AtomicWrite`, `PR-04`).
    pub optional_merkle_root: Option<MerkleRootProduct>,
}

/// Validated key-only resume invocation input carrying zero moved single-use wrappers and zero raw secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemResumeInput {
    /// Validated key-resume operation directive.
    pub(super) directive: FilesystemResumeOperationDirective,
    /// Validated holder-scoped target path.
    pub(super) target_path: FilesystemTargetPath,
    /// Intended-principal permission posture.
    pub(super) principal_permission: PrincipalPermissionFormDescriptor,
    /// Optional verified Merkle commitment root product.
    pub(super) optional_merkle_root: Option<MerkleRootProduct>,
}

/// Two-arm validation return type for [`FilesystemResumeInput::try_new`].
pub type FilesystemResumeInputReturn = Result<FilesystemResumeInput, FilesystemPortError>;

/// Move-only invocation envelope pairing fresh inputs with key-only irreversible resumptions (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum FilesystemInvocationEnvelope {
    /// Fresh invocation carrying live write payloads and optional move-only single-use tokens.
    Fresh(FilesystemFreshInput),
    /// Key-only resumption for an irreversible stage whose single-use inputs are already in store custody.
    ResumeByKey(FilesystemResumeInput),
}
