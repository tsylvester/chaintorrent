//! Stateful in-memory [`FilesystemPortSubstitute`], constructor parameters, control/anomaly/snapshot structs, and internal single-mutex virtual filesystem state types for [`super`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, PrincipalPermissionFormDescriptor,
};
use crate::port::FilesystemTargetPath;

use super::interface_contract::FilesystemSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::{
    FilesystemSubstituteEntryAnomaly, FilesystemSubstituteState, SubstituteFilesystemMemberError,
};

/// Canonical committed virtual path segment sequence beneath one [`FilesystemHolderScope`].
pub(super) type CommittedPathSegments = Vec<String>;

/// Canonical anomaly target key partitioned inside one [`FilesystemHolderScope`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum VirtualAnomalyKey {
    /// Committed root (`Vec::new()`) or nested canonical committed path segments.
    Committed(CommittedPathSegments),
    /// Holder's `{holder_root}/tmp/` same-volume staging directory itself.
    StagingDir,
    /// Specific `.tmp` or `.bak` artifact filename inside `{holder_root}/tmp/`.
    StagingArtifact(String),
}

/// Stored regular-file payload keeping custody-protected secrets in zeroize-on-drop [`SecretWrapper`] custody.
#[derive(Clone)]
pub(super) enum StoredFilePayload {
    /// Public non-secret bytes or at-rest authenticated ciphertext.
    PublicOrAtRestCiphertext(Vec<u8>),
    /// Custody-protected secret material kept inside [`SecretWrapper`].
    CustodyProtectedSecret(SecretWrapper),
}

/// Stored committed regular file with intended-principal permissions, verified Merkle root, and `KMAC256` content-integrity digest.
#[derive(Clone)]
pub(super) struct StoredRegularFile {
    pub(super) permission: PrincipalPermissionFormDescriptor,
    pub(super) payload: StoredFilePayload,
    pub(super) optional_merkle_root: Option<MerkleRootProduct>,
    pub(super) integrity_digest: KeyedDigest,
    pub(super) corrupted_integrity: bool,
}

/// Stored committed filesystem entry (`Directory` or `RegularFile`) inside one [`FilesystemHolderScope`].
#[derive(Clone)]
pub(super) enum StoredCommittedEntry {
    /// Committed directory with intended-principal permission posture.
    Directory {
        permission: PrincipalPermissionFormDescriptor,
    },
    /// Committed regular file with verified content-integrity digest.
    RegularFile(StoredRegularFile),
}

/// Stored `{holder_root}/tmp/` `.tmp` or `.bak` staging artifact.
#[derive(Clone)]
pub(super) struct StoredStagingArtifact {
    pub(super) permission: PrincipalPermissionFormDescriptor,
    pub(super) payload: StoredFilePayload,
    pub(super) optional_merkle_root: Option<MerkleRootProduct>,
    pub(super) integrity_digest: KeyedDigest,
    pub(super) corrupted_partial: bool,
}

/// Deterministic in-memory virtual filesystem partition confined to one [`FilesystemHolderScope`].
#[derive(Clone)]
pub(super) struct ScopeVirtualTree {
    pub(super) root_directory_created: bool,
    pub(super) staging_directory_created: bool,
    pub(super) committed_entries: BTreeMap<CommittedPathSegments, StoredCommittedEntry>,
    pub(super) staging_temps: BTreeMap<String, StoredStagingArtifact>,
    pub(super) provisional_backups: BTreeMap<String, StoredStagingArtifact>,
    pub(super) seeded_anomalies: BTreeMap<VirtualAnomalyKey, FilesystemSubstituteEntryAnomaly>,
}

/// Internal boxed-error return alias for private `IFilesystemPort::invoke` helpers avoiding stack-heavy `Result` moves.
pub(super) type InternalInvokeReturn =
    Result<crate::port::FilesystemOutput, Box<crate::error::FilesystemError>>;

/// Internal two-arm return alias for optional single-use token commitment transitions.
pub(super) type InternalOptionalCommitReceiptReturn =
    Result<Option<SingleUseCommitReceipt>, SubstituteFilesystemMemberError>;

/// Internal projection indicating whether a call touches `{holder_root}/tmp/` and any targeted staging filename.
pub(super) struct StagingTouchProjection {
    pub(super) touches_staging_dir: bool,
    pub(super) optional_artifact_name: Option<String>,
}

/// Single-mutex virtual host backing store shared across same-host handles and partitioned by [`FilesystemHolderScope`].
pub(super) struct VirtualHostStore {
    pub(super) active_state: FilesystemSubstituteState,
    pub(super) scopes: BTreeMap<FilesystemHolderScope, ScopeVirtualTree>,
}

/// Constructor parameters for [`FilesystemPortSubstitute::try_new`] validating a non-zero `32`-byte `WrappingKey` integrity key.
#[derive(Clone, PartialEq, Eq)]
pub struct FilesystemPortSubstituteConstructorParams {
    /// Least-authority member capability, holder-scope, form, and ceiling declaration.
    pub declaration: FilesystemDeclaration,
    /// Initial explicit outer-edge refusal, deadline, crash-window, or healthy operational state.
    pub initial_state: FilesystemSubstituteState,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` computing per-file `KMAC256` content-integrity digests.
    pub integrity_key: SecretWrapper,
}

/// Infallible constructor parameters for [`FilesystemPortSubstitute::from_subject_factory`] reusing an already-validated [`FilesystemSubstituteSubjectFactory`].
#[derive(Clone)]
pub struct SubstituteFromSubjectFactoryParams {
    /// Already-validated [`FilesystemSubstituteSubjectFactory`] supplying the non-zero `32`-byte `WrappingKey`.
    pub factory: FilesystemSubstituteSubjectFactory,
    /// Least-authority member capability, holder-scope, form, and ceiling declaration.
    pub declaration: FilesystemDeclaration,
    /// Initial explicit outer-edge refusal, deadline, crash-window, or healthy operational state.
    pub initial_state: FilesystemSubstituteState,
}

/// Explicit-state, least-authority-confined in-memory [`crate::port::IFilesystemPort`] substitute enforcing holder-scope isolation, principal-permission postures, symlink/foreign-principal refusal, verified `MerkleRootProduct` addressing, same-volume `{holder_root}/tmp/` atomic temp-then-rename staging, `ProvisionalBackupSwap` `.bak` snapshots, and `SecretWrapper`-confined custody persistence (`SI-05`, `PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v3, PR-04@v3, BRANCH-SETUP-VALID, BRANCH-DERIVE-SAME-SCOPE-HANDLE-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-INSPECT-SNAPSHOT
/// // Contract: FilesystemPortSubstitute initializes via try_new, derives a same-scope handle over the shared store, transitions service state, and projects a secret-free snapshot.
/// // Arrange: default ConfigurationStore FilesystemPortSubstituteConstructorParams and a same-scope declaration for derive_same_scope_handle.
/// // Act: construct the substitute, derive a same-scope handle, transition to PreEffectIoUnavailable, and inspect the snapshot.
/// // Assert: snapshot reports PreEffectIoUnavailable and zero committed/staged counts without exposing raw key bytes.
/// use filesystem_port::port_substitute::{
///     DeriveSameScopeHandleParamsOverrides, DeriveSameScopeHandlePayloadOverrides,
///     FilesystemPortSubstitute, FilesystemSubstituteState,
///     InspectFilesystemSubstituteSnapshotParamsOverrides,
///     InspectFilesystemSubstituteSnapshotPayloadOverrides,
///     TransitionFilesystemSubstituteStateParamsOverrides,
///     TransitionFilesystemSubstituteStatePayloadOverrides,
///     build_derive_same_scope_handle_params, build_derive_same_scope_handle_payload,
///     build_filesystem_port_substitute_constructor_params,
///     build_inspect_filesystem_substitute_snapshot_params,
///     build_inspect_filesystem_substitute_snapshot_payload,
///     build_transition_filesystem_substitute_state_params,
///     build_transition_filesystem_substitute_state_payload,
/// };
///
/// // Arrange
/// let ctor = build_filesystem_port_substitute_constructor_params(Default::default());
/// let decl = ctor.declaration.clone();
///
/// // Act
/// let sub = FilesystemPortSubstitute::try_new(ctor)?;
/// let sibling = sub.derive_same_scope_handle(
///     build_derive_same_scope_handle_params(DeriveSameScopeHandleParamsOverrides {
///         declaration: Some(decl),
///     }),
///     build_derive_same_scope_handle_payload(DeriveSameScopeHandlePayloadOverrides),
/// )?;
/// let transition = sibling.transition_service_state(
///     build_transition_filesystem_substitute_state_params(
///         TransitionFilesystemSubstituteStateParamsOverrides {
///             target_state: Some(FilesystemSubstituteState::PreEffectIoUnavailable),
///         },
///     ),
///     build_transition_filesystem_substitute_state_payload(
///         TransitionFilesystemSubstituteStatePayloadOverrides,
///     ),
/// );
/// let snap = sub.inspect_snapshot(
///     build_inspect_filesystem_substitute_snapshot_params(
///         InspectFilesystemSubstituteSnapshotParamsOverrides,
///     ),
///     build_inspect_filesystem_substitute_snapshot_payload(
///         InspectFilesystemSubstituteSnapshotPayloadOverrides,
///     ),
/// );
///
/// // Assert
/// assert_eq!(transition.previous_state, FilesystemSubstituteState::Healthy);
/// assert_eq!(transition.active_state, FilesystemSubstituteState::PreEffectIoUnavailable);
/// assert_eq!(snap.active_state, FilesystemSubstituteState::PreEffectIoUnavailable);
/// assert_eq!(snap.committed_regular_file_count, 0);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct FilesystemPortSubstitute {
    pub(super) declaration: FilesystemDeclaration,
    pub(super) integrity_key: SecretWrapper,
    pub(super) shared_host: Arc<Mutex<VirtualHostStore>>,
}

/// Control parameters for [`FilesystemPortSubstitute::derive_same_scope_handle`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeriveSameScopeHandleParams {
    /// Replacement [`FilesystemDeclaration`] confined to the same [`FilesystemHolderScope`].
    pub declaration: FilesystemDeclaration,
}

/// Fieldless invocation payload for [`FilesystemPortSubstitute::derive_same_scope_handle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeriveSameScopeHandlePayload;

/// Control parameters for [`FilesystemPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionFilesystemSubstituteStateParams {
    /// Target [`FilesystemSubstituteState`] active for subsequent calls.
    pub target_state: FilesystemSubstituteState,
}

/// Fieldless invocation payload for [`FilesystemPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionFilesystemSubstituteStatePayload;

/// State transition outcome returned by [`FilesystemPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemSubstituteStateTransitioned {
    /// Previous active [`FilesystemSubstituteState`] before transition.
    pub previous_state: FilesystemSubstituteState,
    /// Newly active [`FilesystemSubstituteState`] after transition.
    pub active_state: FilesystemSubstituteState,
}

/// Control parameters for [`FilesystemPortSubstitute::seed_entry_anomaly`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedSubstituteEntryAnomalyParams {
    /// Security fault anomaly (`SI-05`) seeded onto `payload.target_path`.
    pub anomaly: FilesystemSubstituteEntryAnomaly,
}

/// Invocation payload for [`FilesystemPortSubstitute::seed_entry_anomaly`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SeedSubstituteEntryAnomalyPayload {
    /// Holder-scoped target path receiving the seeded anomaly.
    pub target_path: FilesystemTargetPath,
}

/// Secret-free confirmation returned by [`FilesystemPortSubstitute::seed_entry_anomaly`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubstituteEntryAnomalySeeded {
    /// Confined holder scope holding the seeded anomaly.
    pub holder_scope: FilesystemHolderScope,
    /// Seeded [`FilesystemSubstituteEntryAnomaly`].
    pub anomaly: FilesystemSubstituteEntryAnomaly,
}

/// Fieldless control parameters for [`FilesystemPortSubstitute::clear_entry_anomaly`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClearSubstituteEntryAnomalyParams;

/// Invocation payload for [`FilesystemPortSubstitute::clear_entry_anomaly`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClearSubstituteEntryAnomalyPayload {
    /// Holder-scoped target path whose seeded anomaly is cleared.
    pub target_path: FilesystemTargetPath,
}

/// Secret-free confirmation returned by [`FilesystemPortSubstitute::clear_entry_anomaly`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubstituteEntryAnomalyCleared {
    /// Confined holder scope where anomaly clearing ran.
    pub holder_scope: FilesystemHolderScope,
    /// Prior [`FilesystemSubstituteEntryAnomaly`] removed, or `None` when none existed.
    pub cleared_prior_anomaly: Option<FilesystemSubstituteEntryAnomaly>,
}

/// Fieldless control parameters for [`FilesystemPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectFilesystemSubstituteSnapshotParams;

/// Fieldless invocation payload for [`FilesystemPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectFilesystemSubstituteSnapshotPayload;

/// Secret-free diagnostic snapshot returned by [`FilesystemPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemSubstituteSnapshot {
    /// Confining [`FilesystemDeclaration`] bound to this handle.
    pub declaration: FilesystemDeclaration,
    /// Currently active [`FilesystemSubstituteState`].
    pub active_state: FilesystemSubstituteState,
    /// Whether the holder scope's root directory has been created.
    pub root_directory_created: bool,
    /// Whether the holder scope's `{holder_root}/tmp/` same-volume staging directory has been created.
    pub staging_directory_created: bool,
    /// Count of committed directories inside `declaration.holder_scope()`.
    pub committed_directory_count: usize,
    /// Count of committed regular files inside `declaration.holder_scope()`.
    pub committed_regular_file_count: usize,
    /// Count of active `.tmp` staging artifacts inside `{holder_root}/tmp/`.
    pub active_staging_temp_count: usize,
    /// Count of active `.bak` provisional backups inside `{holder_root}/tmp/`.
    pub active_provisional_backup_count: usize,
    /// Count of committed regular files holding `CustodyProtectedSecret` payloads inside `declaration.holder_scope()`.
    pub active_custody_secret_file_count: usize,
    /// Count of active seeded anomalies inside `declaration.holder_scope()`.
    pub seeded_anomaly_count: usize,
}
