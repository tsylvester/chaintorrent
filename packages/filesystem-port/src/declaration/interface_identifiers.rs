//! Public path, payload, deadline, declaration-capacity, and fingerprint constants and closed identifier types for [`super`].

use super::interface::FilesystemDeclarationError;

/// Minimum relative directory/entry depth beneath a holder root (`1`).
pub const MIN_RELATIVE_PATH_DEPTH: u8 = 1;

/// Maximum relative directory/entry depth beneath a holder root (`16`), bounding traversal trees while enclosing multi-level hex shard layouts.
pub const MAX_RELATIVE_PATH_DEPTH: u8 = 16;

/// Minimum single path-segment byte length (`1`), rejecting empty components.
pub const MIN_PATH_SEGMENT_BYTE_LENGTH: usize = 1;

/// Maximum single path-segment byte length (`255`), fitting POSIX and NTFS single-component filename limits.
pub const MAX_PATH_SEGMENT_BYTE_LENGTH: usize = 255;

/// Maximum UTF-8 byte length of a holder-scoped relative path (`1_024`) across Windows, macOS, and Linux ahead of adapter resolution.
pub const MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH: usize = 1_024;

/// Lowercase ASCII hex byte width (`128`) of a `64`-byte identifier or Merkle commitment root (`2 * 64`).
pub const HEX_BYTES64_PATH_KEY_BYTE_LENGTH: usize = 128;

/// Single-byte lowercase ASCII hex shard directory prefix width (`2`, e.g. `root_hex[0..2]` and `root_hex[2..4]`).
pub const HEX_SHARD_PREFIX_BYTE_LENGTH: usize = 2;

/// Minimum declared `max_payload_bytes` ceiling (`1`) on an [`super::AtomicWriteFormDescriptor`], refusing vacuous zero-capacity descriptors while still permitting `0`-byte file payloads.
pub const MIN_ATOMIC_WRITE_MAX_BYTES: u64 = 1;

/// Maximum declared atomic-write staged payload ceiling (`268_435_456`, `256 MiB`), bounding staged buffers ahead of allocation.
pub const MAX_ATOMIC_WRITE_PAYLOAD_BYTES: u64 = 268_435_456;

/// Minimum process-boundary filesystem call deadline in milliseconds (`1`).
pub const MIN_FILESYSTEM_CALL_DEADLINE_MILLIS: u64 = 1;

/// Maximum process-boundary filesystem call deadline in milliseconds (`300_000`, `5` minutes).
pub const MAX_FILESYSTEM_CALL_DEADLINE_MILLIS: u64 = 300_000;

/// Maximum number of parameterized [`super::FilesystemPathFormDescriptor`] entries in a [`super::FilesystemDeclaration`] (`32`).
pub const MAX_DECLARED_FILESYSTEM_PATH_FORMS: usize = 32;

/// Maximum number of parameterized [`super::AtomicWriteFormDescriptor`] entries in a [`super::FilesystemDeclaration`] (`32`).
pub const MAX_DECLARED_ATOMIC_WRITE_FORMS: usize = 32;

/// Maximum number of parameterized [`boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor`] entries in a [`super::FilesystemDeclaration`] (`16`).
pub const MAX_DECLARED_SINGLE_USE_FORMS: usize = 16;

/// Maximum number of [`super::FilesystemFinalityDeclaration`] entries in a [`super::FilesystemDeclaration`] (`8`).
pub const MAX_DECLARED_FINALITY_MODES: usize = 8;

/// Non-empty `43`-byte `NIST SP 800-185` `KMAC256` customization tag isolating `filesystem-port` stage plan input fingerprints.
pub const FILESYSTEM_DECLARATION_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.filesystem-port.declaration.v1";

/// Maximum caller-supplied public transcript context byte length (`32_768`, `32 KiB`) accepted by [`super::FilesystemStagePlanParams::derive_input_fingerprint`].
pub const MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES: usize = 32_768;

/// Closed identifier naming every closed-set identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Member identifier set (`"member_identifier"`, wire code `2_u8`).
    MemberIdentifier,
    /// Least-authority holder scope set (`"holder_scope"`, wire code `3_u8`).
    HolderScope,
    /// Filesystem operation kind set (`"operation_kind"`, wire code `4_u8`).
    OperationKind,
    /// Path form kind set (`"path_form_kind"`, wire code `5_u8`).
    PathFormKind,
    /// Content-addressed Merkle sharding layout set (`"content_sharding_layout"`, wire code `6_u8`).
    ContentShardingLayout,
    /// Principal-permission form set (`"principal_permission_form"`, wire code `7_u8`).
    PrincipalPermissionForm,
    /// Payload persistence classification kind set (`"payload_persistence_kind"`, wire code `8_u8`).
    PayloadPersistenceKind,
    /// Atomic target replacement policy set (`"target_replacement_policy"`, wire code `9_u8`).
    TargetReplacementPolicy,
    /// Mutating stage finality mode set (`"finality_mode"`, wire code `10_u8`).
    FinalityMode,
    /// Post-crash repetition policy set (`"crash_repetition_policy"`, wire code `11_u8`).
    CrashRepetitionPolicy,
    /// Compensable finalizer or rollback action kind set (`"compensable_action_kind"`, wire code `12_u8`).
    CompensableActionKind,
    /// Stage input slot identifier set (`"input_slot"`, wire code `13_u8`).
    InputSlot,
}

/// Two-arm boundary admission return type for [`FilesystemDeclarationDomain`].
pub type FilesystemDeclarationDomainAdmissionReturn =
    Result<FilesystemDeclarationDomain, FilesystemDeclarationError>;

/// Closed family-owned member identifier naming each filesystem port adapter implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemIdentifier {
    /// Operating-system filesystem adapter member (`"os"`, wire code `1_u8`).
    Os,
}

/// Two-arm boundary admission return type for [`FilesystemIdentifier`].
pub type FilesystemIdentifierAdmissionReturn =
    Result<FilesystemIdentifier, FilesystemDeclarationError>;

/// Closed least-authority holder scope confining each adapter handle to a single store or configuration namespace (`SI-05`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-HOLDER-SCOPE-STRICT-PRINCIPAL-TRUE, BRANCH-HOLDER-SCOPE-STRICT-PRINCIPAL-PACKAGE-CONFIG, BRANCH-HOLDER-SCOPE-CUSTODY-SECRET-ALLOWED, BRANCH-HOLDER-SCOPE-CUSTODY-SECRET-DISALLOWED
/// // Contract: FilesystemHolderScope round-trips canonical snake-case names and nonzero wire codes and classifies strict owner-only permissions and custody-secret envelope eligibility.
/// // Arrange: CustodyKeyringStore and PackageManagerConfigScope variants.
/// // Act: inspect name, wire_code, try_from_name, try_from_wire_code, requires_strict_owner_only_principal, and allows_custody_protected_secret_envelope.
/// // Assert: spellings and wire codes round-trip, CustodyKeyringStore requires strict owner-only and allows custody secrets, and PackageManagerConfigScope returns false for both.
/// use filesystem_port::declaration::{FilesystemDeclarationError, FilesystemHolderScope};
///
/// // Arrange
/// let custody = FilesystemHolderScope::CustodyKeyringStore;
/// let pkg_cfg = FilesystemHolderScope::PackageManagerConfigScope;
///
/// // Act
/// let custody_by_name = FilesystemHolderScope::try_from_name(custody.name())?;
/// let pkg_by_code = FilesystemHolderScope::try_from_wire_code(pkg_cfg.wire_code())?;
///
/// // Assert
/// assert_eq!(custody.name(), "custody_keyring_store");
/// assert_eq!(custody.wire_code(), 8_u8);
/// assert_eq!(custody_by_name, FilesystemHolderScope::CustodyKeyringStore);
/// assert!(custody.requires_strict_owner_only_principal());
/// assert!(custody.allows_custody_protected_secret_envelope());
/// assert_eq!(pkg_cfg.name(), "package_manager_config_scope");
/// assert_eq!(pkg_cfg.wire_code(), 10_u8);
/// assert_eq!(pkg_by_code, FilesystemHolderScope::PackageManagerConfigScope);
/// assert!(!pkg_cfg.requires_strict_owner_only_principal());
/// assert!(!pkg_cfg.allows_custody_protected_secret_envelope());
/// Ok::<(), FilesystemDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemHolderScope {
    /// Daemon and CLI configuration store (`"configuration_store"`, wire code `1_u8`).
    ConfigurationStore,
    /// Durable job and stage/saga idempotency store (`"job_and_idempotency_store"`, wire code `2_u8`).
    JobAndIdempotencyStore,
    /// Plaintext content-addressed store (`"plaintext_cas_store"`, wire code `3_u8`).
    PlaintextCasStore,
    /// Owned swarm ciphertext and sidecar store (`"ciphertext_store"`, wire code `4_u8`).
    CiphertextStore,
    /// Local IPC endpoint directory (`"ipc_endpoint_directory"`, wire code `5_u8`).
    IpcEndpointDirectory,
    /// Local logs and metrics store (`"logs_and_metrics_store"`, wire code `6_u8`).
    LogsAndMetricsStore,
    /// Confined temporary directory (`"temporary_directory"`, wire code `7_u8`).
    TemporaryDirectory,
    /// Encrypted identity and custody keyring store (`"custody_keyring_store"`, wire code `8_u8`).
    CustodyKeyringStore,
    /// OS service lifecycle store (`"service_lifecycle_store"`, wire code `9_u8`).
    ServiceLifecycleStore,
    /// User-consented project or workspace package-manager configuration scope (`"package_manager_config_scope"`, wire code `10_u8`).
    PackageManagerConfigScope,
}

/// Two-arm boundary admission return type for [`FilesystemHolderScope`].
pub type FilesystemHolderScopeAdmissionReturn =
    Result<FilesystemHolderScope, FilesystemDeclarationError>;

/// Closed filesystem port operation identifier distinguishing read-only probes from irreversible durable mutations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemOperationKind {
    /// Create or verify a holder-scoped directory and its intended-principal permissions (`"ensure_scoped_directory"`, wire code `1_u8`).
    EnsureScopedDirectory,
    /// Read a committed entry or probe its metadata without disk mutation (`"read_committed_entry"`, wire code `2_u8`).
    ReadCommittedEntry,
    /// Stage bytes under `{holder_root}/tmp/`, sync file and parent directory, and atomically rename into place (`"atomic_temp_then_rename_write"`, wire code `3_u8`).
    AtomicTempThenRenameWrite,
    /// Retire a provisional backup artifact on saga finalization (`"finalize_provisional_write"`, wire code `4_u8`).
    FinalizeProvisionalWrite,
    /// Restore a provisional backup snapshot or remove a provisional target on saga compensation (`"compensate_provisional_write"`, wire code `5_u8`).
    CompensateProvisionalWrite,
    /// Remove a holder-scoped entry (`"remove_scoped_entry"`, wire code `6_u8`).
    RemoveScopedEntry,
}

/// Two-arm boundary admission return type for [`FilesystemOperationKind`].
pub type FilesystemOperationKindAdmissionReturn =
    Result<FilesystemOperationKind, FilesystemDeclarationError>;

/// Closed discriminant identifier naming each [`super::FilesystemPathFormDescriptor`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemPathFormKind {
    /// Holder's scoped root directory and optional `{holder_root}/tmp/` same-volume staging directory (`"root_directory"`, wire code `1_u8`).
    RootDirectory,
    /// Bounded relative entry beneath a holder scope (`"named_relative_entry"`, wire code `2_u8`).
    NamedRelativeEntry,
    /// Identity-partitioned entry keyed by principal and optional deployment forms (`"identity_partitioned"`, wire code `3_u8`).
    IdentityPartitioned,
    /// Content-addressed Merkle hex-sharded path (`"content_addressed_merkle"`, wire code `4_u8`).
    ContentAddressedMerkle,
    /// Same-volume `{holder_root}/tmp/` temporary staging or provisional backup path (`"same_volume_staging_temp"`, wire code `5_u8`).
    SameVolumeStagingTemp,
}

/// Two-arm boundary admission return type for [`FilesystemPathFormKind`].
pub type FilesystemPathFormKindAdmissionReturn =
    Result<FilesystemPathFormKind, FilesystemDeclarationError>;

/// Closed content-addressed hex directory sharding layout over `64`-byte Merkle commitment roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentShardingLayout {
    /// Two-level hex prefix sharding `{cas_root}/{root_hex[0..2]}/{root_hex[2..4]}/{root_hex}/` (`"two_prefix_levels"`, wire code `1_u8`, `PR-04`).
    TwoPrefixLevels,
    /// Single-level hex prefix sharding `{swarm_root}/{root_hex[0..2]}/{root_hex}/` (`"single_prefix_tier"`, wire code `2_u8`).
    SinglePrefixTier,
}

/// Two-arm boundary admission return type for [`ContentShardingLayout`].
pub type ContentShardingLayoutAdmissionReturn =
    Result<ContentShardingLayout, FilesystemDeclarationError>;

/// Closed intended-principal access-control posture abstracting permissions without OS mode integers or ACL types (`SI-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalPermissionFormDescriptor {
    /// Restricts directory traversal, listing, and entry creation/rename exclusively to the intended OS principal (`"directory_exclusive"`, wire code `1_u8`).
    DirectoryExclusive,
    /// Restricts mutable or staging file reads and writes exclusively to the intended OS principal (`"file_read_write"`, wire code `2_u8`).
    FileReadWrite,
    /// Write-seals committed content-addressed files on atomic rename while restricting read access exclusively to the intended OS principal (`"immutable_read_only_file"`, wire code `3_u8`).
    ImmutableReadOnlyFile,
    /// Restricts consented project or workspace package-manager configuration writes to the intended OS principal without world-writable exposure (`"project_config_read_write"`, wire code `4_u8`).
    ProjectConfigReadWrite,
}

/// Two-arm boundary admission return type for [`PrincipalPermissionFormDescriptor`].
pub type PrincipalPermissionFormAdmissionReturn =
    Result<PrincipalPermissionFormDescriptor, FilesystemDeclarationError>;

/// Closed discriminant identifier naming each [`super::PayloadPersistenceClass`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PayloadPersistenceKind {
    /// Public bytes or at-rest authenticated ciphertext (`"public_or_at_rest_ciphertext"`, wire code `1_u8`).
    PublicOrAtRestCiphertext,
    /// Custody-protected secret envelope (`"custody_protected_secret"`, wire code `2_u8`).
    CustodyProtectedSecret,
}

/// Two-arm boundary admission return type for [`PayloadPersistenceKind`].
pub type PayloadPersistenceKindAdmissionReturn =
    Result<PayloadPersistenceKind, FilesystemDeclarationError>;

/// Closed target-replacement policy for [`super::AtomicWriteFormDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtomicTargetReplacementPolicy {
    /// Content-addressed or create-once atomic target commit (`"create_or_idempotent_match"`, wire code `1_u8`).
    CreateOrIdempotentMatch,
    /// Compensable provisional backup-and-swap target mutation (`"provisional_backup_swap"`, wire code `2_u8`).
    ProvisionalBackupSwap,
}

/// Two-arm boundary admission return type for [`AtomicTargetReplacementPolicy`].
pub type AtomicTargetReplacementPolicyAdmissionReturn =
    Result<AtomicTargetReplacementPolicy, FilesystemDeclarationError>;

/// Closed finality mode for irreversible filesystem stage mutations (`Terminal` is excluded because every mutating filesystem stage is either compensably backed-up/staged or key-idempotently resumable).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemFinalityMode {
    /// Provisionally backed-up/staged write paired with both saga finalizer and compensation legs (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Key-idempotent mutation retried or reconciled forward to target convergence (`"resumable"`, wire code `2_u8`).
    Resumable,
}

/// Two-arm boundary admission return type for [`FilesystemFinalityMode`].
pub type FilesystemFinalityModeAdmissionReturn =
    Result<FilesystemFinalityMode, FilesystemDeclarationError>;

/// Closed post-crash repetition policy classifying how an interrupted filesystem stage converges on retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemCrashRepetitionPolicy {
    /// Deduplicated through lease-fenced staging key artifacts and durable outcome records (`"deduplicated_by_staging_key"`, wire code `1_u8`).
    DeduplicatedByStagingKey,
    /// Converges idempotently on the target directory or content-addressed entry on post-crash re-execution (`"idempotent_target_convergence"`, wire code `2_u8`).
    IdempotentTargetConvergence,
}

/// Two-arm boundary admission return type for [`FilesystemCrashRepetitionPolicy`].
pub type FilesystemCrashRepetitionPolicyAdmissionReturn =
    Result<FilesystemCrashRepetitionPolicy, FilesystemDeclarationError>;

/// Closed action identifier binding a compensable stage's finalizer and rollback saga legs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompensableActionKind {
    /// Retires the provisional `.bak` backup artifact once the saga refusal window closes (`"retire_provisional_backup"`, wire code `1_u8`).
    RetireProvisionalBackup,
    /// Restores the prior snapshot from `.bak` or removes the newly written target on saga rollback (`"restore_snapshot_or_remove_target"`, wire code `2_u8`).
    RestoreSnapshotOrRemoveTarget,
}

/// Two-arm boundary admission return type for [`CompensableActionKind`].
pub type CompensableActionKindAdmissionReturn =
    Result<CompensableActionKind, FilesystemDeclarationError>;

/// Closed input-slot identifier naming each slot on a `filesystem-port` stage for inheritance provenance and receipt-form refusal attribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemInputSlot {
    /// Holder-scoped target path descriptor slot (`"target_path"`, wire code `1_u8`).
    TargetPath,
    /// Intended-principal permission descriptor slot (`"principal_permission"`, wire code `2_u8`).
    PrincipalPermission,
    /// Atomic temp-then-rename payload descriptor slot (`"atomic_write_payload"`, wire code `3_u8`).
    AtomicWritePayload,
    /// Optional move-only single-use token slot (`"single_use_token"`, wire code `4_u8`).
    SingleUseToken,
    /// Optional verified Merkle commitment root slot (`"merkle_commitment_root"`, wire code `5_u8`).
    MerkleCommitmentRoot,
}

/// Two-arm boundary admission return type for [`FilesystemInputSlot`].
pub type FilesystemInputSlotAdmissionReturn =
    Result<FilesystemInputSlot, FilesystemDeclarationError>;
