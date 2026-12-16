//! Public form descriptors, staging and shard descriptors, finality declarations, slot bundles, stage plan parameters, member declaration, return aliases, and secret-free error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole, MerkleRootForm};

pub use super::interface_error::FilesystemDeclarationError;

pub use super::interface_identifiers::{
    AtomicTargetReplacementPolicy, AtomicTargetReplacementPolicyAdmissionReturn,
    CompensableActionKind, CompensableActionKindAdmissionReturn, ContentShardingLayout,
    ContentShardingLayoutAdmissionReturn, FILESYSTEM_DECLARATION_FINGERPRINT_CUSTOMIZATION,
    FilesystemCrashRepetitionPolicy, FilesystemCrashRepetitionPolicyAdmissionReturn,
    FilesystemDeclarationDomain, FilesystemDeclarationDomainAdmissionReturn,
    FilesystemFinalityMode, FilesystemFinalityModeAdmissionReturn, FilesystemHolderScope,
    FilesystemHolderScopeAdmissionReturn, FilesystemIdentifier,
    FilesystemIdentifierAdmissionReturn, FilesystemInputSlot, FilesystemInputSlotAdmissionReturn,
    FilesystemOperationKind, FilesystemOperationKindAdmissionReturn, FilesystemPathFormKind,
    FilesystemPathFormKindAdmissionReturn, HEX_BYTES64_PATH_KEY_BYTE_LENGTH,
    HEX_SHARD_PREFIX_BYTE_LENGTH, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_DECLARED_ATOMIC_WRITE_FORMS,
    MAX_DECLARED_FILESYSTEM_PATH_FORMS, MAX_DECLARED_FINALITY_MODES, MAX_DECLARED_SINGLE_USE_FORMS,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES,
    MAX_PATH_SEGMENT_BYTE_LENGTH, MAX_RELATIVE_PATH_DEPTH, MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH,
    MIN_ATOMIC_WRITE_MAX_BYTES, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_PATH_SEGMENT_BYTE_LENGTH,
    MIN_RELATIVE_PATH_DEPTH, PayloadPersistenceKind, PayloadPersistenceKindAdmissionReturn,
    PrincipalPermissionFormAdmissionReturn, PrincipalPermissionFormDescriptor,
};

/// Checked public transcript dimensions used by [`FilesystemStagePlanParams::derive_input_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedFingerprintTranscript {
    /// Caller `public_context.len()` narrowed cleanly to `u32`.
    pub(super) context_len_u32: u32,
    /// Overflow-checked total transcript buffer capacity in bytes.
    pub(super) capacity: usize,
}

/// Internal two-arm return alias for overflow-checked fingerprint transcript sizing.
pub(super) type CheckedFingerprintTranscriptReturn =
    Result<CheckedFingerprintTranscript, FilesystemDeclarationError>;

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, FilesystemDeclarationError>;

/// Deterministic content-addressed relative shard path derived from a validated `MerkleRoot` (`PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, BRANCH-DERIVE-MERKLE-SHARD-TWO-PREFIX-LEVELS, BRANCH-DERIVE-MERKLE-SHARD-SINGLE-PREFIX-TIER
/// // Contract: ContentShardingLayout::derive_merkle_shard_path encodes a 64-byte MerkleRoot into 128 lowercase ASCII hex bytes with two prefix directories for CAS and one prefix directory for ciphertext swarm storage.
/// // Arrange: validated 64-byte CtMerkle512_4kV1 MerkleRoot starting with [0xAB, 0xCD, ...].
/// // Act: derive MerkleShardRelativePath under TwoPrefixLevels and SinglePrefixTier.
/// // Assert: TwoPrefixLevels yields ("ab", Some("cd")) and SinglePrefixTier yields ("ab", None) over the 128-byte lowercase hex root.
/// use filesystem_port::declaration::{ContentShardingLayout, HEX_BYTES64_PATH_KEY_BYTE_LENGTH};
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleRoot,
///     MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let mut bytes = [0x01_u8; MERKLE_ROOT_BYTE_LENGTH];
/// bytes[0] = 0xAB;
/// bytes[1] = 0xCD;
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes,
/// })?;
///
/// // Act
/// let cas_shard = ContentShardingLayout::TwoPrefixLevels.derive_merkle_shard_path(&root);
/// let swarm_shard = ContentShardingLayout::SinglePrefixTier.derive_merkle_shard_path(&root);
///
/// // Assert
/// assert_eq!(cas_shard.layout(), ContentShardingLayout::TwoPrefixLevels);
/// assert_eq!(cas_shard.first_prefix_str(), "ab");
/// assert_eq!(cas_shard.second_prefix_str(), Some("cd"));
/// assert_eq!(cas_shard.root_hex().len(), HEX_BYTES64_PATH_KEY_BYTE_LENGTH);
/// assert!(cas_shard.root_hex().starts_with("abcd"));
/// assert_eq!(swarm_shard.layout(), ContentShardingLayout::SinglePrefixTier);
/// assert_eq!(swarm_shard.first_prefix_str(), "ab");
/// assert_eq!(swarm_shard.second_prefix_str(), None);
/// Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MerkleShardRelativePath {
    /// Sharding layout (`TwoPrefixLevels` or `SinglePrefixTier`) under which this path was derived.
    pub(super) layout: ContentShardingLayout,
    /// Two-byte lowercase ASCII hex shard directory prefix (`root_hex[0..2]`).
    pub(super) first_prefix_hex: [u8; HEX_SHARD_PREFIX_BYTE_LENGTH],
    /// Optional second two-byte lowercase ASCII hex shard directory prefix (`root_hex[2..4]`).
    pub(super) second_prefix_hex: Option<[u8; HEX_SHARD_PREFIX_BYTE_LENGTH]>,
    /// Full `128`-byte lowercase ASCII hex representation of the `64`-byte Merkle root.
    pub(super) root_hex: String,
}

/// Closed payload-independent holder-scoped path form descriptor forbidding symlinks, `..` traversal, and cross-root escape.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemPathFormDescriptor {
    /// Holder's scoped root directory and optional `{holder_root}/tmp/` same-volume staging directory (`SI-05`).
    RootDirectory {
        /// Least-authority holder scope owning the root directory.
        holder_scope: FilesystemHolderScope,
        /// Whether `{holder_root}/tmp/` same-volume staging directory creation/verification is included.
        includes_same_volume_staging_dir: bool,
    },
    /// Bounded relative entry beneath `holder_scope` (`MIN_RELATIVE_PATH_DEPTH..=MAX_RELATIVE_PATH_DEPTH`).
    NamedRelativeEntry {
        /// Least-authority holder scope confining the relative entry.
        holder_scope: FilesystemHolderScope,
        /// Maximum relative path depth beneath `holder_scope`.
        max_relative_depth: u8,
    },
    /// Identity-partitioned entry keyed by principal and optional deployment forms on `{CustodyKeyringStore, ConfigurationStore, JobAndIdempotencyStore}`.
    IdentityPartitioned {
        /// Least-authority holder scope confining the partitioned entry.
        holder_scope: FilesystemHolderScope,
        /// Expected principal identifier form descriptor.
        principal_form: PrincipalIdFormDescriptor,
        /// Optional deployment identifier form descriptor.
        optional_deployment_form: Option<DeploymentIdFormDescriptor>,
        /// Maximum relative path depth beneath the identity partition.
        max_relative_depth: u8,
    },
    /// Content-addressed Merkle hex-sharded path on `PlaintextCasStore` (`PR-04`) or `CiphertextStore`.
    ContentAddressedMerkle {
        /// Least-authority holder scope (`PlaintextCasStore` or `CiphertextStore`).
        holder_scope: FilesystemHolderScope,
        /// Committed Merkle object role.
        object_role: MerkleObjectRole,
        /// Verified Merkle commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Deterministic hex directory sharding layout.
        sharding_layout: ContentShardingLayout,
    },
    /// Same-volume `{holder_root}/tmp/` temporary staging or provisional backup path bound to a non-`SagaRun` execution scope.
    SameVolumeStagingTemp {
        /// Least-authority holder scope owning `{holder_root}/tmp/`.
        holder_scope: FilesystemHolderScope,
        /// Non-`SagaRun` execution scope (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, or `SagaFinalizer`).
        scope_kind: IdempotencyScopeKind,
    },
}

/// Two-arm validation return type for [`FilesystemPathFormDescriptor::validate`].
pub type FilesystemPathFormValidationReturn =
    Result<FilesystemPathFormDescriptor, FilesystemDeclarationError>;

/// Borrowed lease-grant parameters consumed by [`StagingTempKeyDescriptor::from_lease_grant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StagingTempKeyParams<'a> {
    /// Non-`SagaRun` stage, inner-call, compensation, or finalizer idempotency key.
    pub idempotency_key: &'a StageIdempotencyKey,
    /// Active monotonic lease fencing token guarding the staged write.
    pub fencing_token: FencingToken,
}

/// Deterministic separator-free single-segment `.tmp` and `.bak` staging filename descriptor derived from `(StageIdempotencyKey, FencingToken)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StagingTempKeyDescriptor {
    /// Retained non-`SagaRun` execution scope kind.
    pub(super) scope_kind: IdempotencyScopeKind,
    /// Single-segment separator-free `.tmp` filename within `MAX_PATH_SEGMENT_BYTE_LENGTH`.
    pub(super) staging_temp_file_name: String,
    /// Single-segment separator-free `.bak` filename within `MAX_PATH_SEGMENT_BYTE_LENGTH`.
    pub(super) provisional_backup_file_name: String,
}

/// Two-arm return type for [`StagingTempKeyDescriptor::from_lease_grant`].
pub type StagingTempKeyReturn = Result<StagingTempKeyDescriptor, FilesystemDeclarationError>;

/// Closed payload persistence classification pairing public/ciphertext writes with custody-protected secret envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PayloadPersistenceClass {
    /// Public non-secret bytes or already-authenticated at-rest ciphertext.
    PublicOrAtRestCiphertext,
    /// Custody-protected secret envelope bound to a non-`MemoryOnly` [`SecretFormDescriptor`].
    CustodyProtectedSecret {
        /// Closed secret form descriptor whose custody class must be `CustodyProtected`.
        secret_form: SecretFormDescriptor,
    },
}

/// Constructor parameters for [`AtomicWriteFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtomicWriteFormDescriptorParams {
    /// Least-authority holder scope confining the staged and committed target paths.
    pub holder_scope: FilesystemHolderScope,
    /// File-level principal-permission posture applied to the committed target (`SI-05`).
    pub target_permission: PrincipalPermissionFormDescriptor,
    /// Target replacement or provisional backup-swap policy.
    pub replacement_policy: AtomicTargetReplacementPolicy,
    /// Public/ciphertext or custody-protected secret persistence class.
    pub payload_persistence: PayloadPersistenceClass,
    /// Optional single-use input form descriptor whose byte width must fit `max_payload_bytes`.
    pub optional_single_use_input: Option<SingleUseFormDescriptor>,
    /// Required verified Merkle root form on `PlaintextCasStore` (`PR-04`) and `CiphertextStore` (`None` elsewhere).
    pub required_merkle_root_form: Option<MerkleRootForm>,
    /// Durable settlement outcome-record output-slot custody classification.
    pub settled_output_custody: OutputSlotCustodyMode,
    /// Maximum staged payload byte length (`MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    pub max_payload_bytes: u64,
}

/// Validated atomic temp-then-rename write form descriptor enforcing same-volume staging, sync-before-rename durability, zero symlinks, memory-only secret exclusion, and `PR-04` content-root verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtomicWriteFormDescriptor {
    /// Least-authority holder scope confining the write.
    pub(super) holder_scope: FilesystemHolderScope,
    /// File-level principal-permission posture applied before/on atomic rename.
    pub(super) target_permission: PrincipalPermissionFormDescriptor,
    /// Target replacement or provisional backup-swap policy.
    pub(super) replacement_policy: AtomicTargetReplacementPolicy,
    /// Public/ciphertext or custody-protected secret persistence class.
    pub(super) payload_persistence: PayloadPersistenceClass,
    /// Optional single-use input form descriptor.
    pub(super) optional_single_use_input: Option<SingleUseFormDescriptor>,
    /// Mandatory verified Merkle root form on content-addressed scopes (`None` elsewhere).
    pub(super) required_merkle_root_form: Option<MerkleRootForm>,
    /// Durable settlement outcome-record output-slot custody classification.
    pub(super) settled_output_custody: OutputSlotCustodyMode,
    /// Maximum staged payload byte length (`1..=268_435_456`).
    pub(super) max_payload_bytes: u64,
}

/// Two-arm return type for [`AtomicWriteFormDescriptor::try_new`].
pub type AtomicWriteFormDescriptorReturn =
    Result<AtomicWriteFormDescriptor, FilesystemDeclarationError>;

/// Constructor parameters for [`CompensableWiringDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompensableWiringDescriptorParams {
    /// Execution scope of the finalizer leg (must be [`IdempotencyScopeKind::SagaFinalizer`]).
    pub finalizer_scope: IdempotencyScopeKind,
    /// Action bound to the finalizer leg (must be [`CompensableActionKind::RetireProvisionalBackup`]).
    pub finalizer_action: CompensableActionKind,
    /// Execution scope of the compensation leg (must be [`IdempotencyScopeKind::SagaCompensation`]).
    pub compensation_scope: IdempotencyScopeKind,
    /// Action bound to the compensation leg (must be [`CompensableActionKind::RestoreSnapshotOrRemoveTarget`]).
    pub compensation_action: CompensableActionKind,
}

/// Validated paired idempotent finalizer and rollback compensation leg wiring for a [`FilesystemFinalityMode::Compensable`] stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompensableWiringDescriptor {
    /// Execution scope of the finalizer leg (`SagaFinalizer`).
    pub(super) finalizer_scope: IdempotencyScopeKind,
    /// Action bound to the finalizer leg (`RetireProvisionalBackup`).
    pub(super) finalizer_action: CompensableActionKind,
    /// Execution scope of the compensation leg (`SagaCompensation`).
    pub(super) compensation_scope: IdempotencyScopeKind,
    /// Action bound to the compensation leg (`RestoreSnapshotOrRemoveTarget`).
    pub(super) compensation_action: CompensableActionKind,
}

/// Two-arm return type for [`CompensableWiringDescriptor::try_new`].
pub type CompensableWiringDescriptorReturn =
    Result<CompensableWiringDescriptor, FilesystemDeclarationError>;

/// Constructor parameters for [`FilesystemFinalityDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemFinalityDeclarationParams {
    /// Closed finality mode (`Compensable` or `Resumable`).
    pub finality_mode: FilesystemFinalityMode,
    /// Paired finalizer/compensation wiring (required on `Compensable`, forbidden on `Resumable`).
    pub compensable_wiring: Option<CompensableWiringDescriptor>,
    /// Post-crash repetition convergence policy.
    pub crash_repetition_policy: FilesystemCrashRepetitionPolicy,
    /// Additive durable settlement outcome-record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Whether the stage can raise a refusal or failure after plan admission.
    pub can_refuse_after_admission: bool,
    /// Whether a post-admission refusal can occur after the stage's own durable effect (`Compensable` only).
    pub refusal_can_follow_effect: bool,
}

/// Validated finality, crash-repetition, outcome-record version, and refusal-window declaration for an irreversible filesystem stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemFinalityDeclaration {
    /// Closed finality mode (`Compensable` or `Resumable`).
    pub(super) finality_mode: FilesystemFinalityMode,
    /// Paired finalizer/compensation wiring on `Compensable` stages (`None` on `Resumable`).
    pub(super) compensable_wiring: Option<CompensableWiringDescriptor>,
    /// Post-crash repetition convergence policy.
    pub(super) crash_repetition_policy: FilesystemCrashRepetitionPolicy,
    /// Additive durable settlement outcome-record version.
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    /// Whether the stage can raise a refusal or failure after plan admission.
    pub(super) can_refuse_after_admission: bool,
    /// Whether a post-admission refusal can follow the stage's own effect (`false` on `Resumable`).
    pub(super) refusal_can_follow_effect: bool,
}

/// Two-arm return type for [`FilesystemFinalityDeclaration::try_new`].
pub type FilesystemFinalityDeclarationReturn =
    Result<FilesystemFinalityDeclaration, FilesystemDeclarationError>;

/// Closed effect posture distinguishing read-only filesystem probes from irreversible durable mutations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemEffectDeclaration {
    /// Read-only filesystem probe performing zero durable disk mutations.
    ReadOnly {
        /// Whether the read-only stage can raise a value or pre-effect refusal after plan admission.
        can_refuse_after_admission: bool,
    },
    /// Irreversible durable filesystem mutation governed by its validated [`FilesystemFinalityDeclaration`].
    Irreversible(FilesystemFinalityDeclaration),
}

/// Constructor parameters for [`FilesystemInputSlotForms::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemInputSlotFormsParams {
    /// `TargetPath` slot form descriptor.
    pub target_path_form: FilesystemPathFormDescriptor,
    /// `PrincipalPermission` slot form descriptor.
    pub principal_permission_form: PrincipalPermissionFormDescriptor,
    /// Optional `AtomicWritePayload` slot form descriptor.
    pub atomic_write_form: Option<AtomicWriteFormDescriptor>,
    /// Optional `SingleUseToken` slot form descriptor.
    pub single_use_input_form: Option<SingleUseFormDescriptor>,
    /// Optional `MerkleCommitmentRoot` slot form descriptor.
    pub merkle_root_form: Option<MerkleRootForm>,
}

/// Validated cross-slot input form descriptor bundle for a `filesystem-port` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemInputSlotForms {
    /// Validated `TargetPath` slot form descriptor.
    pub(super) target_path_form: FilesystemPathFormDescriptor,
    /// Validated `PrincipalPermission` slot form descriptor.
    pub(super) principal_permission_form: PrincipalPermissionFormDescriptor,
    /// Validated optional `AtomicWritePayload` slot form descriptor.
    pub(super) atomic_write_form: Option<AtomicWriteFormDescriptor>,
    /// Validated optional `SingleUseToken` slot form descriptor.
    pub(super) single_use_input_form: Option<SingleUseFormDescriptor>,
    /// Validated optional `MerkleCommitmentRoot` slot form descriptor.
    pub(super) merkle_root_form: Option<MerkleRootForm>,
}

/// Two-arm return type for [`FilesystemInputSlotForms::try_new`].
pub type FilesystemInputSlotFormsReturn =
    Result<FilesystemInputSlotForms, FilesystemDeclarationError>;

/// Computed stage output form descriptor recording slot inheritance provenance across [`FilesystemInputSlot`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemOutputFormDescriptor {
    /// Admitted filesystem operation kind.
    pub(super) operation_kind: FilesystemOperationKind,
    /// Confined least-authority holder scope.
    pub(super) holder_scope: FilesystemHolderScope,
    /// Committed or targeted path form descriptor inherited from `TargetPath`.
    pub(super) committed_path_form: FilesystemPathFormDescriptor,
    /// Applied principal-permission form descriptor inherited from `PrincipalPermission`.
    pub(super) applied_permission_form: PrincipalPermissionFormDescriptor,
    /// Maximum output or staged byte ceiling (`plan_params.max_io_bytes()`).
    pub(super) max_output_bytes: u64,
    /// Optional verified Merkle commitment root form inherited from `MerkleCommitmentRoot`.
    pub(super) verified_merkle_root_form: Option<MerkleRootForm>,
    /// Read-only or irreversible effect posture.
    pub(super) effect_declaration: FilesystemEffectDeclaration,
    /// Input slot from which `committed_path_form` is inherited ([`FilesystemInputSlot::TargetPath`]).
    pub(super) path_inherited_from: FilesystemInputSlot,
    /// Input slot from which `applied_permission_form` is inherited ([`FilesystemInputSlot::PrincipalPermission`]).
    pub(super) permission_inherited_from: FilesystemInputSlot,
    /// Optional input slot from which `max_output_bytes` write bounds are inherited (`Some(AtomicWritePayload)` when an atomic write form is present).
    pub(super) payload_bounds_inherited_from: Option<FilesystemInputSlot>,
    /// Optional input slot from which single-use custody rules are inherited (`Some(SingleUseToken)` when a single-use input form is present).
    pub(super) single_use_custody_inherited_from: Option<FilesystemInputSlot>,
    /// Optional input slot from which `verified_merkle_root_form` is inherited (`Some(MerkleCommitmentRoot)` when a Merkle root form is present).
    pub(super) merkle_root_inherited_from: Option<FilesystemInputSlot>,
}

/// Constructor parameters for [`FilesystemStagePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemStagePlanParamsConstructorParams {
    /// Stage least-authority holder scope.
    pub holder_scope: FilesystemHolderScope,
    /// Stage filesystem operation kind.
    pub operation_kind: FilesystemOperationKind,
    /// Expected validated per-slot input form descriptors.
    pub expected_input_forms: FilesystemInputSlotForms,
    /// Read-only or irreversible finality effect declaration.
    pub effect_declaration: FilesystemEffectDeclaration,
    /// Whether the stage plan admits post-crash target-convergence repetition at fold time.
    pub admits_crash_repetition: bool,
    /// Maximum stage I/O byte ceiling (`<= MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    pub max_io_bytes: u64,
    /// Bounded process-boundary call deadline in milliseconds (`MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS`).
    pub call_deadline_millis: u64,
}

/// Validated pre-fold and runtime stage plan parameters for a `filesystem-port` stage call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemStagePlanParams {
    /// Confined least-authority holder scope.
    pub(super) holder_scope: FilesystemHolderScope,
    /// Admitted filesystem operation kind.
    pub(super) operation_kind: FilesystemOperationKind,
    /// Validated per-slot input form descriptors.
    pub(super) expected_input_forms: FilesystemInputSlotForms,
    /// Read-only or irreversible finality effect declaration.
    pub(super) effect_declaration: FilesystemEffectDeclaration,
    /// Whether the stage plan admits post-crash target-convergence repetition at fold time.
    pub(super) admits_crash_repetition: bool,
    /// Maximum stage I/O byte ceiling.
    pub(super) max_io_bytes: u64,
    /// Bounded process-boundary call deadline in milliseconds.
    pub(super) call_deadline_millis: u64,
}

/// Two-arm return type for [`FilesystemStagePlanParams::try_new`].
pub type FilesystemStagePlanParamsReturn =
    Result<FilesystemStagePlanParams, FilesystemDeclarationError>;

/// Borrowed `KMAC256` fingerprinting parameters consumed by [`FilesystemStagePlanParams::derive_input_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivePlanFingerprintParams<'a> {
    /// Keying material for `KMAC256` (`1..=MAX_DIGEST_KEY_BYTE_LENGTH`).
    pub digest_key: &'a [u8],
    /// Public caller transcript context (`0..=MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES`).
    pub public_context: &'a [u8],
    /// Ordered pre-computed secret [`KeyedDigest`] slices (`0..=MAX_FINGERPRINT_SECRET_DIGEST_COUNT`).
    pub secret_digests: &'a [KeyedDigest],
}

/// Two-arm return type for [`FilesystemStagePlanParams::derive_input_fingerprint`].
pub type FilesystemPlanFingerprintReturn = Result<InputFingerprint, FilesystemDeclarationError>;

/// Constructor parameters for [`FilesystemDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemDeclarationParams {
    /// Closed family member identifier.
    pub identifier: FilesystemIdentifier,
    /// Single least-authority holder scope confining this adapter instance (`SI-05`).
    pub holder_scope: FilesystemHolderScope,
    /// Non-empty ordered set of admitted filesystem operations.
    pub admitted_operations: BTreeSet<FilesystemOperationKind>,
    /// Non-empty bounded ordered set (`1..=MAX_DECLARED_FILESYSTEM_PATH_FORMS`) of admitted path forms confined to `holder_scope`.
    pub admitted_path_forms: BTreeSet<FilesystemPathFormDescriptor>,
    /// Non-empty ordered set of admitted principal-permission postures confined to `holder_scope`.
    pub admitted_permission_forms: BTreeSet<PrincipalPermissionFormDescriptor>,
    /// Bounded ordered set (`0..=MAX_DECLARED_ATOMIC_WRITE_FORMS`) of admitted atomic-write forms confined to `holder_scope`.
    pub admitted_atomic_write_forms: BTreeSet<AtomicWriteFormDescriptor>,
    /// Bounded ordered set (`0..=MAX_DECLARED_SINGLE_USE_FORMS`) of admitted non-`MemoryOnly` single-use forms.
    pub admitted_single_use_forms: BTreeSet<SingleUseFormDescriptor>,
    /// Bounded ordered set (`0..=MAX_DECLARED_FINALITY_MODES`) of admitted finality declarations.
    pub admitted_finality_declarations: BTreeSet<FilesystemFinalityDeclaration>,
    /// Member maximum supported I/O byte ceiling (`MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    pub max_supported_io_bytes: u64,
    /// Member maximum supported call deadline in milliseconds (`MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS`).
    pub max_supported_deadline_millis: u64,
}

/// Validated `filesystem-port` adapter member declaration confined to a single least-authority [`FilesystemHolderScope`] with zero inner family selections.
///
/// # Examples
///
/// ```
/// // Covers: SI-05, PR-04, BRANCH-ATOMIC-WRITE-VALID, BRANCH-FINALITY-DECLARATION-VALID, BRANCH-DECLARATION-VALID
/// // Contract: FilesystemDeclaration::try_new admits a PlaintextCasStore member declaration enforcing immutable owner-only atomic writes verified under CtMerkle512_4kV1 and resumable finality.
/// // Arrange: construct validated PlaintextCasStore path form, CtMerkle512_4kV1 AtomicWriteFormDescriptor, and Resumable FilesystemFinalityDeclaration.
/// // Act: call FilesystemDeclaration::try_new.
/// // Assert: declaration retains FilesystemIdentifier::Os, PlaintextCasStore scope, and the declared BTreeSet admissions.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{
///     OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use filesystem_port::declaration::{
///     AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
///     ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemDeclaration,
///     FilesystemDeclarationError, FilesystemDeclarationParams, FilesystemFinalityDeclaration,
///     FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
///     FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
///     PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
/// };
///
/// // Arrange
/// let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     object_role: MerkleObjectRole::Plaintext,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     sharding_layout: ContentShardingLayout::TwoPrefixLevels,
/// }
/// .validate()?;
/// let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
///     replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
///     payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
///     optional_single_use_input: None,
///     required_merkle_root_form: Some(MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
///     max_payload_bytes: 1_048_576,
/// })?;
/// let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
///     finality_mode: FilesystemFinalityMode::Resumable,
///     compensable_wiring: None,
///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     can_refuse_after_admission: true,
///     refusal_can_follow_effect: false,
/// })?;
///
/// // Act
/// let declaration = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::AtomicTempThenRenameWrite]),
///     admitted_path_forms: BTreeSet::from([path_form]),
///     admitted_permission_forms: BTreeSet::from([
///         PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
///     ]),
///     admitted_atomic_write_forms: BTreeSet::from([write_form]),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::from([finality]),
///     max_supported_io_bytes: 16_777_216,
///     max_supported_deadline_millis: 30_000,
/// })?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
/// assert_eq!(declaration.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
/// assert!(declaration.admitted_atomic_write_forms().contains(&write_form));
/// Ok::<(), FilesystemDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemDeclaration {
    /// Closed family member identifier.
    pub(super) identifier: FilesystemIdentifier,
    /// Single least-authority holder scope confining this adapter handle (`SI-05`).
    pub(super) holder_scope: FilesystemHolderScope,
    /// Non-empty ordered set of admitted filesystem operations.
    pub(super) admitted_operations: BTreeSet<FilesystemOperationKind>,
    /// Non-empty bounded ordered set of admitted path forms confined to `holder_scope`.
    pub(super) admitted_path_forms: BTreeSet<FilesystemPathFormDescriptor>,
    /// Non-empty ordered set of admitted principal-permission forms confined to `holder_scope`.
    pub(super) admitted_permission_forms: BTreeSet<PrincipalPermissionFormDescriptor>,
    /// Bounded ordered set of admitted atomic-write forms confined to `holder_scope`.
    pub(super) admitted_atomic_write_forms: BTreeSet<AtomicWriteFormDescriptor>,
    /// Bounded ordered set of admitted non-`MemoryOnly` single-use forms.
    pub(super) admitted_single_use_forms: BTreeSet<SingleUseFormDescriptor>,
    /// Bounded ordered set of admitted finality declarations.
    pub(super) admitted_finality_declarations: BTreeSet<FilesystemFinalityDeclaration>,
    /// Member maximum supported I/O byte ceiling.
    pub(super) max_supported_io_bytes: u64,
    /// Member maximum supported call deadline in milliseconds.
    pub(super) max_supported_deadline_millis: u64,
}

/// Two-arm return type for [`FilesystemDeclaration::try_new`].
pub type FilesystemDeclarationReturn = Result<FilesystemDeclaration, FilesystemDeclarationError>;
