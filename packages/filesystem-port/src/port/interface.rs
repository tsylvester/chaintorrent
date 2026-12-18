//! Public port boundary types, call parameters and payload, operation outputs, named future aliases, and dynamically dispatchable [`IFilesystemPort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::{
    FilesystemOutputFormDescriptor, FilesystemStagePlanParams, PrincipalPermissionFormDescriptor,
    StagingTempKeyDescriptor,
};
use crate::error::FilesystemError;

pub use super::interface_error::{FilesystemFreshInputError, FilesystemPortError};
pub use super::interface_identifiers::{
    CompensableRollbackMode, CompensableRollbackModePortAdmissionReturn,
    ContentAddressedArtifactKind, ContentAddressedArtifactKindPortAdmissionReturn,
    FilesystemAtomicWriteSettlement, FilesystemAtomicWriteSettlementPortAdmissionReturn,
    FilesystemEntryKind, FilesystemEntryKindPortAdmissionReturn, FilesystemMissingEntryPolicy,
    FilesystemMissingEntryPolicyPortAdmissionReturn, FilesystemPortDomain,
    FilesystemPortDomainPortAdmissionReturn, ProvisionalBackupOutcome,
    ProvisionalBackupOutcomePortAdmissionReturn, RESERVED_STAGING_DIRECTORY_SEGMENT,
    StagingArtifactRole, StagingArtifactRolePortAdmissionReturn,
};
pub use super::interface_inputs::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshInputParts,
    FilesystemFreshInputReturn, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemReceivedSlotDescriptors, FilesystemReceivedSlotFormsReturn, FilesystemResumeInput,
    FilesystemResumeInputParams, FilesystemResumeInputReturn, FilesystemResumeOperationDirective,
    FilesystemSingleUseToken, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathReturn, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayload, FilesystemWritePayloadParams, FilesystemWritePayloadReturn,
    ScopedRelativePath, ScopedRelativePathParams, ScopedRelativePathReturn,
};

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalPortIdentifierAdmissionReturn<T> = Result<T, FilesystemPortError>;

/// Stage plan parameter wrapper passed as `params` to [`IFilesystemPort::invoke`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FilesystemPortCallParams {
    /// Admitted pre-fold and runtime stage plan parameters.
    pub plan_params: FilesystemStagePlanParams,
}

/// Move-only per-invocation execution context and fresh or key-resume envelope passed as `payload` to [`IFilesystemPort::invoke`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FilesystemPortCallPayload {
    /// Non-`SagaRun` stage, inner-call, compensation, or finalizer idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Monotonic lease fencing token (required on mutating operations, forbidden on `ReadCommittedEntry`).
    pub optional_fencing_token: Option<FencingToken>,
    /// Optional domain-separated `KMAC256` input fingerprint for key-reuse verification.
    pub optional_input_fingerprint: Option<InputFingerprint>,
    /// Move-only `Fresh` or `ResumeByKey` invocation envelope.
    pub envelope: FilesystemInvocationEnvelope,
}

/// Two-arm validation return type for [`FilesystemPortCallPayload::validate_execution_context`].
pub type FilesystemExecutionContextReturn =
    Result<Option<StagingTempKeyDescriptor>, FilesystemPortError>;

/// Closed read payload representation separating directory metadata probes from public/ciphertext bytes and custody-protected secret wrappers.
#[derive(Clone)]
pub enum FilesystemReadContent {
    /// Directory metadata probe carrying zero file payload bytes.
    DirectoryMetadataOnly,
    /// Public non-secret file bytes or at-rest authenticated ciphertext.
    PublicOrAtRestCiphertext(Vec<u8>),
    /// Custody-protected secret file bytes wrapped in a non-`MemoryOnly` [`SecretWrapper`].
    CustodyProtectedSecret(SecretWrapper),
}

/// Constructor parameters for [`FilesystemReadEntry::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemReadEntryParams {
    /// Verified entry kind (`Directory` or `RegularFile`, excluding symlinks and special nodes).
    pub entry_kind: FilesystemEntryKind,
    /// Observed intended-principal permission posture (`SI-05`).
    pub observed_permission: PrincipalPermissionFormDescriptor,
    /// Verified byte length (`0` on `Directory`, `0..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES` on `RegularFile`).
    pub byte_length: u64,
    /// Directory-metadata, public/ciphertext, or custody-protected secret read content.
    pub content: FilesystemReadContent,
    /// Optional verified Merkle commitment root product (`None` on `Directory`, `PR-04`).
    pub optional_verified_merkle_root: Option<MerkleRootProduct>,
}

/// Validated directory or regular-file read entry enforcing permission posture, byte-length agreement, and non-`MemoryOnly` secret custody.
#[derive(Clone)]
pub struct FilesystemReadEntry {
    /// Verified filesystem entry kind.
    pub(super) entry_kind: FilesystemEntryKind,
    /// Observed intended-principal permission posture.
    pub(super) observed_permission: PrincipalPermissionFormDescriptor,
    /// Verified payload byte length (`0` on directories).
    pub(super) byte_length: u64,
    /// Validated read content.
    pub(super) content: FilesystemReadContent,
    /// Optional verified Merkle commitment root product.
    pub(super) optional_verified_merkle_root: Option<MerkleRootProduct>,
}

/// Two-arm validation return type for [`FilesystemReadEntry::try_new`].
pub type FilesystemReadEntryReturn = Result<FilesystemReadEntry, FilesystemPortError>;

/// Closed two-arm read outcome modeling predictable absent lookups under [`FilesystemMissingEntryPolicy::ReportAbsent`].
#[derive(Clone)]
pub enum FilesystemReadOutcome {
    /// Target entry did not exist and `missing_entry_policy` admitted absent reporting.
    Absent,
    /// Verified committed or staged entry was present and read cleanly.
    Present(FilesystemReadEntry),
}

/// Constructor parameters for [`FilesystemAtomicWriteOutcome::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemAtomicWriteOutcomeParams {
    /// Lease-fenced staging filename descriptor used under `{holder_root}/tmp/`.
    pub staging_key: StagingTempKeyDescriptor,
    /// Committed target byte length (`0..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    pub committed_byte_length: u64,
    /// How the atomic write reached committed durability (`Fresh` vs idempotent match vs `ResumeByKey` promotion).
    pub settlement_kind: FilesystemAtomicWriteSettlement,
    /// Whether `ProvisionalBackupSwap` captured a prior target to `.bak` or created a fresh target.
    pub provisional_backup_state: ProvisionalBackupOutcome,
    /// Durable output-slot custody classification.
    pub settled_output_custody: OutputSlotCustodyMode,
    /// Optional verified Merkle commitment root product (`PR-04`).
    pub optional_verified_merkle_root: Option<MerkleRootProduct>,
    /// Optional secret-free single-use commit receipt (present iff `settled_output_custody.is_single_use()`).
    pub optional_single_use_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Validated secret-free settlement summary for `AtomicTempThenRenameWrite`.
#[derive(Clone, PartialEq, Eq)]
pub struct FilesystemAtomicWriteOutcome {
    /// Lease-fenced staging filename descriptor.
    pub(super) staging_key: StagingTempKeyDescriptor,
    /// Committed target byte length.
    pub(super) committed_byte_length: u64,
    /// Atomic-write durability settlement classification.
    pub(super) settlement_kind: FilesystemAtomicWriteSettlement,
    /// Provisional backup state classification.
    pub(super) provisional_backup_state: ProvisionalBackupOutcome,
    /// Durable output-slot custody classification.
    pub(super) settled_output_custody: OutputSlotCustodyMode,
    /// Optional verified Merkle commitment root product.
    pub(super) optional_verified_merkle_root: Option<MerkleRootProduct>,
    /// Optional secret-free single-use commit receipt.
    pub(super) optional_single_use_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Two-arm validation return type for [`FilesystemAtomicWriteOutcome::try_new`].
pub type FilesystemAtomicWriteOutcomeReturn =
    Result<FilesystemAtomicWriteOutcome, FilesystemPortError>;

/// Closed operation-specific output detail aligned with [`crate::declaration::FilesystemOperationKind`].
#[derive(Clone)]
pub enum FilesystemOperationOutput {
    /// Directory creation/verification summary for `EnsureScopedDirectory`.
    DirectoryEnsured {
        /// Whether the scoped directory was newly created (`false` when already present with compliant permissions).
        created_directory: bool,
        /// Whether `{holder_root}/tmp/` same-volume staging directory was also ensured.
        staging_directory_ensured: bool,
    },
    /// Read outcome for `ReadCommittedEntry`.
    ReadEntry(FilesystemReadOutcome),
    /// Atomic temp-then-rename commit summary for `AtomicTempThenRenameWrite`.
    AtomicWriteCommitted(FilesystemAtomicWriteOutcome),
    /// Provisional backup retirement summary for `FinalizeProvisionalWrite`.
    ProvisionalWriteFinalized {
        /// Lease-fenced staging key of the finalized provisional write.
        provisional_staging_key: StagingTempKeyDescriptor,
        /// Whether `{holder_root}/tmp/<key>.bak` existed and was unlinked (`false` if already retired or none existed).
        retired_backup_file: bool,
    },
    /// Provisional write rollback summary for `CompensateProvisionalWrite`.
    ProvisionalWriteCompensated {
        /// Lease-fenced staging key of the rolled-back provisional write.
        provisional_staging_key: StagingTempKeyDescriptor,
        /// Rollback mode executed (`RestoreProvisionalBackup` or `RemoveNewlyCreatedTarget`).
        rollback_mode: CompensableRollbackMode,
        /// Whether the target was actively restored/removed on this execution (`false` on idempotent replay).
        restored_or_removed: bool,
    },
    /// Scoped entry removal summary for `RemoveScopedEntry`.
    ScopedEntryRemoved {
        /// Whether the target entry existed prior to removal (`false` on idempotent absent removal).
        existed_prior_to_removal: bool,
    },
}

/// Constructor parameters for [`FilesystemOutput::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemOutputParams {
    /// Computed stage output form descriptor from stage acceptance.
    pub output_form: FilesystemOutputFormDescriptor,
    /// Validated holder-scoped target path acted upon.
    pub target_path: FilesystemTargetPath,
    /// Applied or verified intended-principal permission posture (`SI-05`).
    pub applied_permission: PrincipalPermissionFormDescriptor,
    /// Operation-specific output detail.
    pub detail: FilesystemOperationOutput,
}

/// Validated boundary output returned by [`IFilesystemPort::invoke`], guaranteed consistent with its [`FilesystemOutputFormDescriptor`].
#[derive(Clone)]
pub struct FilesystemOutput {
    /// Admitted stage output form descriptor.
    pub(super) output_form: FilesystemOutputFormDescriptor,
    /// Validated holder-scoped target path.
    pub(super) target_path: FilesystemTargetPath,
    /// Applied or verified intended-principal permission posture.
    pub(super) applied_permission: PrincipalPermissionFormDescriptor,
    /// Validated operation-specific output detail.
    pub(super) detail: FilesystemOperationOutput,
}

/// Two-arm validation return type for [`FilesystemOutput::try_new`].
pub type FilesystemOutputReturn = Result<FilesystemOutput, FilesystemPortError>;

/// Direct two-arm port invocation result returning [`FilesystemOutput`] or [`FilesystemError`] with zero per-function wrapper structs.
pub type FilesystemPortCallResult = Result<FilesystemOutput, FilesystemError>;

/// Heap-allocated sendable future returned by [`IFilesystemPort::invoke`].
pub type FilesystemPortCallFuture<'a> =
    Pin<Box<dyn Future<Output = FilesystemPortCallResult> + Send + 'a>>;

/// Uniquely owned dynamically dispatchable [`IFilesystemPort`] handle (`Send + Sync`, zero `Arc` or `Rc`).
pub type BoxedFilesystemPort = Box<dyn IFilesystemPort>;

/// Shared borrowed dynamically dispatchable [`IFilesystemPort`] reference.
pub type SharedFilesystemPortRef<'a> = &'a dyn IFilesystemPort;

/// Cohesive, vendor-free, dynamically dispatchable (`dyn`-compatible) least-authority filesystem port (`SI-05`, `PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-PAYLOAD-CONTEXT-VALID-READ-OR-MUTATION-STAGING-KEY, BRANCH-FILESYSTEM-OUTPUT-VALID
/// // Contract: IFilesystemPort dispatches dynamically over SharedFilesystemPortRef and BoxedFilesystemPort with lease-fenced execution-context validation and output-form agreement.
/// // Arrange: an in-memory dyn-compatible IFilesystemPort implementation returning DirectoryEnsured for EnsureScopedDirectory.
/// // Act: validate execution context on the mutating payload and invoke the port through SharedFilesystemPortRef.
/// // Assert: validate_execution_context derives Some(StagingTempKeyDescriptor) and the future resolves to Ok(FilesystemOutput) matching EnsureScopedDirectory.
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration,
///     FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
///     FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
///     FilesystemOperationKind, FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor,
///     FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
///     PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::port::{
///     FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
///     FilesystemInvocationEnvelope, FilesystemOperationOutput, FilesystemOutput,
///     FilesystemOutputParams, FilesystemPortCallFuture, FilesystemPortCallParams,
///     FilesystemPortCallPayload, IFilesystemPort, SharedFilesystemPortRef,
///     FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
/// };
///
/// struct StubDirPort;
///
/// impl IFilesystemPort for StubDirPort {
///     fn invoke<'a>(
///         &'a self,
///         params: FilesystemPortCallParams,
///         payload: FilesystemPortCallPayload,
///     ) -> FilesystemPortCallFuture<'a> {
///         let output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&params.plan_params);
///         let target_path = payload.envelope.target_path().clone();
///         let out = FilesystemOutput::try_new(FilesystemOutputParams {
///             output_form,
///             target_path,
///             applied_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///             detail: FilesystemOperationOutput::DirectoryEnsured {
///                 created_directory: true,
///                 staging_directory_ensured: true,
///             },
///         }).expect("stub output matches output_form");
///         Box::pin(async move { Ok(out) })
///     }
/// }
///
/// // Arrange
/// let path_form = FilesystemPathFormDescriptor::RootDirectory {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     includes_same_volume_staging_dir: true,
/// };
/// let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
///     target_path_form: path_form,
///     principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     atomic_write_form: None,
///     single_use_input_form: None,
///     merkle_root_form: None,
/// }).expect("RootDirectory + DirectoryExclusive slots are valid");
/// let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
///     finality_mode: FilesystemFinalityMode::Resumable,
///     compensable_wiring: None,
///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
///     outcome_record_version: boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion::V1,
///     can_refuse_after_admission: true,
///     refusal_can_follow_effect: false,
/// }).expect("Resumable finality is valid");
/// let plan_params = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
///     expected_input_forms: slots,
///     effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
///     admits_crash_repetition: true,
///     max_io_bytes: 0,
///     call_deadline_millis: 1_000,
/// }).expect("EnsureScopedDirectory plan params are valid");
/// let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
///     spec: FilesystemTargetPathSpec::RootDirectory {
///         holder_scope: FilesystemHolderScope::PlaintextCasStore,
///         includes_same_volume_staging_dir: true,
///     },
/// }).expect("RootDirectory target path is valid");
/// let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
///     directive: FilesystemFreshOperationDirective::EnsureDirectory,
///     target_path,
///     principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     optional_write_payload: None,
///     optional_single_use_token: None,
///     optional_merkle_root: None,
/// }).expect("EnsureDirectory fresh input is valid");
/// let payload = FilesystemPortCallPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; 32],
///         stage_identity_digest: [0x22_u8; 64],
///         issued_at_unix_millis: 1_700_000_000_000,
///     }).expect("non-zero key is valid"),
///     optional_fencing_token: Some(FencingToken::try_new(FencingTokenConstructorParams {
///         sequence: 1,
///     }).expect("nonzero fencing token is valid")),
///     optional_input_fingerprint: None,
///     envelope: FilesystemInvocationEnvelope::Fresh(fresh),
/// };
/// let stub = StubDirPort;
/// let port_ref: SharedFilesystemPortRef<'_> = &stub;
///
/// // Act
/// let staging_key = payload
///     .validate_execution_context(FilesystemOperationKind::EnsureScopedDirectory)
///     .expect("mutating payload with fencing token is valid");
/// let mut fut = port_ref.invoke(FilesystemPortCallParams { plan_params }, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert!(staging_key.is_some());
/// match polled {
///     Poll::Ready(Ok(output)) => {
///         assert_eq!(output.detail().operation_kind(), FilesystemOperationKind::EnsureScopedDirectory);
///     }
///     Poll::Ready(Err(err)) => panic!("expected Ok(FilesystemOutput), got Err({err:?})"),
///     Poll::Pending => panic!("expected immediately ready stub future"),
/// }
/// ```
pub trait IFilesystemPort: Send + Sync {
    /// Executes one confined holder-scoped directory, read, atomic temp-then-rename write, provisional finalization/rollback, or removal stage under `params.plan_params.call_deadline_millis()`.
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a>;
}
