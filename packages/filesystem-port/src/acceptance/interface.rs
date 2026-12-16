//! Public acceptance dependency, parameter, and payload structs, direct return and function-pointer aliases, and pre-run [`FilesystemCompositionRefusal`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemCrashRepetitionPolicy, FilesystemDeclaration,
    FilesystemDeclarationError, FilesystemFinalityDeclaration, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
    FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor, FilesystemPathFormKind,
    FilesystemStagePlanParams, PrincipalPermissionFormDescriptor,
};

/// Fieldless dependency struct preserving the standalone four-slot signature for pure deterministic [`super::accept_filesystem_stage`] evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptFilesystemStageDeps;

/// Borrowed member declaration and validated stage plan parameters consumed by [`super::accept_filesystem_stage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptFilesystemStageParams<'a> {
    /// Borrowed member declaration governing single-scope confinement, ceilings, and admitted descriptor sets.
    pub declaration: &'a FilesystemDeclaration,
    /// Stage plan parameters governing operation kind, expected input forms, finality posture, and deadlines.
    pub plan_params: FilesystemStagePlanParams,
}

/// Upstream-emitted or receipt-inspected per-slot form descriptors and optional execution scope evaluated prior to receipt decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptFilesystemStagePayload {
    /// `TargetPath` slot path form descriptor.
    pub target_path_form: FilesystemPathFormDescriptor,
    /// `PrincipalPermission` slot access-control posture descriptor (`SI-05`).
    pub principal_permission_form: PrincipalPermissionFormDescriptor,
    /// Optional `AtomicWritePayload` slot descriptor (`PR-04`).
    pub atomic_write_form: Option<AtomicWriteFormDescriptor>,
    /// Optional secret payload form descriptor inspected from `SecretWrapper::form_descriptor` without reading secret bytes.
    pub secret_payload_form: Option<SecretFormDescriptor>,
    /// Optional `SingleUseToken` slot descriptor inspected by shared reference from `SingleUseWrapper::form_descriptor` without consuming the wrapper.
    pub single_use_input_form: Option<SingleUseFormDescriptor>,
    /// Optional `MerkleCommitmentRoot` slot form inspected from `MerkleRootProduct::form` prior to `decode_receipt`.
    pub merkle_root_form: Option<MerkleRootForm>,
    /// Optional principal-identity partition descriptor inspected from `PrincipalId`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional deployment-identity partition descriptor inspected from `DeploymentId` or `SingleUseDeploymentId`.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional stage, inner-call, finalizer, or compensation execution scope from `StageIdempotencyKey::scope_kind`.
    pub execution_scope_kind: Option<IdempotencyScopeKind>,
}

/// Direct two-arm return alias for [`super::accept_filesystem_stage`] with zero per-function return wrapper structs.
pub type AcceptFilesystemStageReturn =
    Result<FilesystemOutputFormDescriptor, FilesystemCompositionRefusal>;

/// Function-pointer alias for [`super::accept_filesystem_stage`].
pub type AcceptFilesystemStageFn = for<'a> fn(
    &AcceptFilesystemStageDeps,
    AcceptFilesystemStageParams<'a>,
    AcceptFilesystemStagePayload,
) -> AcceptFilesystemStageReturn;

/// Distinct pre-run and pre-decode composition refusal carrying canonical descriptors and offending-slot attribution with zero raw secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: SI-05, BRANCH-REFUSAL-OFFENDING-SLOT-ATTRIBUTED, BRANCH-REFUSAL-OFFENDING-SLOT-NONE, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// // Contract: FilesystemCompositionRefusal::offending_slot attributes slot refusals to their canonical FilesystemInputSlot and returns None on stage-wide refusals while rendering secret-free Display diagnostics.
/// // Arrange: one MemoryOnlySecretPersistence refusal on AtomicWritePayload and one HolderScopeMismatch stage-wide refusal.
/// // Act: project offending_slot() and render Display text for both refusals.
/// // Assert: slot refusal projects Some(AtomicWritePayload), stage-wide refusal projects None, and Display strings name canonical identifiers.
/// use boundary_wrappers::secret_wrapper::SecretMaterialKind;
/// use filesystem_port::acceptance::FilesystemCompositionRefusal;
/// use filesystem_port::declaration::{FilesystemHolderScope, FilesystemInputSlot};
///
/// // Arrange
/// let slot_refusal = FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
///     slot: FilesystemInputSlot::AtomicWritePayload,
///     material_kind: SecretMaterialKind::PieceGroupKey,
/// };
/// let scope_refusal = FilesystemCompositionRefusal::HolderScopeMismatch {
///     declared_scope: FilesystemHolderScope::CustodyKeyringStore,
///     requested_scope: FilesystemHolderScope::ConfigurationStore,
/// };
///
/// // Act
/// let attributed = slot_refusal.offending_slot();
/// let unattributed = scope_refusal.offending_slot();
/// let slot_text = slot_refusal.to_string();
/// let scope_text = scope_refusal.to_string();
///
/// // Assert
/// assert_eq!(attributed, Some(FilesystemInputSlot::AtomicWritePayload));
/// assert_eq!(unattributed, None);
/// assert!(slot_text.contains("piece_group_key"));
/// assert!(scope_text.contains("custody_keyring_store"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemCompositionRefusal {
    /// Stage requested a [`FilesystemHolderScope`] differing from the member declaration's confined scope (`SI-05`).
    HolderScopeMismatch {
        /// Single least-authority scope declared by the member.
        declared_scope: FilesystemHolderScope,
        /// Conflicting scope requested by the stage plan.
        requested_scope: FilesystemHolderScope,
    },
    /// Stage requested a [`FilesystemOperationKind`] absent from the member declaration's admitted operations.
    OperationNotAdmitted {
        /// Member identifier refusing the operation.
        member: FilesystemIdentifier,
        /// Member's least-authority holder scope.
        holder_scope: FilesystemHolderScope,
        /// Unadmitted operation kind requested by the stage plan.
        requested_operation: FilesystemOperationKind,
    },
    /// Stage `max_io_bytes` exceeded the member declaration's `max_supported_io_bytes` ceiling.
    IoBytesExceedMemberCeiling {
        /// Requested stage I/O byte ceiling.
        requested_max_io_bytes: u64,
        /// Member's maximum supported I/O byte ceiling.
        member_max_supported_io_bytes: u64,
    },
    /// Stage `call_deadline_millis` exceeded the member declaration's `max_supported_deadline_millis` ceiling.
    DeadlineExceedsMemberCeiling {
        /// Requested stage call deadline in milliseconds.
        requested_deadline_millis: u64,
        /// Member's maximum supported call deadline in milliseconds.
        member_max_supported_deadline_millis: u64,
    },
    /// Stage paired an operation with a disallowed [`FilesystemPathFormKind`] (`SameVolumeStagingTemp` on directory/read/write targets or `RootDirectory` on finalizer/compensation/removal).
    IncompatiblePathFormForOperation {
        /// Stage operation kind.
        operation_kind: FilesystemOperationKind,
        /// Incompatible target path form discriminant.
        path_form_kind: FilesystemPathFormKind,
    },
    /// `EnsureScopedDirectory` stage carried a non-`DirectoryExclusive` permission posture (`SI-05`).
    DirectoryOperationRequiresDirectoryPermission {
        /// Non-directory permission posture supplied on `EnsureScopedDirectory`.
        actual_permission: PrincipalPermissionFormDescriptor,
    },
    /// Stage target path form descriptor was absent from the member declaration's `admitted_path_forms`.
    PathFormNotAdmitted {
        /// Unadmitted target path form descriptor.
        target_path_form: FilesystemPathFormDescriptor,
    },
    /// Stage principal-permission form descriptor was absent from the member declaration's `admitted_permission_forms` (`SI-05`).
    PermissionFormNotAdmitted {
        /// Unadmitted principal-permission form descriptor.
        permission_form: PrincipalPermissionFormDescriptor,
    },
    /// Stage atomic-write form descriptor was absent from the member declaration's `admitted_atomic_write_forms` (`PR-04`).
    AtomicWriteFormNotAdmitted {
        /// Unadmitted atomic-write form descriptor.
        atomic_write_form: AtomicWriteFormDescriptor,
    },
    /// Stage single-use form descriptor was absent from the member declaration's `admitted_single_use_forms`.
    SingleUseFormNotAdmitted {
        /// Unadmitted single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Stage irreversible finality declaration was absent from the member declaration's `admitted_finality_declarations`.
    FinalityNotAdmitted {
        /// Unadmitted finality declaration.
        finality: FilesystemFinalityDeclaration,
    },
    /// `FinalizeProvisionalWrite` or `CompensateProvisionalWrite` leg declared nested `Compensable` finality instead of `Resumable`.
    NestedCompensableFinalityOnSagaLeg {
        /// Saga leg operation kind (`FinalizeProvisionalWrite` or `CompensateProvisionalWrite`).
        operation_kind: FilesystemOperationKind,
    },
    /// Stage declared `IdempotentTargetConvergence` crash repetition while `plan_params.admits_crash_repetition()` was `false`.
    CrashRepetitionNotAdmitted {
        /// Stage operation kind.
        operation_kind: FilesystemOperationKind,
        /// Unadmitted crash-repetition policy.
        policy: FilesystemCrashRepetitionPolicy,
    },
    /// Incoming `payload.target_path_form.validate()` failed with a [`FilesystemDeclarationError`] carried unchanged.
    Declaration(FilesystemDeclarationError),
    /// Received `TargetPath` descriptor disagreed with the stage plan's expected `target_path_form`.
    TargetPathFormMismatch {
        /// Expected target path form descriptor from `plan_params`.
        expected: FilesystemPathFormDescriptor,
        /// Received target path form descriptor from `payload`.
        received: FilesystemPathFormDescriptor,
    },
    /// Received `principal_id_form` disagreed with the `Option<PrincipalIdFormDescriptor>` projected from `target_path_form`.
    PrincipalIdFormMismatch {
        /// Expected principal identifier form descriptor projected from `target_path_form`.
        expected: Option<PrincipalIdFormDescriptor>,
        /// Received principal identifier form descriptor.
        received: Option<PrincipalIdFormDescriptor>,
    },
    /// Received `deployment_id_form` disagreed with the `Option<DeploymentIdFormDescriptor>` projected from `target_path_form`.
    DeploymentIdFormMismatch {
        /// Expected deployment identifier form descriptor projected from `target_path_form`.
        expected: Option<DeploymentIdFormDescriptor>,
        /// Received deployment identifier form descriptor.
        received: Option<DeploymentIdFormDescriptor>,
    },
    /// Received `PrincipalPermission` descriptor disagreed with the stage plan's expected `principal_permission_form` (`SI-05`).
    PrincipalPermissionFormMismatch {
        /// Expected principal-permission form descriptor from `plan_params`.
        expected: PrincipalPermissionFormDescriptor,
        /// Received principal-permission form descriptor from `payload`.
        received: PrincipalPermissionFormDescriptor,
    },
    /// Received `AtomicWritePayload` or `SingleUseToken` descriptor carried `SecretCustodyClass::MemoryOnly` material.
    MemoryOnlySecretPersistence {
        /// Offending input slot (`AtomicWritePayload` or `SingleUseToken`).
        slot: FilesystemInputSlot,
        /// Memory-only secret material kind refused prior to receipt decoding or single-use commitment.
        material_kind: SecretMaterialKind,
    },
    /// Received `AtomicWritePayload` descriptor disagreed with the stage plan's expected `atomic_write_form` (`PR-04`).
    AtomicWriteFormMismatch {
        /// Expected optional atomic-write form descriptor from `plan_params`.
        expected: Option<AtomicWriteFormDescriptor>,
        /// Received optional atomic-write form descriptor from `payload`.
        received: Option<AtomicWriteFormDescriptor>,
    },
    /// Received `secret_payload_form` disagreed with the `Option<SecretFormDescriptor>` projected from `expected_input_forms.atomic_write_form()`.
    SecretPayloadFormMismatch {
        /// Expected optional secret form descriptor projected from `PayloadPersistenceClass`.
        expected: Option<SecretFormDescriptor>,
        /// Received optional secret form descriptor from `payload`.
        received: Option<SecretFormDescriptor>,
    },
    /// Received `SingleUseToken` descriptor disagreed with the stage plan's expected `single_use_input_form`.
    SingleUseFormMismatch {
        /// Expected optional single-use form descriptor from `plan_params`.
        expected: Option<SingleUseFormDescriptor>,
        /// Received optional single-use form descriptor from `payload`.
        received: Option<SingleUseFormDescriptor>,
    },
    /// `PublicSingleUseMaterialKind::DeploymentId` single-use token disagreed with `deployment_form.single_use_form_descriptor()`.
    SingleUseDeploymentFormDisagreement {
        /// Identity-partition deployment identifier form descriptor.
        deployment_form: DeploymentIdFormDescriptor,
        /// Disagreeing single-use deployment token form descriptor.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Received `MerkleCommitmentRoot` form disagreed with the stage plan's expected `merkle_root_form` (`PR-04`).
    MerkleRootFormMismatch {
        /// Expected optional Merkle root form from `plan_params`.
        expected: Option<MerkleRootForm>,
        /// Received optional Merkle root form from `payload`.
        received: Option<MerkleRootForm>,
    },
    /// Active `execution_scope_kind` was invalid for `operation_kind`.
    InvalidExecutionScopeForOperation {
        /// Stage operation kind.
        operation_kind: FilesystemOperationKind,
        /// Disallowed execution scope kind.
        execution_scope: IdempotencyScopeKind,
    },
    /// `SameVolumeStagingTemp` path scope disagreed with the active `execution_scope_kind`.
    StagingTempScopeMismatch {
        /// Execution scope declared on the `SameVolumeStagingTemp` path descriptor.
        path_scope: IdempotencyScopeKind,
        /// Active call `execution_scope_kind`.
        execution_scope: IdempotencyScopeKind,
    },
}
