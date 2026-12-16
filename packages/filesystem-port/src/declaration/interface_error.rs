//! Uniquely owned, thread-safe, secret-free [`FilesystemDeclarationError`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole, MerkleRootForm};

use super::interface_identifiers::{
    CompensableActionKind, ContentShardingLayout, FilesystemDeclarationDomain,
    FilesystemHolderScope, FilesystemOperationKind, PrincipalPermissionFormDescriptor,
};

/// Uniquely owned, thread-safe, secret-free validation and boundary-admission error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FilesystemDeclarationError {
    /// Underlying [`boundary_wrappers::idempotency_primitives`] fingerprinting error carried unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: FilesystemDeclarationDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed identifier wire code in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: FilesystemDeclarationDomain,
        /// Unrecognized zero or out-of-range `u8` wire code.
        wire_code: u8,
    },
    /// Relative path depth was `0_u8`, below [`super::MIN_RELATIVE_PATH_DEPTH`].
    PathDepthBelowMinimum {
        /// Rejected relative path depth.
        actual_depth: u8,
    },
    /// Relative path depth exceeded [`super::MAX_RELATIVE_PATH_DEPTH`].
    PathDepthExceedsMaximum {
        /// Rejected relative path depth.
        actual_depth: u8,
        /// Maximum permitted relative path depth ([`super::MAX_RELATIVE_PATH_DEPTH`]).
        max_depth: u8,
    },
    /// [`super::FilesystemPathFormDescriptor::IdentityPartitioned`] was declared on a non-identity-indexed holder scope.
    IdentityPartitionDisallowedForScope {
        /// Disallowed holder scope.
        holder_scope: FilesystemHolderScope,
    },
    /// Plaintext content-addressed Merkle path differed from `(PlaintextCasStore, Plaintext, CtMerkle512_4kV1, TwoPrefixLevels)` (`PR-04`).
    PlaintextCasRequiresCtMerkle512TwoLevel {
        /// Supplied holder scope.
        holder_scope: FilesystemHolderScope,
        /// Supplied Merkle object role.
        object_role: MerkleObjectRole,
        /// Supplied commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Supplied content sharding layout.
        sharding_layout: ContentShardingLayout,
    },
    /// [`FilesystemHolderScope::CiphertextStore`] Merkle path carried `ClaimSet` role or non-`SinglePrefixTier` sharding.
    InvalidCiphertextStoreMerklePathForm {
        /// Supplied Merkle object role.
        object_role: MerkleObjectRole,
        /// Supplied content sharding layout.
        sharding_layout: ContentShardingLayout,
    },
    /// Content-addressed Merkle path was declared outside `{PlaintextCasStore, CiphertextStore}`.
    ContentAddressingDisallowedForScope {
        /// Disallowed holder scope.
        holder_scope: FilesystemHolderScope,
    },
    /// [`IdempotencyScopeKind::SagaRun`] was supplied for a staging temporary path or filename key.
    SagaRunScopeInvalidForStagingTemp,
    /// [`PrincipalPermissionFormDescriptor::DirectoryExclusive`] was supplied as an atomic file-write target permission.
    DirectoryPermissionInvalidForAtomicFileWrite,
    /// Principal-permission form is disallowed on `holder_scope` (`SI-05`).
    PermissionDisallowedForHolderScope {
        /// Holder scope rejecting `permission_form`.
        holder_scope: FilesystemHolderScope,
        /// Rejected principal-permission form descriptor.
        permission_form: PrincipalPermissionFormDescriptor,
    },
    /// [`super::AtomicWriteFormDescriptorParams::max_payload_bytes`] lay outside `MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
    AtomicWriteMaxBytesOutOfBounds {
        /// Rejected `max_payload_bytes` ceiling.
        actual_max_bytes: u64,
        /// Minimum permitted `max_payload_bytes` ([`super::MIN_ATOMIC_WRITE_MAX_BYTES`]).
        min_bytes: u64,
        /// Maximum permitted `max_payload_bytes` ([`super::MAX_ATOMIC_WRITE_PAYLOAD_BYTES`]).
        max_bytes: u64,
    },
    /// [`boundary_wrappers::secret_wrapper::SecretCustodyClass::MemoryOnly`] secret material was declared for filesystem persistence or input slots.
    MemoryOnlySecretPersistenceRefused {
        /// Memory-only secret material kind refused for disk persistence.
        material_kind: SecretMaterialKind,
    },
    /// [`super::PayloadPersistenceClass::CustodyProtectedSecret`] was declared outside `{CustodyKeyringStore, JobAndIdempotencyStore}`.
    CustodySecretEnvelopeDisallowedForScope {
        /// Holder scope disallowing custody-protected secret envelopes.
        holder_scope: FilesystemHolderScope,
    },
    /// Single-use input declared byte length exceeded [`super::AtomicWriteFormDescriptorParams::max_payload_bytes`].
    SingleUseByteLengthExceedsMaxPayload {
        /// Declared byte length of the single-use form descriptor.
        declared_byte_length: usize,
        /// Declared `max_payload_bytes` ceiling on the atomic write form.
        max_payload_bytes: u64,
    },
    /// [`OutputSlotCustodyMode`] disagreed with single-use presence or secret/encrypted persistence posture.
    OutputCustodyDisagreesWithPersistence {
        /// Conflicting output-slot custody mode.
        settled_output_custody: OutputSlotCustodyMode,
    },
    /// Content-addressed scope lacked a required [`MerkleRootForm`] on [`super::AtomicWriteFormDescriptorParams`].
    MissingRequiredMerkleRootForm {
        /// Content-addressed holder scope requiring a verified Merkle root form.
        holder_scope: FilesystemHolderScope,
    },
    /// `PlaintextCasStore` atomic write carried a [`MerkleRootForm`] other than `Plaintext` + `CtMerkle512_4kV1` (`PR-04`).
    InvalidPlaintextCasMerkleRootForm {
        /// Rejected Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// `CiphertextStore` atomic write carried a [`MerkleRootForm`] outside `{Ciphertext, Sidecar}` roles.
    InvalidCiphertextStoreMerkleRootForm {
        /// Rejected Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Non-content-addressed holder scope carried an unexpected [`MerkleRootForm`].
    UnexpectedMerkleRootFormForNonContentScope {
        /// Non-content-addressed holder scope.
        holder_scope: FilesystemHolderScope,
        /// Unexpected Merkle root form descriptor.
        unexpected_form: MerkleRootForm,
    },
    /// Compensable finalizer leg differed from `(SagaFinalizer, RetireProvisionalBackup)`.
    InvalidCompensableFinalizerWiring {
        /// Rejected finalizer execution scope.
        scope: IdempotencyScopeKind,
        /// Rejected finalizer action kind.
        action: CompensableActionKind,
    },
    /// Compensable rollback leg differed from `(SagaCompensation, RestoreSnapshotOrRemoveTarget)`.
    InvalidCompensableCompensationWiring {
        /// Rejected compensation execution scope.
        scope: IdempotencyScopeKind,
        /// Rejected compensation action kind.
        action: CompensableActionKind,
    },
    /// `refusal_can_follow_effect` was `true` while `can_refuse_after_admission` was `false`.
    RefusalAfterEffectWithoutPostAdmissionRefusal,
    /// [`super::FilesystemFinalityMode::Compensable`] lacked its paired [`super::CompensableWiringDescriptor`].
    CompensableFinalityMissingWiring,
    /// [`super::FilesystemFinalityMode::Resumable`] carried a [`super::CompensableWiringDescriptor`].
    ResumableFinalityCarriesCompensableWiring,
    /// [`super::FilesystemFinalityMode::Resumable`] claimed `refusal_can_follow_effect == true`.
    ResumableFinalityCannotRefuseAfterEffect,
    /// [`super::FilesystemPathFormDescriptor::RootDirectory`] was paired with a non-`DirectoryExclusive` permission posture (`SI-05`).
    RootDirectoryRequiresDirectoryExclusivePermission {
        /// Rejected non-directory permission posture.
        actual_permission: PrincipalPermissionFormDescriptor,
    },
    /// [`super::AtomicWriteFormDescriptor::holder_scope`] disagreed with [`super::FilesystemPathFormDescriptor::holder_scope`] across input slots.
    InputSlotScopeMismatch {
        /// Target path slot holder scope.
        path_scope: FilesystemHolderScope,
        /// Atomic write slot holder scope.
        write_scope: FilesystemHolderScope,
    },
    /// [`super::AtomicWriteFormDescriptor::target_permission`] disagreed with `principal_permission_form` across input slots.
    AtomicWriteSlotPermissionMismatch {
        /// `PrincipalPermission` slot descriptor.
        slot_permission: PrincipalPermissionFormDescriptor,
        /// `AtomicWriteFormDescriptor::target_permission` descriptor.
        write_permission: PrincipalPermissionFormDescriptor,
    },
    /// [`super::AtomicWriteFormDescriptor::optional_single_use_input`] disagreed with `single_use_input_form` across input slots.
    AtomicWriteSlotSingleUseMismatch {
        /// `SingleUseToken` slot descriptor.
        slot_single_use: Option<SingleUseFormDescriptor>,
        /// `AtomicWriteFormDescriptor::optional_single_use_input` descriptor.
        write_single_use: Option<SingleUseFormDescriptor>,
    },
    /// `MerkleCommitmentRoot` slot disagreed with `AtomicWriteFormDescriptor::required_merkle_root_form` or `ContentAddressedMerkle` path metadata.
    AtomicWriteSlotMerkleRootMismatch {
        /// `MerkleCommitmentRoot` slot descriptor.
        slot_merkle_root_form: Option<MerkleRootForm>,
        /// Expected `MerkleRootForm` required by the atomic write form (or `None`).
        expected_merkle_root_form: Option<MerkleRootForm>,
    },
    /// Stage plan `holder_scope` disagreed with `expected_input_forms.target_path_form().holder_scope()`.
    PlanHolderScopeMismatch {
        /// Declared stage plan holder scope.
        plan_scope: FilesystemHolderScope,
        /// Input slot target path holder scope.
        slot_scope: FilesystemHolderScope,
    },
    /// Read-only `ReadCommittedEntry` stage carried an `Irreversible` finality declaration.
    ReadOnlyOperationCarriesIrreversibleFinality,
    /// Mutating filesystem operation carried a `ReadOnly` effect declaration.
    MutatingOperationRequiresIrreversibleFinality {
        /// Mutating operation kind missing irreversible finality.
        operation_kind: FilesystemOperationKind,
    },
    /// `AtomicTempThenRenameWrite` stage lacked `expected_input_forms.atomic_write_form()`.
    AtomicWriteOperationMissingWriteForm,
    /// Non-write operation carried `Some(AtomicWriteFormDescriptor)`.
    NonWriteOperationCarriesAtomicWriteForm {
        /// Non-write operation kind carrying an unexpected atomic write form.
        operation_kind: FilesystemOperationKind,
    },
    /// `Compensable` `AtomicTempThenRenameWrite` stage did not declare [`super::AtomicTargetReplacementPolicy::ProvisionalBackupSwap`].
    CompensableWriteRequiresProvisionalBackupSwap,
    /// Stage or member I/O byte ceiling lay out of bounds or disagreed with the atomic write's `max_payload_bytes`.
    MaxIoBytesOutOfBounds {
        /// Rejected byte ceiling.
        actual_bytes: u64,
        /// Governing maximum byte ceiling.
        max_bytes: u64,
    },
    /// Stage or member call deadline lay outside `MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Rejected call deadline in milliseconds.
        actual_millis: u64,
        /// Minimum permitted call deadline in milliseconds.
        min_millis: u64,
        /// Maximum permitted call deadline in milliseconds.
        max_millis: u64,
    },
    /// Caller public transcript context exceeded [`super::MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES`].
    FingerprintContextExceedsMaximum {
        /// Actual `public_context.len()` byte count.
        actual_bytes: usize,
        /// Maximum permitted context byte count ([`super::MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES`]).
        max_bytes: usize,
    },
    /// Checked transcript sizing overflowed `u32` or `usize`.
    FingerprintTranscriptOverflow,
    /// Member declaration carried an empty `admitted_operations` set.
    EmptyAdmittedOperations,
    /// Member declaration carried an empty `admitted_path_forms` set.
    EmptyAdmittedPathForms,
    /// Member declaration `admitted_path_forms.len()` exceeded [`super::MAX_DECLARED_FILESYSTEM_PATH_FORMS`].
    AdmittedPathFormsExceedMaximum {
        /// Actual count of declared path forms.
        actual_count: usize,
        /// Maximum permitted count ([`super::MAX_DECLARED_FILESYSTEM_PATH_FORMS`]).
        max_count: usize,
    },
    /// Declared path form carried a `holder_scope` differing from [`super::FilesystemDeclarationParams::holder_scope`].
    DeclarationPathFormScopeMismatch {
        /// Member declaration's single least-authority holder scope.
        declaration_scope: FilesystemHolderScope,
        /// Offending path form's holder scope.
        path_form_scope: FilesystemHolderScope,
    },
    /// Member declaration carried an empty `admitted_permission_forms` set.
    EmptyAdmittedPermissionForms,
    /// Member declaration `admitted_atomic_write_forms.len()` exceeded [`super::MAX_DECLARED_ATOMIC_WRITE_FORMS`].
    AdmittedAtomicWriteFormsExceedMaximum {
        /// Actual count of declared atomic write forms.
        actual_count: usize,
        /// Maximum permitted count ([`super::MAX_DECLARED_ATOMIC_WRITE_FORMS`]).
        max_count: usize,
    },
    /// Member declaration admitted `AtomicTempThenRenameWrite` with an empty `admitted_atomic_write_forms` set.
    MissingAdmittedAtomicWriteForms,
    /// Declared atomic write form carried a `holder_scope` differing from [`super::FilesystemDeclarationParams::holder_scope`].
    DeclarationAtomicWriteScopeMismatch {
        /// Member declaration's single least-authority holder scope.
        declaration_scope: FilesystemHolderScope,
        /// Offending atomic write form's holder scope.
        write_form_scope: FilesystemHolderScope,
    },
    /// Member declaration `admitted_single_use_forms.len()` exceeded [`super::MAX_DECLARED_SINGLE_USE_FORMS`].
    AdmittedSingleUseFormsExceedMaximum {
        /// Actual count of declared single-use forms.
        actual_count: usize,
        /// Maximum permitted count ([`super::MAX_DECLARED_SINGLE_USE_FORMS`]).
        max_count: usize,
    },
    /// Member declaration `admitted_finality_declarations.len()` exceeded [`super::MAX_DECLARED_FINALITY_MODES`].
    AdmittedFinalityDeclarationsExceedMaximum {
        /// Actual count of declared finality declarations.
        actual_count: usize,
        /// Maximum permitted count ([`super::MAX_DECLARED_FINALITY_MODES`]).
        max_count: usize,
    },
    /// Member declaration admitted one or more irreversible operations with an empty `admitted_finality_declarations` set.
    MissingAdmittedFinalityDeclarations,
}
