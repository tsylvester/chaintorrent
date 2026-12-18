//! Narrowed refusal-detail subsets and typed infallible constructor parameter and sum types for [`super::FilesystemStageErrorContext::new`], [`super::FilesystemRecoveredInputs::from_stage_inputs`], and [`super::FilesystemError::new`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedSettlementOutcome,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{PrincipalId, SingleUseDeploymentId};
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleRoot};

use crate::declaration::{FilesystemIdentifier, FilesystemInputSlot};

use super::interface::{
    BoxedFilesystemMemberError, FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemNonAmbiguousDisposition, FilesystemPostCustodyDisposition,
    FilesystemPreCustodyDisposition, FilesystemRecoveredInputs, FilesystemStageErrorContext,
    FilesystemUnindexedHolderScope,
};

/// Closed narrowed pre-custody family refusal detail subset excluding `ReceiptFormRefusal`, `ReplayedFailure`, and `AlreadyClaimedSingleUseOutput` (`SI-05@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemPreCustodyRefusalDetail {
    /// Dispatch refusal naming an unconstructed or unselected [`FilesystemIdentifier`].
    UnselectedIdentifier {
        /// Unconstructed or unselected member identifier.
        identifier: FilesystemIdentifier,
    },
    /// Concurrent retry refusal while an in-flight lease grant remains active.
    LiveLeaseConflict,
    /// Reuse refusal for an existing [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`] presented with a divergent fingerprint.
    KeyPayloadMismatch,
}

/// Closed narrowed settled family refusal detail subset carrying lease-fenced [`ObservedSettlementOutcome`] replay or claim-once output refusal (`PR-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-NARROWED-SUBSET-SPELLING-AND-WIDENING, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE@v2
/// // Contract: FilesystemSettledRefusalDetail projects FilesystemRefusalKind, widens directly into FilesystemRefusalDetail, and formats secret-free ObservedSettlementOutcome metadata without payload bytes.
/// // Arrange: ObservedServiceSettlement and ObservedSettlementOutcome wrapped in FilesystemSettledRefusalDetail::ReplayedFailure.
/// // Act: inspect kind(), format Display, and widen via into_refusal_detail().
/// // Assert: kind() equals ReplayedFailure, Display includes version, fact_kind, fencing_token, and settled_at_unix_millis without observed_fact_bytes, and widened FilesystemRefusalDetail matches Display output.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
///     ObservedSettlementFactKind, ObservedSettlementOutcome,
///     ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
/// };
/// use filesystem_port::error::{FilesystemRefusalKind, FilesystemSettledRefusalDetail};
///
/// // Arrange
/// let observation = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
///     fact_kind: ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
///     observed_at_unix_millis: 1_700_000_000_100,
///     observed_fact_bytes: b"HIDDEN_OBSERVED_FACT_BYTES".to_vec(),
/// }).expect("valid observed service settlement");
/// let outcome = ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
///     record_version: SettlementOutcomeRecordVersion::V1,
///     fencing_token: FencingToken::initial(),
///     settled_at_unix_millis: 1_700_000_000_250,
///     observation,
/// }).expect("settled_at_unix_millis >= observed_at_unix_millis");
/// let settled_detail = FilesystemSettledRefusalDetail::ReplayedFailure { outcome };
///
/// // Act
/// let kind = settled_detail.kind();
/// let narrowed_display = settled_detail.to_string();
/// let widened_detail = settled_detail.into_refusal_detail();
/// let widened_display = widened_detail.to_string();
///
/// // Assert
/// assert_eq!(kind, FilesystemRefusalKind::ReplayedFailure);
/// assert_eq!(widened_detail.kind(), FilesystemRefusalKind::ReplayedFailure);
/// assert_eq!(narrowed_display, widened_display);
/// assert!(narrowed_display.contains("deadline_elapsed_unfulfilled"));
/// assert!(!narrowed_display.contains("HIDDEN_OBSERVED_FACT_BYTES"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemSettledRefusalDetail {
    /// Replayed settled failure carrying a narrowed data-only [`ObservedSettlementOutcome`] with zero stored error objects, codes, or raw secrets.
    ReplayedFailure {
        /// Lease-fenced settled-failure observation record.
        outcome: ObservedSettlementOutcome,
    },
    /// Duplicate delivery refusal on a claim-once settled single-use output slot.
    AlreadyClaimedSingleUseOutput,
}

/// Closed scope-and-index stage context sum making principal holder confinement (`SI-05@v2`) and `PlaintextCasStore` `CT-MERKLE-512-4K-V1` commitment (`PR-04@v2`) hold by construction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemStageScopeContext {
    /// Identity-partitioned holder scope carrying an optional [`PrincipalId`] (`SI-05@v2`).
    IdentityPartitioned {
        /// Narrowed identity-partitioned holder scope.
        holder_scope: FilesystemIdentityHolderScope,
        /// Optional principal identifier confined to identity-partitioned scopes.
        optional_principal_id: Option<PrincipalId>,
    },
    /// Content-addressed `PlaintextCasStore` carrying an optional narrowed `64`-byte [`CtMerkle512Root`] (`PR-04@v2`).
    PlaintextCas {
        /// Optional `CT-MERKLE-512-4K-V1` Merkle root widened infallibly via [`CtMerkle512Root::into_merkle_root`].
        optional_merkle_root: Option<CtMerkle512Root>,
    },
    /// Content-addressed `CiphertextStore` carrying an optional [`MerkleRoot`] across admitted schemes.
    Ciphertext {
        /// Optional content-addressed Merkle root.
        optional_merkle_root: Option<MerkleRoot>,
    },
    /// Unindexed daemon or project holder scope carrying neither principal nor Merkle root metadata.
    Unindexed {
        /// Narrowed unindexed holder scope.
        holder_scope: FilesystemUnindexedHolderScope,
    },
}

/// Closed operation-and-lease stage context sum making non-`SagaRun` execution key scope and mutating fencing-token anchoring hold by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemStageOperationContext {
    /// Read-only `ReadCommittedEntry` stage carrying an optional narrowed [`ExecutionStageIdempotencyKey`] and zero lease fencing tokens.
    ReadCommittedEntry {
        /// Optional non-`SagaRun` execution idempotency key.
        optional_idempotency_key: Option<ExecutionStageIdempotencyKey>,
    },
    /// Unkeyed mutating stage prior to key assignment carrying zero lease fencing tokens.
    UnkeyedMutation {
        /// Narrowed irreversible mutating operation kind.
        operation_kind: FilesystemMutatingOperationKind,
    },
    /// Keyed mutating stage carrying a mandatory non-`SagaRun` [`ExecutionStageIdempotencyKey`] and optional monotonic [`FencingToken`].
    KeyedMutation {
        /// Narrowed irreversible mutating operation kind.
        operation_kind: FilesystemMutatingOperationKind,
        /// Mandatory non-`SagaRun` execution idempotency key anchoring any lease fencing token.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Optional monotonic lease fencing token.
        optional_fencing_token: Option<FencingToken>,
    },
}

/// Typed infallible constructor parameters for [`FilesystemStageErrorContext::new`] (`SI-05@v2`, `PR-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-STAGE-CONTEXT-INFALLIBLE-NEW
/// // Contract: FilesystemStageErrorContext::new constructs validated stage error context infallibly from typed scope and operation sums without runtime checks.
/// // Arrange: PlaintextCas scope carrying a narrowed CtMerkle512Root and KeyedMutation operation carrying an ExecutionStageIdempotencyKey and FencingToken.
/// // Act: construct FilesystemStageErrorContext via FilesystemStageErrorContext::new.
/// // Assert: holder_scope, operation_kind, optional_idempotency_key, optional_fencing_token, and widened optional_merkle_root match exact inputs.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use filesystem_port::declaration::{
///     FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
/// };
/// use filesystem_port::error::{
///     FilesystemMutatingOperationKind, FilesystemStageErrorContext,
///     FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
///     FilesystemStageScopeContext,
/// };
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let ct_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x42_u8; MERKLE_ROOT_BYTE_LENGTH],
/// }).expect("non-zero 64-byte CtMerkle512Root is valid");
/// let exec_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// ).expect("non-zero execution key is valid");
/// let token = FencingToken::initial();
///
/// // Act
/// let ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
///     scope: FilesystemStageScopeContext::PlaintextCas {
///         optional_merkle_root: Some(ct_root),
///     },
///     operation: FilesystemStageOperationContext::KeyedMutation {
///         operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
///         idempotency_key: exec_key,
///         optional_fencing_token: Some(token),
///     },
///     optional_member_identifier: Some(FilesystemIdentifier::Os),
/// });
///
/// // Assert
/// assert_eq!(ctx.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
/// assert_eq!(ctx.operation_kind(), FilesystemOperationKind::AtomicTempThenRenameWrite);
/// assert_eq!(ctx.optional_idempotency_key(), Some(exec_key.into_stage_idempotency_key()));
/// assert_eq!(ctx.optional_fencing_token(), Some(token));
/// assert_eq!(ctx.optional_merkle_root(), Some(ct_root.into_merkle_root()));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemStageErrorContextNewParams {
    /// Scope-and-index context sum enforcing principal and Merkle-scheme invariants by construction.
    pub scope: FilesystemStageScopeContext,
    /// Operation-and-lease context sum enforcing execution key and fencing-token invariants by construction.
    pub operation: FilesystemStageOperationContext,
    /// Optional filesystem adapter member identifier.
    pub optional_member_identifier: Option<FilesystemIdentifier>,
}

/// Closed 4-arm non-empty move-only stage-input recovery sum making non-emptiness and `<= MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS` (`16`) capacity bounds hold by construction (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum FilesystemNonEmptyStageRecovery {
    /// Pre-custody recovery carrying one unconsumed [`SingleUseWrapper`] and an optional [`SecretWrapper`] payload.
    SingleUseWrapper {
        /// Unconsumed single-use input wrapper.
        single_use_wrapper: SingleUseWrapper,
        /// Optional unconsumed secret write payload.
        optional_custody_secret_payload: Option<SecretWrapper>,
    },
    /// Pre-custody recovery carrying one unconsumed [`SingleUseDeploymentId`] and an optional [`SecretWrapper`] payload.
    DeploymentId {
        /// Unconsumed single-use deployment identifier allocation.
        single_use_deployment_id: SingleUseDeploymentId,
        /// Optional unconsumed secret write payload.
        optional_custody_secret_payload: Option<SecretWrapper>,
    },
    /// Pre-custody recovery carrying both an unconsumed [`SingleUseWrapper`] and [`SingleUseDeploymentId`] alongside an optional [`SecretWrapper`] payload.
    WrapperAndDeploymentId {
        /// Unconsumed single-use input wrapper.
        single_use_wrapper: SingleUseWrapper,
        /// Unconsumed single-use deployment identifier allocation.
        single_use_deployment_id: SingleUseDeploymentId,
        /// Optional unconsumed secret write payload.
        optional_custody_secret_payload: Option<SecretWrapper>,
    },
    /// Pre-custody recovery carrying solely an unconsumed [`SecretWrapper`] write payload.
    CustodySecret {
        /// Unconsumed secret write payload.
        custody_secret_payload: SecretWrapper,
    },
}

/// Move-only infallible constructor parameters for [`FilesystemRecoveredInputs::from_stage_inputs`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-RECOVERED-INPUTS-FROM-STAGE-INPUTS
/// // Contract: FilesystemRecoveredInputs::from_stage_inputs moves non-empty single-stage wrappers directly into bounded recovery custody with zero runtime checks.
/// // Arrange: one PublicUnscoped SingleUseWrapper wrapped in FilesystemNonEmptyStageRecovery::SingleUseWrapper.
/// // Act: construct FilesystemRecoveredInputs infallibly via from_stage_inputs.
/// // Assert: single_use_input_count equals 1, has_single_use_inputs is true, and into_parts yields the wrapper intact.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use filesystem_port::error::{
///     FilesystemNonEmptyStageRecovery, FilesystemRecoveredInputs,
///     FilesystemStageRecoveredInputsParams,
/// };
///
/// // Arrange
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 4,
///     },
///     material: SingleUseMaterial::Public(vec![9, 8, 7, 6]),
/// }).expect("4-byte public single-use wrapper is valid");
///
/// // Act
/// let recovered = FilesystemRecoveredInputs::from_stage_inputs(
///     FilesystemStageRecoveredInputsParams {
///         recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
///             single_use_wrapper: wrapper,
///             optional_custody_secret_payload: None,
///         },
///     },
/// );
/// let count = recovered.single_use_input_count();
/// let parts = recovered.into_parts();
///
/// // Assert
/// assert_eq!(count, 1);
/// assert_eq!(parts.single_use_wrappers.len(), 1);
/// assert!(parts.single_use_deployment_ids.is_empty());
/// assert!(parts.optional_custody_secret_payload.is_none());
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemStageRecoveredInputsParams {
    /// Closed 4-arm non-empty stage recovery input.
    pub recovery: FilesystemNonEmptyStageRecovery,
}

/// Closed 5-arm move-only typed failure sum making refusal-versus-disposition compatibility and pre-custody recovery eligibility hold by construction (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
pub enum FilesystemTypedFailure {
    /// Slot receipt form refusal fixed to [`super::FilesystemDisposition::ValueRefusal`] with optional pre-custody recovered inputs.
    ReceiptFormRefusal {
        /// Closed input slot identifier whose received form descriptor disagreed with plan acceptance.
        expected_slot: FilesystemInputSlot,
        /// Optional pre-custody unconsumed single-use and secret wrappers.
        optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
    },
    /// Pre-custody family refusal (`UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`) paired with a narrowed [`FilesystemPreCustodyDisposition`] and optional recovered inputs.
    PreCustodyRefusal {
        /// Narrowed pre-custody failure disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: FilesystemPreCustodyDisposition,
        /// Narrowed pre-custody family refusal detail.
        detail: FilesystemPreCustodyRefusalDetail,
        /// Optional pre-custody unconsumed single-use and secret wrappers.
        optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
    },
    /// Settled family refusal (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`) paired with a narrowed [`FilesystemNonAmbiguousDisposition`] and zero recovered inputs.
    SettledRefusal {
        /// Narrowed non-ambiguous failure disposition excluding `AmbiguousInFlightFailure`.
        disposition: FilesystemNonAmbiguousDisposition,
        /// Narrowed settled family refusal detail.
        detail: FilesystemSettledRefusalDetail,
    },
    /// Pre-custody adapter or member failure paired with a narrowed [`FilesystemPreCustodyDisposition`], opaque [`BoxedFilesystemMemberError`], and optional recovered inputs.
    PreCustodyMember {
        /// Narrowed pre-custody failure disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: FilesystemPreCustodyDisposition,
        /// Uniquely owned thread-safe opaque adapter or member error source.
        source: BoxedFilesystemMemberError,
        /// Optional pre-custody unconsumed single-use and secret wrappers.
        optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
    },
    /// Post-custody settled or ambiguous in-flight adapter or member failure paired with a narrowed [`FilesystemPostCustodyDisposition`], opaque [`BoxedFilesystemMemberError`], and zero recovered inputs.
    PostCustodyMember {
        /// Narrowed post-custody failure disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: FilesystemPostCustodyDisposition,
        /// Uniquely owned thread-safe opaque adapter or member error source.
        source: BoxedFilesystemMemberError,
    },
}

/// Move-only infallible constructor parameters for [`super::FilesystemError::new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-INFALLIBLE-NEW
/// // Contract: FilesystemError::new constructs a thread-safe family error infallibly from validated stage context and FilesystemTypedFailure with zero runtime checks.
/// // Arrange: stage context constructed via FilesystemStageErrorContext::new and PreCustodyRefusal carrying LiveLeaseConflict.
/// // Act: construct FilesystemError via FilesystemError::new.
/// // Assert: disposition equals PreEffectFailure, refusal_kind equals Some(LiveLeaseConflict), and has_recovered_inputs is false.
/// use filesystem_port::declaration::FilesystemIdentifier;
/// use filesystem_port::error::{
///     FilesystemDisposition, FilesystemError, FilesystemErrorNewParams,
///     FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
///     FilesystemPreCustodyDisposition, FilesystemPreCustodyRefusalDetail, FilesystemRefusalKind,
///     FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
///     FilesystemStageOperationContext, FilesystemStageScopeContext, FilesystemTypedFailure,
/// };
///
/// // Arrange
/// let stage_context = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
///     scope: FilesystemStageScopeContext::IdentityPartitioned {
///         holder_scope: FilesystemIdentityHolderScope::JobAndIdempotency,
///         optional_principal_id: None,
///     },
///     operation: FilesystemStageOperationContext::UnkeyedMutation {
///         operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
///     },
///     optional_member_identifier: Some(FilesystemIdentifier::Os),
/// });
///
/// // Act
/// let error = FilesystemError::new(FilesystemErrorNewParams {
///     stage_context,
///     failure: FilesystemTypedFailure::PreCustodyRefusal {
///         disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
///         detail: FilesystemPreCustodyRefusalDetail::LiveLeaseConflict,
///         optional_recovered_inputs: None,
///     },
/// });
///
/// // Assert
/// assert_eq!(error.disposition(), FilesystemDisposition::PreEffectFailure);
/// assert_eq!(error.refusal_kind(), Some(FilesystemRefusalKind::LiveLeaseConflict));
/// assert!(!error.has_recovered_inputs());
/// ```
#[derive(Debug)]
pub struct FilesystemErrorNewParams {
    /// Validated non-secret stage context.
    pub stage_context: FilesystemStageErrorContext,
    /// Closed 5-arm typed failure sum enforcing disposition and recovery invariants by construction.
    pub failure: FilesystemTypedFailure,
}
