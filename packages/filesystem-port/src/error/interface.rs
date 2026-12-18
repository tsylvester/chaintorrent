//! Public refusal-detail, opaque member-source, stage-context, pre-custody input-recovery, family error, and construction-refusal types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedSettlementOutcome, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{PrincipalId, SingleUseDeploymentId};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
};

pub use super::interface_identifiers::{
    FilesystemCauseKind, FilesystemCauseKindAdmissionReturn, FilesystemDisposition,
    FilesystemDispositionAdmissionReturn, FilesystemErrorDomain,
    FilesystemErrorDomainAdmissionReturn, FilesystemIdentityHolderScope,
    FilesystemMutatingOperationKind, FilesystemNonAmbiguousDisposition,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition, FilesystemRefusalKind,
    FilesystemRefusalKindAdmissionReturn, FilesystemUnindexedHolderScope,
    MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
};
pub use super::interface_infallible::{
    FilesystemErrorNewParams, FilesystemNonEmptyStageRecovery, FilesystemPreCustodyRefusalDetail,
    FilesystemSettledRefusalDetail, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageRecoveredInputsParams,
    FilesystemStageScopeContext, FilesystemTypedFailure,
};

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalErrorIdentifierAdmissionReturn<T> =
    Result<T, FilesystemErrorConstructionReason>;

/// Closed family-level refusal detail where no live concrete or adapter member error exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemRefusalDetail {
    /// Slot receipt form refusal carrying the closed [`FilesystemInputSlot`] identifier that failed form validation.
    ReceiptFormRefusal {
        /// Closed input slot identifier whose received form descriptor disagreed with plan acceptance.
        expected_slot: FilesystemInputSlot,
    },
    /// Dispatch refusal naming an unconstructed or unselected [`FilesystemIdentifier`].
    UnselectedIdentifier {
        /// Unconstructed or unselected member identifier.
        identifier: FilesystemIdentifier,
    },
    /// Replayed settled failure carrying a narrowed data-only [`ObservedSettlementOutcome`] with zero stored error objects, codes, or raw secrets.
    ReplayedFailure {
        /// Narrowed lease-fenced settled-failure observation record.
        outcome: ObservedSettlementOutcome,
    },
    /// Concurrent retry refusal while an in-flight lease grant remains active.
    LiveLeaseConflict,
    /// Reuse refusal for an existing [`StageIdempotencyKey`] presented with a divergent [`boundary_wrappers::idempotency_primitives::InputFingerprint`].
    KeyPayloadMismatch,
    /// Duplicate delivery refusal on a claim-once settled single-use output slot.
    AlreadyClaimedSingleUseOutput,
}

/// Uniquely owned thread-safe opaque adapter or member error source (`Send + Sync + 'static`, zero `Arc` or `Rc`).
pub type BoxedFilesystemMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Borrowed optional shared reference to an opaque thread-safe adapter or member error source.
pub type OptionalFilesystemMemberErrorRef<'a> =
    Option<&'a (dyn std::error::Error + Send + Sync + 'static)>;

/// Closed move-only family error cause pairing opaque member sources with family-level refusal details (`!Clone`, `Send + Sync + 'static`).
#[derive(Debug)]
pub enum FilesystemErrorCause {
    /// Uniquely owned opaque concrete or adapter member error source.
    MemberSource(BoxedFilesystemMemberError),
    /// Family-level refusal detail where no live member error exists.
    RefusalDetail(FilesystemRefusalDetail),
}

/// Constructor parameters for [`FilesystemStageErrorContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FilesystemStageErrorContextConstructorParams {
    /// Least-authority holder scope confining the operation (`SI-05`).
    pub holder_scope: FilesystemHolderScope,
    /// Closed operation identifier classifying read-only vs irreversible mutating stages.
    pub operation_kind: FilesystemOperationKind,
    /// Optional member identifier (`None` only prior to member dispatch or on `UnselectedIdentifier`).
    pub optional_member_identifier: Option<FilesystemIdentifier>,
    /// Optional non-`SagaRun` stage, inner-call, compensation, or finalizer idempotency key.
    pub optional_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional monotonic lease fencing token (admitted only alongside `Some(idempotency_key)` on mutating operations).
    pub optional_fencing_token: Option<FencingToken>,
    /// Optional principal identifier confined to `{CustodyKeyringStore, ConfigurationStore, JobAndIdempotencyStore}` (`SI-05`).
    pub optional_principal_id: Option<PrincipalId>,
    /// Optional content-addressed Merkle root confined to `{PlaintextCasStore, CiphertextStore}` (`PR-04`).
    pub optional_merkle_root: Option<MerkleRoot>,
}

/// Validated non-secret stage context attached to every [`FilesystemError`] (`SI-05@v2`, `PR-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-STAGE-CONTEXT-VALID-AND-INSPECTORS, BRANCH-STAGE-CONTEXT-PLAINTEXT-CAS-REQUIRES-CT-MERKLE-512
/// // Contract: FilesystemStageErrorContext::try_new admits CtMerkle512_4kV1 roots on PlaintextCasStore while refusing Blake3Bao1k roots on PlaintextCasStore.
/// // Arrange: one CtMerkle512_4kV1 MerkleRoot and one Blake3Bao1k MerkleRoot targeting PlaintextCasStore.
/// // Act: construct FilesystemStageErrorContext with CtMerkle512_4kV1 and attempt construction with Blake3Bao1k.
/// // Assert: CtMerkle512_4kV1 succeeds with matching accessors and Blake3Bao1k returns PlaintextCasRequiresCtMerkle512Root.
/// use filesystem_port::declaration::{
///     FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
/// };
/// use filesystem_port::error::{
///     FilesystemStageErrorContext, FilesystemStageErrorContextConstructorParams,
///     FilesystemStageErrorContextError,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let ct_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x11_u8; MERKLE_ROOT_BYTE_LENGTH],
/// }).expect("non-zero 64-byte root is valid CtMerkle512_4kV1");
/// let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
/// bao_bytes[..32].copy_from_slice(&[0x22_u8; 32]);
/// let bao_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     bytes: bao_bytes,
/// }).expect("zero-padded 32-byte root is valid Blake3Bao1k");
///
/// // Act
/// let valid = FilesystemStageErrorContext::try_new(FilesystemStageErrorContextConstructorParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     operation_kind: FilesystemOperationKind::ReadCommittedEntry,
///     optional_member_identifier: Some(FilesystemIdentifier::Os),
///     optional_idempotency_key: None,
///     optional_fencing_token: None,
///     optional_principal_id: None,
///     optional_merkle_root: Some(ct_root),
/// })?;
/// let refused = FilesystemStageErrorContext::try_new(FilesystemStageErrorContextConstructorParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     operation_kind: FilesystemOperationKind::ReadCommittedEntry,
///     optional_member_identifier: Some(FilesystemIdentifier::Os),
///     optional_idempotency_key: None,
///     optional_fencing_token: None,
///     optional_principal_id: None,
///     optional_merkle_root: Some(bao_root),
/// });
///
/// // Assert
/// assert_eq!(valid.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
/// assert_eq!(valid.optional_merkle_root(), Some(ct_root));
/// assert_eq!(
///     refused,
///     Err(FilesystemStageErrorContextError::PlaintextCasRequiresCtMerkle512Root {
///         actual_scheme: CommitmentSchemeId::Blake3Bao1k,
///     })
/// );
/// Ok::<(), FilesystemStageErrorContextError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemStageErrorContext {
    /// Least-authority holder scope confining the operation.
    pub(super) holder_scope: FilesystemHolderScope,
    /// Closed operation identifier classifying the stage operation.
    pub(super) operation_kind: FilesystemOperationKind,
    /// Optional filesystem adapter member identifier.
    pub(super) optional_member_identifier: Option<FilesystemIdentifier>,
    /// Optional non-`SagaRun` execution idempotency key.
    pub(super) optional_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional monotonic lease fencing token on mutating operations.
    pub(super) optional_fencing_token: Option<FencingToken>,
    /// Optional identity-partitioned principal identifier.
    pub(super) optional_principal_id: Option<PrincipalId>,
    /// Optional content-addressed Merkle commitment root.
    pub(super) optional_merkle_root: Option<MerkleRoot>,
}

/// Two-arm construction return type for [`FilesystemStageErrorContext::try_new`].
pub type FilesystemStageErrorContextTryNewReturn =
    Result<FilesystemStageErrorContext, FilesystemStageErrorContextError>;

/// Secret-free validation error returned when [`FilesystemStageErrorContext::try_new`] rejects inconsistent stage metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilesystemStageErrorContextError {
    /// Refuses top-level `IdempotencyScopeKind::SagaRun` keys on filesystem stage error context.
    SagaRunScopeDisallowed,
    /// Refuses an unanchored lease [`FencingToken`] when `optional_idempotency_key` is `None`.
    FencingTokenWithoutIdempotencyKey,
    /// Refuses a lease [`FencingToken`] on read-only [`FilesystemOperationKind::ReadCommittedEntry`].
    ReadOnlyOperationCarriesFencingToken,
    /// Refuses [`PrincipalId`] attachment outside `{CustodyKeyringStore, ConfigurationStore, JobAndIdempotencyStore}` (`SI-05`).
    PrincipalDisallowedForHolderScope {
        /// Offending non-identity-partitioned holder scope.
        holder_scope: FilesystemHolderScope,
    },
    /// Refuses [`MerkleRoot`] attachment outside `{PlaintextCasStore, CiphertextStore}`.
    MerkleRootDisallowedForHolderScope {
        /// Offending non-content-addressed holder scope.
        holder_scope: FilesystemHolderScope,
    },
    /// Refuses a non-`CtMerkle512_4kV1` [`MerkleRoot`] on [`FilesystemHolderScope::PlaintextCasStore`] (`PR-04`).
    PlaintextCasRequiresCtMerkle512Root {
        /// Non-`CtMerkle512_4kV1` commitment scheme supplied for `PlaintextCasStore`.
        actual_scheme: CommitmentSchemeId,
    },
}

/// Move-only constructor parameters for [`FilesystemRecoveredInputs::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemRecoveredInputsConstructorParams {
    /// Unconsumed move-only [`SingleUseWrapper`] inputs (`0..=MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`).
    pub single_use_wrappers: Vec<SingleUseWrapper>,
    /// Unconsumed move-only [`SingleUseDeploymentId`] allocations (`0..=MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`).
    pub single_use_deployment_ids: Vec<SingleUseDeploymentId>,
    /// Optional unconsumed [`SecretWrapper`] write payload (admitting any valid wrapper regardless of `SecretCustodyClass`).
    pub optional_custody_secret_payload: Option<SecretWrapper>,
}

/// Move-only pre-custody input recovery record preserving unconsumed single-use and secret wrappers across `ValueRefusal` and `PreEffectFailure` outcomes (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-RECOVERED-INPUTS-VALID-INSPECT-AND-INTO-PARTS, BRANCH-RECOVERED-INPUTS-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY
/// // Contract: FilesystemRecoveredInputs::try_new retains unconsumed wrappers in move-only custody, renders form descriptors only in Debug and Display, and moves wrappers out intact via into_parts.
/// // Arrange: construct one MemoryOnly SecretWrapper containing marker bytes "TOP_SECRET_PAYLOAD_1".
/// // Act: wrap inside FilesystemRecoveredInputs::try_new, format Debug and Display, and extract via into_parts.
/// // Assert: Debug and Display contain zero raw secret bytes, inspectors report payload presence, and into_parts returns the intact SecretWrapper.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use filesystem_port::error::{
///     FilesystemRecoveredInputs, FilesystemRecoveredInputsConstructorParams,
/// };
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DecryptedCredential {
///         declared_byte_length: 20,
///     },
///     secret_bytes: b"TOP_SECRET_PAYLOAD_1".to_vec(),
/// }).expect("20-byte secret matches declared_byte_length");
///
/// // Act
/// let recovered = FilesystemRecoveredInputs::try_new(
///     FilesystemRecoveredInputsConstructorParams {
///         single_use_wrappers: Vec::new(),
///         single_use_deployment_ids: Vec::new(),
///         optional_custody_secret_payload: Some(secret),
///     },
/// ).map_err(|err| err.reason)?;
/// let debug_text = format!("{recovered:?}");
/// let display_text = format!("{recovered}");
/// let has_secret = recovered.has_custody_secret_payload();
/// let parts = recovered.into_parts();
///
/// // Assert
/// assert!(has_secret);
/// assert!(!debug_text.contains("TOP_SECRET_PAYLOAD_1"));
/// assert!(!display_text.contains("TOP_SECRET_PAYLOAD_1"));
/// assert!(parts.optional_custody_secret_payload.is_some());
/// Ok::<(), filesystem_port::error::FilesystemErrorConstructionReason>(())
/// ```
pub struct FilesystemRecoveredInputs {
    /// Bounded move-only single-use wrappers (`0..=MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`).
    pub(super) single_use_wrappers: Vec<SingleUseWrapper>,
    /// Bounded move-only single-use deployment identifier allocations (`0..=MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`).
    pub(super) single_use_deployment_ids: Vec<SingleUseDeploymentId>,
    /// Optional unconsumed secret payload wrapper.
    pub(super) optional_custody_secret_payload: Option<SecretWrapper>,
}

/// Two-arm construction return type for [`FilesystemRecoveredInputs::try_new`].
pub type FilesystemRecoveredInputsTryNewReturn =
    Result<FilesystemRecoveredInputs, FilesystemErrorConstructionError>;

/// Consuming by-value decomposition returned by [`FilesystemRecoveredInputs::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FilesystemRecoveredInputsParts {
    /// Extracted unconsumed [`SingleUseWrapper`] inputs.
    pub single_use_wrappers: Vec<SingleUseWrapper>,
    /// Extracted unconsumed [`SingleUseDeploymentId`] allocations.
    pub single_use_deployment_ids: Vec<SingleUseDeploymentId>,
    /// Extracted optional unconsumed [`SecretWrapper`] payload.
    pub optional_custody_secret_payload: Option<SecretWrapper>,
}

/// Move-only unconsumed wrapper bundle preserved inside [`FilesystemErrorConstructionError`] whenever [`FilesystemRecoveredInputs::try_new`] or [`FilesystemError::try_new`] refuses construction (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FilesystemUnconsumedInputs {
    /// Unconsumed [`SingleUseWrapper`] inputs returned to the caller intact.
    pub single_use_wrappers: Vec<SingleUseWrapper>,
    /// Unconsumed [`SingleUseDeploymentId`] allocations returned to the caller intact.
    pub single_use_deployment_ids: Vec<SingleUseDeploymentId>,
    /// Optional unconsumed [`SecretWrapper`] payload returned to the caller intact.
    pub optional_custody_secret_payload: Option<SecretWrapper>,
}

/// Move-only constructor parameters for [`FilesystemError::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
pub struct FilesystemErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: FilesystemDisposition,
    /// Validated non-secret stage context.
    pub stage_context: FilesystemStageErrorContext,
    /// Closed family error cause (`MemberSource` or `RefusalDetail`).
    pub cause: FilesystemErrorCause,
    /// Optional pre-custody unconsumed single-use and secret wrappers.
    pub optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
}

/// Uniquely owned thread-safe family error for `filesystem-port` carrying failure disposition, stage context, opaque member sources or family refusal details, and pre-custody single-use input recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-INSPECT-REFUSAL-DETAIL, BRANCH-ERROR-RECOVERED-INPUTS-EXTRACT-AND-INTO-PARTS
/// // Contract: FilesystemError::try_new pairs ValueRefusal and ReceiptFormRefusal with pre-custody recovered inputs and into_parts splits out recovered inputs while preserving the outer error intact.
/// // Arrange: validated ConfigurationStore stage context, ReceiptFormRefusal on AtomicWritePayload, and recovered PublicUnscoped SingleUseWrapper.
/// // Act: construct FilesystemError via try_new, inspect refusal_detail and has_unconsumed_single_use_inputs, and decompose via into_parts.
/// // Assert: refusal_kind equals Some(ReceiptFormRefusal), has_unconsumed_single_use_inputs is true before decomposition, and into_parts yields both the wrapper and error_without_recovered_inputs.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
/// };
/// use filesystem_port::error::{
///     FilesystemDisposition, FilesystemError, FilesystemErrorCause,
///     FilesystemErrorConstructorParams, FilesystemRecoveredInputs,
///     FilesystemRecoveredInputsConstructorParams, FilesystemRefusalDetail,
///     FilesystemRefusalKind, FilesystemStageErrorContext,
///     FilesystemStageErrorContextConstructorParams,
/// };
///
/// // Arrange
/// let stage_context = FilesystemStageErrorContext::try_new(
///     FilesystemStageErrorContextConstructorParams {
///         holder_scope: FilesystemHolderScope::ConfigurationStore,
///         operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
///         optional_member_identifier: Some(FilesystemIdentifier::Os),
///         optional_idempotency_key: None,
///         optional_fencing_token: None,
///         optional_principal_id: None,
///         optional_merkle_root: None,
///     },
/// ).expect("ConfigurationStore without optional tokens is valid");
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 4,
///     },
///     material: SingleUseMaterial::Public(vec![1, 2, 3, 4]),
/// }).expect("4-byte public single-use wrapper is valid");
/// let recovered = FilesystemRecoveredInputs::try_new(
///     FilesystemRecoveredInputsConstructorParams {
///         single_use_wrappers: vec![wrapper],
///         single_use_deployment_ids: Vec::new(),
///         optional_custody_secret_payload: None,
///     },
/// ).map_err(|err| err.reason)?;
///
/// // Act
/// let error = FilesystemError::try_new(FilesystemErrorConstructorParams {
///     disposition: FilesystemDisposition::ValueRefusal,
///     stage_context,
///     cause: FilesystemErrorCause::RefusalDetail(
///         FilesystemRefusalDetail::ReceiptFormRefusal {
///             expected_slot: FilesystemInputSlot::AtomicWritePayload,
///         },
///     ),
///     optional_recovered_inputs: Some(recovered),
/// }).map_err(|err| err.reason)?;
/// let refusal_kind = error.refusal_kind();
/// let had_single_use = error.has_unconsumed_single_use_inputs();
/// let decomposed = error.into_parts();
///
/// // Assert
/// assert_eq!(refusal_kind, Some(FilesystemRefusalKind::ReceiptFormRefusal));
/// assert!(had_single_use);
/// assert!(!decomposed.error_without_recovered_inputs.has_recovered_inputs());
/// assert_eq!(
///     decomposed
///         .optional_recovered_inputs
///         .as_ref()
///         .map(FilesystemRecoveredInputs::single_use_input_count),
///     Some(1)
/// );
/// Ok::<(), filesystem_port::error::FilesystemErrorConstructionReason>(())
/// ```
pub struct FilesystemError {
    /// Concrete-independent failure disposition.
    pub(super) disposition: FilesystemDisposition,
    /// Validated non-secret stage context.
    pub(super) stage_context: FilesystemStageErrorContext,
    /// Closed family error cause (`MemberSource` or `RefusalDetail`).
    pub(super) cause: FilesystemErrorCause,
    /// Optional pre-custody unconsumed single-use and secret wrappers.
    pub(super) optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
}

/// Two-arm construction return type for [`FilesystemError::try_new`].
pub type FilesystemErrorTryNewReturn = Result<FilesystemError, FilesystemErrorConstructionError>;

/// Consuming decomposition of [`FilesystemError`] lifting unconsumed pre-custody inputs out by move while retaining the outer [`FilesystemError`] and any opaque `MemberSource` intact (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub struct FilesystemErrorDecomposedParts {
    /// Outer [`FilesystemError`] preserving `disposition`, `stage_context`, and `cause` with `optional_recovered_inputs` cleared to `None`.
    pub error_without_recovered_inputs: FilesystemError,
    /// Extracted optional pre-custody [`FilesystemRecoveredInputs`].
    pub optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
}

/// Secret-free refusal reason explaining why identifier boundary admission, [`FilesystemRecoveredInputs::try_new`], or [`FilesystemError::try_new`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemErrorConstructionReason {
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed-set error identifier domain.
        domain: FilesystemErrorDomain,
        /// Unrecognized boundary text rejected fail-closed.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or exceeded the highest declared code in `domain`.
    UnknownWireCode {
        /// Target closed-set error identifier domain.
        domain: FilesystemErrorDomain,
        /// Unrecognized zero or out-of-range wire code rejected fail-closed.
        wire_code: u8,
    },
    /// Underlying [`FilesystemStageErrorContextError`] surfaced intact.
    StageContext(FilesystemStageErrorContextError),
    /// Refuses vacuous all-empty [`FilesystemRecoveredInputs`] construction.
    EmptyRecoveredInputs,
    /// Refuses [`FilesystemRecoveredInputs`] whose `single_use_wrappers` count exceeds [`MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`].
    SingleUseWrapperCountExceedsMaximum {
        /// Actual `single_use_wrappers` length presented.
        actual_count: usize,
        /// Maximum admitted `single_use_wrappers` length (`16`).
        max_count: usize,
    },
    /// Refuses [`FilesystemRecoveredInputs`] whose `single_use_deployment_ids` count exceeds [`MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`].
    SingleUseDeploymentIdCountExceedsMaximum {
        /// Actual `single_use_deployment_ids` length presented.
        actual_count: usize,
        /// Maximum admitted `single_use_deployment_ids` length (`16`).
        max_count: usize,
    },
    /// Refuses pairing [`FilesystemRefusalDetail::ReceiptFormRefusal`] with any disposition other than [`FilesystemDisposition::ValueRefusal`].
    ReceiptFormRefusalRequiresValueRefusal {
        /// Non-`ValueRefusal` disposition rejected for `ReceiptFormRefusal`.
        disposition: FilesystemDisposition,
    },
    /// Refuses pairing `UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch` with post-effect or ambiguous in-flight dispositions.
    PreEffectRefusalDisallowedForPostEffectDisposition {
        /// Pre-effect family refusal kind presented.
        refusal_kind: FilesystemRefusalKind,
        /// Post-effect or ambiguous disposition rejected for `refusal_kind`.
        disposition: FilesystemDisposition,
    },
    /// Refuses pairing settled `ReplayedFailure` or `AlreadyClaimedSingleUseOutput` with [`FilesystemDisposition::AmbiguousInFlightFailure`].
    SettledRefusalDisallowedForAmbiguousDisposition {
        /// Settled family refusal kind presented alongside `AmbiguousInFlightFailure`.
        refusal_kind: FilesystemRefusalKind,
    },
    /// Refuses attaching pre-custody [`FilesystemRecoveredInputs`] to `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
    PostCustodyDispositionForbidsRecoveredInputs {
        /// Post-custody disposition rejecting recovered inputs.
        disposition: FilesystemDisposition,
    },
    /// Refuses attaching pre-custody [`FilesystemRecoveredInputs`] to `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`.
    RefusalDetailForbidsRecoveredInputs {
        /// Family refusal kind rejecting recovered inputs.
        refusal_kind: FilesystemRefusalKind,
    },
}

/// Move-only construction refusal preserving every unconsumed single-use and secret wrapper passed to [`FilesystemRecoveredInputs::try_new`] or [`FilesystemError::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
pub struct FilesystemErrorConstructionError {
    /// Secret-free construction refusal reason.
    pub reason: FilesystemErrorConstructionReason,
    /// Intact unconsumed single-use and secret wrappers returned to the caller by move.
    pub unconsumed_inputs: FilesystemUnconsumedInputs,
}
