//! Public [`ChainAccessScopeTarget`], [`ChainRefusalDetail`], move-only single-use input recovery, post-admission proof values, infallible [`ChainValidFailureEnvelope`], [`ChainError`], and [`ChainErrorBuildError`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, SettlementOutcomeEnvelope, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{ChainAccessScope, ChainDeclarationError, ChainInputSlot, ChainOperation};
use crate::ledger_views::{ChainIdentifier, ChainReadObservationContext};

use super::interface::{
    ChainDisposition, ChainErrorDigestError, ChainErrorDomainAdmissionError,
    ChainErrorInvariantViolation, ChainPostEffectDisposition, ChainPreEffectDisposition,
    ChainReceiptSlot, ChainReplayDisposition, ChainSingleUseInputSlot,
};
use super::interface_quorum::ChainQuorumRefusal;
use super::interface_service::OpaqueChainMemberSource;

pub(super) type InternalDomainAdmissionReturn<T> = Result<T, ChainErrorDomainAdmissionError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ValidatedChainErrorCheck;

pub(super) type InternalInvariantCheckReturn =
    Result<ValidatedChainErrorCheck, ChainErrorInvariantViolation>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InternalDigestDimensions {
    pub(super) context_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalDigestDimensionsReturn =
    Result<InternalDigestDimensions, ChainErrorDigestError>;

/// Closed holder-scope target classifying why [`ChainAccessScope`] rejected a read call.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ChainAccessScopeTarget {
    /// Operation absent from `active_scope.allowed_operations()`.
    DisallowedOperation(ChainOperation),
    /// Contract principal rejected by `active_scope.admits_contract`.
    DisallowedContract {
        /// Queried contract principal.
        contract: PrincipalId,
        /// Active chain registry contract principal.
        registry_contract: PrincipalId,
        /// Active chain adapter-registry contract principal.
        adapter_registry_contract: PrincipalId,
    },
    /// Alias namespace rejected by `active_scope.admits_namespace`.
    DisallowedNamespace(String),
    /// Archive history read attempted while `!active_scope.permits_archive_history_reads()`.
    ArchiveHistoryDisabled,
}

/// Closed family-level refusal detail covering all six standard refusal kinds plus least-authority scope and `2`-of-`3` quorum refusals (`XA-04`, `XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainRefusalDetail {
    /// Boundary receipt-form or declaration-schema refusal on a closed [`ChainReceiptSlot`].
    ReceiptFormRefusal {
        /// Offending input, output, or cross-slot descriptor.
        slot: ChainReceiptSlot,
        /// Optional underlying declaration validation error.
        declaration_error: Option<ChainDeclarationError>,
    },
    /// Call targeted a chain member not selected by the active plan.
    UnselectedIdentifier {
        /// Unselected chain member identifier.
        identifier: ChainIdentifier,
    },
    /// Replay of a settled data-only observed-service-settlement failure record.
    ReplayedFailure {
        /// Lease-fenced `ObservedServiceSettlement` outcome record.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Active lease conflict held by another fencing token.
    LiveLeaseConflict {
        /// Conflicting stage idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Active authoritative lease fencing token.
        active_fencing_token: FencingToken,
    },
    /// Idempotency key retried with a different payload fingerprint.
    KeyPayloadMismatch {
        /// Conflicting stage idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Originally recorded payload fingerprint.
        recorded_fingerprint: InputFingerprint,
        /// Differing presented payload fingerprint.
        presented_fingerprint: InputFingerprint,
    },
    /// Single-use settled output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput {
        /// Settled stage idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Closed form descriptor of the already-claimed single-use output.
        output_form: SingleUseFormDescriptor,
    },
    /// Requested operation, contract, namespace, or archive read exceeded `active_scope`.
    AccessScopeViolation {
        /// Active holder least-authority access scope.
        active_scope: ChainAccessScope,
        /// Target refused by `active_scope`.
        target: ChainAccessScopeTarget,
    },
    /// `2`-of-`3` quorum, proof, freshness, reorg, or finality-tier refusal (`XA-06`).
    QuorumVerification(ChainQuorumRefusal),
}

/// Boundary constructor parameters for [`ChainRecoveredSingleUseInput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ChainRecoveredSingleUseInputConstructorParams {
    /// Candidate chain input slot (must satisfy `accepts_borrowed_single_use_inspection()`).
    pub input_slot: ChainInputSlot,
    /// Move-only unconsumed [`SingleUseWrapper`] moved into recovery custody.
    pub wrapper: SingleUseWrapper,
}

/// Pre-validated parameters consumed by infallible [`ChainRecoveredSingleUseInput::from_valid`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ChainValidRecoveredSingleUseParams {
    /// Narrowed single-use-eligible chain input slot.
    pub input_slot: ChainSingleUseInputSlot,
    /// Move-only unconsumed [`SingleUseWrapper`] moved into recovery custody.
    pub wrapper: SingleUseWrapper,
}

/// Two-arm boundary constructor return type for [`ChainRecoveredSingleUseInput::try_new`].
pub type ChainRecoveredSingleUseInputTryNewReturn =
    Result<ChainRecoveredSingleUseInput, ChainSingleUseRecoverySlotError>;

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) unconsumed single-use input wrapper paired with its validated [`ChainInputSlot`].
pub struct ChainRecoveredSingleUseInput {
    pub(super) input_slot: ChainInputSlot,
    pub(super) wrapper: SingleUseWrapper,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) slot-admission error returning `unconsumed` [`SingleUseWrapper`] by move when `rejected_slot` never accepts single-use artifacts.
pub struct ChainSingleUseRecoverySlotError {
    pub(super) rejected_slot: ChainInputSlot,
    pub(super) unconsumed: SingleUseWrapper,
}

/// Boundary constructor parameters for [`ChainFailureOutcomeRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainFailureOutcomeRecordConstructorParams {
    /// Candidate [`SettlementOutcomeEnvelope`] required to carry `ObservedServiceSettlement`.
    pub outcome: SettlementOutcomeEnvelope,
}

/// Two-arm boundary constructor return type for [`ChainFailureOutcomeRecord::try_new`].
pub type ChainFailureOutcomeRecordTryNewReturn =
    Result<ChainFailureOutcomeRecord, ChainErrorInvariantViolation>;

/// Validated wrapper proving a [`SettlementOutcomeEnvelope`] carries `ObservedServiceSettlement` (never `OutputProducts`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainFailureOutcomeRecord {
    pub(super) outcome: SettlementOutcomeEnvelope,
}

/// Boundary constructor parameters for [`ChainMismatchedFingerprints::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainMismatchedFingerprintsConstructorParams {
    /// Stage idempotency key that observed the mismatch.
    pub idempotency_key: StageIdempotencyKey,
    /// Originally recorded payload fingerprint.
    pub recorded_fingerprint: InputFingerprint,
    /// Presented payload fingerprint required to differ from `recorded_fingerprint`.
    pub presented_fingerprint: InputFingerprint,
}

/// Two-arm boundary constructor return type for [`ChainMismatchedFingerprints::try_new`].
pub type ChainMismatchedFingerprintsTryNewReturn =
    Result<ChainMismatchedFingerprints, ChainErrorInvariantViolation>;

/// Validated proof that `recorded_fingerprint != presented_fingerprint` for `idempotency_key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainMismatchedFingerprints {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) presented_fingerprint: InputFingerprint,
}

/// Boundary constructor parameters for [`ChainVerifiedScopeRejection::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainVerifiedScopeRejectionConstructorParams {
    /// Active holder least-authority access scope.
    pub active_scope: ChainAccessScope,
    /// Candidate rejected target.
    pub target: ChainAccessScopeTarget,
}

/// Two-arm boundary constructor return type for [`ChainVerifiedScopeRejection::try_new`].
pub type ChainVerifiedScopeRejectionTryNewReturn =
    Result<ChainVerifiedScopeRejection, ChainErrorInvariantViolation>;

/// Validated proof that `active_scope` rejects `target` with matching chain principal width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainVerifiedScopeRejection {
    pub(super) active_scope: ChainAccessScope,
    pub(super) target: ChainAccessScopeTarget,
}

/// Decomposed owned parts returned by [`ChainVerifiedScopeRejection::into_parts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainVerifiedScopeRejectionParts {
    /// Active holder least-authority access scope that rejected `target`.
    pub active_scope: ChainAccessScope,
    /// Target rejected by `active_scope`.
    pub target: ChainAccessScopeTarget,
}

/// Owned two-arm cause input passed into [`ChainError::try_new`].
#[derive(Debug)]
pub enum ChainCauseInput {
    /// Uniquely owned opaque concrete/adapter member error (`Send + Sync + 'static`).
    MemberSource(OpaqueChainMemberSource),
    /// Closed family-level refusal detail (boxed to bound variant stack delta).
    RefusalDetail(Box<ChainRefusalDetail>),
}

/// Borrowed two-arm cause view returned by [`ChainError::cause`].
#[derive(Clone, Copy, Debug)]
pub enum ChainCauseRef<'a> {
    /// Borrowed opaque concrete/adapter member error.
    MemberSource(&'a (dyn std::error::Error + Send + Sync + 'static)),
    /// Borrowed closed family-level refusal detail.
    RefusalDetail(&'a ChainRefusalDetail),
}

/// Closed compile-time-valid post-admission failure sum reaching every valid [`ChainError`] state with zero runtime checks.
#[derive(Debug)]
pub enum ChainValidFailureEnvelope {
    /// Pre-effect concrete/adapter member source with optional single-use recovery input.
    PreEffectMember {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: ChainPreEffectDisposition,
        /// Owning chain member (`Base` or `ChainPq`).
        member: ChainIdentifier,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Uniquely owned opaque member error source.
        source: OpaqueChainMemberSource,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
    /// Post-effect or ambiguous-in-flight concrete/adapter member source (zero single-use recovery).
    PostEffectMember {
        /// Post-effect or ambiguous-in-flight disposition.
        disposition: ChainPostEffectDisposition,
        /// Owning chain member (`Base` or `ChainPq`).
        member: ChainIdentifier,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Uniquely owned opaque member error source.
        source: OpaqueChainMemberSource,
    },
    /// Boundary receipt-form or declaration refusal (`ValueRefusal`).
    ReceiptForm {
        /// Optional chain member.
        member: Option<ChainIdentifier>,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Offending input, output, or cross-slot descriptor.
        slot: ChainReceiptSlot,
        /// Optional underlying declaration error.
        declaration_error: Option<ChainDeclarationError>,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
    /// Unselected chain member refusal (`ValueRefusal`).
    UnselectedMember {
        /// Optional active chain member.
        member: Option<ChainIdentifier>,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Unselected chain member identifier.
        identifier: ChainIdentifier,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
    /// Replayed observed-service-settlement failure (zero single-use recovery).
    ReplayedOutcome {
        /// Admitted replay disposition (`ValueRefusal`, `PreEffectFailure`, or `SettledPostEffectFailure`).
        disposition: ChainReplayDisposition,
        /// Optional chain member.
        member: Option<ChainIdentifier>,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated `ObservedServiceSettlement` outcome record.
        failure_record: ChainFailureOutcomeRecord,
    },
    /// Active lease conflict refusal (`ValueRefusal` or `PreEffectFailure`).
    LeaseConflict {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: ChainPreEffectDisposition,
        /// Optional chain member.
        member: Option<ChainIdentifier>,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Conflicting stage idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Authoritative active fencing token.
        active_fencing_token: FencingToken,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
    /// Idempotency key payload mismatch refusal (`ValueRefusal`).
    PayloadMismatch {
        /// Optional chain member.
        member: Option<ChainIdentifier>,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated differing fingerprints.
        mismatch: ChainMismatchedFingerprints,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
    /// Already-claimed single-use output refusal (`ValueRefusal`).
    ClaimedOutput {
        /// Optional chain member.
        member: Option<ChainIdentifier>,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Settled stage idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Closed form descriptor of the already-claimed single-use output.
        output_form: SingleUseFormDescriptor,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
    /// Holder least-authority scope violation refusal (`ValueRefusal`, `member` derived from `rejection`).
    ScopeViolation {
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated scope rejection fixing `member`.
        rejection: ChainVerifiedScopeRejection,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
    /// `2`-of-`3` quorum refusal (`ValueRefusal` or `PreEffectFailure`, `member` and `operation` derived from `quorum`).
    QuorumRefusal {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: ChainPreEffectDisposition,
        /// Validated `2`-of-`3` quorum refusal fixing `member` and `operation`.
        quorum: ChainQuorumRefusal,
        /// Optional unconsumed single-use input returned by move.
        recovered_input: Option<ChainRecoveredSingleUseInput>,
    },
}

/// Pre-validated parameters consumed by infallible [`ChainError::from_valid`].
#[derive(Debug)]
pub struct ChainValidErrorParams {
    /// Compile-time-valid post-admission failure envelope.
    pub envelope: ChainValidFailureEnvelope,
    /// Optional read-path observation context.
    pub observation_context: Option<ChainReadObservationContext>,
}

/// Boundary constructor parameters for [`ChainError::try_new`].
#[derive(Debug)]
pub struct ChainErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: ChainDisposition,
    /// Optional owning chain member (required when `cause` is `MemberSource`).
    pub member: Option<ChainIdentifier>,
    /// Target `IChainPort` operation.
    pub operation: ChainOperation,
    /// Owned opaque member source or closed family-level refusal detail.
    pub cause: ChainCauseInput,
    /// Optional read-path observation context.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Move-only unconsumed single-use inputs returned on pre-effect non-replay failures (distinct slots).
    pub unconsumed_single_use_inputs: Vec<ChainRecoveredSingleUseInput>,
}

/// Two-arm boundary constructor return type for [`ChainError::try_new`].
pub type ChainErrorTryNewReturn = Result<ChainError, ChainErrorBuildError>;

/// Two-arm `64`-byte `KMAC256` digest return type for [`ChainError::keyed_digest`].
pub type ChainErrorKeyedDigestReturn = Result<KeyedDigest, ChainErrorDigestError>;

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) concrete-independent chain family error carrying opaque member sources, closed refusal details, and pre-effect single-use input recovery (`XA-04`, `XA-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CHAIN-ERROR-FROM-VALID-INFALLIBLE, BRANCH-CHAIN-ERROR-OUTER-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS, BRANCH-CHAIN-ERROR-KEYED-DIGEST-VALID
/// // Contract: ChainError::from_valid builds a pre-effect error carrying a recovered SingleUseWrapper, renders secret-free diagnostics, computes a KMAC256 keyed_digest, and returns the wrapper by move.
/// // Arrange: a PublicUnscoped SingleUseWrapper in ResourceEstimationTarget and a SecretWrapper for keyed_digest.
/// // Act: construct ChainError via from_valid, inspect Display/Debug, compute keyed_digest, and extract the unconsumed wrapper via into_unconsumed_single_use_inputs.
/// // Assert: Display omits secret material, keyed_digest returns Ok, and into_unconsumed_single_use_inputs returns the single recovered wrapper intact.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use chain_port::declaration::{ChainInputSlot, ChainOperation};
/// use chain_port::error::{
///     ChainDisposition, ChainError, ChainReceiptSlot, ChainRecoveredSingleUseInput,
///     ChainSafeRecoveryAction, ChainSingleUseInputSlot, ChainValidErrorParams,
///     ChainValidFailureEnvelope, ChainValidRecoveredSingleUseParams,
/// };
/// use chain_port::ledger_views::ChainIdentifier;
/// use protocol_products::deployment_identity::ProductKeyedDigestParams;
///
/// // Arrange
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 12,
///     },
///     material: SingleUseMaterial::Public(b"SECRET_TOKEN".to_vec()),
/// })?;
/// let recovered = ChainRecoveredSingleUseInput::from_valid(ChainValidRecoveredSingleUseParams {
///     input_slot: ChainSingleUseInputSlot::ResourceEstimationTarget,
///     wrapper: single_use,
/// });
/// let digest_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 16,
///     },
///     secret_bytes: vec![0x42_u8; 16],
/// })?;
///
/// // Act
/// let error = ChainError::from_valid(ChainValidErrorParams {
///     envelope: ChainValidFailureEnvelope::ReceiptForm {
///         member: Some(ChainIdentifier::Base),
///         operation: ChainOperation::EstimateFeeAndResources,
///         slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
///         declaration_error: None,
///         recovered_input: Some(recovered),
///     },
///     observation_context: None,
/// });
/// let rendered = format!("{error} / {error:?}");
/// let digest = error.keyed_digest(ProductKeyedDigestParams {
///     secret: &digest_secret,
///     digest_key: b"chain-error-doctest-key",
///     context: b"estimate-fee-v1",
/// })?;
/// let extracted = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert!(!rendered.contains("SECRET_TOKEN"));
/// assert!(rendered.contains(ChainDisposition::ValueRefusal.name()));
/// assert!(rendered.contains(ChainSafeRecoveryAction::InspectPlanAndAdapterSelection.name()));
/// assert_eq!(digest.bytes.len(), 64);
/// assert_eq!(extracted.len(), 1);
/// assert_eq!(extracted[0].input_slot(), ChainInputSlot::ResourceEstimationTarget);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ChainError {
    pub(super) disposition: ChainDisposition,
    pub(super) member: Option<ChainIdentifier>,
    pub(super) operation: ChainOperation,
    pub(super) cause: ChainCauseInput,
    pub(super) observation_context: Option<ChainReadObservationContext>,
    pub(super) unconsumed_single_use_inputs: Vec<ChainRecoveredSingleUseInput>,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) boundary construction error returned by [`ChainError::try_new`] preserving moved single-use inputs.
pub struct ChainErrorBuildError {
    pub(super) violation: ChainErrorInvariantViolation,
    pub(super) unconsumed_single_use_inputs: Vec<ChainRecoveredSingleUseInput>,
}
