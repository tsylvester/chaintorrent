//! Public constants, [`HedgedResolutionProtocolRefusal`], move-only [`HedgedResolutionError`], projection parameter structs, bounded-fallback carrier, and named return and function-pointer aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use cas_port::error::CasError;
use chain_forms_port::error::ChainFormsError;
use chain_port::error::ChainError;
use chain_port::quorum_view::QuorumViewError;
use clock_port::error::ClockError;
use consumption_stage_port::error::ConsumptionStageError;
use custody_port::error::CustodyError;
use discovery_port::error::DiscoveryError;
use hashing_port::error::HashingError;
use idempotency_store_port::error::IdempotencyStoreError;
use ingest_port::error::IngestError;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::acceptance::ResolutionStageCompositionRefusal;
use resolution_stage_port::declaration::{
    HealthProbeComponent, IndependencePendingReason, MAX_GRANT_REQUEST_BATCH_SIZE,
    PrefetchDeferralConstraint, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageDeclarationError, ResolutionStageOperationKind,
    ResolutionStageUnconsumedSingleUseInputs,
};
use resolution_stage_port::error::{
    CiphertextSourceStage, CompetingRootsReport, DefaultHedgedOnlyOperation,
    GrantRequestRefusalReason, ResolutionStageError, ResolutionStageErrorBuildError,
    ResolutionStageErrorBuildReturn, ResolutionStageErrorValidationError, SetMatchMismatchReport,
    SourceExhaustionReport, UnreadyHealthProbeStatus,
};
use seed_host_port::error::SeedHostError;
use storage_port::error::StorageError;
use submission_port::error::SubmissionError;
use transport_port::error::TransportError;

use crate::declaration::HedgedResolutionDeclarationError;

const _: () = assert!(MAX_GRANT_REQUEST_BATCH_SIZE == 256_u16);

/// Maximum unconsumed single-use inputs per recovery bucket (`256`), aligned verbatim with [`MAX_GRANT_REQUEST_BATCH_SIZE`] (`PR-10`, `LC-12`, `XA-04`).
pub const MAX_SINGLE_USE_RECOVERY_BATCH_SIZE: usize = 256_usize;

/// Protocol-level concrete refusal enum carrying zero raw secret bytes (`PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-07, SI-20, XA-04, BRANCH-PROTOCOL-REFUSAL-DISPOSITION-VALUE-REFUSAL, BRANCH-PROTOCOL-REFUSAL-CAPABILITY-AND-RECOVERY, BRANCH-PROTOCOL-REFUSAL-INTO-FAMILY-DETAIL, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// // Contract: HedgedResolutionProtocolRefusal classifies disposition, capability, and safe recovery action, renders secret-free Display text, and converts 1-to-1 into ResolutionStageRefusalDetail.
/// // Arrange: a CiphertextAuthorizationRequired protocol refusal with a non-zero CtMerkle512Root.
/// // Act: inspect disposition, failed_capability, recovery_action, Display text, and into_family_refusal_detail.
/// // Assert: disposition is ValueRefusal, capability is CiphertextAuthorization, recovery is CompleteAuthenticatedDecryptionWorkflow, Display is non-empty, and the detail admits ValueRefusal.
/// use concrete_resolution_stage::error::HedgedResolutionProtocolRefusal;
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use resolution_stage_port::error::{
///     CiphertextSourceStage, ResolutionFailedCapability, ResolutionRecoveryAction,
///     ResolutionStageDisposition, ResolutionStageRefusalDetail,
/// };
///
/// // Arrange
/// let asset_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x2A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let refusal = HedgedResolutionProtocolRefusal::CiphertextAuthorizationRequired {
///     asset_root,
///     source_stage: CiphertextSourceStage::LocalCiphertextHeldCredential,
/// };
///
/// // Act
/// let disposition = refusal.disposition();
/// let capability = refusal.failed_capability();
/// let recovery = refusal.recovery_action();
/// let rendered = refusal.to_string();
/// let detail = refusal.into_family_refusal_detail();
///
/// // Assert
/// assert_eq!(disposition, ResolutionStageDisposition::ValueRefusal);
/// assert_eq!(capability, ResolutionFailedCapability::CiphertextAuthorization);
/// assert_eq!(
///     recovery,
///     ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow
/// );
/// assert!(rendered.contains("ciphertext_authorization"));
/// assert!(detail.admits_disposition(disposition));
/// assert_eq!(
///     detail,
///     ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
///         asset_root,
///         source_stage: CiphertextSourceStage::LocalCiphertextHeldCredential,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HedgedResolutionProtocolRefusal {
    /// All mode-admitted resolution sources exhausted (`PR-03`, `SI-20`).
    SourceExhausted(Box<SourceExhaustionReport>),
    /// Zero-metadata-store outage packument synthesis encountered competing alias roots (`PR-09`).
    CompetingAliasRoots(Box<CompetingRootsReport>),
    /// Held deployment parameter set mismatched the granted parameter set (`PR-11`).
    SetMatchMismatch(Box<SetMatchMismatchReport>),
    /// Ciphertext source stage attempted serve without authenticated decryption authorization (`PR-07`).
    CiphertextAuthorizationRequired {
        /// Universal plaintext asset root whose ciphertext lacked decryption authorization.
        asset_root: CtMerkle512Root,
        /// Narrowed ciphertext source stage requiring authenticated decryption authorization.
        source_stage: CiphertextSourceStage,
    },
    /// Local plaintext CAS hit attempted remote network, chain, or decryption work (`PR-06`).
    PlaintextCasIsolationViolation {
        /// Universal plaintext asset root affected by the isolation violation.
        asset_root: CtMerkle512Root,
    },
    /// Served plaintext payload failed `CtMerkle512Root` integrity verification (`PR-06`, `PR-08`).
    PlaintextIntegrityMismatch {
        /// Expected universal plaintext asset root.
        asset_root: CtMerkle512Root,
        /// Source stage whose plaintext payload failed integrity verification.
        source_stage: ResolutionSourceStage,
    },
    /// Batched grant-request asset was refused or excluded from sponsored emission (`PR-10`, `LC-12`).
    GrantRequestAssetRefused {
        /// Universal plaintext asset root whose grant request was refused or excluded.
        asset_root: CtMerkle512Root,
        /// Narrowed non-emitting grant-request refusal reason.
        reason: GrantRequestRefusalReason,
    },
    /// Deployment root marked `DEPLOYMENT_DEAD` detected (`PR-03`, `PR-10`).
    DeadDeploymentRootDetected {
        /// Universal plaintext asset root associated with the dead deployment.
        asset_root: CtMerkle512Root,
        /// Deployment identifier marked dead.
        deployment_id: DeploymentId,
    },
    /// Background `SET_MATCH` prefetch deferred by an active operational constraint (`PR-11`, `SI-20`).
    PrefetchDeferred {
        /// Universal plaintext asset root whose prefetch was deferred.
        asset_root: CtMerkle512Root,
        /// Active deferral constraint blocking prefetch.
        constraint: PrefetchDeferralConstraint,
    },
    /// Project asset independence evaluation remains incomplete (`PR-12`).
    IndependenceIncomplete {
        /// Universal plaintext asset root not yet independent.
        asset_root: CtMerkle512Root,
        /// Typed pending reason explaining the missing prerequisite.
        pending_reason: IndependencePendingReason,
    },
    /// Active end-to-end readiness health probe reported an unready component (`SI-13`, `SI-20`).
    HealthProbeUnready {
        /// Active readiness health probe component that was not ready.
        component: HealthProbeComponent,
        /// Narrowed non-ready health probe status.
        status: UnreadyHealthProbeStatus,
    },
    /// Default-hedged-only operation attempted under `SI-20` `PCN-CACHE-ONLY-MODE`.
    CacheOnlyModeViolation {
        /// Narrowed default-hedged-only operation forbidden under `CacheOnly` mode.
        forbidden_operation: DefaultHedgedOnlyOperation,
    },
    /// Pre-custody lease fencing conflict detected for an execution idempotency key (`PR-10`, `PR-11`, `XA-04`).
    LeaseFencingConflict {
        /// Conflicting execution-scoped idempotency key.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Active fencing token observed on the conflicting lease when available.
        active_fencing_token: Option<FencingToken>,
    },
}

/// Uniquely owned, pointer-sized, thread-safe, secret-free member error confining every inner family error and concrete protocol refusal (`!Clone`, `!Copy`, `Send + Sync + 'static`, `size_of::<Self>() < 128`, `PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-13, XA-04, BRANCH-MEMBER-ERROR-FROM-CONVERSION, BRANCH-MEMBER-ERROR-LOCAL-DISPOSITION, BRANCH-MEMBER-ERROR-CAPABILITY-RECOVERY-AND-SLOT, BRANCH-ERROR-SOURCE-INNER-DELEGATE, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// // Contract: HedgedResolutionError converts carried errors via From, classifies disposition/capability/recovery/slot, preserves Error::source, and stays pointer-sized (< 128 bytes).
/// // Arrange: a ResolutionStageDeclarationError::EmptyHealthProbeComponents converted via From into HedgedResolutionError.
/// // Act: inspect size_of, disposition, failed_capability, recovery_action, inner_family_slot, Display, and Error::source.
/// // Assert: size is < 128 bytes, disposition is ValueRefusal, capability is ReceiptValidation, recovery is AlignPlanDeclarationAndRetry, slot is None, Display is non-empty, and Error::source downcasts to ResolutionStageDeclarationError.
/// use std::error::Error;
/// use concrete_resolution_stage::error::HedgedResolutionError;
/// use resolution_stage_port::declaration::ResolutionStageDeclarationError;
/// use resolution_stage_port::error::{
///     ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
/// };
///
/// // Arrange
/// let error = HedgedResolutionError::from(
///     ResolutionStageDeclarationError::EmptyHealthProbeComponents,
/// );
///
/// // Act
/// let byte_size = std::mem::size_of::<HedgedResolutionError>();
/// let disposition = error.disposition();
/// let capability = error.failed_capability();
/// let recovery = error.recovery_action();
/// let slot = error.inner_family_slot();
/// let rendered = error.to_string();
/// let downcast = error
///     .source()
///     .and_then(|src| src.downcast_ref::<ResolutionStageDeclarationError>());
///
/// // Assert
/// assert!(byte_size < 128);
/// assert_eq!(disposition, ResolutionStageDisposition::ValueRefusal);
/// assert_eq!(capability, ResolutionFailedCapability::ReceiptValidation);
/// assert_eq!(
///     recovery,
///     ResolutionRecoveryAction::AlignPlanDeclarationAndRetry
/// );
/// assert_eq!(slot, None);
/// assert!(rendered.contains("value_refusal"));
/// assert_eq!(
///     downcast,
///     Some(&ResolutionStageDeclarationError::EmptyHealthProbeComponents)
/// );
/// ```
#[derive(Debug)]
pub enum HedgedResolutionError {
    /// Confined `cas-port` error ([`cas_port::error`]).
    Cas(Box<CasError>),
    /// Confined `ingest-port` error ([`ingest_port::error`]).
    Ingest(Box<IngestError>),
    /// Confined `consumption-stage-port` error ([`consumption_stage_port::error`]).
    ConsumptionStage(Box<ConsumptionStageError>),
    /// Confined `chain-port` error ([`chain_port::error`]).
    Chain(Box<ChainError>),
    /// Confined `chain-port/quorum_view` error ([`chain_port::quorum_view`]).
    QuorumView(Box<QuorumViewError>),
    /// Confined `submission-port` error ([`submission_port::error`]).
    Submission(Box<SubmissionError>),
    /// Confined `transport-port` error ([`transport_port::error`]).
    Transport(Box<TransportError>),
    /// Confined `discovery-port` error ([`discovery_port::error`]).
    Discovery(Box<DiscoveryError>),
    /// Confined `seed-host-port` error ([`seed_host_port::error`]).
    SeedHost(Box<SeedHostError>),
    /// Confined `custody-port` error ([`custody_port::error`]).
    Custody(Box<CustodyError>),
    /// Confined `storage-port` error ([`storage_port::error`]).
    Storage(Box<StorageError>),
    /// Confined `clock-port` error ([`clock_port::error`]).
    Clock(Box<ClockError>),
    /// Confined `idempotency-store-port` error ([`idempotency_store_port::error`]).
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Confined `hashing-port` error ([`hashing_port::error`]).
    Hashing(Box<HashingError>),
    /// Confined `chain-forms-port` error ([`chain_forms_port::error`]).
    ChainForms(Box<ChainFormsError>),
    /// Confined intra-package `declaration` refusal ([`crate::declaration`]).
    Declaration(Box<HedgedResolutionDeclarationError>),
    /// Confined `resolution-stage-port/acceptance` pre-decode refusal ([`resolution_stage_port::acceptance`]).
    Acceptance(Box<ResolutionStageCompositionRefusal>),
    /// Confined `resolution-stage-port/declaration` validation error ([`resolution_stage_port::declaration`]).
    StageDeclaration(Box<ResolutionStageDeclarationError>),
    /// Confined `resolution-stage-port/error` validation error ([`resolution_stage_port::error`]).
    StageErrorValidation(Box<ResolutionStageErrorValidationError>),
    /// Concrete protocol-level refusal originating directly inside `concrete-resolution-stage`.
    ProtocolRefusal(Box<HedgedResolutionProtocolRefusal>),
}

/// Move-only parameters for [`super::project_into_resolution_stage_error`] and [`super::project_into_resolution_stage_error_with_batch_fallback`].
pub struct ProjectResolutionStageErrorParams {
    /// Confined concrete member error to project into [`ResolutionStageError`].
    pub error: HedgedResolutionError,
    /// Active resolution operating mode at failure time.
    pub operating_mode: ResolutionOperatingMode,
    /// Active resolution stage operation kind at failure time.
    pub operation_kind: ResolutionStageOperationKind,
    /// Unconsumed move-only single-use resolution inputs recovered on pre-effect failure.
    pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
}

/// Move-only parameters for [`super::project_protocol_refusal_into_stage_error`].
pub struct ProjectProtocolRefusalParams {
    /// Concrete protocol-level refusal to project into a family-level [`ResolutionStageError`].
    pub refusal: HedgedResolutionProtocolRefusal,
    /// Active resolution operating mode at refusal time.
    pub operating_mode: ResolutionOperatingMode,
    /// Active resolution stage operation kind at refusal time.
    pub operation_kind: ResolutionStageOperationKind,
    /// Unconsumed move-only single-use resolution inputs recovered on pre-effect refusal.
    pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
}

/// Move-only bounded projection result pairing [`ResolutionStageError`] (carrying `<= 256` single-use inputs per bucket) with any exact overflow tail preserved by move (`PR-10`, `LC-12`, `XA-04`).
pub struct BoundedResolutionStageErrorProjection {
    /// Projected family-level [`ResolutionStageError`] carrying up to [`MAX_SINGLE_USE_RECOVERY_BATCH_SIZE`] inputs per bucket.
    pub stage_error: ResolutionStageError,
    /// Exact overflow single-use inputs split off past [`MAX_SINGLE_USE_RECOVERY_BATCH_SIZE`] in encounter order (empty when within ceiling).
    pub overflow_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
}

/// Two-arm return type for [`super::project_into_resolution_stage_error_with_batch_fallback`].
pub type BoundedProjectionReturn =
    Result<BoundedResolutionStageErrorProjection, ResolutionStageErrorBuildError>;

/// Standalone function-pointer alias for [`super::project_into_resolution_stage_error`].
pub type ProjectIntoResolutionStageErrorFn =
    fn(ProjectResolutionStageErrorParams) -> ResolutionStageErrorBuildReturn;

/// Standalone function-pointer alias for [`super::project_into_resolution_stage_error_with_batch_fallback`].
pub type ProjectIntoResolutionStageErrorWithBatchFallbackFn =
    fn(ProjectResolutionStageErrorParams) -> BoundedProjectionReturn;

/// Standalone function-pointer alias for [`super::project_protocol_refusal_into_stage_error`].
pub type ProjectProtocolRefusalIntoStageErrorFn =
    fn(ProjectProtocolRefusalParams) -> ResolutionStageErrorBuildReturn;
