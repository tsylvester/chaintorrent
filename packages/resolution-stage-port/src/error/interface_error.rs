//! Public validated diagnostic reports, `ResolutionStageRefusalDetail`, move-only `ResolutionStageError`, validation error, and move-preserving build error definitions for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{
    HealthProbeComponent, IndependencePendingReason, PrefetchDeferralConstraint,
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageIdentifier, ResolutionStageInputSlot, ResolutionStageOperationKind,
    ResolutionStageUnconsumedSingleUseInputs,
};

use super::interface::{
    CiphertextSourceStage, DefaultHedgedOnlyOperation, GrantRequestRefusalReason,
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageErrorDomain, ResolutionStageRefusalDetailKind, UnreadyHealthProbeStatus,
};

/// Constructor parameters for [`SourceExhaustionReport::try_new`] (`PR-03`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceExhaustionReportParams {
    /// Operating mode under which resolution sources were exhausted.
    pub operating_mode: ResolutionOperatingMode,
    /// Last resolution source stage attempted prior to exhaustion.
    pub last_attempted_stage: ResolutionSourceStage,
    /// Configured per-source hedge delay in milliseconds (`MIN_HEDGE_DELAY_MILLIS..=MAX_HEDGE_DELAY_MILLIS`).
    pub hedge_delay_millis: u64,
    /// Configured bounded grant-wait budget in milliseconds (`Some` in `DefaultHedged`, `None` in `CacheOnly`).
    pub bounded_grant_wait_millis: Option<u64>,
    /// Whether the caller request remains pending (`true` in `DefaultHedged`, `false` in `CacheOnly`).
    pub request_left_pending: bool,
    /// Whether background grant acquisition remains running (`true` in `DefaultHedged`, `false` in `CacheOnly`).
    pub acquisition_running: bool,
}

/// Two-arm construction return type for [`SourceExhaustionReport::try_new`].
pub type SourceExhaustionReportReturn =
    Result<SourceExhaustionReport, ResolutionStageErrorValidationError>;

/// Validated bounded source-exhaustion diagnostic report attached to `AllSourcesExhausted` refusals (`PR-03`, `SI-20`).
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-09, PR-11, SI-20, BRANCH-EXHAUSTION-REPORT-VALID, BRANCH-COMPETING-ROOTS-VALID, BRANCH-SET-MATCH-MISMATCH-VALID
/// // Contract: SourceExhaustionReport, CompetingRootsReport, and SetMatchMismatchReport validate declared bounds and distinctness invariants via try_new and expose validated accessors.
/// // Arrange: valid CacheOnly SourceExhaustionReportParams, two distinct CtMerkle512Root values, and distinct held/granted ParameterSetDigest values.
/// // Act: construct SourceExhaustionReport, CompetingRootsReport, and SetMatchMismatchReport via try_new.
/// // Assert: every validated report succeeds and exposes its exact operating mode, non-pending cache-only flag, competing roots count, and distinct parameter set digests.
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use resolution_stage_port::declaration::{
///     MIN_HEDGE_DELAY_MILLIS, ResolutionOperatingMode, ResolutionSourceStage,
/// };
/// use resolution_stage_port::error::{
///     CompetingRootsReport, CompetingRootsReportParams, ResolutionStageErrorValidationError,
///     SetMatchMismatchReport, SetMatchMismatchReportParams, SourceExhaustionReport,
///     SourceExhaustionReportParams,
/// };
///
/// // Arrange
/// let root_a = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x11_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .expect("non-zero CtMerkle512Root");
/// let root_b = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x22_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .expect("non-zero CtMerkle512Root");
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })
/// .expect("valid DeploymentId");
/// let held_set = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView {
///         bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })
/// .expect("valid ParameterSetDigest");
/// let granted_set = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView {
///         bytes: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })
/// .expect("valid ParameterSetDigest");
///
/// // Act
/// let exhaustion = SourceExhaustionReport::try_new(SourceExhaustionReportParams {
///     operating_mode: ResolutionOperatingMode::CacheOnly,
///     last_attempted_stage: ResolutionSourceStage::IngestSource,
///     hedge_delay_millis: MIN_HEDGE_DELAY_MILLIS,
///     bounded_grant_wait_millis: None,
///     request_left_pending: false,
///     acquisition_running: false,
/// })?;
/// let competing = CompetingRootsReport::try_new(CompetingRootsReportParams {
///     competing_roots: vec![root_a, root_b],
/// })?;
/// let mismatch = SetMatchMismatchReport::try_new(SetMatchMismatchReportParams {
///     asset_root: root_a,
///     held_deployment_id: deployment_id,
///     held_parameter_set: held_set,
///     granted_parameter_set: granted_set,
/// })?;
///
/// // Assert
/// assert_eq!(exhaustion.operating_mode(), ResolutionOperatingMode::CacheOnly);
/// assert!(!exhaustion.request_left_pending());
/// assert_eq!(competing.count(), 2);
/// assert_ne!(mismatch.held_parameter_set(), mismatch.granted_parameter_set());
/// Ok::<(), ResolutionStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceExhaustionReport {
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) last_attempted_stage: ResolutionSourceStage,
    pub(super) hedge_delay_millis: u64,
    pub(super) bounded_grant_wait_millis: Option<u64>,
    pub(super) request_left_pending: bool,
    pub(super) acquisition_running: bool,
}

/// Constructor parameters for [`CompetingRootsReport::try_new`] (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompetingRootsReportParams {
    /// Ordered competing universal plaintext `CtMerkle512Root` values in alias presentation order (`2..=MAX_COMPETING_ROOTS_REPORTED`, pairwise distinct).
    pub competing_roots: Vec<CtMerkle512Root>,
}

/// Two-arm construction return type for [`CompetingRootsReport::try_new`].
pub type CompetingRootsReportReturn =
    Result<CompetingRootsReport, ResolutionStageErrorValidationError>;

/// Validated bounded competing-roots diagnostic report attached to `PR-09` unresolved alias refusals.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompetingRootsReport {
    pub(super) competing_roots: Vec<CtMerkle512Root>,
}

/// Constructor parameters for [`SetMatchMismatchReport::try_new`] (`PR-11`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SetMatchMismatchReportParams {
    /// Universal plaintext asset root whose deployment mismatched `SET_MATCH`.
    pub asset_root: CtMerkle512Root,
    /// Deployment identifier currently held locally.
    pub held_deployment_id: DeploymentId,
    /// Parameter set digest of the held deployment.
    pub held_parameter_set: ParameterSetDigest,
    /// Parameter set digest granted on chain (must differ from `held_parameter_set`).
    pub granted_parameter_set: ParameterSetDigest,
}

/// Two-arm construction return type for [`SetMatchMismatchReport::try_new`].
pub type SetMatchMismatchReportReturn =
    Result<SetMatchMismatchReport, ResolutionStageErrorValidationError>;

/// Validated `SET_MATCH` mismatch diagnostic report attached to `PR-11` deployment-mismatch refusals.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SetMatchMismatchReport {
    pub(super) asset_root: CtMerkle512Root,
    pub(super) held_deployment_id: DeploymentId,
    pub(super) held_parameter_set: ParameterSetDigest,
    pub(super) granted_parameter_set: ParameterSetDigest,
}

/// Closed concrete-independent family-level refusal detail covering standard family refusals and write-path resolution protocol refusals (`PR-03`, `PR-06`..`PR-12`, `SI-20`, `XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionStageRefusalDetail {
    /// Receipt form mismatch on an expected resolution input slot.
    ReceiptFormRefusal {
        /// Expected resolution input slot whose receipt form failed validation.
        expected_slot: ResolutionStageInputSlot,
    },
    /// Attempted dispatch of an unselected resolution-stage member identifier.
    UnselectedIdentifier {
        /// Unselected member identifier that was rejected.
        identifier: ResolutionStageIdentifier,
    },
    /// Replayed data-only settled-failure observation carrying zero stored errors or error codes.
    ReplayedFailure {
        /// Data-only settled-failure observation from [`boundary_wrappers::idempotency_primitives`].
        outcome: ObservedSettlementOutcome,
    },
    /// Conflicting live lease already held for the requested execution scope.
    LiveLeaseConflict,
    /// Idempotency key reused with a mismatched input fingerprint payload.
    KeyPayloadMismatch,
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
    /// Cross-slot security invariant violation detected across receipts or runtime checks.
    CrossSlotRelationViolation {
        /// Specific cross-slot invariant that was violated.
        relation: ResolutionCrossSlotRelation,
    },
    /// All mode-admitted resolution sources exhausted (`PR-03`, `SI-20`).
    AllSourcesExhausted {
        /// Validated source-exhaustion diagnostic report.
        report: SourceExhaustionReport,
    },
    /// Strict resolution source-precedence ordering violated (`PR-03`, `SI-20`).
    SourceOrderViolation {
        /// Active operating mode whose source ordering was violated.
        operating_mode: ResolutionOperatingMode,
        /// Offending source stage attempted out of order or outside mode admission.
        offending_stage: ResolutionSourceStage,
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
    /// Ciphertext source stage attempted serve without authenticated decryption authorization (`PR-07`).
    CiphertextAuthorizationRequired {
        /// Universal plaintext asset root whose ciphertext lacked decryption authorization.
        asset_root: CtMerkle512Root,
        /// Narrowed ciphertext source stage requiring authenticated decryption authorization.
        source_stage: CiphertextSourceStage,
    },
    /// Non-blocking upstream ingest serve was blocked by background chain or prefetch work (`PR-08`).
    UpstreamServeBlockedByBackgroundWork {
        /// Universal plaintext asset root whose upstream serve was blocked.
        asset_root: CtMerkle512Root,
    },
    /// Zero-metadata-store outage packument synthesis encountered competing alias roots without client integrity evidence (`PR-09`).
    CompetingAliasRootsUnresolved {
        /// Validated ordered list of distinct competing alias roots.
        report: CompetingRootsReport,
    },
    /// Batched grant-request asset was refused or excluded from sponsored emission (`PR-10`).
    GrantRequestAssetRefused {
        /// Universal plaintext asset root whose grant request was refused or excluded.
        asset_root: CtMerkle512Root,
        /// Narrowed non-emitting grant-request refusal reason.
        reason: GrantRequestRefusalReason,
    },
    /// Deployment root marked `DEPLOYMENT_DEAD` detected (`PR-10`).
    DeadDeploymentRootDetected {
        /// Universal plaintext asset root associated with the dead deployment.
        asset_root: CtMerkle512Root,
        /// Deployment identifier marked dead.
        deployment_id: DeploymentId,
    },
    /// Background `SET_MATCH` prefetch deferred by an active operational constraint (`PR-11`, `SI-20`).
    PrefetchDeferredByConstraint {
        /// Universal plaintext asset root whose prefetch was deferred.
        asset_root: CtMerkle512Root,
        /// Active deferral constraint blocking prefetch.
        constraint: PrefetchDeferralConstraint,
    },
    /// Held deployment parameter set mismatched the granted parameter set (`PR-11`).
    SetMatchDeploymentMismatch {
        /// Validated `SET_MATCH` mismatch diagnostic report.
        report: SetMatchMismatchReport,
    },
    /// Project asset independence evaluation remains incomplete (`PR-12`).
    IndependenceEvaluationIncomplete {
        /// Universal plaintext asset root not yet independent.
        asset_root: CtMerkle512Root,
        /// Typed pending reason explaining the missing prerequisite.
        pending_reason: IndependencePendingReason,
    },
    /// Active end-to-end health probe reported an unready component (`PR-12`, `SI-20`).
    HealthProbeComponentUnready {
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
}

/// Move-only constructor parameters for [`ResolutionStageError::try_from_refusal`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResolutionStageRefusalErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: ResolutionStageDisposition,
    /// Resolution operating mode active when the refusal occurred.
    pub operating_mode: ResolutionOperatingMode,
    /// Resolution stage operation kind being executed when the refusal occurred.
    pub operation_kind: ResolutionStageOperationKind,
    /// Concrete-independent resolution capability that refused execution.
    pub failed_capability: ResolutionFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: ResolutionRecoveryAction,
    /// Closed family-level refusal detail.
    pub detail: ResolutionStageRefusalDetail,
    /// Unconsumed move-only single-use resolution inputs returned by move on pre-effect refusal.
    pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
}

/// Move-only constructor parameters for [`ResolutionStageError::try_from_member_source`].
pub struct ResolutionStageMemberErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: ResolutionStageDisposition,
    /// Resolution operating mode active when the member failed.
    pub operating_mode: ResolutionOperatingMode,
    /// Resolution stage operation kind being executed when the member failed.
    pub operation_kind: ResolutionStageOperationKind,
    /// Concrete-independent resolution capability that failed.
    pub failed_capability: ResolutionFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: ResolutionRecoveryAction,
    /// Uniquely owned opaque member error carried unchanged.
    pub source: Box<dyn Error + Send + Sync + 'static>,
    /// Unconsumed move-only single-use resolution inputs returned by move on pre-effect failure.
    pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
}

pub(super) enum ResolutionStageErrorCause {
    Refusal(ResolutionStageRefusalDetail),
    MemberSource(Box<dyn Error + Send + Sync + 'static>),
}

/// Thread-safe, uniquely owned, move-only family error for `resolution-stage-port` carrying concrete-independent disposition, mode, operation, capability, recovery guidance, closed refusal or opaque member source, and unconsumed single-use resolution inputs (`PR-03`, `PR-06`..`PR-12`, `SI-20`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, SI-20, XA-04, BRANCH-REFUSAL-DETAIL-KIND, BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY, BRANCH-ERROR-FROM-REFUSAL-VALID, BRANCH-ERROR-INSPECT-REFUSAL-CAUSE, BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: ResolutionStageError::try_from_refusal carries a PreEffectFailure refusal with unconsumed single-use resolution inputs, formats secret-free diagnostics, and returns the exact single-use inputs by move.
/// // Arrange: a SingleUseWrapper embedding secret canary bytes inside ResolutionStageUnconsumedSingleUseInputs and a CiphertextAuthorizationRequired refusal detail.
/// // Act: construct ResolutionStageError via try_from_refusal, format Debug and Display, inspect refusal detail and single-use counts, and extract single-use inputs by move.
/// // Assert: detail kind, disposition admission, absence of member source, and single-use counts match, Debug/Display omit secret text while naming disposition and guidance, and extracted carrier retains the single-use wrapper.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionStageOperationKind,
///     ResolutionStageUnconsumedSingleUseInputs, ResolutionStageUnconsumedSingleUseInputsParams,
/// };
/// use resolution_stage_port::error::{
///     CiphertextSourceStage, ResolutionFailedCapability, ResolutionRecoveryAction,
///     ResolutionStageDisposition, ResolutionStageError, ResolutionStageRefusalDetail,
///     ResolutionStageRefusalDetailKind, ResolutionStageRefusalErrorParams,
/// };
///
/// // Arrange
/// let raw_key = *b"SECRET_CANARY_RESOLUTION_32BYTES";
/// let secret_form = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: raw_key.len(),
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let extra = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(
///         SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: raw_key.to_vec(),
///         })
///         .expect("32-byte PieceGroupKey constructs valid SecretWrapper"),
///     ),
/// })
/// .expect("aligned SingleUseWrapper constructs");
/// let single_use_inputs = ResolutionStageUnconsumedSingleUseInputs::from_parts(
///     ResolutionStageUnconsumedSingleUseInputsParams {
///         signed_intents: Vec::new(),
///         extra_single_use: vec![extra],
///     },
/// );
/// let root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x66_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .expect("non-zero CtMerkle512Root");
/// let detail = ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
///     asset_root: root,
///     source_stage: CiphertextSourceStage::LocalCiphertextHeldCredential,
/// };
///
/// // Act
/// let error = ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
///     disposition: ResolutionStageDisposition::PreEffectFailure,
///     operating_mode: ResolutionOperatingMode::DefaultHedged,
///     operation_kind: ResolutionStageOperationKind::ResolvePackage,
///     failed_capability: ResolutionFailedCapability::CiphertextAuthorization,
///     recovery_action: ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
///     detail: detail.clone(),
///     unconsumed_single_use_inputs: single_use_inputs,
/// })
/// .expect("PreEffectFailure with CiphertextAuthorizationRequired admits single-use recovery");
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let detail_kind = detail.kind();
/// let admits_pre_effect = detail.admits_disposition(ResolutionStageDisposition::PreEffectFailure);
/// let inspected_detail = error.refusal_detail().cloned();
/// let has_member = error.has_member_source();
/// let extra_count = error.unconsumed_extra_single_use_count();
/// let recovered = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(
///     detail_kind,
///     ResolutionStageRefusalDetailKind::CiphertextAuthorizationRequired
/// );
/// assert!(admits_pre_effect);
/// assert_eq!(inspected_detail, Some(detail));
/// assert!(!has_member);
/// assert_eq!(extra_count, 1);
/// assert!(!debug_text.contains("SECRET_CANARY_RESOLUTION"));
/// assert!(!display_text.contains("SECRET_CANARY_RESOLUTION"));
/// assert!(display_text.contains("pre_effect_failure"));
/// assert!(display_text.contains(
///     ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow.guidance_message()
/// ));
/// assert_eq!(recovered.extra_single_use_count(), 1);
/// ```
pub struct ResolutionStageError {
    pub(super) disposition: ResolutionStageDisposition,
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) operation_kind: ResolutionStageOperationKind,
    pub(super) failed_capability: ResolutionFailedCapability,
    pub(super) recovery_action: ResolutionRecoveryAction,
    pub(super) cause: ResolutionStageErrorCause,
    pub(super) unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
}

/// Two-arm construction return type for [`ResolutionStageError::try_from_refusal`] and [`ResolutionStageError::try_from_member_source`].
pub type ResolutionStageErrorBuildReturn =
    Result<ResolutionStageError, ResolutionStageErrorBuildError>;

/// Secret-free validation error returned when identifier admission, subset narrowing, diagnostic-report construction, or family error construction fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionStageErrorValidationError {
    /// Boundary text spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain whose spelling admission failed.
        domain: ResolutionStageErrorDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain whose wire-code admission failed.
        domain: ResolutionStageErrorDomain,
        /// Unrecognized boundary wire code (`0_u8` or outside declared range).
        wire_code: u8,
    },
    /// Attempted to narrow a non-ciphertext [`ResolutionSourceStage`] into [`CiphertextSourceStage`].
    NonCiphertextSourceStage {
        /// Non-ciphertext source stage (`LocalPlaintextCas` or `IngestSource`).
        stage: ResolutionSourceStage,
    },
    /// Attempted to narrow a cache-only-admitted [`ResolutionStageOperationKind`] into [`DefaultHedgedOnlyOperation`].
    OperationAdmittedInCacheOnly {
        /// Cache-only-admitted operation kind (`ResolvePackage` or `EvaluateIndependenceHealth`).
        operation_kind: ResolutionStageOperationKind,
    },
    /// Attempted to narrow [`crate::declaration::GrantRequestAssetDisposition::EligibleBatchedFree`] into [`GrantRequestRefusalReason`].
    EligibleGrantAssetNotRefused,
    /// Attempted to narrow [`crate::declaration::ActiveHealthProbeStatus::ReadyActiveProbePassed`] into [`UnreadyHealthProbeStatus`].
    ReadyProbeStatusNotAFailure,
    /// Per-source hedge delay fell outside declared [`crate::declaration`] bounds.
    HedgeDelayOutOfBounds {
        /// Hedge delay supplied by the caller in milliseconds.
        actual_millis: u64,
        /// Declared inclusive minimum hedge delay in milliseconds.
        min_millis: u64,
        /// Declared inclusive maximum hedge delay in milliseconds.
        max_millis: u64,
    },
    /// Ingest-unavailable grant-wait budget fell outside declared [`crate::declaration`] bounds.
    GrantWaitBudgetOutOfBounds {
        /// Grant-wait budget supplied by the caller in milliseconds.
        actual_millis: u64,
        /// Declared inclusive minimum grant-wait budget in milliseconds.
        min_millis: u64,
        /// Declared inclusive maximum grant-wait budget in milliseconds.
        max_millis: u64,
    },
    /// Source-exhaustion stage, wait budget, or pending/acquisition flags violated mode invariants (`PR-03`, `SI-20`).
    InvalidSourceExhaustionState {
        /// Operating mode whose exhaustion state invariants were violated.
        operating_mode: ResolutionOperatingMode,
    },
    /// Competing alias root count fell outside `[MIN_COMPETING_ROOTS_REPORTED, MAX_COMPETING_ROOTS_REPORTED]`.
    CompetingRootsCountOutOfBounds {
        /// Actual count of competing roots supplied by the caller.
        actual_count: usize,
        /// Inclusive minimum competing roots count (`2`).
        min_count: usize,
        /// Inclusive maximum competing roots count (`32`).
        max_count: usize,
    },
    /// Competing alias root list contained a duplicate [`CtMerkle512Root`].
    DuplicateCompetingRoot,
    /// Held and granted parameter set digests were identical and therefore not a `SET_MATCH` mismatch.
    IdenticalParameterSetsNotAMismatch,
    /// Supplied [`ResolutionStageDisposition`] is incompatible with the supplied [`ResolutionStageRefusalDetail`].
    IncompatibleDispositionForRefusalDetail {
        /// Incompatible disposition supplied by the caller.
        disposition: ResolutionStageDisposition,
        /// Discriminant of the refusal detail that rejected `disposition`.
        detail_kind: ResolutionStageRefusalDetailKind,
    },
    /// Non-empty single-use resolution inputs were attached to a disposition or refusal detail that forbids single-use move recovery (`XA-04`).
    SingleUseInputsForbiddenForDispositionOrDetail {
        /// Disposition supplied by the caller.
        disposition: ResolutionStageDisposition,
        /// Refusal detail discriminant when constructed via [`ResolutionStageError::try_from_refusal`], or `None` for member-source construction.
        detail_kind: Option<ResolutionStageRefusalDetailKind>,
    },
    /// Attached single-use resolution input bucket count exceeded [`crate::declaration::MAX_GRANT_REQUEST_BATCH_SIZE`] (`PR-10`, `XA-04`).
    SingleUseInputCountExceedsMaximum {
        /// Actual count of signed intents supplied by the caller.
        actual_signed_intent_count: usize,
        /// Actual count of extra single-use wrappers supplied by the caller.
        actual_extra_single_use_count: usize,
        /// Maximum admitted count per bucket derived from `MAX_GRANT_REQUEST_BATCH_SIZE`.
        max_count: usize,
    },
}

/// Move-only unpacked components returned by [`ResolutionStageErrorBuildError::into_parts`] so refused construction never drops moved single-use inputs or opaque sources (`XA-04`).
pub struct ResolutionStageErrorBuildErrorParts {
    /// Secret-free validation error explaining why family error construction was refused.
    pub reason: ResolutionStageErrorValidationError,
    /// Exact unconsumed single-use resolution inputs moved back to the caller.
    pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
    /// Optional opaque member source moved back to the caller when `try_from_member_source` failed.
    pub returned_source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

/// Move-only construction refusal returning validation reason, moved unconsumed single-use resolution inputs, and optional opaque member source intact (`XA-04`).
pub struct ResolutionStageErrorBuildError {
    pub(super) reason: ResolutionStageErrorValidationError,
    pub(super) unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
    pub(super) returned_source: Option<Box<dyn Error + Send + Sync + 'static>>,
}
