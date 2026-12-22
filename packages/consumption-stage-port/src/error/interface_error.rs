//! Public `PendingSettlementCeilingReport`, `ConsumptionStageRefusalDetail`, move-only `ConsumptionStageError`, validation error, and move-preserving build error definitions for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    ConsumptionCrossSlotRelation, ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionStageIdentifier, PendingSettlementBackoffBounds,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageErrorDomain, ConsumptionStageRefusalDetailKind, DeviceRejectionReason,
    IntervalStopReason, QuorumRejectionReason,
};

/// Constructor parameters for [`PendingSettlementCeilingReport::try_new`] (`EC-05`, `XA-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingSettlementCeilingReportParams {
    /// Bounded retry attempts actually performed (`MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS..=max_attempts`).
    pub attempts_made: u16,
    /// Configured maximum bounded retry attempts (`MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS..=MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS`).
    pub max_attempts: u16,
    /// Configured per-retry backoff ceiling delay in milliseconds (`MIN_BACKOFF_DELAY_MILLIS..=MAX_BACKOFF_CEILING_DELAY_MILLIS`).
    pub max_delay_millis: u64,
    /// Configured total retry deadline in milliseconds (`max_delay_millis..=MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS`).
    pub total_deadline_millis: u64,
}

/// Constructor parameters for [`PendingSettlementCeilingReport::from_backoff_bounds`] (`EC-05`, `XA-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingSettlementCeilingFromBoundsParams<'a> {
    /// Validated [`PendingSettlementBackoffBounds`] supplying `max_attempts`, `max_delay_millis`, and `total_deadline_millis`.
    pub backoff_bounds: &'a PendingSettlementBackoffBounds,
    /// Bounded retry attempts actually performed (`MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS..=backoff_bounds.max_attempts()`).
    pub attempts_made: u16,
}

/// Two-arm construction return type for [`PendingSettlementCeilingReport::try_new`] and [`PendingSettlementCeilingReport::from_backoff_bounds`].
pub type PendingSettlementCeilingReportReturn =
    Result<PendingSettlementCeilingReport, ConsumptionStageErrorValidationError>;

/// Validated bounded retry-ceiling report attached to `PENDING_SETTLEMENT` retry exhaustion refusals (`EC-05`, `XA-10`).
///
/// # Examples
///
/// ```
/// // Covers: EC-05, XA-10, BRANCH-CEILING-REPORT-VALID, BRANCH-CEILING-REPORT-FROM-BACKOFF-BOUNDS-VALID
/// // Contract: PendingSettlementCeilingReport validates declared retry and backoff ceilings via try_new and projects validated PendingSettlementBackoffBounds via from_backoff_bounds.
/// // Arrange: validated PendingSettlementBackoffBounds and matching PendingSettlementCeilingReportParams.
/// // Act: construct reports via try_new and from_backoff_bounds.
/// // Assert: both reports are equal and expose the configured attempts, max attempts, max delay, and total deadline.
/// use consumption_stage_port::declaration::{
///     PendingSettlementBackoffBounds, PendingSettlementBackoffParams,
/// };
/// use consumption_stage_port::error::{
///     ConsumptionStageErrorValidationError, PendingSettlementCeilingFromBoundsParams,
///     PendingSettlementCeilingReport, PendingSettlementCeilingReportParams,
/// };
///
/// // Arrange
/// let bounds = PendingSettlementBackoffBounds::try_new(PendingSettlementBackoffParams {
///     max_attempts: 4,
///     initial_delay_millis: 250,
///     max_delay_millis: 4_000,
///     total_deadline_millis: 20_000,
///     jitter_basis_points: 500,
/// })
/// .expect("valid PendingSettlementBackoffBounds");
///
/// // Act
/// let direct = PendingSettlementCeilingReport::try_new(PendingSettlementCeilingReportParams {
///     attempts_made: 4,
///     max_attempts: 4,
///     max_delay_millis: 4_000,
///     total_deadline_millis: 20_000,
/// })?;
/// let projected = PendingSettlementCeilingReport::from_backoff_bounds(
///     PendingSettlementCeilingFromBoundsParams {
///         backoff_bounds: &bounds,
///         attempts_made: 4,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(direct, projected);
/// assert_eq!(direct.attempts_made(), 4);
/// assert_eq!(direct.max_attempts(), 4);
/// assert_eq!(direct.max_delay_millis(), 4_000);
/// assert_eq!(direct.total_deadline_millis(), 20_000);
/// Ok::<(), ConsumptionStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingSettlementCeilingReport {
    pub(super) attempts_made: u16,
    pub(super) max_attempts: u16,
    pub(super) max_delay_millis: u64,
    pub(super) total_deadline_millis: u64,
}

/// Closed concrete-independent family-level refusal detail covering standard family refusals and read-path consumption protocol refusals (`EC-03`..`EC-08`, `XA-06`, `XA-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumptionStageRefusalDetail {
    /// Receipt form mismatch on an expected consumption input slot.
    ReceiptFormRefusal {
        /// Expected consumption input slot whose receipt form failed validation.
        expected_slot: ConsumptionInputSlot,
    },
    /// Attempted dispatch of an unselected consumption-stage member identifier.
    UnselectedIdentifier {
        /// Unselected member identifier that was rejected.
        identifier: ConsumptionStageIdentifier,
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
        relation: ConsumptionCrossSlotRelation,
    },
    /// 2-of-3 quorum state view failed closed (`EC-04`, `XA-06`).
    QuorumViewRejection {
        /// Narrowed fail-closed quorum rejection reason.
        reason: QuorumRejectionReason,
    },
    /// Device-key authorization failed `τ_wallet` freshness or revocation checks (`EC-04`).
    DeviceAuthorizationRejection {
        /// Narrowed device-key rejection reason.
        reason: DeviceRejectionReason,
    },
    /// Terminal `DENIED` attempt refusal kept distinct from retryable `PENDING_SETTLEMENT` (`EC-05`).
    AttemptDenied,
    /// Bounded `PENDING_SETTLEMENT` retry budget exhausted under declared backoff ceilings (`EC-05`, `XA-10`).
    PendingSettlementRetryExhausted {
        /// Validated retry-ceiling report documenting attempts made, max attempts, delay ceiling, and total deadline.
        ceiling_report: PendingSettlementCeilingReport,
    },
    /// Interval transfer or revocation stop triggered during consumption (`EC-08`, `EC-04`).
    IntervalTransferObserved {
        /// Observed settlement tier that triggered the interval stop.
        observed_tier: SettlementTierIdentifier,
        /// Narrowed interval stop or revocation zeroization reason.
        stop_reason: IntervalStopReason,
    },
    /// Pre-decapsulation verification failure on a consumption input slot (`EC-06`).
    PreDecapsulationCheckFailure {
        /// Input slot whose pre-decapsulation check failed.
        slot: ConsumptionInputSlot,
    },
    /// Option C1 plaintext integrity check mismatch (`EC-07`).
    PlaintextIntegrityMismatch {
        /// Option C1 plaintext root disclosure mode active during verification.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
}

/// Move-only constructor parameters for [`ConsumptionStageError::try_from_refusal`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ConsumptionStageRefusalErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: ConsumptionStageDisposition,
    /// Consumption-stage operation kind being executed when the refusal occurred.
    pub operation: ConsumptionOperationKind,
    /// Concrete-independent consumption capability that refused execution.
    pub failed_capability: ConsumptionFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: ConsumptionRecoveryAction,
    /// Closed family-level refusal detail.
    pub detail: ConsumptionStageRefusalDetail,
    /// Unconsumed move-only single-use decrypt inputs returned in caller input slot order.
    pub unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
}

/// Move-only constructor parameters for [`ConsumptionStageError::try_from_member_source`].
pub struct ConsumptionStageMemberErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: ConsumptionStageDisposition,
    /// Consumption-stage operation kind being executed when the member failed.
    pub operation: ConsumptionOperationKind,
    /// Concrete-independent consumption capability that failed.
    pub failed_capability: ConsumptionFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: ConsumptionRecoveryAction,
    /// Uniquely owned opaque member error carried unchanged.
    pub source: Box<dyn Error + Send + Sync + 'static>,
    /// Unconsumed move-only single-use decrypt inputs returned in caller input slot order.
    pub unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
}

pub(super) enum ConsumptionStageErrorCause {
    Refusal(ConsumptionStageRefusalDetail),
    MemberSource(Box<dyn Error + Send + Sync + 'static>),
}

/// Thread-safe, uniquely owned, move-only family error for `consumption-stage-port` carrying concrete-independent disposition, capability, recovery guidance, closed refusal or opaque member source, and unconsumed single-use decrypt inputs (`EC-03`..`EC-08`, `CR-07`, `XA-04`, `XA-06`, `XA-10`).
///
/// # Examples
///
/// ```
/// // Covers: EC-03, EC-06, EC-07, EC-08, CR-07, XA-04, BRANCH-REFUSAL-DETAIL-KIND, BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY, BRANCH-ERROR-FROM-REFUSAL-VALID, BRANCH-ERROR-INSPECT-REFUSAL-CAUSE, BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: ConsumptionStageError::try_from_refusal carries a PreEffectFailure refusal with unconsumed single-use decrypt inputs, formats secret-free diagnostics, and returns the exact single-use inputs by move.
/// // Arrange: a MemoryOnly PieceGroupKey single-use input with secret canary bytes and a PreDecapsulationCheckFailure refusal detail.
/// // Act: construct ConsumptionStageError via try_from_refusal, format Debug and Display, inspect refusal detail and single-use forms, and extract single-use inputs by move.
/// // Assert: refusal detail, kind, disposition admission, absence of member source, count, and forms match, Debug/Display omit secret text while naming disposition and recovery guidance, and extracted single-use input retains its form descriptor.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use consumption_stage_port::declaration::{
///     ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionOperationKind,
///     MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretParams,
/// };
/// use consumption_stage_port::error::{
///     ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
///     ConsumptionStageError, ConsumptionStageRefusalDetail, ConsumptionStageRefusalDetailKind,
///     ConsumptionStageRefusalErrorParams,
/// };
///
/// // Arrange
/// let raw_key = *b"SECRET_CANARY_GROUP_KEY_32_BYTES";
/// let secret_form = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: raw_key.len(),
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let single_use = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
///     MemoryOnlySingleUseDecryptSecret::try_new(MemoryOnlySingleUseDecryptSecretParams {
///         wrapper: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///             form_descriptor: single_use_form,
///             material: SingleUseMaterial::Secret(
///                 SecretWrapper::try_new(SecretWrapperConstructorParams {
///                     form_descriptor: secret_form,
///                     secret_bytes: raw_key.to_vec(),
///                 })
///                 .expect("32-byte PieceGroupKey constructs valid SecretWrapper"),
///             ),
///         })
///         .expect("aligned SingleUseWrapper constructs"),
///     })
///     .expect("MemoryOnly PieceGroupKey is admitted"),
/// );
/// let detail = ConsumptionStageRefusalDetail::PreDecapsulationCheckFailure {
///     slot: ConsumptionInputSlot::Capsule,
/// };
///
/// // Act
/// let error = ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
///     disposition: ConsumptionStageDisposition::PreEffectFailure,
///     operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
///     failed_capability: ConsumptionFailedCapability::CapsuleDecapsulation,
///     recovery_action: ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar,
///     detail: detail.clone(),
///     unconsumed_single_use_inputs: vec![single_use],
/// })
/// .expect("PreEffectFailure with PreDecapsulationCheckFailure admits single-use recovery");
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let forms = error.unconsumed_single_use_input_forms();
/// let count = error.unconsumed_single_use_input_count();
/// let detail_kind = detail.kind();
/// let admits_pre_effect = detail.admits_disposition(ConsumptionStageDisposition::PreEffectFailure);
/// let inspected_detail = error.refusal_detail().cloned();
/// let has_member = error.has_member_source();
/// let recovered = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(detail_kind, ConsumptionStageRefusalDetailKind::PreDecapsulationCheckFailure);
/// assert!(admits_pre_effect);
/// assert_eq!(inspected_detail, Some(detail));
/// assert!(!has_member);
/// assert_eq!(count, 1);
/// assert_eq!(forms, vec![single_use_form]);
/// assert!(!debug_text.contains("SECRET_CANARY_GROUP_KEY"));
/// assert!(!display_text.contains("SECRET_CANARY_GROUP_KEY"));
/// assert!(display_text.contains("pre_effect_failure"));
/// assert!(display_text.contains(
///     ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar.guidance_message()
/// ));
/// assert_eq!(recovered.len(), 1);
/// assert_eq!(recovered[0].form_descriptor(), single_use_form);
/// ```
pub struct ConsumptionStageError {
    pub(super) disposition: ConsumptionStageDisposition,
    pub(super) operation: ConsumptionOperationKind,
    pub(super) failed_capability: ConsumptionFailedCapability,
    pub(super) recovery_action: ConsumptionRecoveryAction,
    pub(super) cause: ConsumptionStageErrorCause,
    pub(super) unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
}

/// Two-arm construction return type for [`ConsumptionStageError::try_from_refusal`] and [`ConsumptionStageError::try_from_member_source`].
pub type ConsumptionStageErrorBuildReturn =
    Result<ConsumptionStageError, ConsumptionStageErrorBuildError>;

/// Secret-free validation error returned when identifier admission, subset narrowing, ceiling-report construction, or family error construction fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumptionStageErrorValidationError {
    /// Boundary text spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain whose spelling admission failed.
        domain: ConsumptionStageErrorDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Attempted to narrow [`crate::declaration::QuorumAgreementOutcome::QuorumAgreed`] into [`QuorumRejectionReason`].
    AdmittedQuorumOutcomeNotARejection,
    /// Attempted to narrow [`crate::declaration::DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow`] into [`DeviceRejectionReason`].
    AdmittedDeviceStatusNotARejection,
    /// Attempted to narrow [`crate::declaration::IntervalZeroizationAction::ContinueAttempts`] into [`IntervalStopReason`].
    ContinueActionNotAnIntervalStop,
    /// Retry attempt counts violated declared [`crate::declaration`] bounds or `attempts_made <= max_attempts`.
    RetryAttemptsOutOfBounds {
        /// Attempted retry count supplied by the caller.
        attempts_made: u16,
        /// Configured maximum retry attempts supplied by the caller.
        max_attempts: u16,
        /// Declared inclusive minimum retry attempts.
        min_attempts: u16,
        /// Declared inclusive maximum retry attempts ceiling.
        ceiling_attempts: u16,
    },
    /// Backoff delay ceiling or total deadline violated declared [`crate::declaration`] bounds or `max_delay_millis <= total_deadline_millis`.
    BackoffCeilingOutOfBounds {
        /// Per-retry backoff delay ceiling in milliseconds supplied by the caller.
        max_delay_millis: u64,
        /// Total retry deadline in milliseconds supplied by the caller.
        total_deadline_millis: u64,
    },
    /// Supplied [`ConsumptionStageDisposition`] is incompatible with the supplied [`ConsumptionStageRefusalDetail`].
    IncompatibleDispositionForRefusalDetail {
        /// Incompatible disposition supplied by the caller.
        disposition: ConsumptionStageDisposition,
        /// Discriminant of the refusal detail that rejected `disposition`.
        detail_kind: ConsumptionStageRefusalDetailKind,
    },
    /// Non-empty single-use decrypt inputs were attached to a disposition or refusal detail that forbids single-use move recovery (`CR-07`).
    SingleUseInputsForbiddenForDispositionOrDetail {
        /// Disposition supplied by the caller.
        disposition: ConsumptionStageDisposition,
        /// Refusal detail discriminant when constructed via [`ConsumptionStageError::try_from_refusal`], or `None` for member-source construction.
        detail_kind: Option<ConsumptionStageRefusalDetailKind>,
    },
    /// Attached single-use decrypt input count exceeded [`crate::declaration::MAX_DECRYPT_PIECE_RANGE_COUNT`] (`CR-07`).
    SingleUseInputCountExceedsMaximum {
        /// Actual count of single-use decrypt inputs supplied by the caller.
        actual_count: usize,
        /// Maximum admitted count derived from `MAX_DECRYPT_PIECE_RANGE_COUNT`.
        max_count: usize,
    },
}

/// Move-only unpacked components returned by [`ConsumptionStageErrorBuildError::into_parts`] so refused construction never drops moved single-use inputs or opaque sources (`CR-07`).
pub struct ConsumptionStageErrorBuildErrorParts {
    /// Secret-free validation error explaining why family error construction was refused.
    pub reason: ConsumptionStageErrorValidationError,
    /// Exact unconsumed single-use decrypt inputs moved back to the caller.
    pub unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
    /// Optional opaque member source moved back to the caller when `try_from_member_source` failed.
    pub returned_source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

/// Move-only construction refusal returning validation reason, moved unconsumed single-use decrypt inputs, and optional opaque member source intact (`CR-07`).
pub struct ConsumptionStageErrorBuildError {
    pub(super) reason: ConsumptionStageErrorValidationError,
    pub(super) unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
    pub(super) returned_source: Option<Box<dyn Error + Send + Sync + 'static>>,
}
