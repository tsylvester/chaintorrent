//! Public runtime attribution, compensation-failure, move-only single-use recovery, and opaque [`OrchestratorError`] types for [`super`].

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    ErrorPrimitiveValidationError, OrchestratorFailureDisposition, OrchestratorFamilyIdentifier,
    RecoveredInputOrigin, SlotName, StageId,
};

/// Triggering stage attribution metadata carried on [`OrchestratorError`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageFailureContext {
    /// Identifier of the stage that originated the triggering failure.
    pub stage_id: StageId,
    /// Upstream family port identifier executed by the failing stage.
    pub family: OrchestratorFamilyIdentifier,
    /// Optional stage-scoped idempotency key associated with the failing stage execution.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
}

/// Constructor parameters for [`CompensationStageFailure::try_new`].
#[derive(Debug)]
pub struct CompensationStageFailureParams {
    /// Identifier of the stage whose reverse-topological compensation failed.
    pub stage_id: StageId,
    /// Upstream family port identifier executed by the failing compensation handler.
    pub family: OrchestratorFamilyIdentifier,
    /// Optional compensation idempotency key (must carry [`boundary_wrappers::idempotency_primitives::IdempotencyScopeKind::SagaCompensation`] when present).
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Uniquely owned opaque compensation failure preserved unchanged.
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Two-arm constructor return type for [`CompensationStageFailure::try_new`].
pub type CompensationStageFailureReturn =
    Result<CompensationStageFailure, ErrorPrimitiveValidationError>;

/// Reverse-topological compensation failure attribution holding an opaque uniquely owned stage error.
pub struct CompensationStageFailure {
    pub(super) stage_id: StageId,
    pub(super) family: OrchestratorFamilyIdentifier,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Constructor parameters for [`RecoveredSingleUseInput::new`].
#[derive(Debug)]
pub struct RecoveredSingleUseInputParams {
    /// Stage identifier that owned the unconsumed single-use input slot.
    pub stage_id: StageId,
    /// Canonical input slot name holding the unconsumed single-use wrapper.
    pub slot_name: SlotName,
    /// Origin classifying triggering-stage vs unexecuted downstream recovery.
    pub origin: RecoveredInputOrigin,
    /// Unconsumed move-only [`SingleUseWrapper`] moved into error custody unchanged.
    pub wrapper: SingleUseWrapper,
}

/// Move-only recovered single-use input entry carried by [`OrchestratorError`] without reading or copying raw bytes.
pub struct RecoveredSingleUseInput {
    pub(super) stage_id: StageId,
    pub(super) slot_name: SlotName,
    pub(super) origin: RecoveredInputOrigin,
    pub(super) wrapper: SingleUseWrapper,
}

/// Constructor parameters for [`OrchestratorError::try_new`].
#[derive(Debug)]
pub struct OrchestratorErrorConstructorParams {
    /// Attribution context for the stage that raised the triggering failure.
    pub trigger_stage: StageFailureContext,
    /// Optional run-level idempotency key (must carry [`boundary_wrappers::idempotency_primitives::IdempotencyScopeKind::SagaRun`] when present).
    pub run_idempotency_key: Option<StageIdempotencyKey>,
    /// Closed runtime failure disposition governing recovery eligibility and observed outcome rules.
    pub disposition: OrchestratorFailureDisposition,
    /// Recorded external-service settlement observation (required for `ReplayedFailure`, forbidden otherwise).
    pub observed_settlement: Option<ObservedSettlementOutcome>,
    /// Uniquely owned opaque triggering family or member error preserved unchanged without per-family wrappers.
    pub trigger_source: Box<dyn std::error::Error + Send + Sync + 'static>,
    /// Ordered reverse-topological compensation failures (`0..=MAX_COMPENSATION_FAILURE_COUNT`).
    pub compensation_failures: Vec<CompensationStageFailure>,
    /// Ordered move-only recovered single-use inputs (`0..=MAX_RECOVERED_SINGLE_USE_INPUT_COUNT`).
    pub recovered_single_use_inputs: Vec<RecoveredSingleUseInput>,
}

/// Two-arm constructor return type for [`OrchestratorError::try_new`].
pub type OrchestratorErrorReturn = Result<OrchestratorError, ErrorPrimitiveValidationError>;

pub(super) struct OrchestratorErrorState {
    pub(super) trigger_stage: StageFailureContext,
    pub(super) run_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) disposition: OrchestratorFailureDisposition,
    pub(super) observed_settlement: Option<ObservedSettlementOutcome>,
    pub(super) trigger_source: Box<dyn std::error::Error + Send + Sync + 'static>,
    pub(super) compensation_failures: Vec<CompensationStageFailure>,
    pub(super) recovered_single_use_inputs: Vec<RecoveredSingleUseInput>,
}

/// Opaque uniquely owned runtime saga error preserving triggering stage attribution, compensation failures, typed reference downcasting, and move-only single-use input recovery.
///
/// # Examples
///
/// ```
/// // Covers: SI-10@v2, XA-04@v3, BRANCH-ORCH-ERROR-VALID@v2, BRANCH-ORCH-ERROR-DOWNCAST-TRIGGER-MATCH, BRANCH-ORCH-ERROR-EXTRACT-RECOVERED-INPUTS@v2
/// // Contract: OrchestratorError seals its state in a uniquely owned pointer-sized box, preserves opaque triggering sources for typed reference downcasting, and returns unconsumed single-use inputs by move on PreEffectFailure.
/// // Arrange: a StageFailureContext, a PublicUnscoped SingleUseWrapper wrapped in RecoveredSingleUseInput, and an opaque ErrorPrimitiveValidationError trigger source.
/// // Act: construct OrchestratorError::try_new, measure size_of::<OrchestratorError>(), downcast the trigger source, and extract recovered single-use inputs by value.
/// // Assert: size_of::<OrchestratorError>() equals size_of::<usize>() (< 128 bytes), trigger source downcasts to EmptyStageId, and extraction returns one TriggeringStage entry with the expected form descriptor.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use plan_orchestrator::error::{
///     ErrorPrimitiveValidationError, OrchestratorError, OrchestratorErrorConstructorParams,
///     OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, RecoveredInputOrigin,
///     RecoveredSingleUseInput, RecoveredSingleUseInputParams, SlotName, SlotNameConstructorParams,
///     StageFailureContext, StageId, StageIdConstructorParams,
/// };
///
/// // Arrange
/// let stage_id = StageId::try_new(StageIdConstructorParams {
///     raw: "stage_submit".to_owned(),
/// })?;
/// let slot_name = SlotName::try_new(SlotNameConstructorParams {
///     raw: "signed_intent".to_owned(),
/// })?;
/// let form_descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 4,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor,
///     material: SingleUseMaterial::Public(vec![1, 2, 3, 4]),
/// })?;
/// let recovered = RecoveredSingleUseInput::new(RecoveredSingleUseInputParams {
///     stage_id: stage_id.clone(),
///     slot_name,
///     origin: RecoveredInputOrigin::TriggeringStage,
///     wrapper,
/// });
/// let params = OrchestratorErrorConstructorParams {
///     trigger_stage: StageFailureContext {
///         stage_id,
///         family: OrchestratorFamilyIdentifier::Submission,
///         stage_idempotency_key: None,
///     },
///     run_idempotency_key: None,
///     disposition: OrchestratorFailureDisposition::PreEffectFailure,
///     observed_settlement: None,
///     trigger_source: Box::new(ErrorPrimitiveValidationError::EmptyStageId),
///     compensation_failures: Vec::new(),
///     recovered_single_use_inputs: vec![recovered],
/// };
///
/// // Act
/// let error = OrchestratorError::try_new(params)?;
/// let downcast = error.downcast_trigger_ref::<ErrorPrimitiveValidationError>().copied();
/// let extracted = error.into_recovered_single_use_inputs();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<OrchestratorError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert!(std::mem::size_of::<OrchestratorError>() < 128);
/// assert_eq!(downcast, Some(ErrorPrimitiveValidationError::EmptyStageId));
/// assert_eq!(extracted.len(), 1);
/// assert_eq!(
///     extracted
///         .first()
///         .map(|entry| (entry.origin(), entry.form_descriptor())),
///     Some((RecoveredInputOrigin::TriggeringStage, form_descriptor))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct OrchestratorError {
    pub(super) state: Box<OrchestratorErrorState>,
}
