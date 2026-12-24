//! Constructors, accessors, recovery actions, opaque-source downcasting, consuming single-use extraction, equality, and `Error` implementations for `CompensationStageFailure`, `RecoveredSingleUseInput`, and `OrchestratorError`.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcome, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use super::interface::{
    ErrorPrimitiveValidationError, MAX_COMPENSATION_FAILURE_COUNT,
    MAX_RECOVERED_SINGLE_USE_INPUT_COUNT, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, RecoveredInputOrigin, SlotName,
    StageId,
};
use super::interface_runtime::{
    CompensationStageFailure, CompensationStageFailureParams, CompensationStageFailureReturn,
    OrchestratorError, OrchestratorErrorConstructorParams, OrchestratorErrorReturn,
    OrchestratorErrorState, RecoveredSingleUseInput, RecoveredSingleUseInputParams,
    StageFailureContext,
};

impl CompensationStageFailure {
    /// Validates compensation idempotency scope and constructs a [`CompensationStageFailure`].
    pub fn try_new(params: CompensationStageFailureParams) -> CompensationStageFailureReturn {
        if let Some(key) = params.stage_idempotency_key {
            let scope_kind = key.scope_kind();
            match scope_kind {
                IdempotencyScopeKind::SagaCompensation => {}
                IdempotencyScopeKind::SagaRun
                | IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaFinalizer => {
                    return Err(
                        ErrorPrimitiveValidationError::InvalidCompensationIdempotencyScopeKind {
                            actual_scope_kind: scope_kind,
                        },
                    );
                }
            }
        }
        Ok(Self {
            stage_id: params.stage_id,
            family: params.family,
            stage_idempotency_key: params.stage_idempotency_key,
            source: params.source,
        })
    }

    /// Borrows the attributed stage identifier.
    #[must_use]
    pub fn stage_id(&self) -> &StageId {
        &self.stage_id
    }

    /// Returns the attributed upstream family port identifier.
    #[must_use]
    pub fn family(&self) -> OrchestratorFamilyIdentifier {
        self.family
    }

    /// Borrows the optional compensation idempotency key.
    #[must_use]
    pub fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey> {
        self.stage_idempotency_key.as_ref()
    }

    /// Borrows the preserved uniquely owned opaque compensation error trait object.
    #[must_use]
    pub fn source(&self) -> &(dyn Error + Send + Sync + 'static) {
        self.source.as_ref()
    }

    /// Recovers the preserved opaque compensation error by reference when its concrete type is `E`.
    #[must_use]
    pub fn downcast_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.source.downcast_ref::<E>()
    }
}

impl PartialEq for CompensationStageFailure {
    fn eq(&self, other: &Self) -> bool {
        self.stage_id == other.stage_id
            && self.family == other.family
            && self.stage_idempotency_key == other.stage_idempotency_key
    }
}

impl Eq for CompensationStageFailure {}

impl RecoveredSingleUseInput {
    /// Moves an unconsumed [`SingleUseWrapper`] into [`RecoveredSingleUseInput`] custody unchanged.
    #[must_use]
    pub fn new(params: RecoveredSingleUseInputParams) -> Self {
        Self {
            stage_id: params.stage_id,
            slot_name: params.slot_name,
            origin: params.origin,
            wrapper: params.wrapper,
        }
    }

    /// Borrows the attributed stage identifier.
    #[must_use]
    pub fn stage_id(&self) -> &StageId {
        &self.stage_id
    }

    /// Borrows the canonical input slot name.
    #[must_use]
    pub fn slot_name(&self) -> &SlotName {
        &self.slot_name
    }

    /// Returns whether this recovered input originated at the triggering stage or an unexecuted downstream stage.
    #[must_use]
    pub fn origin(&self) -> RecoveredInputOrigin {
        self.origin
    }

    /// Inspects the carried [`SingleUseWrapper`]'s closed [`SingleUseFormDescriptor`] without exposing raw bytes.
    #[must_use]
    pub fn form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Consumes this recovery entry by value and moves out the unconsumed [`SingleUseWrapper`] unchanged.
    #[must_use]
    pub fn into_wrapper(self) -> SingleUseWrapper {
        self.wrapper
    }
}

impl PartialEq for RecoveredSingleUseInput {
    fn eq(&self, other: &Self) -> bool {
        self.stage_id == other.stage_id
            && self.slot_name == other.slot_name
            && self.origin == other.origin
            && self.wrapper.form_descriptor() == other.wrapper.form_descriptor()
    }
}

impl Eq for RecoveredSingleUseInput {}

impl OrchestratorError {
    /// Validates scope, collection bounds, disposition-outcome pairing, and single-use recovery invariants to construct [`OrchestratorError`].
    pub fn try_new(params: OrchestratorErrorConstructorParams) -> OrchestratorErrorReturn {
        if let Some(key) = params.run_idempotency_key {
            let scope_kind = key.scope_kind();
            match scope_kind {
                IdempotencyScopeKind::SagaRun => {}
                IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaCompensation
                | IdempotencyScopeKind::SagaFinalizer => {
                    return Err(
                        ErrorPrimitiveValidationError::InvalidRunIdempotencyScopeKind {
                            actual_scope_kind: scope_kind,
                        },
                    );
                }
            }
        }
        if params.compensation_failures.len() > MAX_COMPENSATION_FAILURE_COUNT {
            return Err(
                ErrorPrimitiveValidationError::CompensationFailuresExceedMaximum {
                    actual_count: params.compensation_failures.len(),
                    max_count: MAX_COMPENSATION_FAILURE_COUNT,
                },
            );
        }
        if params.recovered_single_use_inputs.len() > MAX_RECOVERED_SINGLE_USE_INPUT_COUNT {
            return Err(
                ErrorPrimitiveValidationError::RecoveredInputsExceedMaximum {
                    actual_count: params.recovered_single_use_inputs.len(),
                    max_count: MAX_RECOVERED_SINGLE_USE_INPUT_COUNT,
                },
            );
        }
        if params.disposition.forbids_all_single_use_recovery()
            && !params.recovered_single_use_inputs.is_empty()
        {
            return Err(ErrorPrimitiveValidationError::ReplayedFailureForbidsRecoveredInputs);
        }
        match params.disposition {
            OrchestratorFailureDisposition::ReplayedFailure => {
                if params.observed_settlement.is_none() {
                    return Err(
                        ErrorPrimitiveValidationError::ObservedOutcomeRequiredForReplayedFailure,
                    );
                }
            }
            OrchestratorFailureDisposition::ValueRefusal
            | OrchestratorFailureDisposition::PreEffectFailure
            | OrchestratorFailureDisposition::SettledPostEffectFailure
            | OrchestratorFailureDisposition::AmbiguousInFlightFailure => {
                if params.observed_settlement.is_some() {
                    return Err(
                        ErrorPrimitiveValidationError::ObservedOutcomeForbiddenForDisposition {
                            disposition: params.disposition,
                        },
                    );
                }
            }
        }
        if !params
            .disposition
            .admits_triggering_stage_single_use_recovery()
            && params
                .recovered_single_use_inputs
                .iter()
                .any(|entry| match entry.origin() {
                    RecoveredInputOrigin::TriggeringStage => true,
                    RecoveredInputOrigin::UnexecutedDownstreamStage => false,
                })
        {
            return Err(
                ErrorPrimitiveValidationError::TriggeringStageRecoveryForbidden {
                    disposition: params.disposition,
                },
            );
        }
        Ok(Self {
            state: Box::new(OrchestratorErrorState {
                trigger_stage: params.trigger_stage,
                run_idempotency_key: params.run_idempotency_key,
                disposition: params.disposition,
                observed_settlement: params.observed_settlement,
                trigger_source: params.trigger_source,
                compensation_failures: params.compensation_failures,
                recovered_single_use_inputs: params.recovered_single_use_inputs,
            }),
        })
    }

    /// Borrows the triggering [`StageFailureContext`].
    #[must_use]
    pub fn trigger_stage(&self) -> &StageFailureContext {
        &self.state.trigger_stage
    }

    /// Borrows the optional run-level [`StageIdempotencyKey`].
    #[must_use]
    pub fn run_idempotency_key(&self) -> Option<&StageIdempotencyKey> {
        self.state.run_idempotency_key.as_ref()
    }

    /// Returns the closed [`OrchestratorFailureDisposition`].
    #[must_use]
    pub fn disposition(&self) -> OrchestratorFailureDisposition {
        self.state.disposition
    }

    /// Borrows the optional recorded [`ObservedSettlementOutcome`].
    #[must_use]
    pub fn observed_settlement(&self) -> Option<&ObservedSettlementOutcome> {
        self.state.observed_settlement.as_ref()
    }

    /// Borrows the ordered reverse-topological [`CompensationStageFailure`] slice.
    #[must_use]
    pub fn compensation_failures(&self) -> &[CompensationStageFailure] {
        &self.state.compensation_failures
    }

    /// Borrows the ordered move-only [`RecoveredSingleUseInput`] slice.
    #[must_use]
    pub fn recovered_single_use_inputs(&self) -> &[RecoveredSingleUseInput] {
        &self.state.recovered_single_use_inputs
    }

    /// Returns the count of carried [`RecoveredSingleUseInput`] entries.
    #[must_use]
    pub fn recovered_single_use_input_count(&self) -> usize {
        self.state.recovered_single_use_inputs.len()
    }

    /// Returns the safe non-bypass [`OrchestratorRecoveryAction`] prioritizing operator escalation when compensation failed.
    #[must_use]
    pub fn recovery_action(&self) -> OrchestratorRecoveryAction {
        if !self.state.compensation_failures.is_empty() {
            return OrchestratorRecoveryAction::EscalateToOperatorForReconciliation;
        }
        match self.state.disposition {
            OrchestratorFailureDisposition::ValueRefusal
            | OrchestratorFailureDisposition::PreEffectFailure => {
                OrchestratorRecoveryAction::InspectTriggeringStageAndRetryWithRecoveredInputs
            }
            OrchestratorFailureDisposition::ReplayedFailure => {
                OrchestratorRecoveryAction::InspectObservedSettlementOutcome
            }
            OrchestratorFailureDisposition::AmbiguousInFlightFailure => {
                OrchestratorRecoveryAction::AwaitLapsedLeaseReconciliation
            }
            OrchestratorFailureDisposition::SettledPostEffectFailure => {
                OrchestratorRecoveryAction::EscalateToOperatorForReconciliation
            }
        }
    }

    /// Borrows the preserved uniquely owned opaque triggering family error trait object.
    #[must_use]
    pub fn trigger_source(&self) -> &(dyn Error + Send + Sync + 'static) {
        self.state.trigger_source.as_ref()
    }

    /// Recovers the triggering family or member error by reference when its concrete type is `E`.
    #[must_use]
    pub fn downcast_trigger_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.state.trigger_source.downcast_ref::<E>()
    }

    /// Scans recorded reverse-topological compensation failures in order and returns the first match of concrete type `E`.
    #[must_use]
    pub fn downcast_compensation_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.state
            .compensation_failures
            .iter()
            .find_map(CompensationStageFailure::downcast_ref::<E>)
    }

    /// Locates a compensation failure attributed to `stage_id` and recovers its preserved error when its concrete type is `E`.
    #[must_use]
    pub fn downcast_compensation_for_stage_ref<E: Error + 'static>(
        &self,
        stage_id: &StageId,
    ) -> Option<&E> {
        self.state.compensation_failures.iter().find_map(|entry| {
            if entry.stage_id() == stage_id {
                entry.downcast_ref::<E>()
            } else {
                None
            }
        })
    }

    /// Consumes this [`OrchestratorError`] by value and moves out all carried [`RecoveredSingleUseInput`] entries.
    #[must_use]
    pub fn into_recovered_single_use_inputs(self) -> Vec<RecoveredSingleUseInput> {
        self.state.recovered_single_use_inputs
    }
}

impl PartialEq for OrchestratorError {
    fn eq(&self, other: &Self) -> bool {
        self.state.trigger_stage == other.state.trigger_stage
            && self.state.run_idempotency_key == other.state.run_idempotency_key
            && self.state.disposition == other.state.disposition
            && self.state.observed_settlement == other.state.observed_settlement
            && self.state.compensation_failures == other.state.compensation_failures
            && self.state.recovered_single_use_inputs == other.state.recovered_single_use_inputs
    }
}

impl Eq for OrchestratorError {}

impl Error for OrchestratorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        let err: &(dyn Error + 'static) = self.state.trigger_source.as_ref();
        Some(err)
    }
}
