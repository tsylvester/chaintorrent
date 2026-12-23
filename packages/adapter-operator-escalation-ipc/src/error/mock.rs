//! Reusable `test-support` `Option`-override builders for [`super`] (`XA-04`, `RO-05`).

use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, OperatorEscalationIdentifier, OperatorRecoveryAction,
};
use operator_escalation_port::error::OperatorEscalationDisposition;

use super::interface::{
    IpcEscalationCallPhase, IpcOperatorEscalationDiagnostics, IpcOperatorEscalationError,
    IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorKind,
    IpcOperatorEscalationErrorParams, IpcTransportFailureKind, IpcTransportPhase,
};

fn default_error_cause() -> IpcOperatorEscalationErrorCause {
    IpcOperatorEscalationErrorCause::Transport {
        phase: IpcTransportPhase::ConnectBeforeTransmit,
        failure_kind: IpcTransportFailureKind::ConnectionRefused,
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_diagnostics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationDiagnosticsOverrides {
    /// Optional replacement member identifier (defaults to [`OperatorEscalationIdentifier::Ipc`]).
    pub member_identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement error kind (defaults to [`IpcOperatorEscalationErrorKind::Transport`]).
    pub error_kind: Option<IpcOperatorEscalationErrorKind>,
    /// Optional replacement call phase (defaults to [`IpcEscalationCallPhase::PreDispatch`]).
    pub call_phase: Option<IpcEscalationCallPhase>,
    /// Optional replacement family disposition (defaults to [`OperatorEscalationDisposition::PreEffectFailure`]).
    pub disposition: Option<OperatorEscalationDisposition>,
    /// Optional replacement degraded dependency (defaults to [`DegradedDependencyKind::LocalIpcChannel`]).
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement compatibility status (defaults to [`EscalationCompatibilityStatus::SuiteAdmitted`]).
    pub compatibility_status: Option<EscalationCompatibilityStatus>,
    /// Optional replacement recovery action (defaults to [`OperatorRecoveryAction::RunGuidedRepair`]).
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional explicit `Option<EscalatedCapabilityKind>` override (defaults to `Some(EscalatedCapabilityKind::IdempotencyCustody)`).
    pub escalated_capability: Option<Option<EscalatedCapabilityKind>>,
    /// Optional explicit `Option<EscalatedDurableJobState>` override (defaults to `Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)`).
    pub durable_job_state: Option<Option<EscalatedDurableJobState>>,
}

/// Builds a valid [`IpcOperatorEscalationDiagnostics`] value matching the default [`build_ipc_operator_escalation_error`] projection.
#[must_use]
pub fn build_ipc_operator_escalation_diagnostics(
    overrides: IpcOperatorEscalationDiagnosticsOverrides,
) -> IpcOperatorEscalationDiagnostics {
    IpcOperatorEscalationDiagnostics {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        error_kind: overrides
            .error_kind
            .unwrap_or(IpcOperatorEscalationErrorKind::Transport),
        call_phase: overrides
            .call_phase
            .unwrap_or(IpcEscalationCallPhase::PreDispatch),
        disposition: overrides
            .disposition
            .unwrap_or(OperatorEscalationDisposition::PreEffectFailure),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalIpcChannel),
        compatibility_status: overrides
            .compatibility_status
            .unwrap_or(EscalationCompatibilityStatus::SuiteAdmitted),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
        escalated_capability: overrides
            .escalated_capability
            .unwrap_or(Some(EscalatedCapabilityKind::IdempotencyCustody)),
        durable_job_state: overrides
            .durable_job_state
            .unwrap_or(Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)),
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationErrorParamsOverrides {
    /// Optional replacement error cause (defaults to `Transport { ConnectBeforeTransmit, ConnectionRefused }`).
    pub cause: Option<IpcOperatorEscalationErrorCause>,
    /// Optional explicit `Option<EscalatedCapabilityKind>` override (defaults to `Some(EscalatedCapabilityKind::IdempotencyCustody)`).
    pub escalated_capability: Option<Option<EscalatedCapabilityKind>>,
    /// Optional explicit `Option<EscalatedDurableJobState>` override (defaults to `Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)`).
    pub durable_job_state: Option<Option<EscalatedDurableJobState>>,
}

/// Builds a valid [`IpcOperatorEscalationErrorParams`] value with documented defaults and overrides.
#[must_use]
pub fn build_ipc_operator_escalation_error_params(
    overrides: IpcOperatorEscalationErrorParamsOverrides,
) -> IpcOperatorEscalationErrorParams {
    IpcOperatorEscalationErrorParams {
        cause: overrides.cause.unwrap_or_else(default_error_cause),
        escalated_capability: overrides
            .escalated_capability
            .unwrap_or(Some(EscalatedCapabilityKind::IdempotencyCustody)),
        durable_job_state: overrides
            .durable_job_state
            .unwrap_or(Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)),
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationErrorOverrides {
    /// Optional replacement error cause (defaults to `Transport { ConnectBeforeTransmit, ConnectionRefused }`).
    pub cause: Option<IpcOperatorEscalationErrorCause>,
    /// Optional explicit `Option<EscalatedCapabilityKind>` override (defaults to `Some(EscalatedCapabilityKind::IdempotencyCustody)`).
    pub escalated_capability: Option<Option<EscalatedCapabilityKind>>,
    /// Optional explicit `Option<EscalatedDurableJobState>` override (defaults to `Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)`).
    pub durable_job_state: Option<Option<EscalatedDurableJobState>>,
}

/// Builds a valid [`IpcOperatorEscalationError`] through [`IpcOperatorEscalationError::new`].
#[must_use]
pub fn build_ipc_operator_escalation_error(
    overrides: IpcOperatorEscalationErrorOverrides,
) -> IpcOperatorEscalationError {
    let params =
        build_ipc_operator_escalation_error_params(IpcOperatorEscalationErrorParamsOverrides {
            cause: overrides.cause,
            escalated_capability: overrides.escalated_capability,
            durable_job_state: overrides.durable_job_state,
        });
    IpcOperatorEscalationError::new(params)
}
