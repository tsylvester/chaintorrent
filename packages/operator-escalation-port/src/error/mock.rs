//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super::OperatorEscalationErrorParams`], [`super::OperatorEscalationErrorConstructorParams`], and [`super::OperatorEscalationError`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorRecoveryAction,
};

use super::interface::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParams, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};

/// Optional field overrides for [`build_operator_escalation_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationErrorParamsOverrides {
    /// Optional replacement [`OperatorEscalationTypedFailure`] (`MemberSource` with `ValueRefusal`, `OperatorEscalationDeclarationError::EmptyAcceptedAlertForms`, and `Some(OperatorEscalationIdentifier::Ipc)` by default).
    pub failure: Option<OperatorEscalationTypedFailure>,
    /// Optional replacement [`DegradedDependencyKind`] (`LocalIpcChannel` by default).
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement [`OperatorRecoveryAction`] (`RunGuidedRepair` by default).
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional replacement `idempotency_key` (`Some(build_stage_idempotency_key(Default::default()))` by default).
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `escalated_capability` (`Some(EscalatedCapabilityKind::FilesystemCommit)` by default).
    pub escalated_capability: Option<Option<EscalatedCapabilityKind>>,
}

/// Builds valid [`OperatorEscalationErrorParams`] with documented secret-free defaults and field overrides.
#[must_use]
pub fn build_operator_escalation_error_params(
    overrides: OperatorEscalationErrorParamsOverrides,
) -> OperatorEscalationErrorParams {
    OperatorEscalationErrorParams {
        failure: overrides.failure.unwrap_or_else(|| {
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::ValueRefusal,
                source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            }
        }),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalIpcChannel),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        escalated_capability: overrides
            .escalated_capability
            .unwrap_or(Some(EscalatedCapabilityKind::FilesystemCommit)),
    }
}

/// Optional field overrides for [`build_operator_escalation_error_constructor_params`] and [`build_operator_escalation_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationErrorConstructorParamsOverrides {
    /// Optional replacement [`OperatorEscalationDisposition`] (`ValueRefusal` by default).
    pub disposition: Option<OperatorEscalationDisposition>,
    /// Optional replacement [`OperatorEscalationErrorCause`] (`MemberSource(Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms))` by default).
    pub cause: Option<OperatorEscalationErrorCause>,
    /// Optional replacement [`DegradedDependencyKind`] (`LocalIpcChannel` by default).
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement [`OperatorRecoveryAction`] (`RunGuidedRepair` by default).
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional replacement `member_identifier` (`Some(OperatorEscalationIdentifier::Ipc)` by default).
    pub member_identifier: Option<Option<OperatorEscalationIdentifier>>,
    /// Optional replacement `idempotency_key` (`Some(build_stage_idempotency_key(Default::default()))` by default).
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `escalated_capability` (`Some(EscalatedCapabilityKind::FilesystemCommit)` by default).
    pub escalated_capability: Option<Option<EscalatedCapabilityKind>>,
}

/// Builds valid [`OperatorEscalationErrorConstructorParams`] with documented secret-free defaults and field overrides.
#[must_use]
pub fn build_operator_escalation_error_constructor_params(
    overrides: OperatorEscalationErrorConstructorParamsOverrides,
) -> OperatorEscalationErrorConstructorParams {
    OperatorEscalationErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(OperatorEscalationDisposition::ValueRefusal),
        cause: overrides.cause.unwrap_or_else(|| {
            OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
            ))
        }),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalIpcChannel),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(OperatorEscalationIdentifier::Ipc)),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        escalated_capability: overrides
            .escalated_capability
            .unwrap_or(Some(EscalatedCapabilityKind::FilesystemCommit)),
    }
}

/// Builds a validated [`OperatorEscalationError`] via [`OperatorEscalationError::try_new`].
#[must_use]
pub fn build_operator_escalation_error(
    overrides: OperatorEscalationErrorConstructorParamsOverrides,
) -> OperatorEscalationError {
    OperatorEscalationError::try_new(build_operator_escalation_error_constructor_params(
        overrides,
    ))
    .expect("built OperatorEscalationErrorConstructorParams satisfy OperatorEscalationError::try_new invariants")
}
