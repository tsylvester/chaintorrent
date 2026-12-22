//! Projections, opaque-source downcasting, consuming extractors, secret-free `Debug`/`Display`, and [`std::error::Error`] for [`DeliveryStageReconcileError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use idempotency_store_port::error::IdempotencyStoreError;

use crate::error::DeliveryStageError;

use super::interface::{DeliveryStageReconcileError, DeliveryStageReconcileErrorKind};

impl DeliveryStageReconcileError {
    /// Projects the closed parameterless [`DeliveryStageReconcileErrorKind`] for this error.
    #[must_use]
    pub const fn kind(&self) -> DeliveryStageReconcileErrorKind {
        match self {
            Self::UnselectedDeliveryMember { .. } => {
                DeliveryStageReconcileErrorKind::UnselectedDeliveryMember
            }
            Self::ZeroReconcileStartTimestamp => {
                DeliveryStageReconcileErrorKind::ZeroReconcileStartTimestamp
            }
            Self::AdmittedOutputFormsInconsistent => {
                DeliveryStageReconcileErrorKind::AdmittedOutputFormsInconsistent
            }
            Self::DeliveryOnlyOwnershipGuardMissing { .. } => {
                DeliveryStageReconcileErrorKind::DeliveryOnlyOwnershipGuardMissing
            }
            Self::ExecutionScopeDisallowed { .. } => {
                DeliveryStageReconcileErrorKind::ExecutionScopeDisallowed
            }
            Self::ExpectedOutcomeFormInvalid { .. } => {
                DeliveryStageReconcileErrorKind::ExpectedOutcomeFormInvalid
            }
            Self::StorePlanMissingRequiredOperation { .. } => {
                DeliveryStageReconcileErrorKind::StorePlanMissingRequiredOperation
            }
            Self::IdempotencyStore { .. } => DeliveryStageReconcileErrorKind::IdempotencyStore,
            Self::DeliveryStageInspection { .. } => {
                DeliveryStageReconcileErrorKind::DeliveryStageInspection
            }
            Self::DeliveryStageRerun { .. } => DeliveryStageReconcileErrorKind::DeliveryStageRerun,
            Self::NonConformantPortOutput { .. } => {
                DeliveryStageReconcileErrorKind::NonConformantPortOutput
            }
        }
    }

    /// Borrows the wrapped [`IdempotencyStoreError`] on `IdempotencyStore`, or `None` on all other arms.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore { source, .. } => Some(source.as_ref()),
            Self::UnselectedDeliveryMember { .. }
            | Self::ZeroReconcileStartTimestamp
            | Self::AdmittedOutputFormsInconsistent
            | Self::DeliveryOnlyOwnershipGuardMissing { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::ExpectedOutcomeFormInvalid { .. }
            | Self::StorePlanMissingRequiredOperation { .. }
            | Self::DeliveryStageInspection { .. }
            | Self::DeliveryStageRerun { .. }
            | Self::NonConformantPortOutput { .. } => None,
        }
    }

    /// Borrows the wrapped [`DeliveryStageError`] on `DeliveryStageInspection` or `DeliveryStageRerun`, or `None` on all other arms.
    #[must_use]
    pub fn delivery_stage_error(&self) -> Option<&DeliveryStageError> {
        match self {
            Self::DeliveryStageInspection { source, .. }
            | Self::DeliveryStageRerun { source, .. } => Some(source.as_ref()),
            Self::UnselectedDeliveryMember { .. }
            | Self::ZeroReconcileStartTimestamp
            | Self::AdmittedOutputFormsInconsistent
            | Self::DeliveryOnlyOwnershipGuardMissing { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::ExpectedOutcomeFormInvalid { .. }
            | Self::StorePlanMissingRequiredOperation { .. }
            | Self::IdempotencyStore { .. }
            | Self::NonConformantPortOutput { .. } => None,
        }
    }

    /// Downcasts the opaque concrete store member error on `IdempotencyStore` by exact type `E`.
    #[must_use]
    pub fn downcast_store_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.idempotency_store_error()
            .and_then(IdempotencyStoreError::downcast_member_source::<E>)
    }

    /// Downcasts the opaque concrete delivery member error on `DeliveryStageInspection` or `DeliveryStageRerun` by exact type `E`.
    #[must_use]
    pub fn downcast_delivery_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.delivery_stage_error()
            .and_then(DeliveryStageError::downcast_member_source::<E>)
    }

    /// Consumes `self` and moves out the inner [`IdempotencyStoreError`] on `IdempotencyStore`, or `None` otherwise.
    #[must_use]
    pub fn into_idempotency_store_error(self) -> Option<IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore { source, .. } => Some(*source),
            Self::UnselectedDeliveryMember { .. }
            | Self::ZeroReconcileStartTimestamp
            | Self::AdmittedOutputFormsInconsistent
            | Self::DeliveryOnlyOwnershipGuardMissing { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::ExpectedOutcomeFormInvalid { .. }
            | Self::StorePlanMissingRequiredOperation { .. }
            | Self::DeliveryStageInspection { .. }
            | Self::DeliveryStageRerun { .. }
            | Self::NonConformantPortOutput { .. } => None,
        }
    }

    /// Consumes `self` and moves out the inner [`DeliveryStageError`] on `DeliveryStageInspection` or `DeliveryStageRerun`, or `None` otherwise.
    #[must_use]
    pub fn into_delivery_stage_error(self) -> Option<DeliveryStageError> {
        match self {
            Self::DeliveryStageInspection { source, .. }
            | Self::DeliveryStageRerun { source, .. } => Some(*source),
            Self::UnselectedDeliveryMember { .. }
            | Self::ZeroReconcileStartTimestamp
            | Self::AdmittedOutputFormsInconsistent
            | Self::DeliveryOnlyOwnershipGuardMissing { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::ExpectedOutcomeFormInvalid { .. }
            | Self::StorePlanMissingRequiredOperation { .. }
            | Self::IdempotencyStore { .. }
            | Self::NonConformantPortOutput { .. } => None,
        }
    }
}

impl Display for DeliveryStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedDeliveryMember { identifier } => write!(
                f,
                "delivery stage reconcile error ({}): member={}",
                self.kind().name(),
                identifier.name()
            ),
            Self::ZeroReconcileStartTimestamp => {
                write!(f, "delivery stage reconcile error ({})", self.kind().name())
            }
            Self::AdmittedOutputFormsInconsistent => {
                write!(f, "delivery stage reconcile error ({})", self.kind().name())
            }
            Self::DeliveryOnlyOwnershipGuardMissing { operation_kind } => write!(
                f,
                "delivery stage reconcile error ({}): operation={}",
                self.kind().name(),
                operation_kind.name()
            ),
            Self::ExecutionScopeDisallowed {
                operation_kind,
                finality_mode,
                declared_scope,
                actual_scope,
            } => write!(
                f,
                "delivery stage reconcile error ({}): operation={}, finality={}, declared_scope={}, actual_scope={}",
                self.kind().name(),
                operation_kind.name(),
                finality_mode.name(),
                declared_scope.name(),
                actual_scope.name()
            ),
            Self::ExpectedOutcomeFormInvalid { operation_kind } => write!(
                f,
                "delivery stage reconcile error ({}): operation={}",
                self.kind().name(),
                operation_kind.name()
            ),
            Self::StorePlanMissingRequiredOperation { operation_kind } => write!(
                f,
                "delivery stage reconcile error ({}): store_operation={}",
                self.kind().name(),
                operation_kind.name()
            ),
            Self::IdempotencyStore {
                operation_kind,
                source,
            } => {
                let summary = source.instrumentation_summary();
                let refusal = summary.refusal_kind.map_or("none", |kind| kind.name());
                write!(
                    f,
                    "delivery stage reconcile error ({}): store_operation={}, disposition={}, cause={}, refusal={}",
                    self.kind().name(),
                    operation_kind.name(),
                    summary.disposition.name(),
                    summary.cause_kind.name(),
                    refusal
                )
            }
            Self::DeliveryStageInspection {
                operation_kind,
                active_fencing_token,
                source,
            }
            | Self::DeliveryStageRerun {
                operation_kind,
                active_fencing_token,
                source,
            } => {
                let refusal = source.refusal_kind().map_or("none", |kind| kind.name());
                write!(
                    f,
                    "delivery stage reconcile error ({}): operation={}, fencing_token={}, disposition={}, capability={}, recovery={}, refusal={}",
                    self.kind().name(),
                    operation_kind.name(),
                    active_fencing_token.sequence(),
                    source.disposition().name(),
                    source.failed_capability().name(),
                    source.recovery_action().name(),
                    refusal
                )
            }
            Self::NonConformantPortOutput {
                defect,
                active_fencing_token,
            } => write!(
                f,
                "delivery stage reconcile error ({}): defect={}, fencing_token={}",
                self.kind().name(),
                defect.name(),
                active_fencing_token.sequence()
            ),
        }
    }
}

impl Debug for DeliveryStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedDeliveryMember { identifier } => f
                .debug_struct("UnselectedDeliveryMember")
                .field("identifier", &identifier.name())
                .finish(),
            Self::ZeroReconcileStartTimestamp => f.write_str("ZeroReconcileStartTimestamp"),
            Self::AdmittedOutputFormsInconsistent => f.write_str("AdmittedOutputFormsInconsistent"),
            Self::DeliveryOnlyOwnershipGuardMissing { operation_kind } => f
                .debug_struct("DeliveryOnlyOwnershipGuardMissing")
                .field("operation_kind", &operation_kind.name())
                .finish(),
            Self::ExecutionScopeDisallowed {
                operation_kind,
                finality_mode,
                declared_scope,
                actual_scope,
            } => f
                .debug_struct("ExecutionScopeDisallowed")
                .field("operation_kind", &operation_kind.name())
                .field("finality_mode", &finality_mode.name())
                .field("declared_scope", &declared_scope.name())
                .field("actual_scope", &actual_scope.name())
                .finish(),
            Self::ExpectedOutcomeFormInvalid { operation_kind } => f
                .debug_struct("ExpectedOutcomeFormInvalid")
                .field("operation_kind", &operation_kind.name())
                .finish(),
            Self::StorePlanMissingRequiredOperation { operation_kind } => f
                .debug_struct("StorePlanMissingRequiredOperation")
                .field("operation_kind", &operation_kind.name())
                .finish(),
            Self::IdempotencyStore {
                operation_kind,
                source,
            } => {
                let summary = source.instrumentation_summary();
                f.debug_struct("IdempotencyStore")
                    .field("operation_kind", &operation_kind.name())
                    .field("disposition", &summary.disposition.name())
                    .field("cause_kind", &summary.cause_kind.name())
                    .field("refusal_kind", &summary.refusal_kind.map(|k| k.name()))
                    .finish()
            }
            Self::DeliveryStageInspection {
                operation_kind,
                active_fencing_token,
                source,
            } => f
                .debug_struct("DeliveryStageInspection")
                .field("operation_kind", &operation_kind.name())
                .field("active_fencing_token", &active_fencing_token.sequence())
                .field("disposition", &source.disposition().name())
                .field("failed_capability", &source.failed_capability().name())
                .field("recovery_action", &source.recovery_action().name())
                .field("refusal_kind", &source.refusal_kind().map(|k| k.name()))
                .finish(),
            Self::DeliveryStageRerun {
                operation_kind,
                active_fencing_token,
                source,
            } => f
                .debug_struct("DeliveryStageRerun")
                .field("operation_kind", &operation_kind.name())
                .field("active_fencing_token", &active_fencing_token.sequence())
                .field("disposition", &source.disposition().name())
                .field("failed_capability", &source.failed_capability().name())
                .field("recovery_action", &source.recovery_action().name())
                .field("refusal_kind", &source.refusal_kind().map(|k| k.name()))
                .finish(),
            Self::NonConformantPortOutput {
                defect,
                active_fencing_token,
            } => f
                .debug_struct("NonConformantPortOutput")
                .field("defect", &defect.name())
                .field("active_fencing_token", &active_fencing_token.sequence())
                .finish(),
        }
    }
}

impl Error for DeliveryStageReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStore { source, .. } => Some(source.as_ref()),
            Self::DeliveryStageInspection { source, .. }
            | Self::DeliveryStageRerun { source, .. } => Some(source.as_ref()),
            Self::UnselectedDeliveryMember { .. }
            | Self::ZeroReconcileStartTimestamp
            | Self::AdmittedOutputFormsInconsistent
            | Self::DeliveryOnlyOwnershipGuardMissing { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::ExpectedOutcomeFormInvalid { .. }
            | Self::StorePlanMissingRequiredOperation { .. }
            | Self::NonConformantPortOutput { .. } => None,
        }
    }
}
