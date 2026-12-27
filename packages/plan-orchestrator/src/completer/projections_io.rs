//! Secret-free `Debug`/`Display`/`Error` implementations, family/key/kind projections, downcasting helpers, and report count accessors for invocation, output, escalation, and report types in [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use first_finder_stage_port::reconcile::FirstFinderReconcileTarget;
use install_stage_port::reconcile::InstallStageReconcileTarget;
use operator_escalation_port::reconcile::OperatorEscalationReconcileRequest;
use resolution_stage_port::reconcile::ResolutionStageReconcileTarget;

use super::interface::{
    CompleterEscalationFailureRecord, CompleterEscalationRecord,
    CompleterIrreversibleFamilyIdentifier, CompleterPassReport, CompleterPassTarget,
    CompleterPassTargetKind, CompleterRecordOutcome, CompleterRecordOutcomeKind,
    CompleterUnresolvableCause, LapsedSagaReconcileBinding, LapsedStageReconcileBinding,
    StageBatchEscalationDispatch, StageReconcileInvocation, StageReconcileOutput,
};

impl StageReconcileInvocation {
    /// Projects this invocation to its owning [`CompleterIrreversibleFamilyIdentifier`].
    #[must_use]
    pub const fn family(&self) -> CompleterIrreversibleFamilyIdentifier {
        match self {
            Self::Cas { .. } => CompleterIrreversibleFamilyIdentifier::Cas,
            Self::ClaimStage { .. } => CompleterIrreversibleFamilyIdentifier::ClaimStage,
            Self::CredentialStore { .. } => CompleterIrreversibleFamilyIdentifier::CredentialStore,
            Self::Custody { .. } => CompleterIrreversibleFamilyIdentifier::Custody,
            Self::DeliveryStage { .. } => CompleterIrreversibleFamilyIdentifier::DeliveryStage,
            Self::Filesystem { .. } => CompleterIrreversibleFamilyIdentifier::Filesystem,
            Self::Firewall { .. } => CompleterIrreversibleFamilyIdentifier::Firewall,
            Self::FirstFinderStage { .. } => {
                CompleterIrreversibleFamilyIdentifier::FirstFinderStage
            }
            Self::IdentityStage { .. } => CompleterIrreversibleFamilyIdentifier::IdentityStage,
            Self::InstallStage { .. } => CompleterIrreversibleFamilyIdentifier::InstallStage,
            Self::Lifecycle { .. } => CompleterIrreversibleFamilyIdentifier::Lifecycle,
            Self::OperatorEscalation { .. } => {
                CompleterIrreversibleFamilyIdentifier::OperatorEscalation
            }
            Self::Payment { .. } => CompleterIrreversibleFamilyIdentifier::Payment,
            Self::PublishStage { .. } => CompleterIrreversibleFamilyIdentifier::PublishStage,
            Self::Redirect { .. } => CompleterIrreversibleFamilyIdentifier::Redirect,
            Self::ResolutionStage { .. } => CompleterIrreversibleFamilyIdentifier::ResolutionStage,
            Self::SeedHost { .. } => CompleterIrreversibleFamilyIdentifier::SeedHost,
            Self::Submission { .. } => CompleterIrreversibleFamilyIdentifier::Submission,
        }
    }

    /// Projects the single-key target [`StageIdempotencyKey`], returning `None` for batch-mode targets.
    #[must_use]
    pub fn target_stage_key(&self) -> Option<StageIdempotencyKey> {
        match self {
            Self::Cas { payload, .. } => Some(payload.stage_key),
            Self::ClaimStage { payload, .. } => {
                Some(payload.stage_key.into_stage_idempotency_key())
            }
            Self::CredentialStore { payload, .. } => {
                Some(payload.stage_key.into_stage_idempotency_key())
            }
            Self::Custody { payload, .. } => Some(payload.stage_key),
            Self::DeliveryStage { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Filesystem { payload, .. } => Some(payload.stage_key),
            Self::Firewall { payload, .. } => Some(payload.stage_key),
            Self::FirstFinderStage { payload, .. } => match payload.target() {
                FirstFinderReconcileTarget::ScanBatch(_) => None,
                FirstFinderReconcileTarget::TargetKey(target) => {
                    Some(target.stage_key().into_stage_idempotency_key())
                }
            },
            Self::IdentityStage { .. } => None,
            Self::InstallStage { payload, .. } => match &payload.target {
                InstallStageReconcileTarget::SingleKey { execution_key, .. } => {
                    Some(execution_key.into_stage_idempotency_key())
                }
                InstallStageReconcileTarget::LapsedBatch { .. } => None,
            },
            Self::Lifecycle { payload, .. } => Some(payload.stage_key.into_stage_idempotency_key()),
            Self::OperatorEscalation { payload, .. } => match &payload.request {
                OperatorEscalationReconcileRequest::SingleKey(req) => Some(req.stage_key),
                OperatorEscalationReconcileRequest::LapsedBatch(_) => None,
            },
            Self::Payment { payload, .. } => {
                Some(payload.execution_key.into_stage_idempotency_key())
            }
            Self::PublishStage { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Redirect { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::ResolutionStage { payload, .. } => match &payload.target {
                ResolutionStageReconcileTarget::ScanLapsedBatch { .. } => None,
                ResolutionStageReconcileTarget::SingleStageKey { stage_key, .. } => {
                    Some(stage_key.into_stage_idempotency_key())
                }
            },
            Self::SeedHost { payload, .. } => Some(payload.stage_key),
            Self::Submission { payload, .. } => {
                Some(payload.stage_key.into_stage_idempotency_key())
            }
        }
    }
}

impl Debug for StageReconcileInvocation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("StageReconcileInvocation")
            .field("family", &self.family().name())
            .field("has_target_stage_key", &self.target_stage_key().is_some())
            .finish()
    }
}

impl StageReconcileOutput {
    /// Projects this stage reconciliation output to its owning [`CompleterIrreversibleFamilyIdentifier`].
    #[must_use]
    pub const fn family(&self) -> CompleterIrreversibleFamilyIdentifier {
        match self {
            Self::Cas(_) => CompleterIrreversibleFamilyIdentifier::Cas,
            Self::ClaimStage(_) => CompleterIrreversibleFamilyIdentifier::ClaimStage,
            Self::CredentialStore(_) => CompleterIrreversibleFamilyIdentifier::CredentialStore,
            Self::Custody(_) => CompleterIrreversibleFamilyIdentifier::Custody,
            Self::DeliveryStage(_) => CompleterIrreversibleFamilyIdentifier::DeliveryStage,
            Self::Filesystem(_) => CompleterIrreversibleFamilyIdentifier::Filesystem,
            Self::Firewall(_) => CompleterIrreversibleFamilyIdentifier::Firewall,
            Self::FirstFinderStage(_) => CompleterIrreversibleFamilyIdentifier::FirstFinderStage,
            Self::IdentityStage(_) => CompleterIrreversibleFamilyIdentifier::IdentityStage,
            Self::InstallStage(_) => CompleterIrreversibleFamilyIdentifier::InstallStage,
            Self::Lifecycle(_) => CompleterIrreversibleFamilyIdentifier::Lifecycle,
            Self::OperatorEscalation(_) => {
                CompleterIrreversibleFamilyIdentifier::OperatorEscalation
            }
            Self::Payment(_) => CompleterIrreversibleFamilyIdentifier::Payment,
            Self::PublishStage(_) => CompleterIrreversibleFamilyIdentifier::PublishStage,
            Self::Redirect(_) => CompleterIrreversibleFamilyIdentifier::Redirect,
            Self::ResolutionStage(_) => CompleterIrreversibleFamilyIdentifier::ResolutionStage,
            Self::SeedHost(_) => CompleterIrreversibleFamilyIdentifier::SeedHost,
            Self::Submission(_) => CompleterIrreversibleFamilyIdentifier::Submission,
        }
    }
}

impl Debug for StageReconcileOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("StageReconcileOutput")
            .field("family", &self.family().name())
            .finish()
    }
}

impl Debug for LapsedSagaReconcileBinding<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("LapsedSagaReconcileBinding")
            .field("run_key", &self.runner_params.run_idempotency_key)
            .field(
                "degraded_dependency_override",
                &self.degraded_dependency_override,
            )
            .field("recovery_action_override", &self.recovery_action_override)
            .finish()
    }
}

impl Debug for LapsedStageReconcileBinding {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("LapsedStageReconcileBinding")
            .field("invocation", &self.invocation)
            .field(
                "degraded_dependency_override",
                &self.degraded_dependency_override,
            )
            .field("recovery_action_override", &self.recovery_action_override)
            .finish()
    }
}

impl CompleterPassTarget<'_> {
    /// Projects this pass target to its closed [`CompleterPassTargetKind`].
    #[must_use]
    pub const fn kind(&self) -> CompleterPassTargetKind {
        match self {
            Self::SagaRunsBatch(_) => CompleterPassTargetKind::SagaRunsBatch,
            Self::StageLeasesBatch(_) => CompleterPassTargetKind::StageLeasesBatch,
            Self::DirectStageReconcile(_) => CompleterPassTargetKind::DirectStageReconcile,
        }
    }
}

impl CompleterUnresolvableCause {
    /// Downcasts an opaque error cause to `&E`, returning `None` on mismatch or `StageOutcome`.
    #[must_use]
    pub fn downcast_ref<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::OpaqueError(err) => err.downcast_ref::<E>(),
            Self::StageOutcome(_) => None,
        }
    }

    /// Borrows the preserved [`StageReconcileOutput`] when this cause is `StageOutcome`.
    #[must_use]
    pub fn stage_output(&self) -> Option<&StageReconcileOutput> {
        match self {
            Self::OpaqueError(_) => None,
            Self::StageOutcome(out) => Some(out),
        }
    }
}

impl Debug for CompleterUnresolvableCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpaqueError(err) => f
                .debug_tuple("OpaqueError")
                .field(&err.to_string())
                .finish(),
            Self::StageOutcome(out) => f.debug_tuple("StageOutcome").field(out).finish(),
        }
    }
}

impl Display for CompleterUnresolvableCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpaqueError(err) => Display::fmt(err, f),
            Self::StageOutcome(out) => {
                write!(
                    f,
                    "stage reconcile outcome requiring escalation ({})",
                    out.family().name()
                )
            }
        }
    }
}

impl Error for CompleterUnresolvableCause {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::OpaqueError(err) => Some(err.as_ref()),
            Self::StageOutcome(_) => None,
        }
    }
}

impl Debug for CompleterEscalationRecord {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompleterEscalationRecord")
            .field("incident_kind", &self.incident_kind)
            .field("failed_capability", &self.failed_capability)
            .field("degraded_dependency", &self.degraded_dependency)
            .field("compatibility_status", &self.compatibility_status)
            .field("durable_job_state", &self.durable_job_state)
            .field("recovery_action", &self.recovery_action)
            .field("escalation_key", &self.escalation_key)
            .field("saga_alert_checkpointed", &self.saga_alert_checkpointed)
            .field("unresolvable_cause", &self.unresolvable_cause)
            .finish()
    }
}

impl CompleterEscalationFailureRecord {
    /// Downcasts the preserved escalation dispatch or checkpoint error to `&E`.
    #[must_use]
    pub fn downcast_dispatch_error_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.dispatch_error.downcast_ref::<E>()
    }

    /// Downcasts the preserved underlying unresolvable cause to `&E`.
    #[must_use]
    pub fn downcast_unresolvable_cause_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.unresolvable_cause.downcast_ref::<E>()
    }
}

impl Debug for CompleterEscalationFailureRecord {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompleterEscalationFailureRecord")
            .field("failure_stage", &self.failure_stage)
            .field("incident_kind", &self.incident_kind)
            .field("failed_capability", &self.failed_capability)
            .field("degraded_dependency", &self.degraded_dependency)
            .field("durable_job_state", &self.durable_job_state)
            .field("recovery_action", &self.recovery_action)
            .field("has_escalation_receipt", &self.escalation_receipt.is_some())
            .field("dispatch_error", &self.dispatch_error.to_string())
            .field("unresolvable_cause", &self.unresolvable_cause)
            .finish()
    }
}

impl CompleterRecordOutcome {
    /// Projects this per-record outcome to its closed [`CompleterRecordOutcomeKind`].
    #[must_use]
    pub const fn kind(&self) -> CompleterRecordOutcomeKind {
        match self {
            Self::SagaConverged(_) => CompleterRecordOutcomeKind::SagaConverged,
            Self::StageReconciled(_) => CompleterRecordOutcomeKind::StageReconciled,
            Self::StageBatchWithEscalations(_) => {
                CompleterRecordOutcomeKind::StageBatchWithEscalations
            }
            Self::AlreadyEscalatedDispatched => {
                CompleterRecordOutcomeKind::AlreadyEscalatedDispatched
            }
            Self::DeferredLiveLease => CompleterRecordOutcomeKind::DeferredLiveLease,
            Self::SkippedAbsent => CompleterRecordOutcomeKind::SkippedAbsent,
            Self::DeferredDrainDeadline => CompleterRecordOutcomeKind::DeferredDrainDeadline,
            Self::EscalatedToOperator(_) => CompleterRecordOutcomeKind::EscalatedToOperator,
            Self::EscalationDispatchFailed(_) => {
                CompleterRecordOutcomeKind::EscalationDispatchFailed
            }
        }
    }
}

impl Debug for CompleterRecordOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::SagaConverged(_) => f.write_str("SagaConverged"),
            Self::StageReconciled(out) => f.debug_tuple("StageReconciled").field(out).finish(),
            Self::StageBatchWithEscalations(rec) => f
                .debug_tuple("StageBatchWithEscalations")
                .field(rec)
                .finish(),
            Self::AlreadyEscalatedDispatched => f.write_str("AlreadyEscalatedDispatched"),
            Self::DeferredLiveLease => f.write_str("DeferredLiveLease"),
            Self::SkippedAbsent => f.write_str("SkippedAbsent"),
            Self::DeferredDrainDeadline => f.write_str("DeferredDrainDeadline"),
            Self::EscalatedToOperator(rec) => {
                f.debug_tuple("EscalatedToOperator").field(rec).finish()
            }
            Self::EscalationDispatchFailed(fail) => f
                .debug_tuple("EscalationDispatchFailed")
                .field(fail)
                .finish(),
        }
    }
}

impl CompleterPassReport {
    /// Count of entries reconciled (`SagaConverged` and `StageReconciled`).
    #[must_use]
    pub fn reconciled_count(&self) -> usize {
        self.entries
            .iter()
            .fold(0_usize, |acc, entry| match &entry.outcome {
                CompleterRecordOutcome::SagaConverged(_)
                | CompleterRecordOutcome::StageReconciled(_) => acc.saturating_add(1),
                CompleterRecordOutcome::StageBatchWithEscalations(_)
                | CompleterRecordOutcome::AlreadyEscalatedDispatched
                | CompleterRecordOutcome::DeferredLiveLease
                | CompleterRecordOutcome::SkippedAbsent
                | CompleterRecordOutcome::DeferredDrainDeadline
                | CompleterRecordOutcome::EscalatedToOperator(_)
                | CompleterRecordOutcome::EscalationDispatchFailed(_) => acc,
            })
    }

    /// Count of entries deferred (`DeferredLiveLease` and `DeferredDrainDeadline`).
    #[must_use]
    pub fn deferred_count(&self) -> usize {
        self.entries
            .iter()
            .fold(0_usize, |acc, entry| match &entry.outcome {
                CompleterRecordOutcome::DeferredLiveLease
                | CompleterRecordOutcome::DeferredDrainDeadline => acc.saturating_add(1),
                CompleterRecordOutcome::SagaConverged(_)
                | CompleterRecordOutcome::StageReconciled(_)
                | CompleterRecordOutcome::StageBatchWithEscalations(_)
                | CompleterRecordOutcome::AlreadyEscalatedDispatched
                | CompleterRecordOutcome::SkippedAbsent
                | CompleterRecordOutcome::EscalatedToOperator(_)
                | CompleterRecordOutcome::EscalationDispatchFailed(_) => acc,
            })
    }

    /// Count of successful operator escalations (`EscalatedToOperator` plus every `Dispatched` inside `StageBatchWithEscalations`).
    #[must_use]
    pub fn escalated_count(&self) -> usize {
        self.entries
            .iter()
            .fold(0_usize, |acc, entry| match &entry.outcome {
                CompleterRecordOutcome::EscalatedToOperator(_) => acc.saturating_add(1),
                CompleterRecordOutcome::StageBatchWithEscalations(batch) => batch
                    .escalations
                    .iter()
                    .fold(acc, |inner, item| match item {
                        StageBatchEscalationDispatch::Dispatched(_) => inner.saturating_add(1),
                        StageBatchEscalationDispatch::DispatchFailed(_) => inner,
                    }),
                CompleterRecordOutcome::SagaConverged(_)
                | CompleterRecordOutcome::StageReconciled(_)
                | CompleterRecordOutcome::AlreadyEscalatedDispatched
                | CompleterRecordOutcome::DeferredLiveLease
                | CompleterRecordOutcome::SkippedAbsent
                | CompleterRecordOutcome::DeferredDrainDeadline
                | CompleterRecordOutcome::EscalationDispatchFailed(_) => acc,
            })
    }

    /// Count of failed operator escalation dispatches (`EscalationDispatchFailed` plus every `DispatchFailed` inside `StageBatchWithEscalations`).
    #[must_use]
    pub fn escalation_failure_count(&self) -> usize {
        self.entries
            .iter()
            .fold(0_usize, |acc, entry| match &entry.outcome {
                CompleterRecordOutcome::EscalationDispatchFailed(_) => acc.saturating_add(1),
                CompleterRecordOutcome::StageBatchWithEscalations(batch) => batch
                    .escalations
                    .iter()
                    .fold(acc, |inner, item| match item {
                        StageBatchEscalationDispatch::Dispatched(_) => inner,
                        StageBatchEscalationDispatch::DispatchFailed(_) => inner.saturating_add(1),
                    }),
                CompleterRecordOutcome::SagaConverged(_)
                | CompleterRecordOutcome::StageReconciled(_)
                | CompleterRecordOutcome::AlreadyEscalatedDispatched
                | CompleterRecordOutcome::DeferredLiveLease
                | CompleterRecordOutcome::SkippedAbsent
                | CompleterRecordOutcome::DeferredDrainDeadline
                | CompleterRecordOutcome::EscalatedToOperator(_) => acc,
            })
    }
}

impl Debug for CompleterPassReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompleterPassReport")
            .field("target_kind", &self.target_kind)
            .field("table_kind", &self.table_kind)
            .field("completer_run_key", &self.completer_run_key)
            .field("started_at_unix_millis", &self.started_at_unix_millis)
            .field("completed_at_unix_millis", &self.completed_at_unix_millis)
            .field(
                "store_observed_at_unix_millis",
                &self.store_observed_at_unix_millis,
            )
            .field("next_cursor", &self.next_cursor)
            .field("drain_deadline_reached", &self.drain_deadline_reached)
            .field("entry_count", &self.entries.len())
            .finish()
    }
}
