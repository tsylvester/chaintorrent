//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for `CasReconcileSettledFailure`, `CasReconcileUnresolvedCause`, `CasReconcileUnresolvedFailure`, and `CasReconcileError` in [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    CasReconcileError, CasReconcileSettledFailure, CasReconcileUnresolvedCause,
    CasReconcileUnresolvedFailure,
};

impl Debug for CasReconcileSettledFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CasReconcileSettledFailure")
            .field("stage_key", &self.stage_key)
            .field("active_fencing_token", &self.active_fencing_token)
            .field("observed_fact_kind", &self.observed_fact_kind)
            .field("settled_at_unix_millis", &self.settled_at_unix_millis)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field("cas_error", &self.cas_error)
            .field(
                "released_single_use_ticket_form",
                &self
                    .released_single_use_ticket
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

impl Display for CasReconcileSettledFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "cas_reconcile settled definitive failure (fact={}, fencing_token={})",
            self.observed_fact_kind.name(),
            self.active_fencing_token.sequence()
        )?;
        if let Some(ticket) = &self.released_single_use_ticket {
            write!(formatter, ", released_ticket={}", ticket.form_descriptor())?;
        }
        write!(formatter, ": {}", self.cas_error)
    }
}

impl Debug for CasReconcileUnresolvedCause {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CasExecution(err) => formatter.debug_tuple("CasExecution").field(err).finish(),
            Self::EmittedOperationMismatch {
                expected_operation,
                actual_operation,
            } => formatter
                .debug_struct("EmittedOperationMismatch")
                .field("expected_operation", expected_operation)
                .field("actual_operation", actual_operation)
                .finish(),
            Self::EmittedOutputSlotFormsMismatch {
                expected_forms,
                actual_forms,
            } => formatter
                .debug_struct("EmittedOutputSlotFormsMismatch")
                .field("expected_forms", expected_forms)
                .field("actual_forms", actual_forms)
                .finish(),
            Self::SettledFencingTokenMismatch {
                expected_token,
                actual_token,
            } => formatter
                .debug_struct("SettledFencingTokenMismatch")
                .field("expected_token", expected_token)
                .field("actual_token", actual_token)
                .finish(),
            Self::ResumableCommitRemainsProvisional => {
                formatter.write_str("ResumableCommitRemainsProvisional")
            }
            Self::EmittedRootMismatch {
                expected_root,
                actual_root,
            } => formatter
                .debug_struct("EmittedRootMismatch")
                .field("expected_root", expected_root)
                .field("actual_root", actual_root)
                .finish(),
            Self::EmittedReceiptValidation(err) => formatter
                .debug_tuple("EmittedReceiptValidation")
                .field(err)
                .finish(),
            Self::OutcomeEncoding(err) => {
                formatter.debug_tuple("OutcomeEncoding").field(err).finish()
            }
            Self::OutcomeRecordBuild(err) => formatter
                .debug_tuple("OutcomeRecordBuild")
                .field(err)
                .finish(),
            Self::OutcomeEnvelopeBuild(err) => formatter
                .debug_tuple("OutcomeEnvelopeBuild")
                .field(err)
                .finish(),
            Self::SettlementStoreCall(err) => formatter
                .debug_tuple("SettlementStoreCall")
                .field(err)
                .finish(),
            Self::SettlementUnexpectedStoreArm { actual_operation } => formatter
                .debug_struct("SettlementUnexpectedStoreArm")
                .field("actual_operation", actual_operation)
                .finish(),
        }
    }
}

impl Display for CasReconcileUnresolvedCause {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CasExecution(err) => write!(formatter, "cas execution remained unsettled: {err}"),
            Self::EmittedOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                formatter,
                "cas emitted operation {} disagreed with expected {}",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::EmittedOutputSlotFormsMismatch { .. } => write!(
                formatter,
                "cas emitted output slot forms disagreed with accepted output forms"
            ),
            Self::SettledFencingTokenMismatch {
                expected_token,
                actual_token,
            } => write!(
                formatter,
                "cas emitted fencing token {:?} disagreed with active token {}",
                actual_token.map(boundary_wrappers::idempotency_primitives::FencingToken::sequence),
                expected_token.sequence()
            ),
            Self::ResumableCommitRemainsProvisional => write!(
                formatter,
                "resumable commit_artifact remained provisional_awaiting_finalizer"
            ),
            Self::EmittedRootMismatch { .. } => write!(
                formatter,
                "cas emitted CT-MERKLE-512-4K-V1 root disagreed with expected or recorded root"
            ),
            Self::EmittedReceiptValidation(err) => {
                write!(
                    formatter,
                    "cas emitted output failed receipt validation: {err}"
                )
            }
            Self::OutcomeEncoding(err) => {
                write!(formatter, "cas outcome slot encoding failed: {err}")
            }
            Self::OutcomeRecordBuild(err) => {
                write!(formatter, "idempotency outcome record build failed: {err}")
            }
            Self::OutcomeEnvelopeBuild(err) => {
                write!(formatter, "settlement outcome envelope build failed: {err}")
            }
            Self::SettlementStoreCall(err) => {
                write!(formatter, "settle_stage_outcome store call failed: {err}")
            }
            Self::SettlementUnexpectedStoreArm { actual_operation } => write!(
                formatter,
                "settle_stage_outcome returned unexpected store arm {}",
                actual_operation.name()
            ),
        }
    }
}

impl std::error::Error for CasReconcileUnresolvedCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CasExecution(err) => Some(err.as_ref()),
            Self::EmittedReceiptValidation(err) => Some(err.as_ref()),
            Self::OutcomeEncoding(err) => Some(err.as_ref()),
            Self::OutcomeRecordBuild(err) => Some(err.as_ref()),
            Self::OutcomeEnvelopeBuild(err) => Some(err.as_ref()),
            Self::SettlementStoreCall(err) => Some(err.as_ref()),
            Self::EmittedOperationMismatch { .. }
            | Self::EmittedOutputSlotFormsMismatch { .. }
            | Self::SettledFencingTokenMismatch { .. }
            | Self::ResumableCommitRemainsProvisional
            | Self::EmittedRootMismatch { .. }
            | Self::SettlementUnexpectedStoreArm { .. } => None,
        }
    }
}

impl Debug for CasReconcileUnresolvedFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CasReconcileUnresolvedFailure")
            .field("stage_key", &self.stage_key)
            .field("active_fencing_token", &self.active_fencing_token)
            .field("execution_path", &self.execution_path)
            .field("cause", &self.cause)
            .finish()
    }
}

impl Display for CasReconcileUnresolvedFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "cas_reconcile unresolved in-flight (path={}, fencing_token={}): {}",
            self.execution_path.name(),
            self.active_fencing_token.sequence(),
            self.cause
        )
    }
}

impl Debug for CasReconcileError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedCasMember { identifier } => formatter
                .debug_struct("UnselectedCasMember")
                .field("identifier", &identifier.name())
                .finish(),
            Self::UnselectedStoreMember { identifier } => formatter
                .debug_struct("UnselectedStoreMember")
                .field("identifier", &identifier.name())
                .finish(),
            Self::ZeroObservationTimestamp => formatter.write_str("ZeroObservationTimestamp"),
            Self::SagaRunScopeRejected => formatter.write_str("SagaRunScopeRejected"),
            Self::ReadOnlyOperationRejected { operation } => formatter
                .debug_struct("ReadOnlyOperationRejected")
                .field("operation", &operation.name())
                .finish(),
            Self::CasAcceptance(err) => formatter.debug_tuple("CasAcceptance").field(err).finish(),
            Self::StoreHolderPermissionMissing { missing_operation } => formatter
                .debug_struct("StoreHolderPermissionMissing")
                .field("missing_operation", &missing_operation.name())
                .finish(),
            Self::UnsupportedStoreRecordVersion { required_version } => formatter
                .debug_struct("UnsupportedStoreRecordVersion")
                .field("required_version", &required_version.name())
                .finish(),
            Self::RetryInputMismatch(err) => formatter
                .debug_tuple("RetryInputMismatch")
                .field(err)
                .finish(),
            Self::IdempotencyStore(err) => formatter
                .debug_tuple("IdempotencyStore")
                .field(err)
                .finish(),
            Self::UnexpectedStoreOutputArm {
                expected_operation,
                actual_operation,
            } => formatter
                .debug_struct("UnexpectedStoreOutputArm")
                .field("expected_operation", &expected_operation.name())
                .field("actual_operation", &actual_operation.name())
                .finish(),
            Self::ReclaimedRecordViolation(err) => formatter
                .debug_tuple("ReclaimedRecordViolation")
                .field(err)
                .finish(),
            Self::SettledCasFailure(err) => formatter
                .debug_tuple("SettledCasFailure")
                .field(err)
                .finish(),
            Self::UnresolvedInFlight(err) => formatter
                .debug_tuple("UnresolvedInFlight")
                .field(err)
                .finish(),
        }
    }
}

impl Display for CasReconcileError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let recovery = self.recovery_action().name();
        match self {
            Self::UnselectedCasMember { identifier } => write!(
                formatter,
                "cas_reconcile failed ({}): CAS member {} is not selected [recovery={recovery}]",
                self.kind().name(),
                identifier.name()
            ),
            Self::UnselectedStoreMember { identifier } => write!(
                formatter,
                "cas_reconcile failed ({}): idempotency store member {} is not selected [recovery={recovery}]",
                self.kind().name(),
                identifier.name()
            ),
            Self::ZeroObservationTimestamp => write!(
                formatter,
                "cas_reconcile failed ({}): observed_at_unix_millis must be nonzero [recovery={recovery}]",
                self.kind().name()
            ),
            Self::SagaRunScopeRejected => write!(
                formatter,
                "cas_reconcile failed ({}): saga_run scope is rejected for stage reconciliation [recovery={recovery}]",
                self.kind().name()
            ),
            Self::ReadOnlyOperationRejected { operation } => write!(
                formatter,
                "cas_reconcile failed ({}): read-only operation {} holds no durable lease [recovery={recovery}]",
                self.kind().name(),
                operation.name()
            ),
            Self::CasAcceptance(err) => write!(
                formatter,
                "cas_reconcile failed ({}): {err} [recovery={recovery}]",
                self.kind().name()
            ),
            Self::StoreHolderPermissionMissing { missing_operation } => write!(
                formatter,
                "cas_reconcile failed ({}): holder store plan lacks {} permission [recovery={recovery}]",
                self.kind().name(),
                missing_operation.name()
            ),
            Self::UnsupportedStoreRecordVersion { required_version } => write!(
                formatter,
                "cas_reconcile failed ({}): store member does not support record version {} [recovery={recovery}]",
                self.kind().name(),
                required_version.name()
            ),
            Self::RetryInputMismatch(err) => write!(
                formatter,
                "cas_reconcile failed ({}): {err} [recovery={recovery}]",
                self.kind().name()
            ),
            Self::IdempotencyStore(err) => write!(
                formatter,
                "cas_reconcile failed ({}): {err} [recovery={recovery}]",
                self.kind().name()
            ),
            Self::UnexpectedStoreOutputArm {
                expected_operation,
                actual_operation,
            } => write!(
                formatter,
                "cas_reconcile failed ({}): store expected {}, got {} [recovery={recovery}]",
                self.kind().name(),
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::ReclaimedRecordViolation(err) => write!(
                formatter,
                "cas_reconcile failed ({}): {err} [recovery={recovery}]",
                self.kind().name()
            ),
            Self::SettledCasFailure(settled) => write!(
                formatter,
                "cas_reconcile failed ({}): {settled} [recovery={recovery}]",
                self.kind().name()
            ),
            Self::UnresolvedInFlight(unresolved) => write!(
                formatter,
                "cas_reconcile failed ({}): {unresolved} [recovery={recovery}]",
                self.kind().name()
            ),
        }
    }
}

impl std::error::Error for CasReconcileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CasAcceptance(err) => Some(err.as_ref()),
            Self::RetryInputMismatch(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::ReclaimedRecordViolation(err) => Some(err.as_ref()),
            Self::SettledCasFailure(settled) => Some(&settled.cas_error),
            Self::UnresolvedInFlight(unresolved) => Some(&unresolved.cause),
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::UnexpectedStoreOutputArm { .. } => None,
        }
    }
}
