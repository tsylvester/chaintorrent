//! Secret-free `Debug`, `Display`, and `std::error::Error::source` implementations for [`super::ResolutionStageUnresolvableCause`] and [`super::ResolutionStageReconcileError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{ResolutionStageReconcileError, ResolutionStageUnresolvableCause};

impl Debug for ResolutionStageUnresolvableCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::ResolutionStage(err) => f.debug_tuple("ResolutionStage").field(err).finish(),
            Self::IdempotencyPrimitive(err) => {
                f.debug_tuple("IdempotencyPrimitive").field(err).finish()
            }
            Self::IdempotencyStoreDeclaration(err) => f
                .debug_tuple("IdempotencyStoreDeclaration")
                .field(err)
                .finish(),
            Self::StageDeclaration(err) => f.debug_tuple("StageDeclaration").field(err).finish(),
            Self::DeploymentIdentity(err) => {
                f.debug_tuple("DeploymentIdentity").field(err).finish()
            }
            Self::UnexpectedStageOutputForm {
                expected_form,
                actual_form,
            } => f
                .debug_struct("UnexpectedStageOutputForm")
                .field("expected_form", expected_form)
                .field("actual_form", actual_form)
                .finish(),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => f
                .debug_struct("UnexpectedStoreOutput")
                .field("expected_operation", &expected_operation.name())
                .field("actual_operation", &actual_operation.name())
                .finish(),
            Self::IncompatibleCustodiedSlot {
                slot_index,
                slot_form,
            } => f
                .debug_struct("IncompatibleCustodiedSlot")
                .field("slot_index", slot_index)
                .field("slot_form", slot_form)
                .finish(),
            Self::CustodiedSlotCountMismatch {
                expected_count,
                actual_count,
            } => f
                .debug_struct("CustodiedSlotCountMismatch")
                .field("expected_count", expected_count)
                .field("actual_count", actual_count)
                .finish(),
            Self::CustodiedSlotFormMismatch {
                slot_index,
                expected_form,
                actual_form,
            } => f
                .debug_struct("CustodiedSlotFormMismatch")
                .field("slot_index", slot_index)
                .field("expected_form", expected_form)
                .field("actual_form", actual_form)
                .finish(),
            Self::TimestampPrecedesKeyIssue {
                issued_at_unix_millis,
                reconciled_at_unix_millis,
            } => f
                .debug_struct("TimestampPrecedesKeyIssue")
                .field("issued_at_unix_millis", issued_at_unix_millis)
                .field("reconciled_at_unix_millis", reconciled_at_unix_millis)
                .finish(),
            Self::TimestampPrecedesObservation {
                observed_at_unix_millis,
                reconciled_at_unix_millis,
            } => f
                .debug_struct("TimestampPrecedesObservation")
                .field("observed_at_unix_millis", observed_at_unix_millis)
                .field("reconciled_at_unix_millis", reconciled_at_unix_millis)
                .finish(),
        }
    }
}

impl Display for ResolutionStageUnresolvableCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyStore(err) => {
                write!(f, "idempotency store error during reconciliation: {err}")
            }
            Self::ResolutionStage(err) => {
                write!(f, "unresolvable resolution stage error: {err}")
            }
            Self::IdempotencyPrimitive(err) => {
                write!(f, "idempotency primitive validation error: {err}")
            }
            Self::IdempotencyStoreDeclaration(err) => {
                write!(f, "idempotency store declaration validation error: {err}")
            }
            Self::StageDeclaration(err) => {
                write!(f, "resolution stage declaration error: {err}")
            }
            Self::DeploymentIdentity(err) => {
                write!(f, "deployment identity receipt decode error: {err}")
            }
            Self::UnexpectedStageOutputForm {
                expected_form,
                actual_form,
            } => write!(
                f,
                "unexpected stage output form: expected {} ({expected_form:?}), actual {} ({actual_form:?})",
                expected_form.operation_kind().name(),
                actual_form.operation_kind().name()
            ),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "unexpected idempotency store output: expected {}, actual {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::IncompatibleCustodiedSlot {
                slot_index,
                slot_form,
            } => write!(
                f,
                "incompatible custodied single-use slot at index {slot_index}: {slot_form:?}"
            ),
            Self::CustodiedSlotCountMismatch {
                expected_count,
                actual_count,
            } => write!(
                f,
                "custodied single-use slot count mismatch: expected {expected_count}, actual {actual_count}"
            ),
            Self::CustodiedSlotFormMismatch {
                slot_index,
                expected_form,
                actual_form,
            } => write!(
                f,
                "custodied single-use slot form mismatch at index {slot_index}: expected {expected_form:?}, actual {actual_form:?}"
            ),
            Self::TimestampPrecedesKeyIssue {
                issued_at_unix_millis,
                reconciled_at_unix_millis,
            } => write!(
                f,
                "reconciliation timestamp {reconciled_at_unix_millis} precedes stage key issue timestamp {issued_at_unix_millis}"
            ),
            Self::TimestampPrecedesObservation {
                observed_at_unix_millis,
                reconciled_at_unix_millis,
            } => write!(
                f,
                "reconciliation timestamp {reconciled_at_unix_millis} precedes service observation timestamp {observed_at_unix_millis}"
            ),
        }
    }
}

impl Error for ResolutionStageUnresolvableCause {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::ResolutionStage(err) => Some(err.as_ref()),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IdempotencyStoreDeclaration(err) => Some(err),
            Self::StageDeclaration(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::UnexpectedStageOutputForm { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::IncompatibleCustodiedSlot { .. }
            | Self::CustodiedSlotCountMismatch { .. }
            | Self::CustodiedSlotFormMismatch { .. }
            | Self::TimestampPrecedesKeyIssue { .. }
            | Self::TimestampPrecedesObservation { .. } => None,
        }
    }
}

impl Debug for ResolutionStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::Acceptance(refusal) => f.debug_tuple("Acceptance").field(refusal).finish(),
            Self::UnselectedMember { member_id } => f
                .debug_struct("UnselectedMember")
                .field("member_id", &member_id.name())
                .finish(),
            Self::ZeroReconciliationTimestamp => write!(f, "ZeroReconciliationTimestamp"),
            Self::OperationNotReconcilable {
                operating_mode,
                operation_kind,
            } => f
                .debug_struct("OperationNotReconcilable")
                .field("operating_mode", &operating_mode.name())
                .field("operation_kind", &operation_kind.name())
                .finish(),
            Self::ScanBatchLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => f
                .debug_struct("ScanBatchLimitOutOfBounds")
                .field("actual_limit", actual_limit)
                .field("min_limit", min_limit)
                .field("max_limit", max_limit)
                .finish(),
            Self::ExpectedOutcomeFormUnsupported {
                expected_outcome_form,
            } => f
                .debug_struct("ExpectedOutcomeFormUnsupported")
                .field("expected_outcome_form", expected_outcome_form)
                .finish(),
            Self::OutcomeRecordVersionBelowMinimum {
                requested_version,
                minimum_version,
            } => f
                .debug_struct("OutcomeRecordVersionBelowMinimum")
                .field("requested_version", &requested_version.name())
                .field("minimum_version", &minimum_version.name())
                .finish(),
            Self::CustodiedSlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => f
                .debug_struct("CustodiedSlotCountExceedsMaximum")
                .field("actual_count", actual_count)
                .field("max_count", max_count)
                .finish(),
            Self::IncompatibleCustodiedSlot {
                slot_index,
                operation_kind,
                slot_form,
            } => f
                .debug_struct("IncompatibleCustodiedSlot")
                .field("slot_index", slot_index)
                .field("operation_kind", &operation_kind.name())
                .field("slot_form", slot_form)
                .finish(),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => f
                .debug_struct("UnexpectedStoreOutput")
                .field("expected_operation", &expected_operation.name())
                .field("actual_operation", &actual_operation.name())
                .finish(),
            Self::UnexpectedLapsedRecordTable {
                expected_table,
                actual_table,
            } => f
                .debug_struct("UnexpectedLapsedRecordTable")
                .field("expected_table", &expected_table.name())
                .field("actual_table", &actual_table.name())
                .finish(),
        }
    }
}

impl Display for ResolutionStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyStore(err) => {
                write!(
                    f,
                    "idempotency store error during lapsed-record scan: {err}"
                )
            }
            Self::Acceptance(refusal) => {
                write!(
                    f,
                    "resolution stage composition acceptance refused: {refusal}"
                )
            }
            Self::UnselectedMember { member_id } => write!(
                f,
                "unselected or miskeyed resolution stage member: {}",
                member_id.name()
            ),
            Self::ZeroReconciliationTimestamp => {
                write!(f, "zero uninitialized reconciliation timestamp refused")
            }
            Self::OperationNotReconcilable {
                operating_mode,
                operation_kind,
            } => write!(
                f,
                "operation {} in mode {} is not lease-fenced reconcilable",
                operation_kind.name(),
                operating_mode.name()
            ),
            Self::ScanBatchLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => write!(
                f,
                "scan batch limit {actual_limit} outside [{min_limit}, {max_limit}]"
            ),
            Self::ExpectedOutcomeFormUnsupported { .. } => write!(
                f,
                "expected outcome record form is not canonical slot-0 public_multi_use output_products"
            ),
            Self::OutcomeRecordVersionBelowMinimum {
                requested_version,
                minimum_version,
            } => write!(
                f,
                "requested outcome record version {} precedes minimum retained version {}",
                requested_version.name(),
                minimum_version.name()
            ),
            Self::CustodiedSlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "custodied single-use slot count {actual_count} exceeds maximum {max_count}"
            ),
            Self::IncompatibleCustodiedSlot {
                slot_index,
                operation_kind,
                slot_form,
            } => write!(
                f,
                "custodied single-use slot at index {slot_index} ({slot_form:?}) is incompatible with operation {}",
                operation_kind.name()
            ),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "unexpected store output during scan: expected {}, actual {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::UnexpectedLapsedRecordTable {
                expected_table,
                actual_table,
            } => write!(
                f,
                "unexpected lapsed-record table: expected {}, actual {}",
                expected_table.name(),
                actual_table.name()
            ),
        }
    }
}

impl Error for ResolutionStageReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::Acceptance(refusal) => Some(refusal),
            Self::UnselectedMember { .. }
            | Self::ZeroReconciliationTimestamp
            | Self::OperationNotReconcilable { .. }
            | Self::ScanBatchLimitOutOfBounds { .. }
            | Self::ExpectedOutcomeFormUnsupported { .. }
            | Self::OutcomeRecordVersionBelowMinimum { .. }
            | Self::CustodiedSlotCountExceedsMaximum { .. }
            | Self::IncompatibleCustodiedSlot { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::UnexpectedLapsedRecordTable { .. } => None,
        }
    }
}
