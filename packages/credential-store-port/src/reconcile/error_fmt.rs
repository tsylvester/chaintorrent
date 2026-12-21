//! Secret-free `Debug`, `Display`, `std::error::Error`, and `test-support` outer `PartialEq`/`Eq` implementations for [`FencedCredentialStoreError`] and [`CredentialStoreReconcileError`] in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    CredentialStoreReconcileError, FencedCredentialStoreError, FencedCredentialStoreErrorParams,
};
use super::interface_errors::ErasedErrorSourceRef;

fn erase_error_source<E: Error + 'static>(err: &E) -> ErasedErrorSourceRef<'_> {
    err
}

impl Debug for FencedCredentialStoreErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FencedCredentialStoreErrorParams")
            .field("error", &self.error)
            .field(
                "unconsumed_inputs_releasable",
                &self.unconsumed_inputs_releasable,
            )
            .finish()
    }
}

impl Debug for FencedCredentialStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FencedCredentialStoreError")
            .field("error", &self.error)
            .field(
                "unconsumed_inputs_releasable",
                &self.unconsumed_inputs_releasable,
            )
            .finish()
    }
}

impl Display for FencedCredentialStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (unconsumed_inputs_releasable={})",
            self.error, self.unconsumed_inputs_releasable
        )
    }
}

impl Error for FencedCredentialStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.error.source()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FencedCredentialStoreError {
    fn eq(&self, other: &Self) -> bool {
        self.unconsumed_inputs_releasable == other.unconsumed_inputs_releasable
            && self.error == other.error
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FencedCredentialStoreError {}

impl Debug for CredentialStoreReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCallStartTimestamp => f.write_str("ZeroCallStartTimestamp"),
            Self::CallStartPrecedesStageKeyIssue {
                stage_key_issued_at_unix_millis,
                call_started_at_unix_millis,
            } => f
                .debug_struct("CallStartPrecedesStageKeyIssue")
                .field(
                    "stage_key_issued_at_unix_millis",
                    stage_key_issued_at_unix_millis,
                )
                .field("call_started_at_unix_millis", call_started_at_unix_millis)
                .finish(),
            Self::NonIrreversibleOperation { operation_kind } => f
                .debug_struct("NonIrreversibleOperation")
                .field("operation_kind", &operation_kind.name())
                .finish(),
            Self::StageKeyScopeMismatch {
                expected_scope,
                actual_scope,
            } => f
                .debug_struct("StageKeyScopeMismatch")
                .field("expected_scope", &expected_scope.name())
                .field("actual_scope", &actual_scope.name())
                .finish(),
            Self::UnselectedCredentialStoreMember { identifier } => f
                .debug_struct("UnselectedCredentialStoreMember")
                .field("identifier", &identifier.name())
                .finish(),
            Self::RegisteredMemberIdentifierMismatch {
                requested_identifier,
                declared_identifier,
            } => f
                .debug_struct("RegisteredMemberIdentifierMismatch")
                .field("requested_identifier", &requested_identifier.name())
                .field("declared_identifier", &declared_identifier.name())
                .finish(),
            Self::UnsupportedOutcomeRecordVersion {
                identifier,
                record_version,
            } => f
                .debug_struct("UnsupportedOutcomeRecordVersion")
                .field("identifier", &identifier.name())
                .field("record_version", &record_version.name())
                .finish(),
            Self::Acceptance(refusal) => f.debug_tuple("Acceptance").field(refusal).finish(),
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::UnexpectedIdempotencyStoreOutput {
                expected_operation,
                received_operation,
            } => f
                .debug_struct("UnexpectedIdempotencyStoreOutput")
                .field("expected_operation", &expected_operation.name())
                .field("received_operation", &received_operation.name())
                .finish(),
            Self::IncompatibleSettledOutcomeRecord(ctx) => f
                .debug_tuple("IncompatibleSettledOutcomeRecord")
                .field(ctx)
                .finish(),
            Self::OutcomeRecordAssembly(err) => {
                f.debug_tuple("OutcomeRecordAssembly").field(err).finish()
            }
            Self::CredentialStore(fenced) => {
                f.debug_tuple("CredentialStore").field(fenced).finish()
            }
            Self::SlotInspectionIdentityMismatch(ctx) => f
                .debug_tuple("SlotInspectionIdentityMismatch")
                .field(ctx)
                .finish(),
            Self::ObservedSlotFencingConflict(ctx) => f
                .debug_tuple("ObservedSlotFencingConflict")
                .field(ctx)
                .finish(),
            Self::SettledObservedConflict(ctx) => {
                f.debug_tuple("SettledObservedConflict").field(ctx).finish()
            }
            Self::InvalidCustodiedInputs {
                operation_kind,
                expected_slots,
                actual_slots,
            } => f
                .debug_struct("InvalidCustodiedInputs")
                .field("operation_kind", &operation_kind.name())
                .field("expected_slots", expected_slots)
                .field("actual_slots", actual_slots)
                .finish(),
            Self::CustodiedWrapperConformance(ctx) => f
                .debug_tuple("CustodiedWrapperConformance")
                .field(ctx)
                .finish(),
            Self::EmittedOutputVerification(ctx) => f
                .debug_tuple("EmittedOutputVerification")
                .field(ctx)
                .finish(),
        }
    }
}

impl Display for CredentialStoreReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let recovery = self.recovery_classification().name();
        match self {
            Self::ZeroCallStartTimestamp => write!(
                f,
                "credential_store_reconcile refused zero call_started_at_unix_millis (recovery={recovery})"
            ),
            Self::CallStartPrecedesStageKeyIssue {
                stage_key_issued_at_unix_millis,
                call_started_at_unix_millis,
            } => write!(
                f,
                "credential_store_reconcile refused call_started_at_unix_millis={call_started_at_unix_millis} preceding stage_key_issued_at_unix_millis={stage_key_issued_at_unix_millis} (recovery={recovery})"
            ),
            Self::NonIrreversibleOperation { operation_kind } => write!(
                f,
                "credential_store_reconcile refused non-irreversible operation {} (recovery={recovery})",
                operation_kind.name()
            ),
            Self::StageKeyScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "credential_store_reconcile stage key scope mismatch: expected={} actual={} (recovery={recovery})",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::UnselectedCredentialStoreMember { identifier } => write!(
                f,
                "credential_store_reconcile unselected member {} (recovery={recovery})",
                identifier.name()
            ),
            Self::RegisteredMemberIdentifierMismatch {
                requested_identifier,
                declared_identifier,
            } => write!(
                f,
                "credential_store_reconcile registered member mismatch: requested={} declared={} (recovery={recovery})",
                requested_identifier.name(),
                declared_identifier.name()
            ),
            Self::UnsupportedOutcomeRecordVersion {
                identifier,
                record_version,
            } => write!(
                f,
                "credential_store_reconcile member {} does not support outcome_record_version={} (recovery={recovery})",
                identifier.name(),
                record_version.name()
            ),
            Self::Acceptance(refusal) => write!(
                f,
                "credential_store_reconcile acceptance refused (recovery={recovery}): {refusal}"
            ),
            Self::IdempotencyStore(err) => write!(
                f,
                "credential_store_reconcile idempotency_store_port error (recovery={recovery}): {err}"
            ),
            Self::UnexpectedIdempotencyStoreOutput {
                expected_operation,
                received_operation,
            } => write!(
                f,
                "credential_store_reconcile unexpected idempotency store output: expected={} received={} (recovery={recovery})",
                expected_operation.name(),
                received_operation.name()
            ),
            Self::IncompatibleSettledOutcomeRecord(ctx) => write!(
                f,
                "credential_store_reconcile incompatible settled outcome record: version={} fencing_token={} (recovery={recovery})",
                ctx.record_version.name(),
                ctx.settled_fencing_token
            ),
            Self::OutcomeRecordAssembly(err) => write!(
                f,
                "credential_store_reconcile outcome record assembly failed (recovery={recovery}): {err}"
            ),
            Self::CredentialStore(fenced) => write!(
                f,
                "credential_store_reconcile keystore error (recovery={recovery}): {fenced}"
            ),
            Self::SlotInspectionIdentityMismatch(ctx) => write!(
                f,
                "credential_store_reconcile slot inspection identity mismatch: expected_member={} actual_member={} expected_token={} actual_token={} (recovery={recovery})",
                ctx.expected_identifier.name(),
                ctx.actual_identifier.name(),
                ctx.expected_fencing_token,
                ctx.actual_fencing_token
            ),
            Self::ObservedSlotFencingConflict(ctx) => write!(
                f,
                "credential_store_reconcile observed higher fencing token on {} slot: active={} observed={} state={} (recovery={recovery})",
                ctx.operation_kind.name(),
                ctx.active_fencing_token,
                ctx.observed_fencing_token,
                ctx.observed_lifecycle_state.name()
            ),
            Self::SettledObservedConflict(ctx) => write!(
                f,
                "credential_store_reconcile settled observed conflict ({}) under fencing_token={} (recovery={recovery})",
                ctx.conflict_reason, ctx.settled_fencing_token
            ),
            Self::InvalidCustodiedInputs {
                operation_kind,
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "credential_store_reconcile invalid custodied input count for {}: expected={expected_slots} actual={actual_slots} (recovery={recovery})",
                operation_kind.name()
            ),
            Self::CustodiedWrapperConformance(ctx) => write!(
                f,
                "credential_store_reconcile custodied wrapper conformance failed for {} ({}): {} (recovery={recovery})",
                ctx.operation_kind.name(),
                ctx.expected_width.name(),
                ctx.violation
            ),
            Self::EmittedOutputVerification(ctx) => write!(
                f,
                "credential_store_reconcile emitted output verification failed for {} under fencing_token={}: {} (recovery={recovery})",
                ctx.operation_kind.name(),
                ctx.active_fencing_token,
                ctx.violation
            ),
        }
    }
}

impl Error for CredentialStoreReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acceptance(refusal) => Some(&**refusal),
            Self::IdempotencyStore(err) => Some(&**err),
            Self::CredentialStore(fenced) => Some(fenced.error()),
            Self::OutcomeRecordAssembly(err) => Some(&**err),
            Self::CustodiedWrapperConformance(ctx) => {
                ctx.violation.wrapper_error().map(erase_error_source)
            }
            Self::EmittedOutputVerification(ctx) => ctx
                .violation
                .port_validation_error()
                .map(erase_error_source),
            Self::ZeroCallStartTimestamp
            | Self::CallStartPrecedesStageKeyIssue { .. }
            | Self::NonIrreversibleOperation { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::UnselectedCredentialStoreMember { .. }
            | Self::RegisteredMemberIdentifierMismatch { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::UnexpectedIdempotencyStoreOutput { .. }
            | Self::IncompatibleSettledOutcomeRecord(_)
            | Self::SlotInspectionIdentityMismatch(_)
            | Self::ObservedSlotFencingConflict(_)
            | Self::SettledObservedConflict(_)
            | Self::InvalidCustodiedInputs { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreReconcileError {
    fn eq(&self, other: &Self) -> bool {
        if std::mem::discriminant(self) != std::mem::discriminant(other) {
            return false;
        }
        match self {
            Self::ZeroCallStartTimestamp => matches!(other, Self::ZeroCallStartTimestamp),
            Self::CallStartPrecedesStageKeyIssue {
                stage_key_issued_at_unix_millis: a1,
                call_started_at_unix_millis: b1,
            } => matches!(
                other,
                Self::CallStartPrecedesStageKeyIssue {
                    stage_key_issued_at_unix_millis: a2,
                    call_started_at_unix_millis: b2,
                } if a1 == a2 && b1 == b2
            ),
            Self::NonIrreversibleOperation { operation_kind: a } => matches!(
                other,
                Self::NonIrreversibleOperation { operation_kind: b } if a == b
            ),
            Self::StageKeyScopeMismatch {
                expected_scope: e1,
                actual_scope: a1,
            } => matches!(
                other,
                Self::StageKeyScopeMismatch {
                    expected_scope: e2,
                    actual_scope: a2,
                } if e1 == e2 && a1 == a2
            ),
            Self::UnselectedCredentialStoreMember { identifier: a } => matches!(
                other,
                Self::UnselectedCredentialStoreMember { identifier: b } if a == b
            ),
            Self::RegisteredMemberIdentifierMismatch {
                requested_identifier: r1,
                declared_identifier: d1,
            } => matches!(
                other,
                Self::RegisteredMemberIdentifierMismatch {
                    requested_identifier: r2,
                    declared_identifier: d2,
                } if r1 == r2 && d1 == d2
            ),
            Self::UnsupportedOutcomeRecordVersion {
                identifier: i1,
                record_version: v1,
            } => matches!(
                other,
                Self::UnsupportedOutcomeRecordVersion {
                    identifier: i2,
                    record_version: v2,
                } if i1 == i2 && v1 == v2
            ),
            Self::Acceptance(a) => matches!(other, Self::Acceptance(b) if a == b),
            Self::IdempotencyStore(a) => matches!(other, Self::IdempotencyStore(b) if a == b),
            Self::UnexpectedIdempotencyStoreOutput {
                expected_operation: e1,
                received_operation: r1,
            } => matches!(
                other,
                Self::UnexpectedIdempotencyStoreOutput {
                    expected_operation: e2,
                    received_operation: r2,
                } if e1 == e2 && r1 == r2
            ),
            Self::IncompatibleSettledOutcomeRecord(a) => {
                matches!(other, Self::IncompatibleSettledOutcomeRecord(b) if a == b)
            }
            Self::OutcomeRecordAssembly(a) => {
                matches!(other, Self::OutcomeRecordAssembly(b) if a == b)
            }
            Self::CredentialStore(a) => matches!(other, Self::CredentialStore(b) if a == b),
            Self::SlotInspectionIdentityMismatch(a) => {
                matches!(other, Self::SlotInspectionIdentityMismatch(b) if a == b)
            }
            Self::ObservedSlotFencingConflict(a) => {
                matches!(other, Self::ObservedSlotFencingConflict(b) if a == b)
            }
            Self::SettledObservedConflict(a) => {
                matches!(other, Self::SettledObservedConflict(b) if a == b)
            }
            Self::InvalidCustodiedInputs {
                operation_kind: o1,
                expected_slots: e1,
                actual_slots: a1,
            } => matches!(
                other,
                Self::InvalidCustodiedInputs {
                    operation_kind: o2,
                    expected_slots: e2,
                    actual_slots: a2,
                } if o1 == o2 && e1 == e2 && a1 == a2
            ),
            Self::CustodiedWrapperConformance(a) => {
                matches!(other, Self::CustodiedWrapperConformance(b) if a == b)
            }
            Self::EmittedOutputVerification(a) => {
                matches!(other, Self::EmittedOutputVerification(b) if a == b)
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreReconcileError {}
