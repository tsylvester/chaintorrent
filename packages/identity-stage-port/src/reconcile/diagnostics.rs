//! Secret-free `Debug`, `Display`, `Error::source`, kind projections, and opaque member-source downcasting for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use crate::error::IdentityStageError;

use super::interface::{
    IdentityStageEscalationCandidate, IdentityStageEscalationCause, IdentityStageReconcileDeps,
    IdentityStageReconcileEntryKind, IdentityStageReconcileEntryOutcome,
    IdentityStageReconcileError, IdentityStageReconcileErrorKind,
    IdentityStageReconcileFilterRefusal, IdentityStageReconcileMember,
    IdentityStageReconcileOutputMismatch,
};

impl Debug for IdentityStageReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStageReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for IdentityStageReconcileDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_keys: Vec<&'static str> = self
            .identity_stage_members
            .keys()
            .map(|identifier| identifier.name())
            .collect();
        f.debug_struct("IdentityStageReconcileDeps")
            .field("idempotency_store", &self.idempotency_store)
            .field("identity_stage_members", &member_keys)
            .finish()
    }
}

impl IdentityStageReconcileEntryOutcome {
    /// Maps every per-entry reconciliation outcome arm bijectively to [`IdentityStageReconcileEntryKind`].
    #[must_use]
    pub const fn kind(&self) -> IdentityStageReconcileEntryKind {
        match self {
            Self::SettledOutput(_) => IdentityStageReconcileEntryKind::SettledOutput,
            Self::SettledObservedFailure { .. } => {
                IdentityStageReconcileEntryKind::SettledObservedFailure
            }
            Self::SettledAlreadyClaimed { .. } => {
                IdentityStageReconcileEntryKind::SettledAlreadyClaimed
            }
            Self::DeferredLiveLeaseConflict => {
                IdentityStageReconcileEntryKind::DeferredLiveLeaseConflict
            }
            Self::DeferredPreEffectRetry { .. } => {
                IdentityStageReconcileEntryKind::DeferredPreEffectRetry
            }
            Self::EscalationRequired(_) => IdentityStageReconcileEntryKind::EscalationRequired,
        }
    }
}

impl IdentityStageEscalationCause {
    /// Borrows the wrapped [`IdentityStageError`] when `self` is [`Self::PortError`], or `None` otherwise.
    #[must_use]
    pub fn port_error(&self) -> Option<&IdentityStageError> {
        match self {
            Self::PortError(error) => Some(error.as_ref()),
            Self::UnexpectedSagaRunEntry { .. }
            | Self::InvalidStageKeyScope { .. }
            | Self::MemoryOnlyCustodySlot { .. }
            | Self::DeduplicationSummaryMismatch { .. }
            | Self::OutputMismatch(_) => None,
        }
    }

    /// Downcasts the opaque concrete or adapter member source carried inside [`Self::PortError`] by shared reference.
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.port_error()
            .and_then(IdentityStageError::downcast_member_source_ref::<E>)
    }
}

impl Display for IdentityStageEscalationCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedSagaRunEntry { run_key } => write!(
                f,
                "unexpected_saga_run_entry(scope_kind={}, issued_at_unix_millis={})",
                run_key.scope_kind().name(),
                run_key.issued_at_unix_millis(),
            ),
            Self::InvalidStageKeyScope { scope_kind } => {
                write!(
                    f,
                    "invalid_stage_key_scope(scope_kind={})",
                    scope_kind.name()
                )
            }
            Self::MemoryOnlyCustodySlot {
                slot_index,
                slot_form,
            } => write!(
                f,
                "memory_only_custody_slot(slot_index={slot_index}, slot_form={slot_form:?})"
            ),
            Self::DeduplicationSummaryMismatch {
                expected_principal_form,
                actual_summary,
            } => write!(
                f,
                "deduplication_summary_mismatch(expected_principal_form={expected_principal_form:?}, actual_deduplication_form={:?}, actual_principal_form={:?}, actual_replay_keying_mode={:?}, actual_caip2_namespace={:?})",
                actual_summary.deduplication_form,
                actual_summary.principal_form,
                actual_summary.replay_keying_mode,
                actual_summary.caip2_namespace,
            ),
            Self::OutputMismatch(mismatch) => match mismatch {
                IdentityStageReconcileOutputMismatch::DescriptorOperation {
                    expected_output_form,
                    actual_output_form,
                } => write!(
                    f,
                    "output_mismatch_descriptor(expected_output_form={}, actual_output_form={})",
                    expected_output_form.name(),
                    actual_output_form.name(),
                ),
                IdentityStageReconcileOutputMismatch::BundleOperation {
                    expected_operation,
                    actual_bundle_operation,
                    expected_output_form,
                    actual_bundle_output_form,
                } => write!(
                    f,
                    "output_mismatch_bundle(expected_operation={}, actual_bundle_operation={}, expected_output_form={}, actual_bundle_output_form={})",
                    expected_operation.name(),
                    actual_bundle_operation.name(),
                    expected_output_form.name(),
                    actual_bundle_output_form.name(),
                ),
                IdentityStageReconcileOutputMismatch::PrincipalForm {
                    expected_principal_form,
                    actual_principal_form,
                } => write!(
                    f,
                    "output_mismatch_principal_form(expected_principal_form={expected_principal_form:?}, actual_principal_form={actual_principal_form:?})"
                ),
            },
            Self::PortError(error) => write!(
                f,
                "port_error(disposition={}, failed_capability={}, recovery_action={}, has_member_source={})",
                error.disposition().name(),
                error.failed_capability().name(),
                error.recovery_action().name(),
                error.has_member_source(),
            ),
        }
    }
}

impl IdentityStageEscalationCandidate {
    /// Downcasts the opaque concrete or adapter member source carried inside `self.cause` by shared reference.
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.cause.downcast_member_source_ref::<E>()
    }
}

impl IdentityStageReconcileError {
    /// Returns the one-to-one closed [`IdentityStageReconcileErrorKind`] for `self`.
    #[must_use]
    pub const fn kind(&self) -> IdentityStageReconcileErrorKind {
        match self {
            Self::UnselectedIdentityStageMember { .. } => {
                IdentityStageReconcileErrorKind::UnselectedIdentityStageMember
            }
            Self::MemberDeclarationIdentifierMismatch { .. } => {
                IdentityStageReconcileErrorKind::MemberDeclarationIdentifierMismatch
            }
            Self::StageCompositionRefused(_) => {
                IdentityStageReconcileErrorKind::StageCompositionRefused
            }
            Self::OperationNotIrreversible { .. } => {
                IdentityStageReconcileErrorKind::OperationNotIrreversible
            }
            Self::InvalidScanBatchLimit { .. } => {
                IdentityStageReconcileErrorKind::InvalidScanBatchLimit
            }
            Self::InvalidRecordFilter(_) => IdentityStageReconcileErrorKind::InvalidRecordFilter,
            Self::ResumeCursorScopeInvalid { .. } => {
                IdentityStageReconcileErrorKind::ResumeCursorScopeInvalid
            }
            Self::ExecutionTimestampZero => IdentityStageReconcileErrorKind::ExecutionTimestampZero,
            Self::StoreListFailed(_) => IdentityStageReconcileErrorKind::StoreListFailed,
            Self::UnexpectedStoreOutputVariant { .. } => {
                IdentityStageReconcileErrorKind::UnexpectedStoreOutputVariant
            }
            Self::StoreOutputTableMismatch { .. } => {
                IdentityStageReconcileErrorKind::StoreOutputTableMismatch
            }
            Self::StoreBatchLimitExceeded { .. } => {
                IdentityStageReconcileErrorKind::StoreBatchLimitExceeded
            }
            Self::NonAscendingLapsedRecordOrder { .. } => {
                IdentityStageReconcileErrorKind::NonAscendingLapsedRecordOrder
            }
        }
    }

    /// Downcasts the opaque store member error carried inside [`Self::StoreListFailed`] by shared reference.
    #[must_use]
    pub fn downcast_store_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::StoreListFailed(store_error) => store_error.downcast_member_source::<E>(),
            Self::UnselectedIdentityStageMember { .. }
            | Self::MemberDeclarationIdentifierMismatch { .. }
            | Self::StageCompositionRefused(_)
            | Self::OperationNotIrreversible { .. }
            | Self::InvalidScanBatchLimit { .. }
            | Self::InvalidRecordFilter(_)
            | Self::ResumeCursorScopeInvalid { .. }
            | Self::ExecutionTimestampZero
            | Self::UnexpectedStoreOutputVariant { .. }
            | Self::StoreOutputTableMismatch { .. }
            | Self::StoreBatchLimitExceeded { .. }
            | Self::NonAscendingLapsedRecordOrder { .. } => None,
        }
    }
}

fn fmt_filter_refusal(
    refusal: IdentityStageReconcileFilterRefusal,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    match refusal {
        IdentityStageReconcileFilterRefusal::MemoryOnlyCustodyClassForbidden => {
            f.write_str("memory_only_custody_class_forbidden")
        }
        IdentityStageReconcileFilterRefusal::PrincipalFormConflict {
            expected_form,
            requested_form,
        } => write!(
            f,
            "principal_form_conflict(expected_form={expected_form:?}, requested_form={requested_form:?})"
        ),
        IdentityStageReconcileFilterRefusal::Caip2NamespaceConflict {
            expected_namespace,
            requested_namespace,
        } => write!(
            f,
            "caip2_namespace_conflict(expected_namespace={expected_namespace:?}, requested_namespace={requested_namespace:?})"
        ),
        IdentityStageReconcileFilterRefusal::KeyRotationNamespaceUnsupported {
            requested_namespace,
        } => write!(
            f,
            "key_rotation_namespace_unsupported(requested_namespace={requested_namespace:?})"
        ),
        IdentityStageReconcileFilterRefusal::ReplayKeyingModeConflict {
            expected_mode,
            requested_mode,
        } => write!(
            f,
            "replay_keying_mode_conflict(expected_mode={expected_mode:?}, requested_mode={requested_mode:?})"
        ),
        IdentityStageReconcileFilterRefusal::DeduplicationFormConflict {
            expected_form,
            requested_form,
        } => write!(
            f,
            "deduplication_form_conflict(expected_form={expected_form:?}, requested_form={requested_form:?})"
        ),
        IdentityStageReconcileFilterRefusal::NonMlDsa87RotationSignerScheme {
            requested_scheme,
        } => write!(
            f,
            "non_ml_dsa_87_rotation_signer_scheme(requested_scheme={requested_scheme:?})"
        ),
        IdentityStageReconcileFilterRefusal::InvalidRotationPqCommitmentForm { requested_form } => {
            write!(
                f,
                "invalid_rotation_pq_commitment_form(requested_form={requested_form:?})"
            )
        }
    }
}

impl Debug for IdentityStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnselectedIdentityStageMember { identifier } => f
                .debug_struct("UnselectedIdentityStageMember")
                .field("identifier", identifier)
                .finish(),
            Self::MemberDeclarationIdentifierMismatch {
                expected_identifier,
                declaration_identifier,
            } => f
                .debug_struct("MemberDeclarationIdentifierMismatch")
                .field("expected_identifier", expected_identifier)
                .field("declaration_identifier", declaration_identifier)
                .finish(),
            Self::StageCompositionRefused(refusal) => f
                .debug_tuple("StageCompositionRefused")
                .field(refusal)
                .finish(),
            Self::OperationNotIrreversible { operation } => f
                .debug_struct("OperationNotIrreversible")
                .field("operation", operation)
                .finish(),
            Self::InvalidScanBatchLimit {
                requested_records,
                min_records,
                max_records,
            } => f
                .debug_struct("InvalidScanBatchLimit")
                .field("requested_records", requested_records)
                .field("min_records", min_records)
                .field("max_records", max_records)
                .finish(),
            Self::InvalidRecordFilter(refusal) => {
                f.debug_tuple("InvalidRecordFilter").field(refusal).finish()
            }
            Self::ResumeCursorScopeInvalid { scope_kind } => f
                .debug_struct("ResumeCursorScopeInvalid")
                .field("scope_kind", scope_kind)
                .finish(),
            Self::ExecutionTimestampZero => f.write_str("ExecutionTimestampZero"),
            Self::StoreListFailed(store_error) => f
                .debug_struct("StoreListFailed")
                .field("disposition", &store_error.disposition().name())
                .field("operation_kind", &store_error.operation_kind().name())
                .field("cause_kind", &store_error.cause_kind().name())
                .field(
                    "refusal_kind",
                    &store_error.refusal_kind().map(|kind| kind.name()),
                )
                .finish(),
            Self::UnexpectedStoreOutputVariant { actual_operation } => f
                .debug_struct("UnexpectedStoreOutputVariant")
                .field("actual_operation", actual_operation)
                .finish(),
            Self::StoreOutputTableMismatch { actual_table } => f
                .debug_struct("StoreOutputTableMismatch")
                .field("actual_table", actual_table)
                .finish(),
            Self::StoreBatchLimitExceeded {
                actual_count,
                max_records,
            } => f
                .debug_struct("StoreBatchLimitExceeded")
                .field("actual_count", actual_count)
                .field("max_records", max_records)
                .finish(),
            Self::NonAscendingLapsedRecordOrder {
                previous_key,
                offending_key,
            } => f
                .debug_struct("NonAscendingLapsedRecordOrder")
                .field("previous_key", previous_key)
                .field("offending_key", offending_key)
                .finish(),
        }
    }
}

impl Display for IdentityStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::UnselectedIdentityStageMember { identifier } => {
                write!(f, "{kind_name}(identifier={})", identifier.name())
            }
            Self::MemberDeclarationIdentifierMismatch {
                expected_identifier,
                declaration_identifier,
            } => write!(
                f,
                "{kind_name}(expected_identifier={}, declaration_identifier={})",
                expected_identifier.name(),
                declaration_identifier.name(),
            ),
            Self::StageCompositionRefused(refusal) => write!(f, "{kind_name}({refusal})"),
            Self::OperationNotIrreversible { operation } => {
                write!(f, "{kind_name}(operation={})", operation.name())
            }
            Self::InvalidScanBatchLimit {
                requested_records,
                min_records,
                max_records,
            } => write!(
                f,
                "{kind_name}(requested_records={requested_records}, min_records={min_records}, max_records={max_records})"
            ),
            Self::InvalidRecordFilter(refusal) => {
                write!(f, "{kind_name}(")?;
                fmt_filter_refusal(*refusal, f)?;
                f.write_str(")")
            }
            Self::ResumeCursorScopeInvalid { scope_kind } => {
                write!(f, "{kind_name}(scope_kind={})", scope_kind.name())
            }
            Self::ExecutionTimestampZero => f.write_str(kind_name),
            Self::StoreListFailed(store_error) => write!(
                f,
                "{kind_name}(disposition={}, operation={}, cause_kind={})",
                store_error.disposition().name(),
                store_error.operation_kind().name(),
                store_error.cause_kind().name(),
            ),
            Self::UnexpectedStoreOutputVariant { actual_operation } => {
                write!(
                    f,
                    "{kind_name}(actual_operation={})",
                    actual_operation.name()
                )
            }
            Self::StoreOutputTableMismatch { actual_table } => {
                write!(f, "{kind_name}(actual_table={})", actual_table.name())
            }
            Self::StoreBatchLimitExceeded {
                actual_count,
                max_records,
            } => write!(
                f,
                "{kind_name}(actual_count={actual_count}, max_records={max_records})"
            ),
            Self::NonAscendingLapsedRecordOrder {
                previous_key,
                offending_key,
            } => write!(
                f,
                "{kind_name}(previous_scope={}, previous_issued_at={}, offending_scope={}, offending_issued_at={})",
                previous_key.scope_kind().name(),
                previous_key.issued_at_unix_millis(),
                offending_key.scope_kind().name(),
                offending_key.issued_at_unix_millis(),
            ),
        }
    }
}

impl Error for IdentityStageReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StageCompositionRefused(refusal) => Some(refusal.as_ref()),
            Self::StoreListFailed(store_error) => Some(store_error.as_ref()),
            Self::UnselectedIdentityStageMember { .. }
            | Self::MemberDeclarationIdentifierMismatch { .. }
            | Self::OperationNotIrreversible { .. }
            | Self::InvalidScanBatchLimit { .. }
            | Self::InvalidRecordFilter(_)
            | Self::ResumeCursorScopeInvalid { .. }
            | Self::ExecutionTimestampZero
            | Self::UnexpectedStoreOutputVariant { .. }
            | Self::StoreOutputTableMismatch { .. }
            | Self::StoreBatchLimitExceeded { .. }
            | Self::NonAscendingLapsedRecordOrder { .. } => None,
        }
    }
}
