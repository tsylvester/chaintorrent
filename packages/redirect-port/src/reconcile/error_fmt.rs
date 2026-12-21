//! Secret-free metadata-only `Debug`, `Display`, and `std::error::Error` implementations for [`super`] collaborators, move-only outcomes, and errors.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    RedirectReconcileMember, RedirectReconcileOutcome, RedirectSettledObservedState,
};
use super::interface_errors::{
    RedirectReconcileError, RedirectReconcileErrorSingleUseSplit, RedirectRefusalSettlementError,
    RedirectRefusalSettlementFailure,
};
use super::interface_identifiers::REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX;
use super::interface_settled::RedirectSettledSlotDecodeError;

impl Debug for RedirectReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for RedirectSettledObservedState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectSettledObservedState")
            .field("settled_outcome", &self.settled_outcome)
            .field("reclaimed_fencing_token", &self.reclaimed_fencing_token)
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field("released_single_use_form", &self.released_single_use_form())
            .field("released_secret_form", &self.released_secret_form())
            .finish()
    }
}

impl Debug for RedirectReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReplayedOutput(output) => f.debug_tuple("ReplayedOutput").field(output).finish(),
            Self::CommittedHostOutput(output) => {
                f.debug_tuple("CommittedHostOutput").field(output).finish()
            }
            Self::ReExecutedHostOutput(output) => {
                f.debug_tuple("ReExecutedHostOutput").field(output).finish()
            }
            Self::ObservedServiceSettlement(state) => f
                .debug_tuple("ObservedServiceSettlement")
                .field(state)
                .finish(),
        }
    }
}

impl Debug for RedirectRefusalSettlementError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::OutcomeRecordAssembly(err) => {
                f.debug_tuple("OutcomeRecordAssembly").field(err).finish()
            }
            Self::UnexpectedStoreOutput { actual_operation } => f
                .debug_struct("UnexpectedStoreOutput")
                .field("actual_operation", &actual_operation.name())
                .finish(),
            Self::ReleasedCustodyMismatch {
                expected_slots,
                actual_slots,
            } => f
                .debug_struct("ReleasedCustodyMismatch")
                .field("expected_slots", expected_slots)
                .field("actual_slots", actual_slots)
                .finish(),
        }
    }
}

impl Display for RedirectRefusalSettlementError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyStore(err) => {
                write!(f, "idempotency store refusal settlement error: {err}")
            }
            Self::OutcomeRecordAssembly(err) => {
                write!(f, "outcome record assembly refusal settlement error: {err}")
            }
            Self::UnexpectedStoreOutput { actual_operation } => write!(
                f,
                "unexpected store output `{}` during refusal settlement",
                actual_operation.name()
            ),
            Self::ReleasedCustodyMismatch {
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "released custody slot count mismatch during refusal settlement (expected {expected_slots}, observed {actual_slots})"
            ),
        }
    }
}

impl Error for RedirectRefusalSettlementError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::OutcomeRecordAssembly(err) => Some(err.as_ref()),
            Self::UnexpectedStoreOutput { .. } | Self::ReleasedCustodyMismatch { .. } => None,
        }
    }
}

impl Debug for RedirectRefusalSettlementFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectRefusalSettlementFailure")
            .field("redirect_error", &self.redirect_error)
            .field("settlement_error", &self.settlement_error)
            .finish()
    }
}

impl Display for RedirectRefusalSettlementFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "redirect refusal settlement failed (redirect_error: {}; settlement_error: {})",
            self.redirect_error, self.settlement_error
        )
    }
}

impl Error for RedirectRefusalSettlementFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.redirect_error)
    }
}

impl Debug for RedirectReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedMember { identifier } => f
                .debug_struct("UnselectedMember")
                .field("identifier", &identifier.name())
                .finish(),
            Self::ZeroStartTimestamp => f.write_str("ZeroStartTimestamp"),
            Self::Acceptance(err) => f.debug_tuple("Acceptance").field(err).finish(),
            Self::ObservePayload(err) => f.debug_tuple("ObservePayload").field(err).finish(),
            Self::PriorSnapshotFormMismatch(mismatch) => f
                .debug_tuple("PriorSnapshotFormMismatch")
                .field(mismatch)
                .finish(),
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::CustodySlotMismatch {
                expected_slots,
                actual_slots,
            } => f
                .debug_struct("CustodySlotMismatch")
                .field("expected_slots", expected_slots)
                .field("actual_slots", actual_slots)
                .finish(),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => f
                .debug_struct("UnexpectedStoreOutput")
                .field("expected_operation", &expected_operation.name())
                .field("actual_operation", &actual_operation.name())
                .finish(),
            Self::SettledSlotDecode(err) => f.debug_tuple("SettledSlotDecode").field(err).finish(),
            Self::RedirectPort(err) => f.debug_tuple("RedirectPort").field(err).finish(),
            Self::ObservationReceipt(err) => {
                f.debug_tuple("ObservationReceipt").field(err).finish()
            }
            Self::EmittedOutputReceipt(err) => {
                f.debug_tuple("EmittedOutputReceipt").field(err).finish()
            }
            Self::OutcomeRecordAssembly(err) => {
                f.debug_tuple("OutcomeRecordAssembly").field(err).finish()
            }
            Self::RefusalSettlement(failure) => {
                f.debug_tuple("RefusalSettlement").field(failure).finish()
            }
        }
    }
}

impl Display for RedirectReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedMember { identifier } => write!(
                f,
                "redirect reconcile failed ({}): unselected member `{}`",
                self.kind().name(),
                identifier.name()
            ),
            Self::ZeroStartTimestamp => write!(
                f,
                "redirect reconcile failed ({}): start timestamp must be nonzero",
                self.kind().name()
            ),
            Self::Acceptance(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::ObservePayload(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::PriorSnapshotFormMismatch(mismatch) => write!(
                f,
                "redirect reconcile failed ({}): declared prior_snapshot present={}, payload prior_snapshot present={}",
                self.kind().name(),
                mismatch.declared_slot_form.is_some(),
                mismatch.payload_snapshot_form.is_some()
            ),
            Self::IdempotencyStore(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::CustodySlotMismatch {
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "redirect reconcile failed ({}): expected {expected_slots} custody slot(s), observed {actual_slots}",
                self.kind().name()
            ),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "redirect reconcile failed ({}): expected store output for `{}`, observed `{}`",
                self.kind().name(),
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::SettledSlotDecode(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::RedirectPort(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::ObservationReceipt(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::EmittedOutputReceipt(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::OutcomeRecordAssembly(err) => write!(
                f,
                "redirect reconcile failed ({}): {err}",
                self.kind().name()
            ),
            Self::RefusalSettlement(failure) => write!(
                f,
                "redirect reconcile failed ({}): {failure}",
                self.kind().name()
            ),
        }
    }
}

impl Error for RedirectReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acceptance(err) => Some(err),
            Self::ObservePayload(err) | Self::ObservationReceipt(err) => Some(err),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::SettledSlotDecode(err) => Some(err.as_ref()),
            Self::RedirectPort(err) => Some(err.as_ref()),
            Self::EmittedOutputReceipt(err) => Some(err.as_ref()),
            Self::OutcomeRecordAssembly(err) => Some(err.as_ref()),
            Self::RefusalSettlement(failure) => Some(failure.as_ref()),
            Self::UnselectedMember { .. }
            | Self::ZeroStartTimestamp
            | Self::PriorSnapshotFormMismatch(_)
            | Self::CustodySlotMismatch { .. }
            | Self::UnexpectedStoreOutput { .. } => None,
        }
    }
}

impl Debug for RedirectReconcileErrorSingleUseSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectReconcileErrorSingleUseSplit")
            .field("error", &self.error)
            .field(
                "unconsumed_single_use_form",
                &self
                    .unconsumed_single_use
                    .as_ref()
                    .map(|wrapper| wrapper.form_descriptor()),
            )
            .finish()
    }
}

impl Display for RedirectSettledSlotDecodeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedOutcomeKind { actual_kind } => write!(
                f,
                "redirect settled slot decode expected output_products outcome kind, observed `{}`",
                actual_kind.name()
            ),
            Self::UnexpectedSlotCount { actual_count } => write!(
                f,
                "redirect settled slot decode expected 1 output slot, observed {actual_count}"
            ),
            Self::UnexpectedSlotIndex { actual_slot_index } => write!(
                f,
                "redirect settled slot decode expected slot index {REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX}, observed {actual_slot_index}"
            ),
            Self::UnexpectedCustodyMode {
                actual_custody_mode,
            } => write!(
                f,
                "redirect settled slot decode expected public_multi_use custody mode, observed `{}`",
                actual_custody_mode.name()
            ),
            Self::EmptySlotPayload => f.write_str("redirect settled slot payload was empty"),
            Self::UnsupportedSlotVersion { unsupported_tag } => write!(
                f,
                "redirect settled slot carried unsupported version tag {unsupported_tag}"
            ),
            Self::SagaRunOriginatingKey => {
                f.write_str("redirect settled slot carried disallowed saga_run originating key")
            }
            Self::TruncatedOrTrailingBytes {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "redirect settled slot byte length mismatch (expected {expected_bytes}, observed {actual_bytes})"
            ),
            Self::Declaration(err) => {
                write!(f, "redirect settled slot declaration error: {err}")
            }
            Self::IdempotencyPrimitive(err) => {
                write!(
                    f,
                    "redirect settled slot idempotency primitive error: {err}"
                )
            }
            Self::DeploymentIdentity(err) => {
                write!(f, "redirect settled slot deployment identity error: {err}")
            }
            Self::MerkleCommitment(err) => {
                write!(f, "redirect settled slot merkle commitment error: {err}")
            }
        }
    }
}

impl Error for RedirectSettledSlotDecodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err.as_ref()),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err.as_ref()),
            Self::MerkleCommitment(err) => Some(err.as_ref()),
            Self::UnexpectedOutcomeKind { .. }
            | Self::UnexpectedSlotCount { .. }
            | Self::UnexpectedSlotIndex { .. }
            | Self::UnexpectedCustodyMode { .. }
            | Self::EmptySlotPayload
            | Self::UnsupportedSlotVersion { .. }
            | Self::SagaRunOriginatingKey
            | Self::TruncatedOrTrailingBytes { .. } => None,
        }
    }
}
