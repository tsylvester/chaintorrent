//! Inspection, replay projection, bounded opaque-source downcasting, and move-only single-use recovery methods on outcomes and errors for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use idempotency_store_port::declaration::ObservedSettlementOutcomeRecord;
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};

use crate::error::{
    MAX_ERROR_SOURCE_CHAIN_DEPTH, RedirectError, RedirectReplayDisposition,
    RedirectReplayedFailureParams,
};

use super::interface::{
    RedirectReconcileOutcome, RedirectReconciledOutput, RedirectSettledObservedState,
};
use super::interface_errors::{
    RedirectReconcileError, RedirectReconcileErrorSingleUseSplit, RedirectRefusalSettlementError,
    RedirectRefusalSettlementFailure,
};
use super::interface_identifiers::{RedirectReconcileErrorKind, RedirectReconcileOutcomeKind};

fn search_source_chain<'a, E: Error + 'static>(
    initial: &'a (dyn Error + 'static),
) -> Option<&'a E> {
    let mut current: Option<&'a (dyn Error + 'static)> = Some(initial);
    let mut remaining_hops = MAX_ERROR_SOURCE_CHAIN_DEPTH;
    while let Some(err) = current {
        if let Some(found) = err.downcast_ref::<E>() {
            return Some(found);
        }
        if remaining_hops == 0 {
            return None;
        }
        remaining_hops = remaining_hops.saturating_sub(1);
        current = err.source();
    }
    None
}

impl RedirectSettledObservedState {
    /// Maps this settled non-output observation onto its narrowed [`RedirectReplayDisposition`].
    #[must_use]
    pub const fn replay_disposition(&self) -> RedirectReplayDisposition {
        match self.settled_outcome.observation().fact_kind() {
            ObservedSettlementFactKind::NoEffectObserved
            | ObservedSettlementFactKind::CounterpartyStateOccupied
            | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled => {
                RedirectReplayDisposition::ValueRefusal
            }
            ObservedSettlementFactKind::RevertedOnServiceState => {
                RedirectReplayDisposition::SettledPostEffectFailure
            }
        }
    }

    /// Projects this settled observation into a data-only `ReplayedFailure` [`RedirectError`] carrying zero single-use wrapper.
    #[must_use]
    pub fn to_replayed_redirect_error(&self) -> RedirectError {
        RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
            disposition: self.replay_disposition(),
            outcome: self.settled_outcome.clone(),
        })
    }

    /// Reports whether a `NoEffectObserved`-released [`SingleUseWrapper`] is held by `self`.
    #[must_use]
    pub const fn has_released_single_use(&self) -> bool {
        self.released_single_use.is_some()
    }

    /// Projects the [`SingleUseFormDescriptor`] metadata of any released single-use wrapper without reading raw bytes.
    #[must_use]
    pub fn released_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.released_single_use
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Projects the [`SecretFormDescriptor`] metadata when any released single-use wrapper is secret-backed.
    #[must_use]
    pub fn released_secret_form(&self) -> Option<SecretFormDescriptor> {
        self.released_single_use
            .as_ref()
            .and_then(|wrapper| wrapper.form_descriptor().secret_form())
    }

    /// Consumes `self` and moves out any released [`SingleUseWrapper`] intact.
    #[must_use]
    pub fn into_released_single_use(self) -> Option<SingleUseWrapper> {
        self.released_single_use
    }
}

impl RedirectReconcileOutcome {
    /// Classifies `self` into its closed [`RedirectReconcileOutcomeKind`].
    #[must_use]
    pub const fn kind(&self) -> RedirectReconcileOutcomeKind {
        match self {
            Self::ReplayedOutput(_) => RedirectReconcileOutcomeKind::ReplayedOutput,
            Self::CommittedHostOutput(_) => RedirectReconcileOutcomeKind::CommittedHostOutput,
            Self::ReExecutedHostOutput(_) => RedirectReconcileOutcomeKind::ReExecutedHostOutput,
            Self::ObservedServiceSettlement(_) => {
                RedirectReconcileOutcomeKind::ObservedServiceSettlement
            }
        }
    }

    /// Borrows the settled [`RedirectReconciledOutput`] on output-bearing outcomes, or `None` on `ObservedServiceSettlement`.
    #[must_use]
    pub fn reconciled_output(&self) -> Option<&RedirectReconciledOutput> {
        match self {
            Self::ReplayedOutput(output)
            | Self::CommittedHostOutput(output)
            | Self::ReExecutedHostOutput(output) => Some(output.as_ref()),
            Self::ObservedServiceSettlement(_) => None,
        }
    }

    /// Borrows the settled [`RedirectSettledObservedState`] on `ObservedServiceSettlement`, or `None` on output arms.
    #[must_use]
    pub fn observed_settlement(&self) -> Option<&RedirectSettledObservedState> {
        match self {
            Self::ObservedServiceSettlement(state) => Some(state.as_ref()),
            Self::ReplayedOutput(_)
            | Self::CommittedHostOutput(_)
            | Self::ReExecutedHostOutput(_) => None,
        }
    }

    /// Reports whether `self` holds a `NoEffectObserved`-released [`SingleUseWrapper`].
    #[must_use]
    pub const fn has_released_single_use(&self) -> bool {
        match self {
            Self::ObservedServiceSettlement(state) => state.has_released_single_use(),
            Self::ReplayedOutput(_)
            | Self::CommittedHostOutput(_)
            | Self::ReExecutedHostOutput(_) => false,
        }
    }

    /// Projects the [`SingleUseFormDescriptor`] metadata of any released single-use wrapper without reading raw bytes.
    #[must_use]
    pub fn released_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::ObservedServiceSettlement(state) => state.released_single_use_form(),
            Self::ReplayedOutput(_)
            | Self::CommittedHostOutput(_)
            | Self::ReExecutedHostOutput(_) => None,
        }
    }

    /// Consumes `self` and moves out any released [`SingleUseWrapper`] intact.
    #[must_use]
    pub fn into_released_single_use(self) -> Option<SingleUseWrapper> {
        match self {
            Self::ObservedServiceSettlement(state) => state.into_released_single_use(),
            Self::ReplayedOutput(_)
            | Self::CommittedHostOutput(_)
            | Self::ReExecutedHostOutput(_) => None,
        }
    }
}

impl RedirectReconcileError {
    /// Classifies `self` into its closed [`RedirectReconcileErrorKind`].
    #[must_use]
    pub const fn kind(&self) -> RedirectReconcileErrorKind {
        match self {
            Self::UnselectedMember { .. } => RedirectReconcileErrorKind::UnselectedMember,
            Self::ZeroStartTimestamp => RedirectReconcileErrorKind::ZeroStartTimestamp,
            Self::Acceptance(_) => RedirectReconcileErrorKind::Acceptance,
            Self::ObservePayload(_) => RedirectReconcileErrorKind::ObservePayload,
            Self::PriorSnapshotFormMismatch(_) => {
                RedirectReconcileErrorKind::PriorSnapshotFormMismatch
            }
            Self::IdempotencyStore(_) => RedirectReconcileErrorKind::IdempotencyStore,
            Self::CustodySlotMismatch { .. } => RedirectReconcileErrorKind::CustodySlotMismatch,
            Self::UnexpectedStoreOutput { .. } => RedirectReconcileErrorKind::UnexpectedStoreOutput,
            Self::SettledSlotDecode(_) => RedirectReconcileErrorKind::SettledSlotDecode,
            Self::RedirectPort(_) => RedirectReconcileErrorKind::RedirectPort,
            Self::ObservationReceipt(_) => RedirectReconcileErrorKind::ObservationReceipt,
            Self::EmittedOutputReceipt(_) => RedirectReconcileErrorKind::EmittedOutputReceipt,
            Self::OutcomeRecordAssembly(_) => RedirectReconcileErrorKind::OutcomeRecordAssembly,
            Self::RefusalSettlement(_) => RedirectReconcileErrorKind::RefusalSettlement,
        }
    }

    /// Borrows the underlying [`RedirectError`] on `RedirectPort` and `RefusalSettlement`.
    #[must_use]
    pub fn redirect_error(&self) -> Option<&RedirectError> {
        match self {
            Self::RedirectPort(err) => Some(err.as_ref()),
            Self::RefusalSettlement(failure) => Some(&failure.redirect_error),
            Self::UnselectedMember { .. }
            | Self::ZeroStartTimestamp
            | Self::Acceptance(_)
            | Self::ObservePayload(_)
            | Self::PriorSnapshotFormMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::CustodySlotMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::SettledSlotDecode(_)
            | Self::ObservationReceipt(_)
            | Self::EmittedOutputReceipt(_)
            | Self::OutcomeRecordAssembly(_) => None,
        }
    }

    /// Borrows the underlying [`IdempotencyStoreError`] on `IdempotencyStore` and `RefusalSettlement`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::RefusalSettlement(failure) => match &failure.settlement_error {
                RedirectRefusalSettlementError::IdempotencyStore(err) => Some(err.as_ref()),
                RedirectRefusalSettlementError::OutcomeRecordAssembly(_)
                | RedirectRefusalSettlementError::UnexpectedStoreOutput { .. }
                | RedirectRefusalSettlementError::ReleasedCustodyMismatch { .. } => None,
            },
            Self::UnselectedMember { .. }
            | Self::ZeroStartTimestamp
            | Self::Acceptance(_)
            | Self::ObservePayload(_)
            | Self::PriorSnapshotFormMismatch(_)
            | Self::CustodySlotMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::SettledSlotDecode(_)
            | Self::RedirectPort(_)
            | Self::ObservationReceipt(_)
            | Self::EmittedOutputReceipt(_)
            | Self::OutcomeRecordAssembly(_) => None,
        }
    }

    /// Borrows the replayed [`ObservedSettlementOutcomeRecord`] when `IdempotencyStore` carries `IdempotencyStoreRefusalDetail::ReplayedFailure`.
    #[must_use]
    pub fn replayed_outcome_record(&self) -> Option<&ObservedSettlementOutcomeRecord> {
        let store_err = match self {
            Self::IdempotencyStore(err) => err.as_ref(),
            Self::UnselectedMember { .. }
            | Self::ZeroStartTimestamp
            | Self::Acceptance(_)
            | Self::ObservePayload(_)
            | Self::PriorSnapshotFormMismatch(_)
            | Self::CustodySlotMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::SettledSlotDecode(_)
            | Self::RedirectPort(_)
            | Self::ObservationReceipt(_)
            | Self::EmittedOutputReceipt(_)
            | Self::OutcomeRecordAssembly(_)
            | Self::RefusalSettlement(_) => return None,
        };
        match store_err.refusal_detail() {
            Some(IdempotencyStoreRefusalDetail::ReplayedFailure(record)) => Some(record.as_ref()),
            Some(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
                | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
            )
            | None => None,
        }
    }

    /// Traverses `Error::source` chains up to [`MAX_ERROR_SOURCE_CHAIN_DEPTH`] hops (inspecting both `redirect_error` and `settlement_error` on `RefusalSettlement`) to downcast an opaque member or upstream error by reference.
    #[must_use]
    pub fn find_source_in_chain<E: Error + 'static>(&self) -> Option<&E> {
        if let Some(found) = search_source_chain::<E>(self) {
            return Some(found);
        }
        match self {
            Self::RefusalSettlement(failure) => {
                if let Some(found) = search_source_chain::<E>(&failure.redirect_error) {
                    return Some(found);
                }
                search_source_chain::<E>(&failure.settlement_error)
            }
            Self::UnselectedMember { .. }
            | Self::ZeroStartTimestamp
            | Self::Acceptance(_)
            | Self::ObservePayload(_)
            | Self::PriorSnapshotFormMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::CustodySlotMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::SettledSlotDecode(_)
            | Self::RedirectPort(_)
            | Self::ObservationReceipt(_)
            | Self::EmittedOutputReceipt(_)
            | Self::OutcomeRecordAssembly(_) => None,
        }
    }

    /// Reports whether `self` carries an unconsumed move-only [`SingleUseWrapper`] on `RedirectPort` or `RefusalSettlement`.
    #[must_use]
    pub fn has_unconsumed_single_use(&self) -> bool {
        self.redirect_error()
            .is_some_and(RedirectError::has_unconsumed_single_use)
    }

    /// Projects the [`SingleUseFormDescriptor`] metadata of any unconsumed single-use wrapper without reading raw bytes.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.redirect_error()
            .and_then(RedirectError::unconsumed_single_use_form)
    }

    /// Projects the [`SecretFormDescriptor`] metadata when any unconsumed single-use wrapper is secret-backed.
    #[must_use]
    pub fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor> {
        self.redirect_error()
            .and_then(RedirectError::unconsumed_secret_form)
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseWrapper`] intact.
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper> {
        match self {
            Self::RedirectPort(err) => err.into_unconsumed_single_use(),
            Self::RefusalSettlement(failure) => failure.redirect_error.into_unconsumed_single_use(),
            Self::UnselectedMember { .. }
            | Self::ZeroStartTimestamp
            | Self::Acceptance(_)
            | Self::ObservePayload(_)
            | Self::PriorSnapshotFormMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::CustodySlotMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::SettledSlotDecode(_)
            | Self::ObservationReceipt(_)
            | Self::EmittedOutputReceipt(_)
            | Self::OutcomeRecordAssembly(_) => None,
        }
    }

    /// Consumes `self`, extracting any unconsumed [`SingleUseWrapper`] by move while preserving the outer [`RedirectReconcileError`] intact.
    #[must_use]
    pub fn take_unconsumed_single_use(self) -> RedirectReconcileErrorSingleUseSplit {
        match self {
            Self::RedirectPort(err) => {
                let split = err.take_unconsumed_single_use();
                RedirectReconcileErrorSingleUseSplit {
                    error: Self::RedirectPort(Box::new(split.error)),
                    unconsumed_single_use: split.unconsumed_single_use,
                }
            }
            Self::RefusalSettlement(failure) => {
                let RedirectRefusalSettlementFailure {
                    redirect_error,
                    settlement_error,
                } = *failure;
                let split = redirect_error.take_unconsumed_single_use();
                RedirectReconcileErrorSingleUseSplit {
                    error: Self::RefusalSettlement(Box::new(RedirectRefusalSettlementFailure {
                        redirect_error: split.error,
                        settlement_error,
                    })),
                    unconsumed_single_use: split.unconsumed_single_use,
                }
            }
            other @ (Self::UnselectedMember { .. }
            | Self::ZeroStartTimestamp
            | Self::Acceptance(_)
            | Self::ObservePayload(_)
            | Self::PriorSnapshotFormMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::CustodySlotMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::SettledSlotDecode(_)
            | Self::ObservationReceipt(_)
            | Self::EmittedOutputReceipt(_)
            | Self::OutcomeRecordAssembly(_)) => RedirectReconcileErrorSingleUseSplit {
                error: other,
                unconsumed_single_use: None,
            },
        }
    }
}
