//! [`ChainRefusalDetail`] projections, move-only [`ChainRecoveredSingleUseInput`] and [`ChainSingleUseRecoverySlotError`] custody, and post-admission proof constructors ([`ChainFailureOutcomeRecord`], [`ChainMismatchedFingerprints`], [`ChainVerifiedScopeRejection`]) for [`super`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, SettlementOutcomeEnvelope, SettlementOutcomeKind, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{ChainAccessScope, ChainInputSlot};
use crate::ledger_views::ChainIdentifier;

use super::interface::{ChainErrorInvariantViolation, ChainRefusalKind, ChainSafeRecoveryAction};
use super::interface_chain_error::{
    ChainAccessScopeTarget, ChainFailureOutcomeRecord, ChainFailureOutcomeRecordConstructorParams,
    ChainFailureOutcomeRecordTryNewReturn, ChainMismatchedFingerprints,
    ChainMismatchedFingerprintsConstructorParams, ChainMismatchedFingerprintsTryNewReturn,
    ChainRecoveredSingleUseInput, ChainRecoveredSingleUseInputConstructorParams,
    ChainRecoveredSingleUseInputTryNewReturn, ChainRefusalDetail, ChainSingleUseRecoverySlotError,
    ChainValidRecoveredSingleUseParams, ChainVerifiedScopeRejection,
    ChainVerifiedScopeRejectionConstructorParams, ChainVerifiedScopeRejectionParts,
    ChainVerifiedScopeRejectionTryNewReturn, InternalInvariantCheckReturn,
    ValidatedChainErrorCheck,
};

pub(super) fn validate_scope_rejection(
    active_scope: &ChainAccessScope,
    target: &ChainAccessScopeTarget,
) -> InternalInvariantCheckReturn {
    let expected_form = active_scope.chain_identifier().principal_form();
    let rejected = match target {
        ChainAccessScopeTarget::DisallowedOperation(op) => !active_scope.admits_operation(*op),
        ChainAccessScopeTarget::DisallowedContract {
            contract,
            registry_contract,
            adapter_registry_contract,
        } => {
            if contract.form_descriptor() != expected_form
                || registry_contract.form_descriptor() != expected_form
                || adapter_registry_contract.form_descriptor() != expected_form
            {
                return Err(ChainErrorInvariantViolation::AccessScopeTargetAlreadyAdmitted);
            }
            !active_scope.admits_contract(contract, registry_contract, adapter_registry_contract)
        }
        ChainAccessScopeTarget::DisallowedNamespace(namespace) => {
            !active_scope.admits_namespace(namespace)
        }
        ChainAccessScopeTarget::ArchiveHistoryDisabled => {
            !active_scope.permits_archive_history_reads()
        }
    };
    if rejected {
        Ok(ValidatedChainErrorCheck)
    } else {
        Err(ChainErrorInvariantViolation::AccessScopeTargetAlreadyAdmitted)
    }
}

impl ChainRefusalDetail {
    /// Projects the closed [`ChainRefusalKind`] classifying `self`.
    #[must_use]
    pub const fn refusal_kind(&self) -> ChainRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => ChainRefusalKind::ReceiptForm,
            Self::UnselectedIdentifier { .. } => ChainRefusalKind::UnselectedMember,
            Self::ReplayedFailure { .. } => ChainRefusalKind::ReplayedOutcome,
            Self::LiveLeaseConflict { .. } => ChainRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch { .. } => ChainRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput { .. } => ChainRefusalKind::AlreadyClaimedOutput,
            Self::AccessScopeViolation { .. } => ChainRefusalKind::AccessScopeViolation,
            Self::QuorumVerification(_) => ChainRefusalKind::QuorumVerification,
        }
    }

    /// Projects the actionable, bypass-free [`ChainSafeRecoveryAction`] for `self` (`XA-04`, `XA-06`).
    #[must_use]
    pub fn recovery_action(&self) -> ChainSafeRecoveryAction {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::AccessScopeViolation { .. } => {
                ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
            }
            Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::AlreadyClaimedSingleUseOutput { .. } => {
                ChainSafeRecoveryAction::ReconcileIdempotencyRecord
            }
            Self::QuorumVerification(quorum) => quorum.recovery_action(),
        }
    }
}

impl ChainRecoveredSingleUseInput {
    /// Validates that `params.input_slot` admits borrowed single-use inspection, returning `params.wrapper` by move inside [`ChainSingleUseRecoverySlotError`] on refusal.
    pub fn try_new(
        params: ChainRecoveredSingleUseInputConstructorParams,
    ) -> ChainRecoveredSingleUseInputTryNewReturn {
        if !params.input_slot.accepts_borrowed_single_use_inspection() {
            return Err(ChainSingleUseRecoverySlotError {
                rejected_slot: params.input_slot,
                unconsumed: params.wrapper,
            });
        }
        Ok(Self {
            input_slot: params.input_slot,
            wrapper: params.wrapper,
        })
    }

    /// Infallibly constructs [`ChainRecoveredSingleUseInput`] from [`ChainValidRecoveredSingleUseParams`] with zero runtime checks.
    #[must_use]
    pub fn from_valid(params: ChainValidRecoveredSingleUseParams) -> Self {
        Self {
            input_slot: params.input_slot.into_input_slot(),
            wrapper: params.wrapper,
        }
    }

    /// Validated single-use-eligible [`ChainInputSlot`].
    #[must_use]
    pub const fn input_slot(&self) -> ChainInputSlot {
        self.input_slot
    }

    /// Closed [`SingleUseFormDescriptor`] of the carried [`SingleUseWrapper`] without exposing raw bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Borrows the carried [`SingleUseWrapper`].
    #[must_use]
    pub const fn wrapper(&self) -> &SingleUseWrapper {
        &self.wrapper
    }

    /// Consumes `self` by value, recovering the unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_wrapper(self) -> SingleUseWrapper {
        self.wrapper
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainRecoveredSingleUseInput {
    fn eq(&self, other: &Self) -> bool {
        self.input_slot == other.input_slot && self.wrapper == other.wrapper
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainRecoveredSingleUseInput {}

impl ChainSingleUseRecoverySlotError {
    /// Rejected [`ChainInputSlot`] that does not accept borrowed single-use artifacts.
    #[must_use]
    pub const fn rejected_slot(&self) -> ChainInputSlot {
        self.rejected_slot
    }

    /// Closed [`SingleUseFormDescriptor`] of the returned unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub const fn unconsumed_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.unconsumed.form_descriptor()
    }

    /// Consumes `self` by value, returning the unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseWrapper {
        self.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainSingleUseRecoverySlotError {
    fn eq(&self, other: &Self) -> bool {
        self.rejected_slot == other.rejected_slot && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainSingleUseRecoverySlotError {}

impl ChainFailureOutcomeRecord {
    /// Validates that `params.outcome` carries [`SettlementOutcomeKind::ObservedServiceSettlement`] (never `OutputProducts`).
    pub fn try_new(
        params: ChainFailureOutcomeRecordConstructorParams,
    ) -> ChainFailureOutcomeRecordTryNewReturn {
        match params.outcome.outcome_kind() {
            SettlementOutcomeKind::ObservedServiceSettlement => Ok(Self {
                outcome: params.outcome,
            }),
            SettlementOutcomeKind::OutputProducts => {
                Err(ChainErrorInvariantViolation::ReplayedFailureCarriesOutputProducts)
            }
        }
    }

    /// Borrows the validated `ObservedServiceSettlement` [`SettlementOutcomeEnvelope`].
    #[must_use]
    pub const fn outcome(&self) -> &SettlementOutcomeEnvelope {
        &self.outcome
    }

    /// Consumes `self`, returning the validated [`SettlementOutcomeEnvelope`].
    #[must_use]
    pub fn into_outcome(self) -> SettlementOutcomeEnvelope {
        self.outcome
    }
}

impl ChainMismatchedFingerprints {
    /// Validates that `recorded_fingerprint != presented_fingerprint`.
    pub fn try_new(
        params: ChainMismatchedFingerprintsConstructorParams,
    ) -> ChainMismatchedFingerprintsTryNewReturn {
        if params.recorded_fingerprint == params.presented_fingerprint {
            return Err(ChainErrorInvariantViolation::KeyPayloadFingerprintsIdentical);
        }
        Ok(Self {
            idempotency_key: params.idempotency_key,
            recorded_fingerprint: params.recorded_fingerprint,
            presented_fingerprint: params.presented_fingerprint,
        })
    }

    /// Stage idempotency key that observed the mismatch.
    #[must_use]
    pub const fn idempotency_key(&self) -> StageIdempotencyKey {
        self.idempotency_key
    }

    /// Recorded payload fingerprint.
    #[must_use]
    pub const fn recorded_fingerprint(&self) -> InputFingerprint {
        self.recorded_fingerprint
    }

    /// Differing presented payload fingerprint.
    #[must_use]
    pub const fn presented_fingerprint(&self) -> InputFingerprint {
        self.presented_fingerprint
    }
}

impl ChainVerifiedScopeRejection {
    /// Validates principal-width alignment and confirms `params.active_scope` rejects `params.target`.
    pub fn try_new(
        params: ChainVerifiedScopeRejectionConstructorParams,
    ) -> ChainVerifiedScopeRejectionTryNewReturn {
        validate_scope_rejection(&params.active_scope, &params.target)?;
        Ok(Self {
            active_scope: params.active_scope,
            target: params.target,
        })
    }

    /// Owning chain member derived from `active_scope`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.active_scope.chain_identifier()
    }

    /// Borrows the active [`ChainAccessScope`].
    #[must_use]
    pub const fn active_scope(&self) -> &ChainAccessScope {
        &self.active_scope
    }

    /// Borrows the rejected [`ChainAccessScopeTarget`].
    #[must_use]
    pub const fn target(&self) -> &ChainAccessScopeTarget {
        &self.target
    }

    /// Consumes `self`, returning [`ChainVerifiedScopeRejectionParts`].
    #[must_use]
    pub fn into_parts(self) -> ChainVerifiedScopeRejectionParts {
        ChainVerifiedScopeRejectionParts {
            active_scope: self.active_scope,
            target: self.target,
        }
    }
}
