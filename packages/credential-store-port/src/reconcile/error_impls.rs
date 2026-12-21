//! Recovery classification, upstream borrows, opaque member downcasting, and gated unconsumed-input recovery for [`FencedCredentialStoreError`] and [`CredentialStoreReconcileError`] in [`super`].

use std::error::Error;

use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
};

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::error::{
    CredentialStoreDisposition, CredentialStoreError, CredentialStoreUnconsumedInputs,
};

use super::interface::{
    CredentialStoreReconcileError, CredentialStoreReconcileRecoveryClassification,
    FencedCredentialStoreError, FencedCredentialStoreErrorParams,
};

impl FencedCredentialStoreError {
    /// Seals `params.error` while clamping `unconsumed_inputs_releasable` to `false` unless `params.error.disposition() == CredentialStoreDisposition::ValueRefusal`.
    #[must_use]
    pub fn new(params: FencedCredentialStoreErrorParams) -> Self {
        let releasable = params.unconsumed_inputs_releasable
            && params.error.disposition() == CredentialStoreDisposition::ValueRefusal;
        Self {
            error: params.error,
            unconsumed_inputs_releasable: releasable,
        }
    }

    /// Borrows the underlying concrete-independent [`CredentialStoreError`].
    #[must_use]
    pub const fn error(&self) -> &CredentialStoreError {
        &self.error
    }

    /// Reports whether unconsumed wrappers may be extracted by move without duplicating unsettled durable store custody.
    #[must_use]
    pub const fn unconsumed_inputs_releasable(&self) -> bool {
        self.unconsumed_inputs_releasable
    }

    /// Reports whether this fenced error both permits release and carries at least one unconsumed wrapper.
    #[must_use]
    pub const fn has_releasable_unconsumed_inputs(&self) -> bool {
        self.unconsumed_inputs_releasable && self.error.has_unconsumed_inputs()
    }

    /// Moves out unconsumed wrappers solely when [`Self::unconsumed_inputs_releasable`] is `true`, otherwise dropping and zeroizing `self.error` in place and returning an empty bundle.
    #[must_use]
    pub fn into_releasable_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        if self.unconsumed_inputs_releasable {
            self.error.into_unconsumed_inputs()
        } else {
            drop(self.error);
            CredentialStoreUnconsumedInputs::empty()
        }
    }
}

const fn classify_idempotency_store_error(
    err: &IdempotencyStoreError,
) -> CredentialStoreReconcileRecoveryClassification {
    match err.refusal_kind() {
        Some(IdempotencyStoreRefusalKind::ReceiptFormRefusal) => match err.disposition() {
            IdempotencyStoreDisposition::ValueRefusal
            | IdempotencyStoreDisposition::PreEffectFailure => {
                CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                CredentialStoreReconcileRecoveryClassification::EscalateToOperator
            }
        },
        Some(
            IdempotencyStoreRefusalKind::UnselectedIdentifier
            | IdempotencyStoreRefusalKind::KeyPayloadMismatch
            | IdempotencyStoreRefusalKind::RecordNotFound
            | IdempotencyStoreRefusalKind::RecordNotSettled
            | IdempotencyStoreRefusalKind::RecordAlreadySettled
            | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
        ) => CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions,
        Some(
            IdempotencyStoreRefusalKind::LiveLeaseConflict
            | IdempotencyStoreRefusalKind::SupersededFencingToken
            | IdempotencyStoreRefusalKind::LeaseLapsed,
        ) => CredentialStoreReconcileRecoveryClassification::RetryAfterLeaseOrKeystoreRecovery,
        Some(IdempotencyStoreRefusalKind::ReplayedFailure) => {
            CredentialStoreReconcileRecoveryClassification::DurablySettledObservedFailure
        }
        None => match err.disposition() {
            IdempotencyStoreDisposition::ValueRefusal => {
                CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
            }
            IdempotencyStoreDisposition::PreEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                CredentialStoreReconcileRecoveryClassification::RetryAfterLeaseOrKeystoreRecovery
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                CredentialStoreReconcileRecoveryClassification::EscalateToOperator
            }
        },
    }
}

const fn classify_credential_store_error(
    err: &CredentialStoreError,
) -> CredentialStoreReconcileRecoveryClassification {
    match err.disposition() {
        CredentialStoreDisposition::ValueRefusal => {
            CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
        }
        CredentialStoreDisposition::PreEffectFailure
        | CredentialStoreDisposition::AmbiguousInFlightFailure => {
            CredentialStoreReconcileRecoveryClassification::RetryAfterLeaseOrKeystoreRecovery
        }
        CredentialStoreDisposition::SettledPostEffectFailure => {
            CredentialStoreReconcileRecoveryClassification::EscalateToOperator
        }
    }
}

impl CredentialStoreReconcileError {
    /// Deterministically classifies this reconciliation error for `plan-orchestrator` routing without wildcard arms.
    #[must_use]
    pub const fn recovery_classification(&self) -> CredentialStoreReconcileRecoveryClassification {
        match self {
            Self::ZeroCallStartTimestamp
            | Self::CallStartPrecedesStageKeyIssue { .. }
            | Self::NonIrreversibleOperation { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::UnselectedCredentialStoreMember { .. }
            | Self::RegisteredMemberIdentifierMismatch { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::Acceptance(_) => {
                CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
            }
            Self::IdempotencyStore(err) => classify_idempotency_store_error(err),
            Self::CredentialStore(fenced) => classify_credential_store_error(fenced.error()),
            Self::SettledObservedConflict(_) => {
                CredentialStoreReconcileRecoveryClassification::DurablySettledObservedFailure
            }
            Self::UnexpectedIdempotencyStoreOutput { .. }
            | Self::IncompatibleSettledOutcomeRecord(_)
            | Self::OutcomeRecordAssembly(_)
            | Self::SlotInspectionIdentityMismatch(_)
            | Self::ObservedSlotFencingConflict(_)
            | Self::InvalidCustodiedInputs { .. }
            | Self::CustodiedWrapperConformance(_)
            | Self::EmittedOutputVerification(_) => {
                CredentialStoreReconcileRecoveryClassification::EscalateToOperator
            }
        }
    }

    /// Reports whether this error requires routing to `operator-escalation-port`.
    #[must_use]
    pub const fn requires_operator_escalation(&self) -> bool {
        self.recovery_classification()
            .requires_operator_escalation()
    }

    /// Reports whether this error represents an already durably settled observed failure.
    #[must_use]
    pub const fn is_durably_settled_failure(&self) -> bool {
        self.recovery_classification().is_durably_settled_failure()
    }

    /// Borrows the boxed [`CredentialStoreCompositionRefusal`] on [`Self::Acceptance`].
    #[must_use]
    pub fn acceptance_refusal(&self) -> Option<&CredentialStoreCompositionRefusal> {
        match self {
            Self::Acceptance(refusal) => Some(refusal),
            Self::ZeroCallStartTimestamp
            | Self::CallStartPrecedesStageKeyIssue { .. }
            | Self::NonIrreversibleOperation { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::UnselectedCredentialStoreMember { .. }
            | Self::RegisteredMemberIdentifierMismatch { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::IdempotencyStore(_)
            | Self::UnexpectedIdempotencyStoreOutput { .. }
            | Self::IncompatibleSettledOutcomeRecord(_)
            | Self::OutcomeRecordAssembly(_)
            | Self::CredentialStore(_)
            | Self::SlotInspectionIdentityMismatch(_)
            | Self::ObservedSlotFencingConflict(_)
            | Self::SettledObservedConflict(_)
            | Self::InvalidCustodiedInputs { .. }
            | Self::CustodiedWrapperConformance(_)
            | Self::EmittedOutputVerification(_) => None,
        }
    }

    /// Borrows the boxed [`IdempotencyStoreError`] on [`Self::IdempotencyStore`].
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(err),
            Self::ZeroCallStartTimestamp
            | Self::CallStartPrecedesStageKeyIssue { .. }
            | Self::NonIrreversibleOperation { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::UnselectedCredentialStoreMember { .. }
            | Self::RegisteredMemberIdentifierMismatch { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::Acceptance(_)
            | Self::UnexpectedIdempotencyStoreOutput { .. }
            | Self::IncompatibleSettledOutcomeRecord(_)
            | Self::OutcomeRecordAssembly(_)
            | Self::CredentialStore(_)
            | Self::SlotInspectionIdentityMismatch(_)
            | Self::ObservedSlotFencingConflict(_)
            | Self::SettledObservedConflict(_)
            | Self::InvalidCustodiedInputs { .. }
            | Self::CustodiedWrapperConformance(_)
            | Self::EmittedOutputVerification(_) => None,
        }
    }

    /// Borrows the underlying [`CredentialStoreError`] inside [`Self::CredentialStore`].
    #[must_use]
    pub fn credential_store_error(&self) -> Option<&CredentialStoreError> {
        match self {
            Self::CredentialStore(fenced) => Some(fenced.error()),
            Self::ZeroCallStartTimestamp
            | Self::CallStartPrecedesStageKeyIssue { .. }
            | Self::NonIrreversibleOperation { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::UnselectedCredentialStoreMember { .. }
            | Self::RegisteredMemberIdentifierMismatch { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::Acceptance(_)
            | Self::IdempotencyStore(_)
            | Self::UnexpectedIdempotencyStoreOutput { .. }
            | Self::IncompatibleSettledOutcomeRecord(_)
            | Self::OutcomeRecordAssembly(_)
            | Self::SlotInspectionIdentityMismatch(_)
            | Self::ObservedSlotFencingConflict(_)
            | Self::SettledObservedConflict(_)
            | Self::InvalidCustodiedInputs { .. }
            | Self::CustodiedWrapperConformance(_)
            | Self::EmittedOutputVerification(_) => None,
        }
    }

    /// Downcasts an opaque member error carried inside [`Self::IdempotencyStore`] to `&E`.
    #[must_use]
    pub fn downcast_idempotency_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.idempotency_store_error()
            .and_then(IdempotencyStoreError::downcast_member_source::<E>)
    }

    /// Downcasts an opaque member error carried inside [`Self::CredentialStore`] to `&E`.
    #[must_use]
    pub fn downcast_credential_store_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.credential_store_error()
            .and_then(CredentialStoreError::member_source_as::<E>)
    }

    /// Reports whether this error carries releasable unconsumed single-use or secret wrappers.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        match self {
            Self::CredentialStore(fenced) => fenced.has_releasable_unconsumed_inputs(),
            Self::ZeroCallStartTimestamp
            | Self::CallStartPrecedesStageKeyIssue { .. }
            | Self::NonIrreversibleOperation { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::UnselectedCredentialStoreMember { .. }
            | Self::RegisteredMemberIdentifierMismatch { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::Acceptance(_)
            | Self::IdempotencyStore(_)
            | Self::UnexpectedIdempotencyStoreOutput { .. }
            | Self::IncompatibleSettledOutcomeRecord(_)
            | Self::OutcomeRecordAssembly(_)
            | Self::SlotInspectionIdentityMismatch(_)
            | Self::ObservedSlotFencingConflict(_)
            | Self::SettledObservedConflict(_)
            | Self::InvalidCustodiedInputs { .. }
            | Self::CustodiedWrapperConformance(_)
            | Self::EmittedOutputVerification(_) => false,
        }
    }

    /// Consumes this error, moving out unconsumed wrappers solely on settled-no-effect `ValueRefusal` [`Self::CredentialStore`] errors and zeroizing/returning empty otherwise.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        match self {
            Self::CredentialStore(fenced) => fenced.into_releasable_unconsumed_inputs(),
            Self::ZeroCallStartTimestamp
            | Self::CallStartPrecedesStageKeyIssue { .. }
            | Self::NonIrreversibleOperation { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::UnselectedCredentialStoreMember { .. }
            | Self::RegisteredMemberIdentifierMismatch { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::Acceptance(_)
            | Self::IdempotencyStore(_)
            | Self::UnexpectedIdempotencyStoreOutput { .. }
            | Self::IncompatibleSettledOutcomeRecord(_)
            | Self::OutcomeRecordAssembly(_)
            | Self::SlotInspectionIdentityMismatch(_)
            | Self::ObservedSlotFencingConflict(_)
            | Self::SettledObservedConflict(_)
            | Self::InvalidCustodiedInputs { .. }
            | Self::CustodiedWrapperConformance(_)
            | Self::EmittedOutputVerification(_) => CredentialStoreUnconsumedInputs::empty(),
        }
    }
}
