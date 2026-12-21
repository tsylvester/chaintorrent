//! Inspection, store-settlement posture, operator escalation, safe recovery action, opaque CAS and store member-source downcasting, single-use recovery split, and `test-support` outer equality implementations for [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
};

use crate::error::{CasDisposition, CasError, CasRecoveryAction};

use super::interface::{
    CasReconcileError, CasReconcileErrorRecoverySplit, CasReconcileFailureKind,
    CasReconcileRetryInputRefusal, CasReconcileUnresolvedCause,
};

const fn store_error_recovery_action(store_error: &IdempotencyStoreError) -> CasRecoveryAction {
    match store_error.refusal_kind() {
        Some(
            IdempotencyStoreRefusalKind::LiveLeaseConflict
            | IdempotencyStoreRefusalKind::SupersededFencingToken
            | IdempotencyStoreRefusalKind::LeaseLapsed
            | IdempotencyStoreRefusalKind::RecordNotSettled,
        ) => CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey,
        Some(IdempotencyStoreRefusalKind::KeyPayloadMismatch) => {
            CasRecoveryAction::IssueFreshIdempotencyKeyForDistinctPayload
        }
        Some(
            IdempotencyStoreRefusalKind::ReplayedFailure
            | IdempotencyStoreRefusalKind::RecordAlreadySettled
            | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
        ) => CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate,
        Some(
            IdempotencyStoreRefusalKind::UnselectedIdentifier
            | IdempotencyStoreRefusalKind::ReceiptFormRefusal
            | IdempotencyStoreRefusalKind::RecordNotFound,
        ) => CasRecoveryAction::VerifyPlanAndMemberWiring,
        None => match store_error.disposition() {
            IdempotencyStoreDisposition::ValueRefusal
            | IdempotencyStoreDisposition::PreEffectFailure => {
                CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
            }
            IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey
            }
        },
    }
}

impl CasReconcileError {
    /// Classifies this reconciliation error into its closed [`CasReconcileFailureKind`].
    #[must_use]
    pub const fn kind(&self) -> CasReconcileFailureKind {
        match self {
            Self::UnselectedCasMember { .. } => CasReconcileFailureKind::UnselectedCasMember,
            Self::UnselectedStoreMember { .. } => CasReconcileFailureKind::UnselectedStoreMember,
            Self::ZeroObservationTimestamp => CasReconcileFailureKind::ZeroObservationTimestamp,
            Self::SagaRunScopeRejected => CasReconcileFailureKind::SagaRunScopeRejected,
            Self::ReadOnlyOperationRejected { .. } => {
                CasReconcileFailureKind::ReadOnlyOperationRejected
            }
            Self::CasAcceptance(_) => CasReconcileFailureKind::CasAcceptance,
            Self::StoreHolderPermissionMissing { .. } => {
                CasReconcileFailureKind::StoreHolderPermissionMissing
            }
            Self::UnsupportedStoreRecordVersion { .. } => {
                CasReconcileFailureKind::UnsupportedStoreRecordVersion
            }
            Self::RetryInputMismatch(_) => CasReconcileFailureKind::RetryInputMismatch,
            Self::IdempotencyStore(_) => CasReconcileFailureKind::IdempotencyStore,
            Self::UnexpectedStoreOutputArm { .. } => {
                CasReconcileFailureKind::UnexpectedStoreOutputArm
            }
            Self::ReclaimedRecordViolation(_) => CasReconcileFailureKind::ReclaimedRecordViolation,
            Self::SettledCasFailure(_) => CasReconcileFailureKind::SettledCasFailure,
            Self::UnresolvedInFlight(_) => CasReconcileFailureKind::UnresolvedInFlight,
        }
    }

    /// Returns `true` exclusively when the stage record is durably settled in the idempotency store (`SettledCasFailure` or store `ReplayedFailure` / `RecordAlreadySettled`).
    #[must_use]
    pub const fn is_settled_in_store(&self) -> bool {
        match self {
            Self::SettledCasFailure(_) => true,
            Self::IdempotencyStore(store_error) => matches!(
                store_error.refusal_kind(),
                Some(
                    IdempotencyStoreRefusalKind::ReplayedFailure
                        | IdempotencyStoreRefusalKind::RecordAlreadySettled
                )
            ),
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::RetryInputMismatch(_)
            | Self::UnexpectedStoreOutputArm { .. }
            | Self::ReclaimedRecordViolation(_)
            | Self::UnresolvedInFlight(_) => false,
        }
    }

    /// Reports whether this error requires operator escalation (`UnexpectedStoreOutputArm`, `ReclaimedRecordViolation`, `SettledCasFailure` with `SettledPostEffectFailure`, and `UnresolvedInFlight` except `SettlementStoreCall` carrying `SupersededFencingToken` or `LiveLeaseConflict`).
    #[must_use]
    pub const fn requires_operator_escalation(&self) -> bool {
        match self {
            Self::UnexpectedStoreOutputArm { .. } | Self::ReclaimedRecordViolation(_) => true,
            Self::SettledCasFailure(settled) => matches!(
                settled.cas_error.disposition(),
                CasDisposition::SettledPostEffectFailure
            ),
            Self::UnresolvedInFlight(unresolved) => match &unresolved.cause {
                CasReconcileUnresolvedCause::SettlementStoreCall(store_error) => !matches!(
                    store_error.refusal_kind(),
                    Some(
                        IdempotencyStoreRefusalKind::SupersededFencingToken
                            | IdempotencyStoreRefusalKind::LiveLeaseConflict
                    )
                ),
                CasReconcileUnresolvedCause::CasExecution(_)
                | CasReconcileUnresolvedCause::EmittedOperationMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedOutputSlotFormsMismatch { .. }
                | CasReconcileUnresolvedCause::SettledFencingTokenMismatch { .. }
                | CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional
                | CasReconcileUnresolvedCause::EmittedRootMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedReceiptValidation(_)
                | CasReconcileUnresolvedCause::OutcomeEncoding(_)
                | CasReconcileUnresolvedCause::OutcomeRecordBuild(_)
                | CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(_)
                | CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm { .. } => true,
            },
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::RetryInputMismatch(_)
            | Self::IdempotencyStore(_) => false,
        }
    }

    /// Projects the deterministic safe [`CasRecoveryAction`] across all `14` reconciliation error arms (`XA-04`).
    #[must_use]
    pub fn recovery_action(&self) -> CasRecoveryAction {
        match self {
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. } => {
                CasRecoveryAction::VerifyPlanAndMemberWiring
            }
            Self::RetryInputMismatch(refusal) => match refusal.as_ref() {
                CasReconcileRetryInputRefusal::PreDecodeRefusal(detail) => {
                    detail.into_refusal_detail().recovery_action()
                }
                CasReconcileRetryInputRefusal::OperationMismatch { .. }
                | CasReconcileRetryInputRefusal::SlotFormsMismatch { .. }
                | CasReconcileRetryInputRefusal::TargetRootDecode(_)
                | CasReconcileRetryInputRefusal::TargetRootMismatch { .. } => {
                    CasRecoveryAction::VerifyPlanAndMemberWiring
                }
            },
            Self::IdempotencyStore(store_error) => store_error_recovery_action(store_error),
            Self::UnexpectedStoreOutputArm { .. } | Self::ReclaimedRecordViolation(_) => {
                CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
            }
            Self::SettledCasFailure(settled) => settled.cas_error.recovery_action(),
            Self::UnresolvedInFlight(unresolved) => match &unresolved.cause {
                CasReconcileUnresolvedCause::CasExecution(cas_error) => cas_error.recovery_action(),
                CasReconcileUnresolvedCause::SettlementStoreCall(store_error) => {
                    store_error_recovery_action(store_error)
                }
                CasReconcileUnresolvedCause::EmittedOperationMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedOutputSlotFormsMismatch { .. }
                | CasReconcileUnresolvedCause::SettledFencingTokenMismatch { .. }
                | CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional
                | CasReconcileUnresolvedCause::EmittedRootMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedReceiptValidation(_)
                | CasReconcileUnresolvedCause::OutcomeEncoding(_)
                | CasReconcileUnresolvedCause::OutcomeRecordBuild(_)
                | CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(_)
                | CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm { .. } => {
                    CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
                }
            },
        }
    }

    /// Borrows the inner [`CasError`] when carried by `SettledCasFailure` or `UnresolvedInFlight(CasExecution)`.
    #[must_use]
    pub fn cas_error(&self) -> Option<&CasError> {
        match self {
            Self::SettledCasFailure(settled) => Some(&settled.cas_error),
            Self::UnresolvedInFlight(unresolved) => match &unresolved.cause {
                CasReconcileUnresolvedCause::CasExecution(cas_error) => Some(cas_error.as_ref()),
                CasReconcileUnresolvedCause::EmittedOperationMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedOutputSlotFormsMismatch { .. }
                | CasReconcileUnresolvedCause::SettledFencingTokenMismatch { .. }
                | CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional
                | CasReconcileUnresolvedCause::EmittedRootMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedReceiptValidation(_)
                | CasReconcileUnresolvedCause::OutcomeEncoding(_)
                | CasReconcileUnresolvedCause::OutcomeRecordBuild(_)
                | CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(_)
                | CasReconcileUnresolvedCause::SettlementStoreCall(_)
                | CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm { .. } => None,
            },
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::RetryInputMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::UnexpectedStoreOutputArm { .. }
            | Self::ReclaimedRecordViolation(_) => None,
        }
    }

    /// Borrows the inner [`IdempotencyStoreError`] when carried by `IdempotencyStore` or `UnresolvedInFlight(SettlementStoreCall)`.
    #[must_use]
    pub fn store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(store_error) => Some(store_error.as_ref()),
            Self::UnresolvedInFlight(unresolved) => match &unresolved.cause {
                CasReconcileUnresolvedCause::SettlementStoreCall(store_error) => {
                    Some(store_error.as_ref())
                }
                CasReconcileUnresolvedCause::CasExecution(_)
                | CasReconcileUnresolvedCause::EmittedOperationMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedOutputSlotFormsMismatch { .. }
                | CasReconcileUnresolvedCause::SettledFencingTokenMismatch { .. }
                | CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional
                | CasReconcileUnresolvedCause::EmittedRootMismatch { .. }
                | CasReconcileUnresolvedCause::EmittedReceiptValidation(_)
                | CasReconcileUnresolvedCause::OutcomeEncoding(_)
                | CasReconcileUnresolvedCause::OutcomeRecordBuild(_)
                | CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(_)
                | CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm { .. } => None,
            },
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::RetryInputMismatch(_)
            | Self::UnexpectedStoreOutputArm { .. }
            | Self::ReclaimedRecordViolation(_)
            | Self::SettledCasFailure(_) => None,
        }
    }

    /// Recovers a typed shared reference `&E` to the opaque CAS member error source when present and matching `E`.
    #[must_use]
    pub fn downcast_cas_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.cas_error()
            .and_then(CasError::downcast_member_source::<E>)
    }

    /// Recovers a typed shared reference `&E` to the opaque idempotency-store member error source when present and matching `E`.
    #[must_use]
    pub fn downcast_store_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.store_error()
            .and_then(IdempotencyStoreError::downcast_member_source::<E>)
    }

    /// Borrows the released unconsumed [`SingleUseWrapper`] when present on `SettledCasFailure`, without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        match self {
            Self::SettledCasFailure(settled) => settled.released_single_use_ticket.as_ref(),
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::RetryInputMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::UnexpectedStoreOutputArm { .. }
            | Self::ReclaimedRecordViolation(_)
            | Self::UnresolvedInFlight(_) => None,
        }
    }

    /// Projects the secret-free [`SingleUseFormDescriptor`] of any released single-use ticket without exposing payload bytes.
    #[must_use]
    pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_single_use_ticket()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Consumes this error and moves out any released [`SingleUseWrapper`] from `SettledCasFailure`.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        match self {
            Self::SettledCasFailure(settled) => settled.released_single_use_ticket,
            Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::RetryInputMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::UnexpectedStoreOutputArm { .. }
            | Self::ReclaimedRecordViolation(_)
            | Self::UnresolvedInFlight(_) => None,
        }
    }

    /// Consumes this error and moves any released [`SingleUseWrapper`] out of `SettledCasFailure` while preserving every error variant and opaque CAS/store member source intact inside `split.error`.
    #[must_use]
    pub fn into_recovery_split(self) -> CasReconcileErrorRecoverySplit {
        match self {
            Self::SettledCasFailure(mut settled) => {
                let unconsumed_single_use_ticket = settled.released_single_use_ticket.take();
                CasReconcileErrorRecoverySplit {
                    error: Self::SettledCasFailure(settled),
                    unconsumed_single_use_ticket,
                }
            }
            other @ (Self::UnselectedCasMember { .. }
            | Self::UnselectedStoreMember { .. }
            | Self::ZeroObservationTimestamp
            | Self::SagaRunScopeRejected
            | Self::ReadOnlyOperationRejected { .. }
            | Self::CasAcceptance(_)
            | Self::StoreHolderPermissionMissing { .. }
            | Self::UnsupportedStoreRecordVersion { .. }
            | Self::RetryInputMismatch(_)
            | Self::IdempotencyStore(_)
            | Self::UnexpectedStoreOutputArm { .. }
            | Self::ReclaimedRecordViolation(_)
            | Self::UnresolvedInFlight(_)) => CasReconcileErrorRecoverySplit {
                error: other,
                unconsumed_single_use_ticket: None,
            },
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
mod outer_equality {
    use super::super::interface::{
        CasReconcileError, CasReconcileErrorRecoverySplit, CasReconcileSettledFailure,
        CasReconcileUnresolvedCause, CasReconcileUnresolvedFailure,
    };

    impl PartialEq for CasReconcileSettledFailure {
        fn eq(&self, other: &Self) -> bool {
            self.stage_key == other.stage_key
                && self.active_fencing_token == other.active_fencing_token
                && self.observed_fact_kind == other.observed_fact_kind
                && self.settled_at_unix_millis == other.settled_at_unix_millis
                && self.retention_expires_at_unix_millis == other.retention_expires_at_unix_millis
                && self.cas_error == other.cas_error
                && self.released_single_use_ticket == other.released_single_use_ticket
        }
    }

    impl Eq for CasReconcileSettledFailure {}

    impl PartialEq for CasReconcileUnresolvedCause {
        fn eq(&self, other: &Self) -> bool {
            match (self, other) {
                (Self::CasExecution(a), Self::CasExecution(b)) => a == b,
                (
                    Self::EmittedOperationMismatch {
                        expected_operation: a_exp,
                        actual_operation: a_act,
                    },
                    Self::EmittedOperationMismatch {
                        expected_operation: b_exp,
                        actual_operation: b_act,
                    },
                ) => a_exp == b_exp && a_act == b_act,
                (
                    Self::EmittedOutputSlotFormsMismatch {
                        expected_forms: a_exp,
                        actual_forms: a_act,
                    },
                    Self::EmittedOutputSlotFormsMismatch {
                        expected_forms: b_exp,
                        actual_forms: b_act,
                    },
                ) => a_exp == b_exp && a_act == b_act,
                (
                    Self::SettledFencingTokenMismatch {
                        expected_token: a_exp,
                        actual_token: a_act,
                    },
                    Self::SettledFencingTokenMismatch {
                        expected_token: b_exp,
                        actual_token: b_act,
                    },
                ) => a_exp == b_exp && a_act == b_act,
                (
                    Self::ResumableCommitRemainsProvisional,
                    Self::ResumableCommitRemainsProvisional,
                ) => true,
                (
                    Self::EmittedRootMismatch {
                        expected_root: a_exp,
                        actual_root: a_act,
                    },
                    Self::EmittedRootMismatch {
                        expected_root: b_exp,
                        actual_root: b_act,
                    },
                ) => a_exp == b_exp && a_act == b_act,
                (Self::EmittedReceiptValidation(a), Self::EmittedReceiptValidation(b)) => a == b,
                (Self::OutcomeEncoding(a), Self::OutcomeEncoding(b)) => a == b,
                (Self::OutcomeRecordBuild(a), Self::OutcomeRecordBuild(b)) => a == b,
                (Self::OutcomeEnvelopeBuild(a), Self::OutcomeEnvelopeBuild(b)) => a == b,
                (Self::SettlementStoreCall(a), Self::SettlementStoreCall(b)) => a == b,
                (
                    Self::SettlementUnexpectedStoreArm {
                        actual_operation: a_op,
                    },
                    Self::SettlementUnexpectedStoreArm {
                        actual_operation: b_op,
                    },
                ) => a_op == b_op,
                (
                    Self::CasExecution(_)
                    | Self::EmittedOperationMismatch { .. }
                    | Self::EmittedOutputSlotFormsMismatch { .. }
                    | Self::SettledFencingTokenMismatch { .. }
                    | Self::ResumableCommitRemainsProvisional
                    | Self::EmittedRootMismatch { .. }
                    | Self::EmittedReceiptValidation(_)
                    | Self::OutcomeEncoding(_)
                    | Self::OutcomeRecordBuild(_)
                    | Self::OutcomeEnvelopeBuild(_)
                    | Self::SettlementStoreCall(_)
                    | Self::SettlementUnexpectedStoreArm { .. },
                    _,
                ) => false,
            }
        }
    }

    impl Eq for CasReconcileUnresolvedCause {}

    impl PartialEq for CasReconcileUnresolvedFailure {
        fn eq(&self, other: &Self) -> bool {
            self.stage_key == other.stage_key
                && self.active_fencing_token == other.active_fencing_token
                && self.execution_path == other.execution_path
                && self.cause == other.cause
        }
    }

    impl Eq for CasReconcileUnresolvedFailure {}

    impl PartialEq for CasReconcileError {
        fn eq(&self, other: &Self) -> bool {
            match (self, other) {
                (
                    Self::UnselectedCasMember { identifier: a },
                    Self::UnselectedCasMember { identifier: b },
                ) => a == b,
                (
                    Self::UnselectedStoreMember { identifier: a },
                    Self::UnselectedStoreMember { identifier: b },
                ) => a == b,
                (Self::ZeroObservationTimestamp, Self::ZeroObservationTimestamp)
                | (Self::SagaRunScopeRejected, Self::SagaRunScopeRejected) => true,
                (
                    Self::ReadOnlyOperationRejected { operation: a },
                    Self::ReadOnlyOperationRejected { operation: b },
                ) => a == b,
                (Self::CasAcceptance(a), Self::CasAcceptance(b)) => a == b,
                (
                    Self::StoreHolderPermissionMissing {
                        missing_operation: a,
                    },
                    Self::StoreHolderPermissionMissing {
                        missing_operation: b,
                    },
                ) => a == b,
                (
                    Self::UnsupportedStoreRecordVersion {
                        required_version: a,
                    },
                    Self::UnsupportedStoreRecordVersion {
                        required_version: b,
                    },
                ) => a == b,
                (Self::RetryInputMismatch(a), Self::RetryInputMismatch(b)) => a == b,
                (Self::IdempotencyStore(a), Self::IdempotencyStore(b)) => a == b,
                (
                    Self::UnexpectedStoreOutputArm {
                        expected_operation: a_exp,
                        actual_operation: a_act,
                    },
                    Self::UnexpectedStoreOutputArm {
                        expected_operation: b_exp,
                        actual_operation: b_act,
                    },
                ) => a_exp == b_exp && a_act == b_act,
                (Self::ReclaimedRecordViolation(a), Self::ReclaimedRecordViolation(b)) => a == b,
                (Self::SettledCasFailure(a), Self::SettledCasFailure(b)) => a == b,
                (Self::UnresolvedInFlight(a), Self::UnresolvedInFlight(b)) => a == b,
                (
                    Self::UnselectedCasMember { .. }
                    | Self::UnselectedStoreMember { .. }
                    | Self::ZeroObservationTimestamp
                    | Self::SagaRunScopeRejected
                    | Self::ReadOnlyOperationRejected { .. }
                    | Self::CasAcceptance(_)
                    | Self::StoreHolderPermissionMissing { .. }
                    | Self::UnsupportedStoreRecordVersion { .. }
                    | Self::RetryInputMismatch(_)
                    | Self::IdempotencyStore(_)
                    | Self::UnexpectedStoreOutputArm { .. }
                    | Self::ReclaimedRecordViolation(_)
                    | Self::SettledCasFailure(_)
                    | Self::UnresolvedInFlight(_),
                    _,
                ) => false,
            }
        }
    }

    impl Eq for CasReconcileError {}

    impl PartialEq for CasReconcileErrorRecoverySplit {
        fn eq(&self, other: &Self) -> bool {
            self.error == other.error
                && self.unconsumed_single_use_ticket == other.unconsumed_single_use_ticket
        }
    }

    impl Eq for CasReconcileErrorRecoverySplit {}
}
