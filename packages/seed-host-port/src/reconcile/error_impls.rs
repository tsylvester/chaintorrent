//! Classification, telemetry projection, opaque member-source downcasting, and consuming single-use recovery implementations for [`super::SeedHostReconcileError`].

use std::error::Error;

use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreRefusalDetail, IdempotencyStoreSlotKind, RecoveredSingleUseInputs,
};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostIdentifier, SeedHostOperationKind, SeedHostOutputSlot, SeedHostSingleUseTicket,
};
use crate::error::{
    SeedHostDisposition, SeedHostError, SeedHostErrorCause, SeedHostRefusalDetail,
    SeedHostSlotBoundary,
};
use crate::port::SeedHostLeaseContext;

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileErrorInstrumentationView, SeedHostReconcileErrorKind,
    SeedHostReconcileFailureDisposition, SeedHostReconcileValidationError,
};

fn classify_store_error(err: &IdempotencyStoreError) -> SeedHostReconcileFailureDisposition {
    match err.cause() {
        IdempotencyStoreCause::MemberSource(_) => match err.disposition() {
            IdempotencyStoreDisposition::PreEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure
            | IdempotencyStoreDisposition::ValueRefusal => {
                SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
            }
        },
        IdempotencyStoreCause::RefusalDetail(detail) => match detail {
            IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::RecordNotFound(_) => {
                SeedHostReconcileFailureDisposition::CallerOrPlanRefusal
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx) => match ctx.rejected_slot() {
                IdempotencyStoreSlotKind::HolderNamespace
                | IdempotencyStoreSlotKind::TargetTable
                | IdempotencyStoreSlotKind::OperationInputForm
                | IdempotencyStoreSlotKind::TimingWindow
                | IdempotencyStoreSlotKind::SagaProgressCheckpoint => {
                    SeedHostReconcileFailureDisposition::CallerOrPlanRefusal
                }
                IdempotencyStoreSlotKind::InputFingerprintRecord
                | IdempotencyStoreSlotKind::SingleUseCustodyBatch
                | IdempotencyStoreSlotKind::ServiceDeduplicationSlot
                | IdempotencyStoreSlotKind::OutcomeRecordEnvelope
                | IdempotencyStoreSlotKind::EmittedOutputForm => {
                    SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
                }
            },
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_) => {
                SeedHostReconcileFailureDisposition::ContendedOrSupersededLease
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_) => {
                SeedHostReconcileFailureDisposition::AlreadySettledFailureReplay
            }
            IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_) => {
                SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {
                SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
            }
        },
    }
}

fn classify_seed_host_error(err: &SeedHostError) -> SeedHostReconcileFailureDisposition {
    match err.cause() {
        SeedHostErrorCause::MemberSource(_) => match err.disposition() {
            SeedHostDisposition::PreEffectFailure
            | SeedHostDisposition::AmbiguousInFlightFailure => {
                SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient
            }
            SeedHostDisposition::SettledPostEffectFailure | SeedHostDisposition::ValueRefusal => {
                SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
            }
        },
        SeedHostErrorCause::RefusalDetail(detail) => match detail.as_ref() {
            SeedHostRefusalDetail::UnselectedIdentifier { .. } => {
                SeedHostReconcileFailureDisposition::CallerOrPlanRefusal
            }
            SeedHostRefusalDetail::LiveLeaseConflict { .. }
            | SeedHostRefusalDetail::SupersededLeaseToken { .. } => {
                SeedHostReconcileFailureDisposition::ContendedOrSupersededLease
            }
            SeedHostRefusalDetail::ReplayedFailure { .. } => {
                SeedHostReconcileFailureDisposition::AlreadySettledFailureReplay
            }
            SeedHostRefusalDetail::ReceiptFormRefusal { .. }
            | SeedHostRefusalDetail::BoundaryValidation { .. }
            | SeedHostRefusalDetail::AuthorityScopeDenied { .. }
            | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
            | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
            | SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
            | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
            | SeedHostRefusalDetail::HoldingStateConflict(_)
            | SeedHostRefusalDetail::CustodyChallengeFailed(_) => {
                SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
            }
        },
    }
}

fn project_acceptance_attribution(
    refusal: &SeedHostCompositionRefusal,
) -> (Option<SeedHostIdentifier>, Option<SeedHostOperationKind>) {
    match refusal {
        SeedHostCompositionRefusal::Declaration(_) => (None, None),
        SeedHostCompositionRefusal::OperationNotAdmittedByScope {
            member_id,
            operation,
        }
        | SeedHostCompositionRefusal::FinalityModeNotAdmitted {
            member_id,
            operation,
            ..
        }
        | SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
            member_id,
            operation,
            ..
        }
        | SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
            member_id,
            operation,
        }
        | SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan {
            member_id,
            operation,
            ..
        } => (Some(*member_id), Some(*operation)),
        SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope { member_id, .. }
        | SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope { member_id, .. }
        | SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope { member_id, .. }
        | SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling { member_id, .. }
        | SeedHostCompositionRefusal::UnsupportedMerkleCodec { member_id, .. }
        | SeedHostCompositionRefusal::UnsupportedSwarmCodec { member_id, .. }
        | SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind { member_id, .. }
        | SeedHostCompositionRefusal::UnsupportedPieceGeometryForm { member_id, .. }
        | SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted { member_id, .. } => {
            (Some(*member_id), None)
        }
    }
}

fn project_seed_host_rejected_output_slot(err: &SeedHostError) -> Option<SeedHostOutputSlot> {
    match err.refusal_detail() {
        Some(
            SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Output(output_slot),
            }
            | SeedHostRefusalDetail::BoundaryValidation {
                slot: Some(SeedHostSlotBoundary::Output(output_slot)),
                ..
            },
        ) => Some(*output_slot),
        Some(
            SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Input(_),
            }
            | SeedHostRefusalDetail::BoundaryValidation {
                slot: None | Some(SeedHostSlotBoundary::Input(_)),
                ..
            }
            | SeedHostRefusalDetail::AuthorityScopeDenied { .. }
            | SeedHostRefusalDetail::UnselectedIdentifier { .. }
            | SeedHostRefusalDetail::ReplayedFailure { .. }
            | SeedHostRefusalDetail::LiveLeaseConflict { .. }
            | SeedHostRefusalDetail::SupersededLeaseToken { .. }
            | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
            | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
            | SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
            | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
            | SeedHostRefusalDetail::HoldingStateConflict(_)
            | SeedHostRefusalDetail::CustodyChallengeFailed(_),
        )
        | None => None,
    }
}

impl SeedHostReconcileError {
    /// Returns the closed [`SeedHostReconcileErrorKind`] discriminant for `self`.
    #[must_use]
    pub const fn error_kind(&self) -> SeedHostReconcileErrorKind {
        match self {
            Self::UnselectedMember { .. } => SeedHostReconcileErrorKind::UnselectedMember,
            Self::Validation(_) => SeedHostReconcileErrorKind::Validation,
            Self::Acceptance(_) => SeedHostReconcileErrorKind::Acceptance,
            Self::IdempotencyStore(_) => SeedHostReconcileErrorKind::IdempotencyStore,
            Self::StoreRecordIntegrity(_) => SeedHostReconcileErrorKind::StoreRecordIntegrity,
            Self::SeedHostPort { .. } => SeedHostReconcileErrorKind::SeedHostPort,
            Self::EmittedOutputViolation(_) => SeedHostReconcileErrorKind::EmittedOutputViolation,
        }
    }

    /// Classifies `self` into a closed [`SeedHostReconcileFailureDisposition`].
    #[must_use]
    pub fn failure_disposition(&self) -> SeedHostReconcileFailureDisposition {
        match self {
            Self::UnselectedMember { .. } | Self::Validation(_) | Self::Acceptance(_) => {
                SeedHostReconcileFailureDisposition::CallerOrPlanRefusal
            }
            Self::StoreRecordIntegrity(_) | Self::EmittedOutputViolation(_) => {
                SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
            }
            Self::IdempotencyStore(err) => classify_store_error(err),
            Self::SeedHostPort { source, .. } => classify_seed_host_error(source),
        }
    }

    /// Returns `true` solely when `self.failure_disposition()` requires operator escalation (`XA-03`).
    #[must_use]
    pub fn requires_operator_escalation(&self) -> bool {
        self.failure_disposition().requires_operator_escalation()
    }

    /// Projects `self` onto a secret-free [`SeedHostReconcileErrorInstrumentationView`] using closed identifiers alone.
    #[must_use]
    pub fn instrumentation_summary(&self) -> SeedHostReconcileErrorInstrumentationView {
        let failure_disposition = self.failure_disposition();
        let error_kind = self.error_kind();
        let requires_operator_escalation = failure_disposition.requires_operator_escalation();
        match self {
            Self::UnselectedMember { identifier, .. } => {
                SeedHostReconcileErrorInstrumentationView {
                    failure_disposition,
                    error_kind,
                    requires_operator_escalation,
                    seed_host_member: Some(*identifier),
                    seed_host_operation: None,
                    seed_host_disposition: None,
                    store_member: None,
                    store_disposition: None,
                    store_refusal_kind: None,
                    integrity_kind: None,
                    output_violation_kind: None,
                    rejected_output_slot: None,
                }
            }
            Self::Validation(validation) => {
                let seed_host_operation = match validation {
                    SeedHostReconcileValidationError::ReadOnlyOperationNotReconcilable {
                        operation,
                    } => Some(*operation),
                    SeedHostReconcileValidationError::UnknownIdentifierName { .. }
                    | SeedHostReconcileValidationError::UnknownWireCode { .. }
                    | SeedHostReconcileValidationError::SagaRunKeyScopeForbidden { .. }
                    | SeedHostReconcileValidationError::ZeroReconcileStartTimestamp
                    | SeedHostReconcileValidationError::SingleUseOrEncryptedOutcomeOutputForbidden {
                        ..
                    }
                    | SeedHostReconcileValidationError::InvalidSingleUseTicketDescriptor {
                        ..
                    } => None,
                };
                SeedHostReconcileErrorInstrumentationView {
                    failure_disposition,
                    error_kind,
                    requires_operator_escalation,
                    seed_host_member: None,
                    seed_host_operation,
                    seed_host_disposition: None,
                    store_member: None,
                    store_disposition: None,
                    store_refusal_kind: None,
                    integrity_kind: None,
                    output_violation_kind: None,
                    rejected_output_slot: None,
                }
            }
            Self::Acceptance(refusal) => {
                let (seed_host_member, seed_host_operation) =
                    project_acceptance_attribution(refusal);
                SeedHostReconcileErrorInstrumentationView {
                    failure_disposition,
                    error_kind,
                    requires_operator_escalation,
                    seed_host_member,
                    seed_host_operation,
                    seed_host_disposition: None,
                    store_member: None,
                    store_disposition: None,
                    store_refusal_kind: None,
                    integrity_kind: None,
                    output_violation_kind: None,
                    rejected_output_slot: None,
                }
            }
            Self::IdempotencyStore(err) => SeedHostReconcileErrorInstrumentationView {
                failure_disposition,
                error_kind,
                requires_operator_escalation,
                seed_host_member: None,
                seed_host_operation: None,
                seed_host_disposition: None,
                store_member: err.member_identifier(),
                store_disposition: Some(err.disposition()),
                store_refusal_kind: err.refusal_kind(),
                integrity_kind: None,
                output_violation_kind: None,
                rejected_output_slot: None,
            },
            Self::StoreRecordIntegrity(integrity) => SeedHostReconcileErrorInstrumentationView {
                failure_disposition,
                error_kind,
                requires_operator_escalation,
                seed_host_member: None,
                seed_host_operation: None,
                seed_host_disposition: None,
                store_member: None,
                store_disposition: None,
                store_refusal_kind: None,
                integrity_kind: Some(integrity.integrity_kind),
                output_violation_kind: None,
                rejected_output_slot: None,
            },
            Self::SeedHostPort { source, .. } => SeedHostReconcileErrorInstrumentationView {
                failure_disposition,
                error_kind,
                requires_operator_escalation,
                seed_host_member: source.member_id(),
                seed_host_operation: source.operation(),
                seed_host_disposition: Some(source.disposition()),
                store_member: None,
                store_disposition: None,
                store_refusal_kind: None,
                integrity_kind: None,
                output_violation_kind: None,
                rejected_output_slot: project_seed_host_rejected_output_slot(source),
            },
            Self::EmittedOutputViolation(violation) => SeedHostReconcileErrorInstrumentationView {
                failure_disposition,
                error_kind,
                requires_operator_escalation,
                seed_host_member: Some(violation.member_id),
                seed_host_operation: Some(violation.expected_output_form.operation()),
                seed_host_disposition: None,
                store_member: None,
                store_disposition: None,
                store_refusal_kind: None,
                integrity_kind: None,
                output_violation_kind: Some(violation.violation_kind),
                rejected_output_slot: violation.slot,
            },
        }
    }

    /// Borrows the propagated [`IdempotencyStoreError`] on `IdempotencyStore`, or `None` on all other arms.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::UnselectedMember { .. }
            | Self::Validation(_)
            | Self::Acceptance(_)
            | Self::StoreRecordIntegrity(_)
            | Self::SeedHostPort { .. }
            | Self::EmittedOutputViolation(_) => None,
        }
    }

    /// Downcasts an opaque store member error by reference to `&E` on `IdempotencyStore`, or returns `None`.
    #[must_use]
    pub fn downcast_idempotency_store_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.idempotency_store_error()
            .and_then(IdempotencyStoreError::downcast_member_source::<E>)
    }

    /// Borrows the propagated [`SeedHostError`] on `SeedHostPort`, or `None` on all other arms.
    #[must_use]
    pub fn seed_host_error(&self) -> Option<&SeedHostError> {
        match self {
            Self::SeedHostPort { source, .. } => Some(source.as_ref()),
            Self::UnselectedMember { .. }
            | Self::Validation(_)
            | Self::Acceptance(_)
            | Self::IdempotencyStore(_)
            | Self::StoreRecordIntegrity(_)
            | Self::EmittedOutputViolation(_) => None,
        }
    }

    /// Returns the reclaimed [`SeedHostLeaseContext`] on `SeedHostPort`, or `None` on all other arms.
    #[must_use]
    pub const fn seed_host_lease_context(&self) -> Option<SeedHostLeaseContext> {
        match self {
            Self::SeedHostPort { lease_context, .. } => Some(*lease_context),
            Self::UnselectedMember { .. }
            | Self::Validation(_)
            | Self::Acceptance(_)
            | Self::IdempotencyStore(_)
            | Self::StoreRecordIntegrity(_)
            | Self::EmittedOutputViolation(_) => None,
        }
    }

    /// Downcasts an opaque seed-host adapter error by reference to `&E` on `SeedHostPort`, or returns `None`.
    #[must_use]
    pub fn downcast_seed_host_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.seed_host_error()
            .and_then(SeedHostError::downcast_member_source::<E>)
    }

    /// Consumes `self` and moves any unconsumed [`SeedHostSingleUseTicket`] out of `SeedHostPort`, or returns `None`.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        match self {
            Self::SeedHostPort { source, .. } => (*source).into_unconsumed_single_use_ticket(),
            Self::UnselectedMember { .. }
            | Self::Validation(_)
            | Self::Acceptance(_)
            | Self::IdempotencyStore(_)
            | Self::StoreRecordIntegrity(_)
            | Self::EmittedOutputViolation(_) => None,
        }
    }

    /// Consumes `self` and partitions any pre-custody store single-use inputs out of `IdempotencyStore`, or returns `None`.
    #[must_use]
    pub fn into_recovered_store_single_use_inputs(self) -> Option<RecoveredSingleUseInputs> {
        match self {
            Self::IdempotencyStore(err) => Some((*err).into_partitioned_single_use_inputs()),
            Self::UnselectedMember { .. }
            | Self::Validation(_)
            | Self::Acceptance(_)
            | Self::StoreRecordIntegrity(_)
            | Self::SeedHostPort { .. }
            | Self::EmittedOutputViolation(_) => None,
        }
    }
}
