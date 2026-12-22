//! Outcome projections, error disposition classification, consuming error extractors, `std::error::Error::source` delegation, and secret-free `Debug`/`Display` formatting for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
};

use crate::declaration::ClaimStageOperation;
use crate::error::{ClaimStageDisposition, ClaimStageError};

use super::interface::{
    ClaimStageReconcileDeps, ClaimStageReconcileOutcome, ClaimStageRegisteredReconcileMember,
    SettledClaimOutputReconciliation, SettledClaimRefusalReconciliation,
};
use super::interface_error::ClaimStageReconcileError;
use super::interface_identifiers::{
    ClaimStageReconcileFailureDisposition, ClaimStageReconcileOutcomeKind,
};

impl Debug for ClaimStageRegisteredReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStageRegisteredReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for ClaimStageReconcileDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStageReconcileDeps")
            .field("idempotency_store", &self.idempotency_store)
            .field("claim_members", &self.claim_members)
            .finish()
    }
}

impl Debug for SettledClaimOutputReconciliation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettledClaimOutputReconciliation")
            .field("stage_key", &self.stage_key)
            .field("operation", &self.operation.name())
            .field(
                "active_fencing_token_sequence",
                &self.active_fencing_token.sequence(),
            )
            .field(
                "settled_at_unix_millis",
                &self.settled_response.settled_at_unix_millis,
            )
            .field("output_slot_forms", &self.output.output_slot_forms())
            .finish()
    }
}

impl Debug for SettledClaimRefusalReconciliation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettledClaimRefusalReconciliation")
            .field("stage_key", &self.stage_key)
            .field("operation", &self.operation.name())
            .field(
                "active_fencing_token_sequence",
                &self.active_fencing_token.sequence(),
            )
            .field(
                "observed_record_version",
                &self.observed_outcome.record_version().name(),
            )
            .field(
                "observed_fact_kind",
                &self.observed_outcome.observation().fact_kind().name(),
            )
            .field(
                "observed_settled_at_unix_millis",
                &self.observed_outcome.settled_at_unix_millis(),
            )
            .field(
                "store_settled_at_unix_millis",
                &self.settled_response.settled_at_unix_millis,
            )
            .finish()
    }
}

impl ClaimStageReconcileOutcome {
    /// Projects the closed [`ClaimStageReconcileOutcomeKind`] matching `self`.
    #[must_use]
    pub const fn kind(&self) -> ClaimStageReconcileOutcomeKind {
        match self {
            Self::AlreadySettled(_) => ClaimStageReconcileOutcomeKind::AlreadySettled,
            Self::ObservedOutput(_) => ClaimStageReconcileOutcomeKind::ObservedOutput,
            Self::ObservedRefusal(_) => ClaimStageReconcileOutcomeKind::ObservedRefusal,
            Self::ReexecutedOutput(_) => ClaimStageReconcileOutcomeKind::ReexecutedOutput,
        }
    }

    /// Reads the reconciled [`ExecutionStageIdempotencyKey`] from `self` without cloning.
    #[must_use]
    pub const fn stage_key(&self) -> ExecutionStageIdempotencyKey {
        match self {
            Self::AlreadySettled(inner) => inner.stage_key,
            Self::ObservedOutput(inner) | Self::ReexecutedOutput(inner) => inner.stage_key,
            Self::ObservedRefusal(inner) => inner.stage_key,
        }
    }

    /// Reads the admitted [`ClaimStageOperation`] from `self` without cloning.
    #[must_use]
    pub const fn operation(&self) -> ClaimStageOperation {
        match self {
            Self::AlreadySettled(inner) => inner.operation,
            Self::ObservedOutput(inner) | Self::ReexecutedOutput(inner) => inner.operation,
            Self::ObservedRefusal(inner) => inner.operation,
        }
    }
}

impl Debug for ClaimStageReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("ClaimStageReconcileOutcome");
        builder
            .field("kind", &self.kind().name())
            .field("stage_key", &self.stage_key())
            .field("operation", &self.operation().name());
        match self {
            Self::AlreadySettled(inner) => {
                builder
                    .field(
                        "retention_expires_at_unix_millis",
                        &inner.settled_replay.retention_expires_at_unix_millis,
                    )
                    .field(
                        "output_slot_statuses",
                        &inner.settled_replay.output_slot_statuses,
                    );
            }
            Self::ObservedOutput(inner) | Self::ReexecutedOutput(inner) => {
                builder.field("reconciliation", inner);
            }
            Self::ObservedRefusal(inner) => {
                builder.field("reconciliation", inner);
            }
        }
        builder.finish()
    }
}

fn classify_store_error(err: &IdempotencyStoreError) -> ClaimStageReconcileFailureDisposition {
    match err.refusal_kind() {
        Some(IdempotencyStoreRefusalKind::ReplayedFailure) => {
            ClaimStageReconcileFailureDisposition::SettledRefusalReplay
        }
        Some(
            IdempotencyStoreRefusalKind::LiveLeaseConflict
            | IdempotencyStoreRefusalKind::SupersededFencingToken
            | IdempotencyStoreRefusalKind::RecordAlreadySettled,
        ) => ClaimStageReconcileFailureDisposition::LiveLeaseDeferral,
        Some(
            IdempotencyStoreRefusalKind::ReceiptFormRefusal
            | IdempotencyStoreRefusalKind::UnselectedIdentifier
            | IdempotencyStoreRefusalKind::LeaseLapsed
            | IdempotencyStoreRefusalKind::KeyPayloadMismatch
            | IdempotencyStoreRefusalKind::RecordNotFound
            | IdempotencyStoreRefusalKind::RecordNotSettled
            | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
        ) => ClaimStageReconcileFailureDisposition::OperatorEscalation,
        None => match err.disposition() {
            IdempotencyStoreDisposition::PreEffectFailure => {
                ClaimStageReconcileFailureDisposition::TransientRetry
            }
            IdempotencyStoreDisposition::ValueRefusal
            | IdempotencyStoreDisposition::SettledPostEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                ClaimStageReconcileFailureDisposition::OperatorEscalation
            }
        },
    }
}

fn classify_claim_stage_error(err: &ClaimStageError) -> ClaimStageReconcileFailureDisposition {
    match err.disposition() {
        ClaimStageDisposition::PreEffectFailure => {
            ClaimStageReconcileFailureDisposition::TransientRetry
        }
        ClaimStageDisposition::ValueRefusal
        | ClaimStageDisposition::SettledPostEffectFailure
        | ClaimStageDisposition::AmbiguousInFlightFailure => {
            ClaimStageReconcileFailureDisposition::OperatorEscalation
        }
    }
}

impl ClaimStageReconcileError {
    /// Classifies `self` into its closed [`ClaimStageReconcileFailureDisposition`] without altering any carried callee error (`XA-03`).
    #[must_use]
    pub fn disposition(&self) -> ClaimStageReconcileFailureDisposition {
        match self {
            Self::ZeroStartTimestamp
            | Self::UnselectedMember { .. }
            | Self::RegisteredMemberMismatch { .. }
            | Self::Acceptance(_)
            | Self::StageKeyScopeMismatch { .. }
            | Self::DeduplicationPlanMismatch { .. } => {
                ClaimStageReconcileFailureDisposition::PreDispatchRefusal
            }
            Self::IdempotencyStore(err) => classify_store_error(err),
            Self::ClaimStage(err) => classify_claim_stage_error(err),
            Self::UnexpectedStoreOutput { .. }
            | Self::MissingRecordedDeduplication { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::ObservedOutputFormMismatch { .. }
            | Self::ObservedVersionDowngraded { .. }
            | Self::SettlementBeforeStageKey { .. }
            | Self::ObservedOutputEncodingInvalid { .. } => {
                ClaimStageReconcileFailureDisposition::OperatorEscalation
            }
        }
    }

    /// Returns `true` solely when `self.disposition().requires_operator_escalation()` holds (`XA-03`).
    #[must_use]
    pub fn requires_operator_escalation(&self) -> bool {
        self.disposition().requires_operator_escalation()
    }

    /// Consumes `self` and moves out the intact inner [`ClaimStageError`] on [`Self::ClaimStage`], or returns `None` on every other variant (`XA-03`).
    #[must_use]
    pub fn into_claim_stage_error(self) -> Option<ClaimStageError> {
        match self {
            Self::ClaimStage(err) => Some(*err),
            Self::ZeroStartTimestamp
            | Self::UnselectedMember { .. }
            | Self::RegisteredMemberMismatch { .. }
            | Self::Acceptance(_)
            | Self::StageKeyScopeMismatch { .. }
            | Self::DeduplicationPlanMismatch { .. }
            | Self::IdempotencyStore(_)
            | Self::UnexpectedStoreOutput { .. }
            | Self::MissingRecordedDeduplication { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::ObservedOutputFormMismatch { .. }
            | Self::ObservedVersionDowngraded { .. }
            | Self::SettlementBeforeStageKey { .. }
            | Self::ObservedOutputEncodingInvalid { .. } => None,
        }
    }

    /// Consumes `self` and moves out the intact inner [`IdempotencyStoreError`] on [`Self::IdempotencyStore`], or returns `None` on every other variant (`XA-03`).
    #[must_use]
    pub fn into_idempotency_store_error(self) -> Option<IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(*err),
            Self::ZeroStartTimestamp
            | Self::UnselectedMember { .. }
            | Self::RegisteredMemberMismatch { .. }
            | Self::Acceptance(_)
            | Self::StageKeyScopeMismatch { .. }
            | Self::DeduplicationPlanMismatch { .. }
            | Self::ClaimStage(_)
            | Self::UnexpectedStoreOutput { .. }
            | Self::MissingRecordedDeduplication { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::ObservedOutputFormMismatch { .. }
            | Self::ObservedVersionDowngraded { .. }
            | Self::SettlementBeforeStageKey { .. }
            | Self::ObservedOutputEncodingInvalid { .. } => None,
        }
    }
}

impl Error for ClaimStageReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acceptance(err) => Some(err),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::ClaimStage(err) => Some(err.as_ref()),
            Self::ZeroStartTimestamp
            | Self::UnselectedMember { .. }
            | Self::RegisteredMemberMismatch { .. }
            | Self::StageKeyScopeMismatch { .. }
            | Self::DeduplicationPlanMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::MissingRecordedDeduplication { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::ObservedOutputFormMismatch { .. }
            | Self::ObservedVersionDowngraded { .. }
            | Self::SettlementBeforeStageKey { .. }
            | Self::ObservedOutputEncodingInvalid { .. } => None,
        }
    }
}

impl Display for ClaimStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let disp = self.disposition().name();
        match self {
            Self::ZeroStartTimestamp => {
                write!(
                    f,
                    "claim_stage_reconcile_error(disposition={disp}, kind=zero_start_timestamp)"
                )
            }
            Self::UnselectedMember { member_id } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=unselected_member, member_id={})",
                member_id.name()
            ),
            Self::RegisteredMemberMismatch {
                requested_member_id,
                declaration_member_id,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=registered_member_mismatch, requested={}, declared={})",
                requested_member_id.name(),
                declaration_member_id.name()
            ),
            Self::Acceptance(refusal) => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=acceptance, refusal={refusal})"
            ),
            Self::StageKeyScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=stage_key_scope_mismatch, expected={}, actual={})",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::DeduplicationPlanMismatch {
                expected_operation,
                actual_operation,
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=deduplication_plan_mismatch, expected_op={}, actual_op={}, expected_ns={}, actual_ns={})",
                expected_operation.name(),
                actual_operation.name(),
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::IdempotencyStore(err) => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=idempotency_store, store_disposition={}, store_op={})",
                err.disposition().name(),
                err.operation_kind().name()
            ),
            Self::ClaimStage(err) => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=claim_stage, stage_disposition={}, capability={})",
                err.disposition().name(),
                err.failed_capability().name()
            ),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=unexpected_store_output, expected={}, actual={})",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::MissingRecordedDeduplication {
                stage_key,
                operation,
                active_fencing_token,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=missing_recorded_deduplication, scope={}, operation={}, fencing_token_sequence={})",
                stage_key.execution_scope_kind().name(),
                operation.name(),
                active_fencing_token.sequence()
            ),
            Self::RecordedDeduplicationMismatch {
                stage_key,
                operation,
                recorded_form,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=recorded_deduplication_mismatch, scope={}, operation={}, recorded_form={recorded_form:?})",
                stage_key.execution_scope_kind().name(),
                operation.name()
            ),
            Self::ObservedOutputFormMismatch {
                stage_key,
                expected_operation,
                actual_operation,
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=observed_output_form_mismatch, scope={}, expected_op={}, actual_op={}, expected_slot_count={}, actual_slot_count={})",
                stage_key.execution_scope_kind().name(),
                expected_operation.name(),
                actual_operation.name(),
                expected_slots.len(),
                actual_slots.len()
            ),
            Self::ObservedVersionDowngraded {
                stage_key,
                expected_minimum,
                actual_version,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=observed_version_downgraded, scope={}, expected_minimum={}, actual_version={})",
                stage_key.execution_scope_kind().name(),
                expected_minimum.name(),
                actual_version.name()
            ),
            Self::SettlementBeforeStageKey {
                stage_key,
                issued_at_unix_millis,
                settled_at_unix_millis,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=settlement_before_stage_key, scope={}, issued_at_unix_millis={issued_at_unix_millis}, settled_at_unix_millis={settled_at_unix_millis})",
                stage_key.execution_scope_kind().name()
            ),
            Self::ObservedOutputEncodingInvalid {
                stage_key,
                operation,
            } => write!(
                f,
                "claim_stage_reconcile_error(disposition={disp}, kind=observed_output_encoding_invalid, scope={}, operation={})",
                stage_key.execution_scope_kind().name(),
                operation.name()
            ),
        }
    }
}

impl Debug for ClaimStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("ClaimStageReconcileError");
        builder.field("disposition", &self.disposition().name());
        match self {
            Self::ZeroStartTimestamp => {
                builder.field("variant", &"ZeroStartTimestamp");
            }
            Self::UnselectedMember { member_id } => {
                builder
                    .field("variant", &"UnselectedMember")
                    .field("member_id", &member_id.name());
            }
            Self::RegisteredMemberMismatch {
                requested_member_id,
                declaration_member_id,
            } => {
                builder
                    .field("variant", &"RegisteredMemberMismatch")
                    .field("requested_member_id", &requested_member_id.name())
                    .field("declaration_member_id", &declaration_member_id.name());
            }
            Self::Acceptance(refusal) => {
                builder
                    .field("variant", &"Acceptance")
                    .field("refusal", refusal);
            }
            Self::StageKeyScopeMismatch {
                expected_scope,
                actual_scope,
            } => {
                builder
                    .field("variant", &"StageKeyScopeMismatch")
                    .field("expected_scope", &expected_scope.name())
                    .field("actual_scope", &actual_scope.name());
            }
            Self::DeduplicationPlanMismatch {
                expected_operation,
                actual_operation,
                expected_namespace,
                actual_namespace,
            } => {
                builder
                    .field("variant", &"DeduplicationPlanMismatch")
                    .field("expected_operation", &expected_operation.name())
                    .field("actual_operation", &actual_operation.name())
                    .field("expected_namespace", &expected_namespace.name())
                    .field("actual_namespace", &actual_namespace.name());
            }
            Self::IdempotencyStore(err) => {
                builder
                    .field("variant", &"IdempotencyStore")
                    .field("store_error", err);
            }
            Self::ClaimStage(err) => {
                builder
                    .field("variant", &"ClaimStage")
                    .field("claim_stage_error", err);
            }
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => {
                builder
                    .field("variant", &"UnexpectedStoreOutput")
                    .field("expected_operation", &expected_operation.name())
                    .field("actual_operation", &actual_operation.name());
            }
            Self::MissingRecordedDeduplication {
                stage_key,
                operation,
                active_fencing_token,
            } => {
                builder
                    .field("variant", &"MissingRecordedDeduplication")
                    .field("stage_key", stage_key)
                    .field("operation", &operation.name())
                    .field(
                        "active_fencing_token_sequence",
                        &active_fencing_token.sequence(),
                    );
            }
            Self::RecordedDeduplicationMismatch {
                stage_key,
                operation,
                recorded_form,
            } => {
                builder
                    .field("variant", &"RecordedDeduplicationMismatch")
                    .field("stage_key", stage_key)
                    .field("operation", &operation.name())
                    .field("recorded_form", recorded_form);
            }
            Self::ObservedOutputFormMismatch {
                stage_key,
                expected_operation,
                actual_operation,
                expected_slots,
                actual_slots,
            } => {
                builder
                    .field("variant", &"ObservedOutputFormMismatch")
                    .field("stage_key", stage_key)
                    .field("expected_operation", &expected_operation.name())
                    .field("actual_operation", &actual_operation.name())
                    .field("expected_slots", expected_slots)
                    .field("actual_slots", actual_slots);
            }
            Self::ObservedVersionDowngraded {
                stage_key,
                expected_minimum,
                actual_version,
            } => {
                builder
                    .field("variant", &"ObservedVersionDowngraded")
                    .field("stage_key", stage_key)
                    .field("expected_minimum", &expected_minimum.name())
                    .field("actual_version", &actual_version.name());
            }
            Self::SettlementBeforeStageKey {
                stage_key,
                issued_at_unix_millis,
                settled_at_unix_millis,
            } => {
                builder
                    .field("variant", &"SettlementBeforeStageKey")
                    .field("stage_key", stage_key)
                    .field("issued_at_unix_millis", issued_at_unix_millis)
                    .field("settled_at_unix_millis", settled_at_unix_millis);
            }
            Self::ObservedOutputEncodingInvalid {
                stage_key,
                operation,
            } => {
                builder
                    .field("variant", &"ObservedOutputEncodingInvalid")
                    .field("stage_key", stage_key)
                    .field("operation", &operation.name());
            }
        }
        builder.finish()
    }
}
