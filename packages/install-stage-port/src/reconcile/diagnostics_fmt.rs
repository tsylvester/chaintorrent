//! Secret-free `std::fmt::Debug` and `std::fmt::Display` implementations for reconciliation members, move-only entries, escalation reasons, outcomes, and [`InstallStageReconcileError`] in [`super`].

use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{
    EscalationNeededEntry, InstallStageEscalationReason, InstallStageReconcileEntryOutcome,
    InstallStageReconcileError, InstallStageReconcileOutcome,
    InstallStageReconcileRegisteredMember, ReconciledFailureEntry, RetryableFailureEntry,
};

impl Debug for InstallStageReconcileRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageReconcileRegisteredMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for ReconciledFailureEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReconciledFailureEntry")
            .field("stage_key", &self.stage_key)
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field(
                "authoritative_fencing_token",
                &self.authoritative_fencing_token,
            )
            .field("observed_outcome", &self.observed_outcome)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field("already_settled_by_port", &self.already_settled_by_port)
            .field(
                "released_unconsumed_inputs",
                &self.released_unconsumed_inputs,
            )
            .finish()
    }
}

impl Debug for RetryableFailureEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetryableFailureEntry")
            .field("stage_key", &self.stage_key)
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field("reclaimed_fencing_token", &self.reclaimed_fencing_token)
            .field("stage_error", &self.stage_error)
            .finish()
    }
}

impl Debug for InstallStageEscalationReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyPayloadMismatch { stage_key } => f
                .debug_struct("KeyPayloadMismatch")
                .field("kind", &self.kind().name())
                .field("stage_key", stage_key)
                .finish(),
            Self::UnexpectedSagaRunRecord { record_key } => f
                .debug_struct("UnexpectedSagaRunRecord")
                .field("kind", &self.kind().name())
                .field("record_key", record_key)
                .finish(),
            Self::ExecutionScopeDisallowed {
                key_scope,
                plan_scope,
                finality_mode,
            } => f
                .debug_struct("ExecutionScopeDisallowed")
                .field("kind", &self.kind().name())
                .field("key_scope", &key_scope.name())
                .field("plan_scope", &plan_scope.name())
                .field("finality_mode", &finality_mode.name())
                .finish(),
            Self::CustodyFormMismatch {
                expected_slot_count,
                actual_slot_count,
                operating_mode,
            } => f
                .debug_struct("CustodyFormMismatch")
                .field("kind", &self.kind().name())
                .field("expected_slot_count", expected_slot_count)
                .field("actual_slot_count", actual_slot_count)
                .field("operating_mode", &operating_mode.name())
                .finish(),
            Self::NonMonotonicFencingToken {
                previous_lapsed_token,
                returned_token,
            } => f
                .debug_struct("NonMonotonicFencingToken")
                .field("kind", &self.kind().name())
                .field("previous_lapsed_token", previous_lapsed_token)
                .field("returned_token", returned_token)
                .finish(),
            Self::OutputConformanceRejected { check } => f
                .debug_struct("OutputConformanceRejected")
                .field("kind", &self.kind().name())
                .field("check", &check.name())
                .finish(),
            Self::StageValueRefusal { source } => f
                .debug_struct("StageValueRefusal")
                .field("kind", &self.kind().name())
                .field("source", source)
                .finish(),
            Self::StagePostEffectFailure { source } => f
                .debug_struct("StagePostEffectFailure")
                .field("kind", &self.kind().name())
                .field("source", source)
                .finish(),
            Self::StageAmbiguousInFlightFailure { source } => f
                .debug_struct("StageAmbiguousInFlightFailure")
                .field("kind", &self.kind().name())
                .field("source", source)
                .finish(),
            Self::StoreProtocolError { operation, source } => f
                .debug_struct("StoreProtocolError")
                .field("kind", &self.kind().name())
                .field("operation", &operation.name())
                .field("source", source)
                .finish(),
        }
    }
}

impl Display for InstallStageEscalationReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyPayloadMismatch { stage_key } => write!(
                f,
                "{}: scope={} issued_at={}",
                self.kind().name(),
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::UnexpectedSagaRunRecord { record_key } => write!(
                f,
                "{}: scope={} issued_at={}",
                self.kind().name(),
                record_key.scope_kind().name(),
                record_key.issued_at_unix_millis()
            ),
            Self::ExecutionScopeDisallowed {
                key_scope,
                plan_scope,
                finality_mode,
            } => write!(
                f,
                "{}: key_scope={} plan_scope={} finality_mode={}",
                self.kind().name(),
                key_scope.name(),
                plan_scope.name(),
                finality_mode.name()
            ),
            Self::CustodyFormMismatch {
                expected_slot_count,
                actual_slot_count,
                operating_mode,
            } => write!(
                f,
                "{}: expected_slots={} actual_slots={} operating_mode={}",
                self.kind().name(),
                expected_slot_count,
                actual_slot_count,
                operating_mode.name()
            ),
            Self::NonMonotonicFencingToken {
                previous_lapsed_token,
                returned_token,
            } => write!(
                f,
                "{}: previous_token={} returned_token={}",
                self.kind().name(),
                previous_lapsed_token.sequence(),
                returned_token.sequence()
            ),
            Self::OutputConformanceRejected { check } => {
                write!(f, "{}: check={}", self.kind().name(), check.name())
            }
            Self::StageValueRefusal { source } => {
                write!(f, "{}: {source}", self.kind().name())
            }
            Self::StagePostEffectFailure { source } => {
                write!(f, "{}: {source}", self.kind().name())
            }
            Self::StageAmbiguousInFlightFailure { source } => {
                write!(f, "{}: {source}", self.kind().name())
            }
            Self::StoreProtocolError { operation, source } => {
                write!(
                    f,
                    "{}: operation={} source={source}",
                    self.kind().name(),
                    operation.name()
                )
            }
        }
    }
}

impl Debug for EscalationNeededEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscalationNeededEntry")
            .field("stage_key", &self.stage_key)
            .field("reclaimed_fencing_token", &self.reclaimed_fencing_token)
            .field("reason", &self.reason)
            .finish()
    }
}

impl Debug for InstallStageReconcileEntryOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadySettledOutput(e) => {
                f.debug_tuple("AlreadySettledOutput").field(e).finish()
            }
            Self::AlreadySettledFailure(e) => {
                f.debug_tuple("AlreadySettledFailure").field(e).finish()
            }
            Self::ReconciledOutput(e) => f.debug_tuple("ReconciledOutput").field(e).finish(),
            Self::ReconciledFailure(e) => f.debug_tuple("ReconciledFailure").field(e).finish(),
            Self::LiveLeaseSkipped(e) => f.debug_tuple("LiveLeaseSkipped").field(e).finish(),
            Self::FencingSuperseded(e) => f.debug_tuple("FencingSuperseded").field(e).finish(),
            Self::RecordAbsent(e) => f.debug_tuple("RecordAbsent").field(e).finish(),
            Self::RetryableFailure(e) => f.debug_tuple("RetryableFailure").field(e).finish(),
            Self::EscalationNeeded(e) => f.debug_tuple("EscalationNeeded").field(e).finish(),
        }
    }
}

impl Debug for InstallStageReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageReconcileOutcome")
            .field("member_id", &self.member_id.name())
            .field("operation", &self.operation.name())
            .field("namespace", &self.namespace.as_str())
            .field("mode", &self.mode.name())
            .field("entries", &self.entries)
            .field("next_cursor", &self.next_cursor)
            .field("observed_at_unix_millis", &self.observed_at_unix_millis)
            .finish()
    }
}

impl Debug for InstallStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnselectedMember { member_id } => f
                .debug_struct("UnselectedMember")
                .field("kind", &self.kind_name())
                .field("member_id", &member_id.name())
                .finish(),
            Self::DeclarationMemberMismatch { expected, actual } => f
                .debug_struct("DeclarationMemberMismatch")
                .field("kind", &self.kind_name())
                .field("expected", &expected.name())
                .field("actual", &actual.name())
                .finish(),
            Self::CompositionRefused(refusal) => f
                .debug_struct("CompositionRefused")
                .field("kind", &self.kind_name())
                .field("refusal", refusal)
                .finish(),
            Self::LeaseTtlMismatch {
                stage_lease_ttl_millis,
                store_lease_duration_millis,
            } => f
                .debug_struct("LeaseTtlMismatch")
                .field("kind", &self.kind_name())
                .field("stage_lease_ttl_millis", stage_lease_ttl_millis)
                .field("store_lease_duration_millis", store_lease_duration_millis)
                .finish(),
            Self::StoreCapabilitiesInsufficient {
                missing_table,
                missing_operation,
            } => f
                .debug_struct("StoreCapabilitiesInsufficient")
                .field("kind", &self.kind_name())
                .field("missing_table", &missing_table.map(|t| t.name()))
                .field("missing_operation", &missing_operation.map(|o| o.name()))
                .finish(),
            Self::ZeroCallTimestamp => f
                .debug_struct("ZeroCallTimestamp")
                .field("kind", &self.kind_name())
                .finish(),
            Self::ScanBatchLimitOutOfBounds {
                actual_limit,
                max_limit,
            } => f
                .debug_struct("ScanBatchLimitOutOfBounds")
                .field("kind", &self.kind_name())
                .field("actual_limit", actual_limit)
                .field("max_limit", max_limit)
                .finish(),
            Self::TargetScopeNotAdmitted {
                key_scope,
                plan_scope,
                finality_mode,
            } => f
                .debug_struct("TargetScopeNotAdmitted")
                .field("kind", &self.kind_name())
                .field("key_scope", &key_scope.name())
                .field("plan_scope", &plan_scope.name())
                .field("finality_mode", &finality_mode.name())
                .finish(),
            Self::LapsedBatchScanFailed { source } => f
                .debug_struct("LapsedBatchScanFailed")
                .field("kind", &self.kind_name())
                .field("source", source)
                .finish(),
            Self::UnexpectedStoreResponse {
                expected_operation,
                actual_operation,
            } => f
                .debug_struct("UnexpectedStoreResponse")
                .field("kind", &self.kind_name())
                .field("expected_operation", &expected_operation.name())
                .field("actual_operation", &actual_operation.name())
                .finish(),
        }
    }
}

impl Display for InstallStageReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnselectedMember { member_id } => {
                write!(f, "{}: member_id={}", self.kind_name(), member_id.name())
            }
            Self::DeclarationMemberMismatch { expected, actual } => write!(
                f,
                "{}: expected={} actual={}",
                self.kind_name(),
                expected.name(),
                actual.name()
            ),
            Self::CompositionRefused(refusal) => write!(f, "{}: {refusal}", self.kind_name()),
            Self::LeaseTtlMismatch {
                stage_lease_ttl_millis,
                store_lease_duration_millis,
            } => write!(
                f,
                "{}: stage_lease_ttl_millis={} store_lease_duration_millis={}",
                self.kind_name(),
                stage_lease_ttl_millis,
                store_lease_duration_millis
            ),
            Self::StoreCapabilitiesInsufficient {
                missing_table,
                missing_operation,
            } => write!(
                f,
                "{}: missing_table={} missing_operation={}",
                self.kind_name(),
                missing_table.map_or("none", |t| t.name()),
                missing_operation.map_or("none", |o| o.name())
            ),
            Self::ZeroCallTimestamp => {
                write!(f, "{}: call timestamp must be >= 1", self.kind_name())
            }
            Self::ScanBatchLimitOutOfBounds {
                actual_limit,
                max_limit,
            } => write!(
                f,
                "{}: actual_limit={} max_limit={}",
                self.kind_name(),
                actual_limit,
                max_limit
            ),
            Self::TargetScopeNotAdmitted {
                key_scope,
                plan_scope,
                finality_mode,
            } => write!(
                f,
                "{}: key_scope={} plan_scope={} finality_mode={}",
                self.kind_name(),
                key_scope.name(),
                plan_scope.name(),
                finality_mode.name()
            ),
            Self::LapsedBatchScanFailed { source } => {
                write!(f, "{}: {source}", self.kind_name())
            }
            Self::UnexpectedStoreResponse {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "{}: expected={} actual={}",
                self.kind_name(),
                expected_operation.name(),
                actual_operation.name()
            ),
        }
    }
}
