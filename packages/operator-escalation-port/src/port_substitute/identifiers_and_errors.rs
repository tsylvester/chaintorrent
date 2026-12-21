//! Closed identifier spellings, secret-free `Debug`/`Display`, `std::error::Error::source` delegation, and mutex-poison recovery helpers for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::sync::{Mutex, MutexGuard};

use crate::error::OPERATOR_ESCALATION_CAPABILITY_NAME;

use super::interface::{
    EscalationSubstituteFromFactoryParams, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractFaultCoverage, OperatorEscalationPortContractRunnerDeps,
    OperatorEscalationPortContractViolation, OperatorEscalationPortSubstitute,
    OperatorEscalationPortSubstituteConstructorParams, OperatorEscalationSubstituteControlError,
    OperatorEscalationSubstituteMemberError, OperatorEscalationSubstituteSetupError,
    OperatorEscalationSubstituteState, OperatorEscalationSubstituteSubjectFactory,
    OperatorEscalationSubstituteSubjectFactoryConstructorParams,
    PreparedEscalationPortContractSubject,
};
use super::interface_substitute::SubstituteEscalationState;

pub(super) fn lock_state(
    shared_state: &Mutex<SubstituteEscalationState>,
) -> MutexGuard<'_, SubstituteEscalationState> {
    match shared_state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl OperatorEscalationSubstituteState {
    /// Complete ordered array of all seven closed [`OperatorEscalationSubstituteState`] variants.
    pub const ALL: [Self; 7] = [
        Self::Healthy,
        Self::ChannelUnavailableBeforeEffect,
        Self::SinkPolicyValueRejected,
        Self::InterruptedInFlightBeforeRecord,
        Self::ResponseLostAfterSinkCommit,
        Self::PostSettlementNotificationFailed,
        Self::ObservedServiceRejectionSettled,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this substitute state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::ChannelUnavailableBeforeEffect => "channel_unavailable_before_effect",
            Self::SinkPolicyValueRejected => "sink_policy_value_rejected",
            Self::InterruptedInFlightBeforeRecord => "interrupted_in_flight_before_record",
            Self::ResponseLostAfterSinkCommit => "response_lost_after_sink_commit",
            Self::PostSettlementNotificationFailed => "post_settlement_notification_failed",
            Self::ObservedServiceRejectionSettled => "observed_service_rejection_settled",
        }
    }
}

impl OperatorEscalationPortContractFaultCoverage {
    /// Complete ordered array of all closed [`OperatorEscalationPortContractFaultCoverage`] variants.
    pub const ALL: [Self; 2] = [
        Self::FullFaultAndLeaseInjection,
        Self::LiveServiceReachableOnly,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this fault-coverage mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FullFaultAndLeaseInjection => "full_fault_and_lease_injection",
            Self::LiveServiceReachableOnly => "live_service_reachable_only",
        }
    }
}

impl OperatorEscalationPortContractCheck {
    /// Complete ordered array of all six closed [`OperatorEscalationPortContractCheck`] variants.
    pub const ALL: [Self; 6] = [
        Self::ProducerAndConsumerBaselineConformance,
        Self::FreshDeduplicationAndResumeByKeyReplay,
        Self::KeyPayloadMismatchAndPlanFormRefusal,
        Self::ReconcileAbsentProbeAndFencedRetryDelivery,
        Self::LiveLeaseConflictAndLapsedRecovery,
        Self::OuterEdgeDispositionsAndDataOnlyReplayedFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerBaselineConformance => {
                "producer_and_consumer_baseline_conformance"
            }
            Self::FreshDeduplicationAndResumeByKeyReplay => {
                "fresh_deduplication_and_resume_by_key_replay"
            }
            Self::KeyPayloadMismatchAndPlanFormRefusal => {
                "key_payload_mismatch_and_plan_form_refusal"
            }
            Self::ReconcileAbsentProbeAndFencedRetryDelivery => {
                "reconcile_absent_probe_and_fenced_retry_delivery"
            }
            Self::LiveLeaseConflictAndLapsedRecovery => "live_lease_conflict_and_lapsed_recovery",
            Self::OuterEdgeDispositionsAndDataOnlyReplayedFailure => {
                "outer_edge_dispositions_and_data_only_replayed_failure"
            }
        }
    }
}

impl Debug for OperatorEscalationPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEscalationPortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field("timing_policy", &self.timing_policy)
            .field("digest_witness", &self.digest_witness)
            .field("degraded_dependency", &self.degraded_dependency.name())
            .field("recovery_action", &self.recovery_action.name())
            .finish()
    }
}

impl Debug for EscalationSubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EscalationSubstituteFromFactoryParams")
            .field("factory", &self.factory)
            .field("declaration_override", &self.declaration_override)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for OperatorEscalationPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = lock_state(&self.shared_state);
        f.debug_struct("OperatorEscalationPortSubstitute")
            .field("declaration", &self.declaration)
            .field("active_state", &guard.active_state.name())
            .field("current_unix_millis", &guard.current_unix_millis)
            .field(
                "lease_duration_millis",
                &self.timing_policy.lease_duration_millis(),
            )
            .field("digest_witness", &self.digest_witness)
            .field("degraded_dependency", &self.degraded_dependency.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("entry_count", &guard.entries.len())
            .finish()
    }
}

impl Debug for OperatorEscalationSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEscalationSubstituteSubjectFactoryConstructorParams")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field("timing_policy", &self.timing_policy)
            .field("digest_witness", &self.digest_witness)
            .field("degraded_dependency", &self.degraded_dependency.name())
            .field("recovery_action", &self.recovery_action.name())
            .finish()
    }
}

impl Debug for OperatorEscalationSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEscalationSubstituteSubjectFactory")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .field("timing_policy", &self.timing_policy)
            .field("digest_witness", &self.digest_witness)
            .field("degraded_dependency", &self.degraded_dependency.name())
            .field("recovery_action", &self.recovery_action.name())
            .finish()
    }
}

impl Debug for PreparedEscalationPortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedEscalationPortContractSubject")
            .field("declaration", &self.declaration)
            .field("digest_witness", &self.digest_witness)
            .field("timing_policy", &self.timing_policy)
            .field("current_unix_millis", &self.current_unix_millis)
            .field("has_fault_controller", &self.fault_controller.is_some())
            .finish()
    }
}

impl Debug for OperatorEscalationPortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEscalationPortContractRunnerDeps")
            .field("subject_factory", &"<dyn_subject_factory>")
            .finish()
    }
}

impl Display for OperatorEscalationSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroInitialTimestamp => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute setup refused zero initial_unix_millis"
            ),
            Self::AllZeroDigestSecretMaterial => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute setup refused all-zero digest witness secret bytes"
            ),
            Self::EmptyDigestKey => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute setup refused empty digest_key"
            ),
            Self::DigestKeyExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute setup digest_key length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::TranscriptContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute setup transcript_context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
        }
    }
}

impl Error for OperatorEscalationSubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ZeroInitialTimestamp
            | Self::AllZeroDigestSecretMaterial
            | Self::EmptyDigestKey
            | Self::DigestKeyExceedsMaximum { .. }
            | Self::TranscriptContextExceedsMaximum { .. } => None,
        }
    }
}

impl Display for OperatorEscalationSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute virtual clock overflow adding {delta_millis}ms to {current_unix_millis}"
            ),
        }
    }
}

impl Error for OperatorEscalationSubstituteControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::VirtualClockOverflow { .. } => None,
        }
    }
}

impl Display for OperatorEscalationSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IpcChannelUnavailable => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute simulated IPC channel unavailable before effect"
            ),
            Self::SinkIntakePolicyRejected => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute simulated sink intake policy rejection"
            ),
            Self::InFlightDeliveryInterrupted => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute simulated in-flight delivery interruption"
            ),
            Self::PostCommitAcknowledgementLost => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute simulated response loss after sink commit"
            ),
            Self::OperatorSurfaceNotificationFailed => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute simulated post-settlement operator notification failure"
            ),
            Self::ObservedCounterpartyRejectionSettled { fact_kind } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute settled observed counterparty rejection ({})",
                fact_kind.name()
            ),
            Self::UnknownResumeKey { idempotency_key } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute unknown ResumeByKey scope={} issued_at={}",
                idempotency_key.scope_kind().name(),
                idempotency_key.issued_at_unix_millis()
            ),
            Self::SupersededReconcileFencingToken {
                presented_token,
                active_token,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute superseded reconcile fencing token {} behind active token {}",
                presented_token.sequence(),
                active_token.sequence()
            ),
            Self::FencingSequenceExhausted { last_issued_token } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute monotonic fencing sequence exhausted at {}",
                last_issued_token.sequence()
            ),
            Self::LeaseDeadlineArithmeticOverflow {
                granted_at_unix_millis,
                lease_duration_millis,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} substitute lease deadline arithmetic overflow ({granted_at_unix_millis} + {lease_duration_millis})"
            ),
        }
    }
}

impl Error for OperatorEscalationSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IpcChannelUnavailable
            | Self::SinkIntakePolicyRejected
            | Self::InFlightDeliveryInterrupted
            | Self::PostCommitAcknowledgementLost
            | Self::OperatorSurfaceNotificationFailed
            | Self::ObservedCounterpartyRejectionSettled { .. }
            | Self::UnknownResumeKey { .. }
            | Self::SupersededReconcileFencingToken { .. }
            | Self::FencingSequenceExhausted { .. }
            | Self::LeaseDeadlineArithmeticOverflow { .. } => None,
        }
    }
}

impl Display for OperatorEscalationPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                actual_samples,
                min_samples,
                max_samples,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract sample_count_per_form {actual_samples} outside {min_samples}..={max_samples}"
            ),
            Self::ZeroInitialTimestampConfigured => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract refused zero initial_unix_millis"
            ),
            Self::MissingFaultControllerForFullCoverage => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract requires fault_controller under full_fault_and_lease_injection"
            ),
            Self::BaselineCallContract(source) => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract baseline call contract failed: {source}"
            ),
            Self::SubjectPreparation { check, source } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} failed preparing subject: {source}",
                check.name()
            ),
            Self::FaultOrClockControl { check, source } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} failed fault or clock control: {source}",
                check.name()
            ),
            Self::UnexpectedEscalationError { check, source } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} observed unexpected escalation error: {source}",
                check.name()
            ),
            Self::UnexpectedReconcileError { check, source } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} observed unexpected reconcile error: {source}",
                check.name()
            ),
            Self::IdempotencyStoreSeed { check, source } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} failed seeding idempotency store: {source}",
                check.name()
            ),
            Self::DeclarationInvariant { check, source } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} declaration invariant failed: {source}",
                check.name()
            ),
            Self::IdempotencyPrimitiveInvariant { check, source } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} idempotency primitive failed: {source}",
                check.name()
            ),
            Self::ExpectedRefusalMissing {
                check,
                expected_disposition,
                expected_refusal,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} expected refusal disposition={} refusal={}",
                check.name(),
                expected_disposition.name(),
                expected_refusal.map_or("none", |kind| kind.name())
            ),
            Self::ErrorClassificationMismatch {
                check,
                expected_disposition,
                actual_disposition,
                expected_refusal,
                actual_refusal,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} classification mismatch: expected ({}, {}), got ({}, {})",
                check.name(),
                expected_disposition.name(),
                expected_refusal.map_or("none", |kind| kind.name()),
                actual_disposition.name(),
                actual_refusal.map_or("none", |kind| kind.name())
            ),
            Self::ReceiptOrStateInvariantMismatch { check } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} port contract check {} observed receipt or state invariant mismatch",
                check.name()
            ),
        }
    }
}

impl Error for OperatorEscalationPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BaselineCallContract(inner) => Some(inner.as_ref()),
            Self::SubjectPreparation { source, .. }
            | Self::FaultOrClockControl { source, .. }
            | Self::UnexpectedEscalationError { source, .. } => Some(source.as_ref()),
            Self::UnexpectedReconcileError { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreSeed { source, .. } => Some(source.as_ref()),
            Self::DeclarationInvariant { source, .. } => Some(source.as_ref()),
            Self::IdempotencyPrimitiveInvariant { source, .. } => Some(source),
            Self::SampleCountOutOfBounds { .. }
            | Self::ZeroInitialTimestampConfigured
            | Self::MissingFaultControllerForFullCoverage
            | Self::ExpectedRefusalMissing { .. }
            | Self::ErrorClassificationMismatch { .. }
            | Self::ReceiptOrStateInvariantMismatch { .. } => None,
        }
    }
}
