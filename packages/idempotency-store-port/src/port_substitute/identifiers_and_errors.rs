//! Closed-set identifier spellings, secret-free `Debug`/`Display` formatting, and `std::error::Error::source` delegation for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractViolation, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStoreSubstituteControlError,
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteSetupError,
    IdempotencyStoreSubstituteState, IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, PreparedPortContractSubject,
    SubstituteFromFactoryParams,
};
use super::interface_substitute::SubstituteStoreState;

impl IdempotencyStoreSubstituteState {
    /// Complete closed state array in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 6] = [
        Self::Healthy,
        Self::PreCustodyUnavailable,
        Self::PreCustodyValueRejected,
        Self::AmbiguousAfterCustodyCommit,
        Self::PostSettlementNotificationLost,
        Self::CorruptedRetainedRecordVersion,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this substitute state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PreCustodyUnavailable => "pre_custody_unavailable",
            Self::PreCustodyValueRejected => "pre_custody_value_rejected",
            Self::AmbiguousAfterCustodyCommit => "ambiguous_after_custody_commit",
            Self::PostSettlementNotificationLost => "post_settlement_notification_lost",
            Self::CorruptedRetainedRecordVersion => "corrupted_retained_record_version",
        }
    }
}

impl IdempotencyStorePortContractCheck {
    /// Complete closed port-contract check array in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 10] = [
        Self::ProducerAndConsumerBaselineConformance,
        Self::HolderNamespaceIsolationAndConfinement,
        Self::MonotonicFencingAndLiveLeaseConflict,
        Self::SupersededAndAheadFencingTokenRejection,
        Self::LapsedCustodyReclamationAndCrashRetryDurability,
        Self::KeyPayloadMismatchAndPreCustodySingleUseMoveRecovery,
        Self::ClaimOnceOutputCustodyAndAtRestErasure,
        Self::DataOnlyObservedSettlementAndReplayedFailure,
        Self::BoundedLapsedRecordScansAndFilteredPagination,
        Self::SettledOnlyRetentionPurgeAndEscalationPreservation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerBaselineConformance => {
                "producer_and_consumer_baseline_conformance"
            }
            Self::HolderNamespaceIsolationAndConfinement => {
                "holder_namespace_isolation_and_confinement"
            }
            Self::MonotonicFencingAndLiveLeaseConflict => {
                "monotonic_fencing_and_live_lease_conflict"
            }
            Self::SupersededAndAheadFencingTokenRejection => {
                "superseded_and_ahead_fencing_token_rejection"
            }
            Self::LapsedCustodyReclamationAndCrashRetryDurability => {
                "lapsed_custody_reclamation_and_crash_retry_durability"
            }
            Self::KeyPayloadMismatchAndPreCustodySingleUseMoveRecovery => {
                "key_payload_mismatch_and_pre_custody_single_use_move_recovery"
            }
            Self::ClaimOnceOutputCustodyAndAtRestErasure => {
                "claim_once_output_custody_and_at_rest_erasure"
            }
            Self::DataOnlyObservedSettlementAndReplayedFailure => {
                "data_only_observed_settlement_and_replayed_failure"
            }
            Self::BoundedLapsedRecordScansAndFilteredPagination => {
                "bounded_lapsed_record_scans_and_filtered_pagination"
            }
            Self::SettledOnlyRetentionPurgeAndEscalationPreservation => {
                "settled_only_retention_purge_and_escalation_preservation"
            }
        }
    }
}

pub(super) fn lock_state<'a>(
    shared_state: &'a std::sync::Mutex<SubstituteStoreState>,
) -> std::sync::MutexGuard<'a, SubstituteStoreState> {
    match shared_state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Debug for IdempotencyStorePortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStorePortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .field(
                "confined_namespace",
                &self
                    .confined_namespace
                    .as_ref()
                    .map(crate::declaration::IdempotencyNamespace::as_str),
            )
            .finish()
    }
}

impl Debug for SubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubstituteFromFactoryParams")
            .field("factory", &self.factory)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .field(
                "confined_namespace",
                &self
                    .confined_namespace
                    .as_ref()
                    .map(crate::declaration::IdempotencyNamespace::as_str),
            )
            .finish()
    }
}

impl Debug for IdempotencyStorePortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let (active_state, current_unix_millis, active_enc, erased_enc, stage_count, saga_count) = {
            let guard = lock_state(&self.shared_state);
            let stages = guard
                .stage_records
                .values()
                .fold(0_usize, |acc, map| acc.saturating_add(map.len()));
            let sagas = guard
                .saga_records
                .values()
                .fold(0_usize, |acc, map| acc.saturating_add(map.len()));
            (
                guard.active_state,
                guard.current_unix_millis,
                guard.active_encrypted_custody_slot_count,
                guard.erased_encrypted_custody_slot_count,
                stages,
                sagas,
            )
        };
        f.debug_struct("IdempotencyStorePortSubstitute")
            .field("declaration", &self.declaration)
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .field(
                "confined_namespace",
                &self
                    .confined_namespace
                    .as_ref()
                    .map(crate::declaration::IdempotencyNamespace::as_str),
            )
            .field("active_state", &active_state.name())
            .field("current_unix_millis", &current_unix_millis)
            .field("active_encrypted_custody_slot_count", &active_enc)
            .field("erased_encrypted_custody_slot_count", &erased_enc)
            .field("stage_record_count", &stage_count)
            .field("saga_record_count", &saga_count)
            .finish()
    }
}

impl Debug for IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreSubstituteSubjectFactoryConstructorParams")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .finish()
    }
}

impl Debug for IdempotencyStoreSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreSubstituteSubjectFactory")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .finish()
    }
}

impl Debug for PreparedPortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedPortContractSubject")
            .field("registered_member", &self.registered_member)
            .field("current_unix_millis", &self.current_unix_millis)
            .finish_non_exhaustive()
    }
}

impl Debug for IdempotencyStorePortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStorePortContractRunnerDeps")
            .finish_non_exhaustive()
    }
}

impl Display for IdempotencyStoreSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroInitialTimestamp => {
                f.write_str("substitute initial virtual-clock timestamp must be non-zero")
            }
            Self::InvalidWrappingKeyForm { actual_form } => write!(
                f,
                "substitute wrapping key requires 32-byte WrappingKey form, found {actual_form}"
            ),
            Self::AllZeroWrappingKeyMaterial => {
                f.write_str("substitute 32-byte WrappingKey material must not be all zero")
            }
        }
    }
}

impl Error for IdempotencyStoreSubstituteSetupError {}

impl Display for IdempotencyStoreSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NamespaceScopeWideningForbidden {
                existing_namespace,
                requested_namespace,
            } => write!(
                f,
                "cannot re-scope substitute confined to '{}' onto distinct namespace '{}'",
                existing_namespace.as_str(),
                requested_namespace.as_str()
            ),
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "virtual clock overflow advancing {current_unix_millis} by {delta_millis} ms"
            ),
        }
    }
}

impl Error for IdempotencyStoreSubstituteControlError {}

impl Display for IdempotencyStoreSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StorageBackendOffline { operation_kind } => write!(
                f,
                "simulated storage backend offline for operation '{}'",
                operation_kind.name()
            ),
            Self::AdapterPolicyRejected { operation_kind } => write!(
                f,
                "simulated adapter policy rejection for operation '{}'",
                operation_kind.name()
            ),
            Self::InFlightCommitInterrupted { operation_kind } => write!(
                f,
                "simulated post-commit interruption during in-flight operation '{}'",
                operation_kind.name()
            ),
            Self::PostCommitResponseDropped { operation_kind } => write!(
                f,
                "simulated dropped response after durable settlement operation '{}'",
                operation_kind.name()
            ),
            Self::UnreadableRetainedRecordVersion {
                unsupported_version_tag,
            } => write!(
                f,
                "unreadable retained outcome record version tag {unsupported_version_tag}"
            ),
            Self::FencingSequenceExhausted { last_issued_token } => write!(
                f,
                "fencing token sequence exhausted at {}",
                last_issued_token.sequence()
            ),
            Self::DeadlineArithmeticOverflow {
                observed_at_unix_millis,
                duration_millis,
            } => write!(
                f,
                "deadline arithmetic overflow at {observed_at_unix_millis} + {duration_millis} ms"
            ),
            Self::CustodyCipherIntegrityFailed { slot_index } => write!(
                f,
                "at-rest custody ciphertext authentication or decode failed at slot {slot_index}"
            ),
        }
    }
}

impl Error for IdempotencyStoreSubstituteMemberError {}

impl Display for IdempotencyStorePortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroGeneratedCasesConfigured => {
                f.write_str("port contract runner requires generated_cases_per_operation >= 1")
            }
            Self::ZeroInitialTimestampConfigured => {
                f.write_str("port contract runner requires initial_unix_millis >= 1")
            }
            Self::BaselineCallContract(violation) => {
                write!(f, "baseline call contract violation: {violation}")
            }
            Self::SubjectPreparation { check, source } => write!(
                f,
                "port contract subject preparation failed in '{}': {source}",
                check.name()
            ),
            Self::ClockAdvancement { check, source } => write!(
                f,
                "port contract virtual clock advance failed in '{}': {source}",
                check.name()
            ),
            Self::UnexpectedPortError {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "unexpected port error in '{}' during '{}': {source}",
                check.name(),
                operation_kind.name()
            ),
            Self::ExpectedRefusalMissing {
                check,
                operation_kind,
                expected_refusal,
            } => write!(
                f,
                "expected refusal '{}' missing in '{}' during '{}'",
                expected_refusal.name(),
                check.name(),
                operation_kind.name()
            ),
            Self::RefusalMismatch {
                check,
                operation_kind,
                expected_disposition,
                actual_disposition,
                expected_refusal,
                actual_refusal,
            } => write!(
                f,
                "refusal mismatch in '{}' during '{}': expected ({}, {}), got ({}, {})",
                check.name(),
                operation_kind.name(),
                expected_disposition.name(),
                expected_refusal.name(),
                actual_disposition.name(),
                actual_refusal.map_or("none", crate::error::IdempotencyStoreRefusalKind::name)
            ),
            Self::SingleUseMoveRecoveryMismatch {
                check,
                operation_kind,
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "single-use move recovery mismatch in '{}' during '{}': expected {expected_slots} slots, got {actual_slots}",
                check.name(),
                operation_kind.name()
            ),
            Self::ReceiptConformanceFailure { check, slot_form } => write!(
                f,
                "recovered single-use receipt conformance failed in '{}' for slot form {slot_form:?}",
                check.name()
            ),
            Self::StateInvariantMismatch {
                check,
                operation_kind,
            } => write!(
                f,
                "port contract state invariant failed in '{}' during '{}'",
                check.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for IdempotencyStorePortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BaselineCallContract(violation) => Some(violation.as_ref()),
            Self::SubjectPreparation { source, .. }
            | Self::ClockAdvancement { source, .. }
            | Self::UnexpectedPortError { source, .. } => Some(source.as_ref()),
            Self::ZeroGeneratedCasesConfigured
            | Self::ZeroInitialTimestampConfigured
            | Self::ExpectedRefusalMissing { .. }
            | Self::RefusalMismatch { .. }
            | Self::SingleUseMoveRecoveryMismatch { .. }
            | Self::ReceiptConformanceFailure { .. }
            | Self::StateInvariantMismatch { .. } => None,
        }
    }
}
