//! Validated `PendingSettlementCeilingReport` construction/projection and `ConsumptionStageRefusalDetail` classification, disposition admissibility, and `Display` formatting for [`super`].

use std::fmt::{self, Display, Formatter};

use crate::declaration::{
    MAX_BACKOFF_CEILING_DELAY_MILLIS, MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS,
    MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MIN_BACKOFF_DELAY_MILLIS,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
};

use super::interface::{
    ConsumptionStageDisposition, ConsumptionStageErrorValidationError,
    ConsumptionStageRefusalDetail, ConsumptionStageRefusalDetailKind,
    PendingSettlementCeilingFromBoundsParams, PendingSettlementCeilingReport,
    PendingSettlementCeilingReportParams, PendingSettlementCeilingReportReturn,
};

impl PendingSettlementCeilingReport {
    /// Validates bounded retry attempt counts, delay ceiling, and total deadline against [`crate::declaration`] bounds (`EC-05`, `XA-10`).
    pub fn try_new(
        params: PendingSettlementCeilingReportParams,
    ) -> PendingSettlementCeilingReportReturn {
        if params.attempts_made < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS
            || params.max_attempts < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS
            || params.max_attempts > MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS
            || params.attempts_made > params.max_attempts
        {
            return Err(
                ConsumptionStageErrorValidationError::RetryAttemptsOutOfBounds {
                    attempts_made: params.attempts_made,
                    max_attempts: params.max_attempts,
                    min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                    ceiling_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                },
            );
        }
        if params.max_delay_millis < MIN_BACKOFF_DELAY_MILLIS
            || params.max_delay_millis > MAX_BACKOFF_CEILING_DELAY_MILLIS
            || params.total_deadline_millis < params.max_delay_millis
            || params.total_deadline_millis > MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS
        {
            return Err(
                ConsumptionStageErrorValidationError::BackoffCeilingOutOfBounds {
                    max_delay_millis: params.max_delay_millis,
                    total_deadline_millis: params.total_deadline_millis,
                },
            );
        }
        Ok(Self {
            attempts_made: params.attempts_made,
            max_attempts: params.max_attempts,
            max_delay_millis: params.max_delay_millis,
            total_deadline_millis: params.total_deadline_millis,
        })
    }

    /// Projects validated [`crate::declaration::PendingSettlementBackoffBounds`] alongside `attempts_made` into [`PendingSettlementCeilingReport`] (`EC-05`, `XA-10`).
    pub fn from_backoff_bounds(
        params: PendingSettlementCeilingFromBoundsParams<'_>,
    ) -> PendingSettlementCeilingReportReturn {
        let max_attempts = params.backoff_bounds.max_attempts();
        if params.attempts_made < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS
            || params.attempts_made > max_attempts
        {
            return Err(
                ConsumptionStageErrorValidationError::RetryAttemptsOutOfBounds {
                    attempts_made: params.attempts_made,
                    max_attempts,
                    min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                    ceiling_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                },
            );
        }
        Ok(Self {
            attempts_made: params.attempts_made,
            max_attempts,
            max_delay_millis: params.backoff_bounds.max_delay_millis(),
            total_deadline_millis: params.backoff_bounds.total_deadline_millis(),
        })
    }

    /// Returns the bounded retry attempts actually made.
    #[must_use]
    pub const fn attempts_made(&self) -> u16 {
        self.attempts_made
    }

    /// Returns the configured maximum bounded retry attempts.
    #[must_use]
    pub const fn max_attempts(&self) -> u16 {
        self.max_attempts
    }

    /// Returns the configured per-retry backoff ceiling delay in milliseconds.
    #[must_use]
    pub const fn max_delay_millis(&self) -> u64 {
        self.max_delay_millis
    }

    /// Returns the configured total retry deadline in milliseconds.
    #[must_use]
    pub const fn total_deadline_millis(&self) -> u64 {
        self.total_deadline_millis
    }
}

impl ConsumptionStageRefusalDetail {
    /// Projects this refusal detail onto its closed [`ConsumptionStageRefusalDetailKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> ConsumptionStageRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => {
                ConsumptionStageRefusalDetailKind::ReceiptFormRefusal
            }
            Self::UnselectedIdentifier { .. } => {
                ConsumptionStageRefusalDetailKind::UnselectedIdentifier
            }
            Self::ReplayedFailure { .. } => ConsumptionStageRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict => ConsumptionStageRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => ConsumptionStageRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                ConsumptionStageRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
            Self::CrossSlotRelationViolation { .. } => {
                ConsumptionStageRefusalDetailKind::CrossSlotRelationViolation
            }
            Self::QuorumViewRejection { .. } => {
                ConsumptionStageRefusalDetailKind::QuorumViewRejection
            }
            Self::DeviceAuthorizationRejection { .. } => {
                ConsumptionStageRefusalDetailKind::DeviceAuthorizationRejection
            }
            Self::AttemptDenied => ConsumptionStageRefusalDetailKind::AttemptDenied,
            Self::PendingSettlementRetryExhausted { .. } => {
                ConsumptionStageRefusalDetailKind::PendingSettlementRetryExhausted
            }
            Self::IntervalTransferObserved { .. } => {
                ConsumptionStageRefusalDetailKind::IntervalTransferObserved
            }
            Self::PreDecapsulationCheckFailure { .. } => {
                ConsumptionStageRefusalDetailKind::PreDecapsulationCheckFailure
            }
            Self::PlaintextIntegrityMismatch { .. } => {
                ConsumptionStageRefusalDetailKind::PlaintextIntegrityMismatch
            }
        }
    }

    /// Returns whether `disposition` is structurally compatible with this refusal detail (`EC-03`..`EC-08`, `XA-06`, `XA-10`).
    #[must_use]
    pub const fn admits_disposition(&self, disposition: ConsumptionStageDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch
            | Self::CrossSlotRelationViolation { .. }
            | Self::QuorumViewRejection { .. }
            | Self::DeviceAuthorizationRejection { .. }
            | Self::AttemptDenied
            | Self::PendingSettlementRetryExhausted { .. }
            | Self::IntervalTransferObserved { .. }
            | Self::PreDecapsulationCheckFailure { .. }
            | Self::PlaintextIntegrityMismatch { .. } => disposition.permits_single_use_recovery(),
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => match disposition
            {
                ConsumptionStageDisposition::ValueRefusal
                | ConsumptionStageDisposition::SettledPostEffectFailure => true,
                ConsumptionStageDisposition::PreEffectFailure
                | ConsumptionStageDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict => match disposition {
                ConsumptionStageDisposition::ValueRefusal
                | ConsumptionStageDisposition::PreEffectFailure
                | ConsumptionStageDisposition::AmbiguousInFlightFailure => true,
                ConsumptionStageDisposition::SettledPostEffectFailure => false,
            },
        }
    }

    pub(super) const fn forbids_single_use_inputs(&self) -> bool {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => true,
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::CrossSlotRelationViolation { .. }
            | Self::QuorumViewRejection { .. }
            | Self::DeviceAuthorizationRejection { .. }
            | Self::AttemptDenied
            | Self::PendingSettlementRetryExhausted { .. }
            | Self::IntervalTransferObserved { .. }
            | Self::PreDecapsulationCheckFailure { .. }
            | Self::PlaintextIntegrityMismatch { .. } => false,
        }
    }
}

impl Display for ConsumptionStageRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(f, "receipt form refusal on slot {}", expected_slot.name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "unselected consumption-stage identifier {}",
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => {
                write!(
                    f,
                    "replayed settled-failure observation (record_version={}, settled_at_unix_millis={})",
                    outcome.record_version().name(),
                    outcome.settled_at_unix_millis()
                )
            }
            Self::LiveLeaseConflict => f.write_str("live idempotency lease conflict"),
            Self::KeyPayloadMismatch => f.write_str("idempotency key payload mismatch"),
            Self::AlreadyClaimedSingleUseOutput => {
                f.write_str("single-use output was already claimed")
            }
            Self::CrossSlotRelationViolation { relation } => {
                write!(f, "cross-slot invariant violated: {}", relation.name())
            }
            Self::QuorumViewRejection { reason } => {
                write!(f, "quorum state view rejected: {}", reason.name())
            }
            Self::DeviceAuthorizationRejection { reason } => {
                write!(f, "device authorization rejected: {}", reason.name())
            }
            Self::AttemptDenied => f.write_str("consumption attempt terminally denied"),
            Self::PendingSettlementRetryExhausted { ceiling_report } => {
                write!(
                    f,
                    "pending-settlement retry budget exhausted ({}/{} attempts, max_delay_millis={}, total_deadline_millis={})",
                    ceiling_report.attempts_made(),
                    ceiling_report.max_attempts(),
                    ceiling_report.max_delay_millis(),
                    ceiling_report.total_deadline_millis()
                )
            }
            Self::IntervalTransferObserved {
                observed_tier,
                stop_reason,
            } => {
                write!(
                    f,
                    "interval transfer observed at tier {}: {}",
                    observed_tier.name(),
                    stop_reason.name()
                )
            }
            Self::PreDecapsulationCheckFailure { slot } => {
                write!(f, "pre-decapsulation check failed on slot {}", slot.name())
            }
            Self::PlaintextIntegrityMismatch { disclosure_mode } => {
                write!(
                    f,
                    "plaintext integrity mismatch under disclosure mode {}",
                    disclosure_mode.name()
                )
            }
        }
    }
}
