//! Closed target-kind, outcome-kind, and escalation-reason identifier spellings, wire codes, and boundary admissions for [`super`].

use super::identifiers::admit_name_from_all;
use super::interface_errors::FirstFinderStageReconcileValidationError;
use super::interface_identifiers::{
    FirstFinderReconcileEscalationReason, FirstFinderReconcileEscalationReasonAdmissionReturn,
    FirstFinderReconcileOutcomeKind, FirstFinderReconcileOutcomeKindAdmissionReturn,
    FirstFinderReconcileTargetKind, FirstFinderReconcileTargetKindAdmissionReturn,
    FirstFinderStageReconcileDomain,
};

impl FirstFinderReconcileTargetKind {
    /// Complete closed target-kind set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ScanBatch, Self::TargetKey];

    /// Returns the total canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ScanBatch => "scan_batch",
            Self::TargetKey => "target_key",
        }
    }

    /// Admits a canonical boundary text spelling into [`Self`], failing closed on unknown names.
    pub fn try_from_name(name: &str) -> FirstFinderReconcileTargetKindAdmissionReturn {
        admit_name_from_all(
            FirstFinderStageReconcileDomain::TargetKind,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ScanBatch => 1_u8,
            Self::TargetKey => 2_u8,
        }
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` and unrecognized codes.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> FirstFinderReconcileTargetKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ScanBatch),
            2_u8 => Ok(Self::TargetKey),
            0_u8 | 3_u8..=u8::MAX => {
                Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
                    domain: FirstFinderStageReconcileDomain::TargetKind,
                    wire_code,
                })
            }
        }
    }
}

impl TryFrom<&str> for FirstFinderReconcileTargetKind {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderReconcileTargetKind {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderReconcileOutcomeKind {
    /// Complete closed outcome-kind set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::Reconciled,
        Self::AlreadySettledOutputs,
        Self::AlreadySettledObservedFailure,
        Self::SkippedLiveLeaseConflict,
        Self::SkippedRecordAbsent,
        Self::SkippedScopeMismatch,
        Self::UnresolvableForEscalation,
    ];

    /// Returns the total canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Reconciled => "reconciled",
            Self::AlreadySettledOutputs => "already_settled_outputs",
            Self::AlreadySettledObservedFailure => "already_settled_observed_failure",
            Self::SkippedLiveLeaseConflict => "skipped_live_lease_conflict",
            Self::SkippedRecordAbsent => "skipped_record_absent",
            Self::SkippedScopeMismatch => "skipped_scope_mismatch",
            Self::UnresolvableForEscalation => "unresolvable_for_escalation",
        }
    }

    /// Admits a canonical boundary text spelling into [`Self`], failing closed on unknown names.
    pub fn try_from_name(name: &str) -> FirstFinderReconcileOutcomeKindAdmissionReturn {
        admit_name_from_all(
            FirstFinderStageReconcileDomain::OutcomeKind,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Reconciled => 1_u8,
            Self::AlreadySettledOutputs => 2_u8,
            Self::AlreadySettledObservedFailure => 3_u8,
            Self::SkippedLiveLeaseConflict => 4_u8,
            Self::SkippedRecordAbsent => 5_u8,
            Self::SkippedScopeMismatch => 6_u8,
            Self::UnresolvableForEscalation => 7_u8,
        }
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` and unrecognized codes.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> FirstFinderReconcileOutcomeKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Reconciled),
            2_u8 => Ok(Self::AlreadySettledOutputs),
            3_u8 => Ok(Self::AlreadySettledObservedFailure),
            4_u8 => Ok(Self::SkippedLiveLeaseConflict),
            5_u8 => Ok(Self::SkippedRecordAbsent),
            6_u8 => Ok(Self::SkippedScopeMismatch),
            7_u8 => Ok(Self::UnresolvableForEscalation),
            0_u8 | 8_u8..=u8::MAX => {
                Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
                    domain: FirstFinderStageReconcileDomain::OutcomeKind,
                    wire_code,
                })
            }
        }
    }
}

impl TryFrom<&str> for FirstFinderReconcileOutcomeKind {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderReconcileOutcomeKind {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderReconcileEscalationReason {
    /// Complete closed escalation-reason set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 8] = [
        Self::StagePortFailure,
        Self::StoreResumeFailure,
        Self::KeyPayloadMismatch,
        Self::SupersededFencingToken,
        Self::AlreadyClaimedSingleUseOutput,
        Self::UnexpectedStoreOutputArm,
        Self::UnexpectedSagaRunKey,
        Self::PostInvokeOutputConformance,
    ];

    /// Returns the total canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StagePortFailure => "stage_port_failure",
            Self::StoreResumeFailure => "store_resume_failure",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::SupersededFencingToken => "superseded_fencing_token",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::UnexpectedStoreOutputArm => "unexpected_store_output_arm",
            Self::UnexpectedSagaRunKey => "unexpected_saga_run_key",
            Self::PostInvokeOutputConformance => "post_invoke_output_conformance",
        }
    }

    /// Admits a canonical boundary text spelling into [`Self`], failing closed on unknown names.
    pub fn try_from_name(name: &str) -> FirstFinderReconcileEscalationReasonAdmissionReturn {
        admit_name_from_all(
            FirstFinderStageReconcileDomain::EscalationReason,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StagePortFailure => 1_u8,
            Self::StoreResumeFailure => 2_u8,
            Self::KeyPayloadMismatch => 3_u8,
            Self::SupersededFencingToken => 4_u8,
            Self::AlreadyClaimedSingleUseOutput => 5_u8,
            Self::UnexpectedStoreOutputArm => 6_u8,
            Self::UnexpectedSagaRunKey => 7_u8,
            Self::PostInvokeOutputConformance => 8_u8,
        }
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` and unrecognized codes.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> FirstFinderReconcileEscalationReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::StagePortFailure),
            2_u8 => Ok(Self::StoreResumeFailure),
            3_u8 => Ok(Self::KeyPayloadMismatch),
            4_u8 => Ok(Self::SupersededFencingToken),
            5_u8 => Ok(Self::AlreadyClaimedSingleUseOutput),
            6_u8 => Ok(Self::UnexpectedStoreOutputArm),
            7_u8 => Ok(Self::UnexpectedSagaRunKey),
            8_u8 => Ok(Self::PostInvokeOutputConformance),
            0_u8 | 9_u8..=u8::MAX => {
                Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
                    domain: FirstFinderStageReconcileDomain::EscalationReason,
                    wire_code,
                })
            }
        }
    }
}

impl TryFrom<&str> for FirstFinderReconcileEscalationReason {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderReconcileEscalationReason {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}
