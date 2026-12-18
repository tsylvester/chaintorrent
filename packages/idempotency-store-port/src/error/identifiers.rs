//! Closed wire-coded error-identifier admissions and slot-operation matrices for [`super`].

use crate::declaration::IdempotencyStoreOperationKind;

use super::interface::{
    IdempotencyStoreCauseKind, IdempotencyStoreCauseKindAdmissionReturn,
    IdempotencyStoreDisposition, IdempotencyStoreDispositionAdmissionReturn,
    IdempotencyStoreErrorBuildReason, IdempotencyStoreErrorDomain,
    IdempotencyStoreErrorDomainAdmissionReturn, IdempotencyStoreRefusalKind,
    IdempotencyStoreRefusalKindAdmissionReturn, IdempotencyStoreSlotKind,
    IdempotencyStoreSlotKindAdmissionReturn, InternalAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: IdempotencyStoreErrorDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(IdempotencyStoreErrorBuildReason::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl IdempotencyStoreErrorDomain {
    /// Complete ordered array of all five closed [`IdempotencyStoreErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::FailureDisposition,
        Self::StoreSlot,
        Self::CauseKind,
        Self::RefusalKind,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this error domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::FailureDisposition => "failure_disposition",
            Self::StoreSlot => "store_slot",
            Self::CauseKind => "cause_kind",
            Self::RefusalKind => "refusal_kind",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreErrorDomain`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::FailureDisposition => 2_u8,
            Self::StoreSlot => 3_u8,
            Self::CauseKind => 4_u8,
            Self::RefusalKind => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreErrorDomain`] variant.
    pub const fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreErrorDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::FailureDisposition),
            3_u8 => Ok(Self::StoreSlot),
            4_u8 => Ok(Self::CauseKind),
            5_u8 => Ok(Self::RefusalKind),
            0_u8 | 6_u8..=u8::MAX => Err(IdempotencyStoreErrorBuildReason::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for IdempotencyStoreErrorDomain {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: &str) -> IdempotencyStoreErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreErrorDomain {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: u8) -> IdempotencyStoreErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdempotencyStoreDisposition {
    /// Complete ordered array of all four closed [`IdempotencyStoreDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreDisposition`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreErrorDomain::FailureDisposition,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreDisposition`] variant.
    pub const fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreDispositionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ValueRefusal),
            2_u8 => Ok(Self::PreEffectFailure),
            3_u8 => Ok(Self::SettledPostEffectFailure),
            4_u8 => Ok(Self::AmbiguousInFlightFailure),
            0_u8 | 5_u8..=u8::MAX => Err(IdempotencyStoreErrorBuildReason::UnknownWireCode {
                domain: IdempotencyStoreErrorDomain::FailureDisposition,
                wire_code,
            }),
        }
    }

    /// Returns `true` when unconsumed single-use custody inputs may be returned to the caller by move.
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl TryFrom<&str> for IdempotencyStoreDisposition {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: &str) -> IdempotencyStoreDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreDisposition {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: u8) -> IdempotencyStoreDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdempotencyStoreSlotKind {
    /// Complete ordered array of all ten closed [`IdempotencyStoreSlotKind`] variants.
    pub const ALL: [Self; 10] = [
        Self::HolderNamespace,
        Self::TargetTable,
        Self::OperationInputForm,
        Self::TimingWindow,
        Self::InputFingerprintRecord,
        Self::SingleUseCustodyBatch,
        Self::ServiceDeduplicationSlot,
        Self::OutcomeRecordEnvelope,
        Self::SagaProgressCheckpoint,
        Self::EmittedOutputForm,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this store slot kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderNamespace => "holder_namespace",
            Self::TargetTable => "target_table",
            Self::OperationInputForm => "operation_input_form",
            Self::TimingWindow => "timing_window",
            Self::InputFingerprintRecord => "input_fingerprint_record",
            Self::SingleUseCustodyBatch => "single_use_custody_batch",
            Self::ServiceDeduplicationSlot => "service_deduplication_slot",
            Self::OutcomeRecordEnvelope => "outcome_record_envelope",
            Self::SagaProgressCheckpoint => "saga_progress_checkpoint",
            Self::EmittedOutputForm => "emitted_output_form",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreSlotKind`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreSlotKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreErrorDomain::StoreSlot,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HolderNamespace => 1_u8,
            Self::TargetTable => 2_u8,
            Self::OperationInputForm => 3_u8,
            Self::TimingWindow => 4_u8,
            Self::InputFingerprintRecord => 5_u8,
            Self::SingleUseCustodyBatch => 6_u8,
            Self::ServiceDeduplicationSlot => 7_u8,
            Self::OutcomeRecordEnvelope => 8_u8,
            Self::SagaProgressCheckpoint => 9_u8,
            Self::EmittedOutputForm => 10_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreSlotKind`] variant.
    pub const fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreSlotKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::HolderNamespace),
            2_u8 => Ok(Self::TargetTable),
            3_u8 => Ok(Self::OperationInputForm),
            4_u8 => Ok(Self::TimingWindow),
            5_u8 => Ok(Self::InputFingerprintRecord),
            6_u8 => Ok(Self::SingleUseCustodyBatch),
            7_u8 => Ok(Self::ServiceDeduplicationSlot),
            8_u8 => Ok(Self::OutcomeRecordEnvelope),
            9_u8 => Ok(Self::SagaProgressCheckpoint),
            10_u8 => Ok(Self::EmittedOutputForm),
            0_u8 | 11_u8..=u8::MAX => Err(IdempotencyStoreErrorBuildReason::UnknownWireCode {
                domain: IdempotencyStoreErrorDomain::StoreSlot,
                wire_code,
            }),
        }
    }

    /// Evaluates whether this store slot kind applies to `operation_kind`.
    #[must_use]
    pub const fn admits_operation(self, operation_kind: IdempotencyStoreOperationKind) -> bool {
        match (self, operation_kind) {
            (
                Self::HolderNamespace
                | Self::TargetTable
                | Self::OperationInputForm
                | Self::TimingWindow
                | Self::EmittedOutputForm,
                IdempotencyStoreOperationKind::AcquireStageLease
                | IdempotencyStoreOperationKind::ResumeStageByKey
                | IdempotencyStoreOperationKind::RenewStageLease
                | IdempotencyStoreOperationKind::SettleStageOutcome
                | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                | IdempotencyStoreOperationKind::CheckpointSagaRun
                | IdempotencyStoreOperationKind::ListLapsedRecords
                | IdempotencyStoreOperationKind::PurgeExpiredRecords,
            ) => true,
            (
                Self::InputFingerprintRecord
                | Self::SingleUseCustodyBatch
                | Self::ServiceDeduplicationSlot
                | Self::OutcomeRecordEnvelope,
                IdempotencyStoreOperationKind::AcquireStageLease
                | IdempotencyStoreOperationKind::ResumeStageByKey
                | IdempotencyStoreOperationKind::RenewStageLease
                | IdempotencyStoreOperationKind::SettleStageOutcome
                | IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            ) => true,
            (
                Self::InputFingerprintRecord
                | Self::SingleUseCustodyBatch
                | Self::ServiceDeduplicationSlot
                | Self::OutcomeRecordEnvelope,
                IdempotencyStoreOperationKind::CheckpointSagaRun
                | IdempotencyStoreOperationKind::ListLapsedRecords
                | IdempotencyStoreOperationKind::PurgeExpiredRecords,
            ) => false,
            (Self::SagaProgressCheckpoint, IdempotencyStoreOperationKind::CheckpointSagaRun) => {
                true
            }
            (
                Self::SagaProgressCheckpoint,
                IdempotencyStoreOperationKind::AcquireStageLease
                | IdempotencyStoreOperationKind::ResumeStageByKey
                | IdempotencyStoreOperationKind::RenewStageLease
                | IdempotencyStoreOperationKind::SettleStageOutcome
                | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                | IdempotencyStoreOperationKind::ListLapsedRecords
                | IdempotencyStoreOperationKind::PurgeExpiredRecords,
            ) => false,
        }
    }
}

impl TryFrom<&str> for IdempotencyStoreSlotKind {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: &str) -> IdempotencyStoreSlotKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreSlotKind {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: u8) -> IdempotencyStoreSlotKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdempotencyStoreCauseKind {
    /// Complete ordered array of both closed [`IdempotencyStoreCauseKind`] variants.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Returns the total canonical lowercase snake-case spelling for this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreCauseKind`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreCauseKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreErrorDomain::CauseKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberSource => 1_u8,
            Self::RefusalDetail => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreCauseKind`] variant.
    pub const fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreCauseKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::MemberSource),
            2_u8 => Ok(Self::RefusalDetail),
            0_u8 | 3_u8..=u8::MAX => Err(IdempotencyStoreErrorBuildReason::UnknownWireCode {
                domain: IdempotencyStoreErrorDomain::CauseKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for IdempotencyStoreCauseKind {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: &str) -> IdempotencyStoreCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreCauseKind {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: u8) -> IdempotencyStoreCauseKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdempotencyStoreRefusalKind {
    /// Complete ordered array of all eleven closed [`IdempotencyStoreRefusalKind`] variants.
    pub const ALL: [Self; 11] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::LiveLeaseConflict,
        Self::SupersededFencingToken,
        Self::LeaseLapsed,
        Self::KeyPayloadMismatch,
        Self::RecordNotFound,
        Self::RecordNotSettled,
        Self::RecordAlreadySettled,
        Self::AlreadyClaimedSingleUseOutput,
        Self::ReplayedFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this family refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::SupersededFencingToken => "superseded_fencing_token",
            Self::LeaseLapsed => "lease_lapsed",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::RecordNotFound => "record_not_found",
            Self::RecordNotSettled => "record_not_settled",
            Self::RecordAlreadySettled => "record_already_settled",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::ReplayedFailure => "replayed_failure",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreRefusalKind`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreRefusalKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreErrorDomain::RefusalKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=11_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptFormRefusal => 1_u8,
            Self::UnselectedIdentifier => 2_u8,
            Self::LiveLeaseConflict => 3_u8,
            Self::SupersededFencingToken => 4_u8,
            Self::LeaseLapsed => 5_u8,
            Self::KeyPayloadMismatch => 6_u8,
            Self::RecordNotFound => 7_u8,
            Self::RecordNotSettled => 8_u8,
            Self::RecordAlreadySettled => 9_u8,
            Self::AlreadyClaimedSingleUseOutput => 10_u8,
            Self::ReplayedFailure => 11_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreRefusalKind`] variant.
    pub const fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreRefusalKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ReceiptFormRefusal),
            2_u8 => Ok(Self::UnselectedIdentifier),
            3_u8 => Ok(Self::LiveLeaseConflict),
            4_u8 => Ok(Self::SupersededFencingToken),
            5_u8 => Ok(Self::LeaseLapsed),
            6_u8 => Ok(Self::KeyPayloadMismatch),
            7_u8 => Ok(Self::RecordNotFound),
            8_u8 => Ok(Self::RecordNotSettled),
            9_u8 => Ok(Self::RecordAlreadySettled),
            10_u8 => Ok(Self::AlreadyClaimedSingleUseOutput),
            11_u8 => Ok(Self::ReplayedFailure),
            0_u8 | 12_u8..=u8::MAX => Err(IdempotencyStoreErrorBuildReason::UnknownWireCode {
                domain: IdempotencyStoreErrorDomain::RefusalKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for IdempotencyStoreRefusalKind {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: &str) -> IdempotencyStoreRefusalKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreRefusalKind {
    type Error = IdempotencyStoreErrorBuildReason;

    fn try_from(value: u8) -> IdempotencyStoreRefusalKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
