//! Closed domain, member, table, store-operation, and saga-state identifier implementations for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use super::interface::{
    IdempotencyRecordTableKind, IdempotencyRecordTableKindAdmissionReturn,
    IdempotencyStoreDeclarationError, IdempotencyStoreDomain,
    IdempotencyStoreDomainAdmissionReturn, IdempotencyStoreIdentifier,
    IdempotencyStoreIdentifierAdmissionReturn, IdempotencyStoreOperationKind,
    IdempotencyStoreOperationKindAdmissionReturn, InternalAdmissionReturn, SagaEscalationState,
    SagaEscalationStateAdmissionReturn, SagaRunLifecycleState,
    SagaRunLifecycleStateAdmissionReturn, SagaStageProgressState,
    SagaStageProgressStateAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: IdempotencyStoreDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(IdempotencyStoreDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: IdempotencyStoreDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(IdempotencyStoreDeclarationError::UnknownWireCode { domain, wire_code })
}

impl IdempotencyStoreDomain {
    /// Complete ordered array of all ten closed [`IdempotencyStoreDomain`] variants.
    pub const ALL: [Self; 10] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::RecordTable,
        Self::StoreOperation,
        Self::FingerprintSlotSource,
        Self::CustodySlotKind,
        Self::DeduplicationKind,
        Self::SagaStageState,
        Self::SagaLifecycle,
        Self::SagaEscalation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "member_identifier",
            Self::RecordTable => "record_table",
            Self::StoreOperation => "store_operation",
            Self::FingerprintSlotSource => "fingerprint_slot_source",
            Self::CustodySlotKind => "custody_slot_kind",
            Self::DeduplicationKind => "deduplication_kind",
            Self::SagaStageState => "saga_stage_state",
            Self::SagaLifecycle => "saga_lifecycle",
            Self::SagaEscalation => "saga_escalation",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreDomain`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::MemberIdentifier => 2_u8,
            Self::RecordTable => 3_u8,
            Self::StoreOperation => 4_u8,
            Self::FingerprintSlotSource => 5_u8,
            Self::CustodySlotKind => 6_u8,
            Self::DeduplicationKind => 7_u8,
            Self::SagaStageState => 8_u8,
            Self::SagaLifecycle => 9_u8,
            Self::SagaEscalation => 10_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for IdempotencyStoreDomain {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: &str) -> IdempotencyStoreDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreDomain {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: u8) -> IdempotencyStoreDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdempotencyStoreIdentifier {
    /// Complete ordered array of all closed [`IdempotencyStoreIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::Redb];

    /// Returns the total canonical lowercase snake-case spelling for this store member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Redb => "redb",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreIdentifier`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreDomain::MemberIdentifier,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Redb => 1_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IdempotencyStoreDomain::MemberIdentifier,
            wire_code,
        )
    }
}

impl TryFrom<&str> for IdempotencyStoreIdentifier {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: &str) -> IdempotencyStoreIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreIdentifier {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: u8) -> IdempotencyStoreIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdempotencyRecordTableKind {
    /// Complete ordered array of both closed [`IdempotencyRecordTableKind`] variants.
    pub const ALL: [Self; 2] = [Self::StageLeasesAndOutcomes, Self::SagaRuns];

    /// Returns the total canonical lowercase snake-case spelling for this durable table kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StageLeasesAndOutcomes => "stage_leases_and_outcomes",
            Self::SagaRuns => "saga_runs",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyRecordTableKind`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyRecordTableKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreDomain::RecordTable,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StageLeasesAndOutcomes => 1_u8,
            Self::SagaRuns => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyRecordTableKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IdempotencyRecordTableKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IdempotencyStoreDomain::RecordTable,
            wire_code,
        )
    }

    /// Evaluates whether this durable table admits keys carrying `scope_kind`.
    #[must_use]
    pub const fn admits_scope_kind(self, scope_kind: IdempotencyScopeKind) -> bool {
        match (self, scope_kind) {
            (
                Self::StageLeasesAndOutcomes,
                IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaCompensation
                | IdempotencyScopeKind::SagaFinalizer,
            ) => true,
            (Self::SagaRuns, IdempotencyScopeKind::SagaRun) => true,
            (Self::StageLeasesAndOutcomes, IdempotencyScopeKind::SagaRun)
            | (
                Self::SagaRuns,
                IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaCompensation
                | IdempotencyScopeKind::SagaFinalizer,
            ) => false,
        }
    }

    /// Maps each [`IdempotencyScopeKind`] totally to its owning durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn for_scope_kind(scope_kind: IdempotencyScopeKind) -> Self {
        match scope_kind {
            IdempotencyScopeKind::StageExecution
            | IdempotencyScopeKind::InnerFamilyCall
            | IdempotencyScopeKind::SagaCompensation
            | IdempotencyScopeKind::SagaFinalizer => Self::StageLeasesAndOutcomes,
            IdempotencyScopeKind::SagaRun => Self::SagaRuns,
        }
    }
}

impl TryFrom<&str> for IdempotencyRecordTableKind {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: &str) -> IdempotencyRecordTableKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyRecordTableKind {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: u8) -> IdempotencyRecordTableKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdempotencyStoreOperationKind {
    /// Complete ordered array of all eight closed [`IdempotencyStoreOperationKind`] variants.
    pub const ALL: [Self; 8] = [
        Self::AcquireStageLease,
        Self::ResumeStageByKey,
        Self::RenewStageLease,
        Self::SettleStageOutcome,
        Self::ClaimSingleUseOutputs,
        Self::CheckpointSagaRun,
        Self::ListLapsedRecords,
        Self::PurgeExpiredRecords,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this store operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcquireStageLease => "acquire_stage_lease",
            Self::ResumeStageByKey => "resume_stage_by_key",
            Self::RenewStageLease => "renew_stage_lease",
            Self::SettleStageOutcome => "settle_stage_outcome",
            Self::ClaimSingleUseOutputs => "claim_single_use_outputs",
            Self::CheckpointSagaRun => "checkpoint_saga_run",
            Self::ListLapsedRecords => "list_lapsed_records",
            Self::PurgeExpiredRecords => "purge_expired_records",
        }
    }

    /// Admits boundary text into its owning [`IdempotencyStoreOperationKind`] variant.
    pub fn try_from_name(name: &str) -> IdempotencyStoreOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreDomain::StoreOperation,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcquireStageLease => 1_u8,
            Self::ResumeStageByKey => 2_u8,
            Self::RenewStageLease => 3_u8,
            Self::SettleStageOutcome => 4_u8,
            Self::ClaimSingleUseOutputs => 5_u8,
            Self::CheckpointSagaRun => 6_u8,
            Self::ListLapsedRecords => 7_u8,
            Self::PurgeExpiredRecords => 8_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdempotencyStoreOperationKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IdempotencyStoreOperationKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IdempotencyStoreDomain::StoreOperation,
            wire_code,
        )
    }

    /// Returns the fixed [`IdempotencyRecordTableKind`] targeted by this operation, or `None` when table-parameterized.
    #[must_use]
    pub const fn fixed_table_kind(self) -> Option<IdempotencyRecordTableKind> {
        match self {
            Self::AcquireStageLease
            | Self::ResumeStageByKey
            | Self::RenewStageLease
            | Self::SettleStageOutcome
            | Self::ClaimSingleUseOutputs => {
                Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes)
            }
            Self::CheckpointSagaRun => Some(IdempotencyRecordTableKind::SagaRuns),
            Self::ListLapsedRecords | Self::PurgeExpiredRecords => None,
        }
    }
}

impl TryFrom<&str> for IdempotencyStoreOperationKind {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: &str) -> IdempotencyStoreOperationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdempotencyStoreOperationKind {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: u8) -> IdempotencyStoreOperationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SagaStageProgressState {
    /// Complete ordered array of all six closed [`SagaStageProgressState`] variants.
    pub const ALL: [Self; 6] = [
        Self::ProvisionallyCommitted,
        Self::CompensationInFlight,
        Self::Compensated,
        Self::FinalizerInFlight,
        Self::Finalized,
        Self::CompensationUnresolvable,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this per-stage progress state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProvisionallyCommitted => "provisionally_committed",
            Self::CompensationInFlight => "compensation_in_flight",
            Self::Compensated => "compensated",
            Self::FinalizerInFlight => "finalizer_in_flight",
            Self::Finalized => "finalized",
            Self::CompensationUnresolvable => "compensation_unresolvable",
        }
    }

    /// Admits boundary text into its owning [`SagaStageProgressState`] variant.
    pub fn try_from_name(name: &str) -> SagaStageProgressStateAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreDomain::SagaStageState,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProvisionallyCommitted => 1_u8,
            Self::CompensationInFlight => 2_u8,
            Self::Compensated => 3_u8,
            Self::FinalizerInFlight => 4_u8,
            Self::Finalized => 5_u8,
            Self::CompensationUnresolvable => 6_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SagaStageProgressState`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SagaStageProgressStateAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IdempotencyStoreDomain::SagaStageState,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SagaStageProgressState {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: &str) -> SagaStageProgressStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SagaStageProgressState {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: u8) -> SagaStageProgressStateAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SagaRunLifecycleState {
    /// Complete ordered array of all six closed [`SagaRunLifecycleState`] variants.
    pub const ALL: [Self; 6] = [
        Self::ExecutingForward,
        Self::CompensatingReverse,
        Self::Finalizing,
        Self::Completed,
        Self::CompensatedAborted,
        Self::EscalatedUnresolvable,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this saga lifecycle state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExecutingForward => "executing_forward",
            Self::CompensatingReverse => "compensating_reverse",
            Self::Finalizing => "finalizing",
            Self::Completed => "completed",
            Self::CompensatedAborted => "compensated_aborted",
            Self::EscalatedUnresolvable => "escalated_unresolvable",
        }
    }

    /// Admits boundary text into its owning [`SagaRunLifecycleState`] variant.
    pub fn try_from_name(name: &str) -> SagaRunLifecycleStateAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreDomain::SagaLifecycle,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ExecutingForward => 1_u8,
            Self::CompensatingReverse => 2_u8,
            Self::Finalizing => 3_u8,
            Self::Completed => 4_u8,
            Self::CompensatedAborted => 5_u8,
            Self::EscalatedUnresolvable => 6_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SagaRunLifecycleState`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SagaRunLifecycleStateAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IdempotencyStoreDomain::SagaLifecycle,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SagaRunLifecycleState {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: &str) -> SagaRunLifecycleStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SagaRunLifecycleState {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: u8) -> SagaRunLifecycleStateAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SagaEscalationState {
    /// Complete ordered array of all three closed [`SagaEscalationState`] variants.
    pub const ALL: [Self; 3] = [
        Self::Clear,
        Self::PendingOperatorAlert,
        Self::AlertDispatched,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this escalation state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::PendingOperatorAlert => "pending_operator_alert",
            Self::AlertDispatched => "alert_dispatched",
        }
    }

    /// Admits boundary text into its owning [`SagaEscalationState`] variant.
    pub fn try_from_name(name: &str) -> SagaEscalationStateAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdempotencyStoreDomain::SagaEscalation,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Clear => 1_u8,
            Self::PendingOperatorAlert => 2_u8,
            Self::AlertDispatched => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SagaEscalationState`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SagaEscalationStateAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IdempotencyStoreDomain::SagaEscalation,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SagaEscalationState {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: &str) -> SagaEscalationStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SagaEscalationState {
    type Error = IdempotencyStoreDeclarationError;

    fn try_from(value: u8) -> SagaEscalationStateAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
