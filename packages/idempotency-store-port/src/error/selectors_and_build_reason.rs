//! Compile-time disposition, single-use output custody, and operation-scoped slot selector projections and [`IdempotencyStoreErrorBuildReason`] formatting for [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;

use crate::declaration::IdempotencyStoreOperationKind;

use super::interface::{
    DynErrorSourceRef, IdempotencyStoreDisposition, IdempotencyStoreErrorBuildReason,
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreSlotKind, IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot, SingleUseOutputCustodyMode,
};

impl IdempotencyStorePreCustodyDisposition {
    /// Complete ordered array of both closed [`IdempotencyStorePreCustodyDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Projects the canonical [`IdempotencyStoreDisposition`] (`permits_single_use_recovery() == true`).
    #[must_use]
    pub const fn to_disposition(self) -> IdempotencyStoreDisposition {
        match self {
            Self::ValueRefusal => IdempotencyStoreDisposition::ValueRefusal,
            Self::PreEffectFailure => IdempotencyStoreDisposition::PreEffectFailure,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this pre-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.to_disposition().name()
    }
}

impl IdempotencyStorePostCustodyDisposition {
    /// Complete ordered array of both closed [`IdempotencyStorePostCustodyDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Projects the canonical [`IdempotencyStoreDisposition`] (`permits_single_use_recovery() == false`).
    #[must_use]
    pub const fn to_disposition(self) -> IdempotencyStoreDisposition {
        match self {
            Self::SettledPostEffect => IdempotencyStoreDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => IdempotencyStoreDisposition::AmbiguousInFlightFailure,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.to_disposition().name()
    }
}

impl SingleUseOutputCustodyMode {
    /// Complete ordered array of both closed [`SingleUseOutputCustodyMode`] variants.
    pub const ALL: [Self; 2] = [Self::PublicClaimOnce, Self::EncryptedClaimOnce];

    /// Projects the single-use [`OutputSlotCustodyMode`] (`is_single_use() == true`).
    #[must_use]
    pub const fn to_custody_mode(self) -> OutputSlotCustodyMode {
        match self {
            Self::PublicClaimOnce => OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            Self::EncryptedClaimOnce => OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling (`"public_claim_once"` or `"encrypted_claim_once"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicClaimOnce => "public_claim_once",
            Self::EncryptedClaimOnce => "encrypted_claim_once",
        }
    }
}

impl IdempotencyStoreUniversalSlotKind {
    /// Complete ordered array of all five closed [`IdempotencyStoreUniversalSlotKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::HolderNamespace,
        Self::TargetTable,
        Self::OperationInputForm,
        Self::TimingWindow,
        Self::EmittedOutputForm,
    ];

    /// Projects the canonical [`IdempotencyStoreSlotKind`].
    #[must_use]
    pub const fn to_slot_kind(self) -> IdempotencyStoreSlotKind {
        match self {
            Self::HolderNamespace => IdempotencyStoreSlotKind::HolderNamespace,
            Self::TargetTable => IdempotencyStoreSlotKind::TargetTable,
            Self::OperationInputForm => IdempotencyStoreSlotKind::OperationInputForm,
            Self::TimingWindow => IdempotencyStoreSlotKind::TimingWindow,
            Self::EmittedOutputForm => IdempotencyStoreSlotKind::EmittedOutputForm,
        }
    }
}

impl IdempotencyStoreStageOperationKind {
    /// Complete ordered array of all five closed [`IdempotencyStoreStageOperationKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::AcquireStageLease,
        Self::ResumeStageByKey,
        Self::RenewStageLease,
        Self::SettleStageOutcome,
        Self::ClaimSingleUseOutputs,
    ];

    /// Projects the canonical [`IdempotencyStoreOperationKind`].
    #[must_use]
    pub const fn to_operation_kind(self) -> IdempotencyStoreOperationKind {
        match self {
            Self::AcquireStageLease => IdempotencyStoreOperationKind::AcquireStageLease,
            Self::ResumeStageByKey => IdempotencyStoreOperationKind::ResumeStageByKey,
            Self::RenewStageLease => IdempotencyStoreOperationKind::RenewStageLease,
            Self::SettleStageOutcome => IdempotencyStoreOperationKind::SettleStageOutcome,
            Self::ClaimSingleUseOutputs => IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        }
    }
}

impl IdempotencyStoreStageSlotKind {
    /// Complete ordered array of all four closed [`IdempotencyStoreStageSlotKind`] variants.
    pub const ALL: [Self; 4] = [
        Self::InputFingerprintRecord,
        Self::SingleUseCustodyBatch,
        Self::ServiceDeduplicationSlot,
        Self::OutcomeRecordEnvelope,
    ];

    /// Projects the canonical [`IdempotencyStoreSlotKind`].
    #[must_use]
    pub const fn to_slot_kind(self) -> IdempotencyStoreSlotKind {
        match self {
            Self::InputFingerprintRecord => IdempotencyStoreSlotKind::InputFingerprintRecord,
            Self::SingleUseCustodyBatch => IdempotencyStoreSlotKind::SingleUseCustodyBatch,
            Self::ServiceDeduplicationSlot => IdempotencyStoreSlotKind::ServiceDeduplicationSlot,
            Self::OutcomeRecordEnvelope => IdempotencyStoreSlotKind::OutcomeRecordEnvelope,
        }
    }
}

impl OperationScopedReceiptSlot {
    /// Projects the [`IdempotencyStoreOperationKind`] rejecting this scoped slot.
    #[must_use]
    pub const fn operation_kind(self) -> IdempotencyStoreOperationKind {
        match self {
            Self::Universal { operation_kind, .. } => operation_kind,
            Self::StageTable {
                stage_operation, ..
            } => stage_operation.to_operation_kind(),
            Self::SagaProgressCheckpoint => IdempotencyStoreOperationKind::CheckpointSagaRun,
        }
    }

    /// Projects the [`IdempotencyStoreSlotKind`] guaranteed to satisfy [`IdempotencyStoreSlotKind::admits_operation`].
    #[must_use]
    pub const fn rejected_slot(self) -> IdempotencyStoreSlotKind {
        match self {
            Self::Universal { rejected_slot, .. } => rejected_slot.to_slot_kind(),
            Self::StageTable { rejected_slot, .. } => rejected_slot.to_slot_kind(),
            Self::SagaProgressCheckpoint => IdempotencyStoreSlotKind::SagaProgressCheckpoint,
        }
    }
}

impl Display for IdempotencyStoreErrorBuildReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} error identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unrecognized {} error wire code: {wire_code}",
                    domain.name()
                )
            }
            Self::SlotNotApplicableToOperation {
                operation_kind,
                rejected_slot,
            } => write!(
                f,
                "slot {} does not apply to operation {}",
                rejected_slot.name(),
                operation_kind.name()
            ),
            Self::ScopeNotAdmittedByTable {
                table_kind,
                scope_kind,
            } => write!(
                f,
                "scope {} is not admitted by table {}",
                scope_kind.name(),
                table_kind.name()
            ),
            Self::LeaseExpiryNotAfterKeyIssue {
                issued_at_unix_millis,
                lease_expires_at_unix_millis,
            } => write!(
                f,
                "lease expiry {lease_expires_at_unix_millis} ms must exceed key issue {issued_at_unix_millis} ms"
            ),
            Self::FencingTokenMatchesActiveGrant { active_grant } => write!(
                f,
                "presented fencing token {} matches active grant",
                active_grant.sequence()
            ),
            Self::LeaseStillLiveAtObservation {
                lease_expires_at_unix_millis,
                observed_at_unix_millis,
            } => write!(
                f,
                "lease observed at {observed_at_unix_millis} ms remains live until {lease_expires_at_unix_millis} ms"
            ),
            Self::IdenticalKeyPayloadNotMismatched => write!(
                f,
                "key-payload mismatch context requires divergent fingerprint or deduplication identity"
            ),
            Self::SettlementPrecedesKeyIssue {
                issued_at_unix_millis,
                settled_at_unix_millis,
            } => write!(
                f,
                "settlement timestamp {settled_at_unix_millis} ms precedes key issue {issued_at_unix_millis} ms"
            ),
            Self::OutcomeKindTableMismatch { table_kind } => write!(
                f,
                "settled outcome_kind presence disagrees with table {}",
                table_kind.name()
            ),
            Self::MultiUseOutputCannotBeAlreadyClaimed { custody_mode } => write!(
                f,
                "multi-use output custody mode {} cannot inhabit already-claimed single-use refusal",
                custody_mode.name()
            ),
            Self::ReplayedFailureRequiresObservedSettlement => write!(
                f,
                "replayed failure requires an ObservedSettlement outcome record, not OutputProducts"
            ),
            Self::RefusalDetailRequiresPreEffectOrValueDisposition {
                disposition,
                refusal_kind,
            } => write!(
                f,
                "refusal {} requires ValueRefusal or PreEffectFailure, got {}",
                refusal_kind.name(),
                disposition.name()
            ),
            Self::OperationKindMismatch {
                error_operation,
                detail_operation,
            } => write!(
                f,
                "outer error operation {} disagrees with receipt refusal operation {}",
                error_operation.name(),
                detail_operation.name()
            ),
            Self::ReplayedFailureForbidsSingleUseRecovery { slot_count } => write!(
                f,
                "replayed failure forbids returning {slot_count} single-use custody slots"
            ),
            Self::SingleUseRecoveryForbiddenForDisposition {
                disposition,
                slot_count,
            } => write!(
                f,
                "disposition {} forbids returning {slot_count} single-use custody slots",
                disposition.name()
            ),
        }
    }
}

impl std::error::Error for IdempotencyStoreErrorBuildReason {
    fn source(&self) -> Option<DynErrorSourceRef<'_>> {
        None
    }
}
