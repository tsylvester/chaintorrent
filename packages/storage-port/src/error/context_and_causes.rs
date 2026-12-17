//! Implementations for closed diagnostic identifiers, [`StorageRefusalDetail`], [`StorageRecoverableRefusalDetail`],
//! and [`StorageZeroRecoveryRefusalDetail`].

use std::fmt::{Display, Formatter};

use crate::declaration::{StorageTableSchemaForm, StorageTransactionForm};

use super::interface::{
    StorageClassifiedRefusalDetail, StorageCustodyDisposition, StorageDisposition,
    StoragePostCustodyDisposition, StoragePreCustodyDisposition, StorageRecoverableRefusalDetail,
    StorageRefusalDetail, StorageRefusalKind, StorageSingleUseInputKind,
    StorageTransactionScopeKind, StorageZeroRecoveryRefusalDetail,
};

impl StorageDisposition {
    /// Complete ordered array of all closed [`StorageDisposition`] variants.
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

    /// Returns `true` when single-use inputs were not yet committed to durable custody (`ValueRefusal`, `PreEffectFailure`).
    #[must_use]
    pub const fn admits_unconsumed_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` when an irreversible effect may have entered or completed durable settlement (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`).
    #[must_use]
    pub const fn effect_may_have_occurred(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => false,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => true,
        }
    }

    /// Partitions this disposition into [`StorageCustodyDisposition::PreCustody`] or [`StorageCustodyDisposition::PostCustody`].
    #[must_use]
    pub const fn classify_custody(self) -> StorageCustodyDisposition {
        match self {
            Self::ValueRefusal => {
                StorageCustodyDisposition::PreCustody(StoragePreCustodyDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => StorageCustodyDisposition::PreCustody(
                StoragePreCustodyDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => StorageCustodyDisposition::PostCustody(
                StoragePostCustodyDisposition::SettledPostEffectFailure,
            ),
            Self::AmbiguousInFlightFailure => StorageCustodyDisposition::PostCustody(
                StoragePostCustodyDisposition::AmbiguousInFlightFailure,
            ),
        }
    }
}

impl Display for StorageDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl StoragePreCustodyDisposition {
    /// Complete ordered array of all closed [`StoragePreCustodyDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the total canonical lowercase snake-case spelling for this pre-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Widens this pre-custody disposition into [`StorageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> StorageDisposition {
        match self {
            Self::ValueRefusal => StorageDisposition::ValueRefusal,
            Self::PreEffectFailure => StorageDisposition::PreEffectFailure,
        }
    }
}

impl Display for StoragePreCustodyDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl StoragePostCustodyDisposition {
    /// Complete ordered array of all closed [`StoragePostCustodyDisposition`] variants.
    pub const ALL: [Self; 2] = [
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Widens this post-custody disposition into [`StorageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> StorageDisposition {
        match self {
            Self::SettledPostEffectFailure => StorageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlightFailure => StorageDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl Display for StoragePostCustodyDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl StorageRefusalKind {
    /// Complete ordered array of all closed [`StorageRefusalKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this family refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Returns `true` when unconsumed single-use inputs are forbidden (`ReplayedFailure`, `AlreadyClaimedSingleUseOutput`).
    #[must_use]
    pub const fn forbids_unconsumed_single_use_recovery(self) -> bool {
        match self {
            Self::ReplayedFailure | Self::AlreadyClaimedSingleUseOutput => true,
            Self::ReceiptFormRefusal
            | Self::UnselectedIdentifier
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch => false,
        }
    }
}

impl Display for StorageRefusalKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl StorageSingleUseInputKind {
    /// Complete ordered array of all closed [`StorageSingleUseInputKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::CheckpointTicket,
        Self::DeploymentId,
        Self::BoundaryWrapper,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this single-use input kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CheckpointTicket => "checkpoint_ticket",
            Self::DeploymentId => "deployment_id",
            Self::BoundaryWrapper => "boundary_wrapper",
        }
    }
}

impl Display for StorageSingleUseInputKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl StorageTransactionScopeKind {
    /// Complete ordered array of all closed [`StorageTransactionScopeKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::ReadSnapshot,
        Self::AtomicWrite,
        Self::LeaseFencedAtomicWrite,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this transaction scope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadSnapshot => "read_snapshot",
            Self::AtomicWrite => "atomic_write",
            Self::LeaseFencedAtomicWrite => "lease_fenced_atomic_write",
        }
    }

    /// Combines this transaction scope kind with `table_schema` into a [`StorageTransactionForm`].
    #[must_use]
    pub const fn into_transaction_form(
        self,
        table_schema: StorageTableSchemaForm,
    ) -> StorageTransactionForm {
        match self {
            Self::ReadSnapshot => StorageTransactionForm::ReadSnapshot { table_schema },
            Self::AtomicWrite => StorageTransactionForm::AtomicWrite { table_schema },
            Self::LeaseFencedAtomicWrite => {
                StorageTransactionForm::LeaseFencedAtomicWrite { table_schema }
            }
        }
    }
}

impl Display for StorageTransactionScopeKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl StorageRefusalDetail {
    /// Projects this refusal detail onto its closed [`StorageRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> StorageRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => StorageRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => StorageRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => StorageRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => StorageRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => StorageRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                StorageRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Consuming narrowing partitioning this refusal detail into [`StorageClassifiedRefusalDetail`].
    #[must_use]
    pub fn classify_recovery(self) -> StorageClassifiedRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                StorageClassifiedRefusalDetail::RecoveryPermitted(
                    StorageRecoverableRefusalDetail::ReceiptFormRefusal { expected_slot },
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                StorageClassifiedRefusalDetail::RecoveryPermitted(
                    StorageRecoverableRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::LiveLeaseConflict => StorageClassifiedRefusalDetail::RecoveryPermitted(
                StorageRecoverableRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => StorageClassifiedRefusalDetail::RecoveryPermitted(
                StorageRecoverableRefusalDetail::KeyPayloadMismatch,
            ),
            Self::ReplayedFailure { outcome } => StorageClassifiedRefusalDetail::ZeroRecovery(
                StorageZeroRecoveryRefusalDetail::ReplayedFailure { outcome },
            ),
            Self::AlreadyClaimedSingleUseOutput => StorageClassifiedRefusalDetail::ZeroRecovery(
                StorageZeroRecoveryRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
        }
    }
}

impl Display for StorageRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(
                    f,
                    "{}(expected_slot={})",
                    self.kind().name(),
                    expected_slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "{}(identifier={})",
                    self.kind().name(),
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{}(record_version={}, outcome_kind={}, fencing_token={})",
                self.kind().name(),
                outcome.record_version().name(),
                outcome.outcome_kind().name(),
                outcome.fencing_token()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind().name()),
        }
    }
}

impl StorageRecoverableRefusalDetail {
    /// Projects this narrowed refusal detail onto its closed [`StorageRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> StorageRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => StorageRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => StorageRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict => StorageRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => StorageRefusalKind::KeyPayloadMismatch,
        }
    }

    /// Widens this narrowed recovery-permitting refusal detail into [`StorageRefusalDetail`].
    #[must_use]
    pub const fn into_refusal_detail(self) -> StorageRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                StorageRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                StorageRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => StorageRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => StorageRefusalDetail::KeyPayloadMismatch,
        }
    }
}

impl Display for StorageRecoverableRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(
                    f,
                    "{}(expected_slot={})",
                    self.kind().name(),
                    expected_slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "{}(identifier={})",
                    self.kind().name(),
                    identifier.name()
                )
            }
            Self::LiveLeaseConflict | Self::KeyPayloadMismatch => f.write_str(self.kind().name()),
        }
    }
}

impl StorageZeroRecoveryRefusalDetail {
    /// Projects this narrowed zero-recovery refusal detail onto its closed [`StorageRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> StorageRefusalKind {
        match self {
            Self::ReplayedFailure { .. } => StorageRefusalKind::ReplayedFailure,
            Self::AlreadyClaimedSingleUseOutput => {
                StorageRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Widens this narrowed zero-recovery refusal detail into [`StorageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> StorageRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => StorageRefusalDetail::ReplayedFailure { outcome },
            Self::AlreadyClaimedSingleUseOutput => {
                StorageRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl Display for StorageZeroRecoveryRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{}(record_version={}, outcome_kind={}, fencing_token={})",
                self.kind().name(),
                outcome.record_version().name(),
                outcome.outcome_kind().name(),
                outcome.fencing_token()
            ),
            Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind().name()),
        }
    }
}
