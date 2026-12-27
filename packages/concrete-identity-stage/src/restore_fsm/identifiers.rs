//! Closed boundary-admitted restore-FSM identifier enums and decision/outcome sums for [`super`].

use std::fmt;

use chain_port::ledger_views::{ChainAccountStateView, CtJmtStateProofPacket};
use custody_port::reconcile::{CustodyReconciledCommitOutcome, CustodySettledReplayOutcome};
use submission_port::declaration::SubmissionReceipt;

/// ASCII child-label prefix passed to `StageIdempotencyKey::derive_child` to derive deterministic per-chunk `PersistEntitlementEnvelope` checkpoint keys for `E[256..N]` overflow backfill (`E-UX-05`, `IW-05`).
pub const RESTORE_OVERFLOW_CHUNK_KEY_LABEL_PREFIX: &str = "restore_overflow_chunk_";

/// Closed profile-presence classification distinguishing fresh profiles, `SI-14` healthy populated `Root` profiles, and `SI-15` crashed in-flight restore leases (`IW-05`, `SI-14`, `SI-15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestoreProfilePresence {
    /// Fresh unpopulated local profile eligible for explicit Create vs Restore onboarding (`"fresh_unpopulated"`, wire code `1_u8`).
    FreshUnpopulated,
    /// Healthy populated `Root` profile preserved against silent overwrite (`"healthy_populated_root"`, wire code `2_u8`).
    HealthyPopulatedRoot,
    /// Interrupted `RecoverRootFromHolderSeed` custody lease routed to `reconcile_custody` (`"interrupted_restore_lease"`, wire code `3_u8`).
    InterruptedRestoreLease,
}

impl RestoreProfilePresence {
    /// Complete closed member set in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::FreshUnpopulated,
        Self::HealthyPopulatedRoot,
        Self::InterruptedRestoreLease,
    ];

    /// Returns the canonical lowercase snake-case spelling for this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FreshUnpopulated => "fresh_unpopulated",
            Self::HealthyPopulatedRoot => "healthy_populated_root",
            Self::InterruptedRestoreLease => "interrupted_restore_lease",
        }
    }

    /// Returns the nonzero canonical wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FreshUnpopulated => 1_u8,
            Self::HealthyPopulatedRoot => 2_u8,
            Self::InterruptedRestoreLease => 3_u8,
        }
    }
}

/// Closed `XA-06` quorum-binding classification distinguishing bound accounts, native `Chain_PQ` non-inclusion proofs, and Stage-1 `Base` fail-closed pre-binding (`IW-05`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestoreQuorumBindingOutcome {
    /// Quorum-confirmed bound on-chain account (`"bound_account"`, wire code `1_u8`).
    BoundAccount,
    /// Native `Chain_PQ` `CtJmtStateProofPacket { is_inclusion: false }` pre-binding proof (`"unbound_confirmed_chain_pq"`, wire code `2_u8`).
    UnboundConfirmedChainPq,
    /// Stage-1 `Base` pre-binding fail-closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` (`"unbound_base_deferred_fail_closed"`, wire code `3_u8`).
    UnboundBaseDeferredFailClosed,
}

impl RestoreQuorumBindingOutcome {
    /// Complete closed member set in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::BoundAccount,
        Self::UnboundConfirmedChainPq,
        Self::UnboundBaseDeferredFailClosed,
    ];

    /// Returns the canonical lowercase snake-case spelling for this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BoundAccount => "bound_account",
            Self::UnboundConfirmedChainPq => "unbound_confirmed_chain_pq",
            Self::UnboundBaseDeferredFailClosed => "unbound_base_deferred_fail_closed",
        }
    }

    /// Returns the nonzero canonical wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BoundAccount => 1_u8,
            Self::UnboundConfirmedChainPq => 2_u8,
            Self::UnboundBaseDeferredFailClosed => 3_u8,
        }
    }
}

/// Closed overflow-backfill completion status across single-call `RecoverRootFromHolderSeed` (`<= 256`), checkpointed `PersistEntitlementEnvelope` (`> 256`, `E-UX-05`), and `CD-04` lazy archive fallback (`IW-05`, `E-UX-05`, `CD-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestoreOverflowBackfillStatus {
    /// All envelopes fit within the single inline `RecoverRootFromHolderSeed` call (`"inline_only_complete"`, wire code `1_u8`).
    InlineOnlyComplete,
    /// `E[256..N]` overflow envelopes persisted via checkpointed `PersistEntitlementEnvelope` chunks (`"overflow_chunks_persisted"`, wire code `2_u8`).
    OverflowChunksPersisted,
    /// `> 256` overflow recovery deferred to `CD-04` lazy archive fallback (`"deferred_to_cd04_lazy_fallback"`, wire code `3_u8`).
    DeferredToCd04LazyFallback,
}

impl RestoreOverflowBackfillStatus {
    /// Complete closed member set in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::InlineOnlyComplete,
        Self::OverflowChunksPersisted,
        Self::DeferredToCd04LazyFallback,
    ];

    /// Returns the canonical lowercase snake-case spelling for this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InlineOnlyComplete => "inline_only_complete",
            Self::OverflowChunksPersisted => "overflow_chunks_persisted",
            Self::DeferredToCd04LazyFallback => "deferred_to_cd04_lazy_fallback",
        }
    }

    /// Returns the nonzero canonical wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InlineOnlyComplete => 1_u8,
            Self::OverflowChunksPersisted => 2_u8,
            Self::DeferredToCd04LazyFallback => 3_u8,
        }
    }
}

/// Closed `LC-13` active-signer audit disposition summarizing revocable signers while preserving honest `PCN-KEY-CUSTODY` disclosure (`LC-13`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestoreSignerAuditDisposition {
    /// Only the primary active control signer is present with zero revocable signers flagged (`"clean_active_control"`, wire code `1_u8`).
    CleanActiveControl,
    /// One or more active signers are flagged for operator review or requested revocation (`"revocable_signers_flagged"`, wire code `2_u8`).
    RevocableSignersFlagged,
}

impl RestoreSignerAuditDisposition {
    /// Complete closed member set in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 2] = [Self::CleanActiveControl, Self::RevocableSignersFlagged];

    /// Returns the canonical lowercase snake-case spelling for this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CleanActiveControl => "clean_active_control",
            Self::RevocableSignersFlagged => "revocable_signers_flagged",
        }
    }

    /// Returns the nonzero canonical wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CleanActiveControl => 1_u8,
            Self::RevocableSignersFlagged => 2_u8,
        }
    }
}

/// Closed entry-gate decision routing fresh-profile restores vs interrupted custody lease reconciliation (`IW-05`, `SI-15`, `XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestoreEntryDecision {
    /// Admit fresh-profile `DeviceRole::Root` restore into `S2`.
    ProceedFreshRestore,
    /// Route interrupted `RecoverRootFromHolderSeed` custody lease to `reconcile_custody`.
    ResumeInFlightCustody,
}

/// Closed `S4B` pre-binding gate decision admitting native `Chain_PQ` non-inclusion restores (`IW-05`, `XA-02`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreBindingGateDecision {
    /// Admit native `Chain_PQ` `UnboundAtExport` restore backed by `CtJmtStateProofPacket { is_inclusion: false }`.
    AdmitUnboundChainPqRestore,
}

/// Closed quorum account snapshot distinguishing bound accounts, native `Chain_PQ` non-inclusion proofs, and Stage-1 `Base` fail-closed pre-binding (`IW-05`, `XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreQuorumAccountSnapshot {
    /// Quorum-confirmed bound account state view.
    Bound(Box<ChainAccountStateView>),
    /// Native `Chain_PQ` `CT-JMT-512` non-inclusion proof packet.
    UnboundChainPqProof(Box<CtJmtStateProofPacket>),
    /// Stage-1 `Base` pre-binding placeholder that always fails closed in `S4B`.
    UnboundBasePendingDeferredView,
}

/// Closed `ExplicitRotation` on-chain submission outcome (`LC-01`, `IW-05`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreRotationSubmissionOutcome {
    /// `PreserveBindings` recovery required zero on-chain rotation submission.
    NotApplicablePreserveBindings,
    /// On-chain-first `ML-DSA-87` rotation settled before local custody recovery.
    OnChainRotationSettled(Box<SubmissionReceipt>),
}

/// Move-only (`!Clone`, `!Copy`) crash-resume reconciliation outcome wrapping `custody-port/reconcile` outcomes with form-descriptor-only `Debug` (`SI-15`, `XA-03`, `IW-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum RestoreCrashResumeOutcome {
    /// Store already held a settled `OutputProducts` record replayed without re-invoking custody.
    AlreadySettledReplay(Box<CustodySettledReplayOutcome>),
    /// Lapsed lease reclaimed, verified, and settled via `reconcile_custody`.
    ReconciledCommit(Box<CustodyReconciledCommitOutcome>),
}

impl fmt::Debug for RestoreCrashResumeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadySettledReplay(replay) => f
                .debug_struct("RestoreCrashResumeOutcome::AlreadySettledReplay")
                .field("stage_key", &replay.stage_key)
                .field(
                    "retention_expires_at_unix_millis",
                    &replay.retention_expires_at_unix_millis,
                )
                .field("output_slot_count", &replay.output_slot_statuses.len())
                .finish(),
            Self::ReconciledCommit(commit) => f
                .debug_struct("RestoreCrashResumeOutcome::ReconciledCommit")
                .field("stage_key", &commit.stage_key)
                .field(
                    "operation_kind",
                    &commit.custody_output.operation_kind().name(),
                )
                .field("settled_fencing_token", &commit.settled_fencing_token)
                .field("previous_lapsed_token", &commit.previous_lapsed_token)
                .field("settled_at_unix_millis", &commit.settled_at_unix_millis)
                .finish(),
        }
    }
}
