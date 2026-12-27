//! Closed-set `ALL`/`name`/projection tables, [`super::CompleterInternalError`] formatting, and collaborator registry helpers for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorRecoveryAction,
};

use crate::error::OrchestratorFamilyIdentifier;

use super::interface::{
    CompleterDeps, CompleterEscalationFailureStage, CompleterInternalError,
    CompleterInternalFailureKind, CompleterIrreversibleFamilyIdentifier, CompleterPassTargetKind,
    CompleterRecordOutcomeKind, EmptyIrreversibleFamilyReconcileDepsParams,
    IrreversibleFamilyReconcileDeps,
};

impl CompleterIrreversibleFamilyIdentifier {
    /// All `18` closed irreversible family identifiers in strictly ascending `Ord` order.
    pub const ALL: [Self; 18] = [
        Self::Cas,
        Self::ClaimStage,
        Self::CredentialStore,
        Self::Custody,
        Self::DeliveryStage,
        Self::Filesystem,
        Self::Firewall,
        Self::FirstFinderStage,
        Self::IdentityStage,
        Self::InstallStage,
        Self::Lifecycle,
        Self::OperatorEscalation,
        Self::Payment,
        Self::PublishStage,
        Self::Redirect,
        Self::ResolutionStage,
        Self::SeedHost,
        Self::Submission,
    ];

    /// Canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cas => "cas",
            Self::ClaimStage => "claim_stage",
            Self::CredentialStore => "credential_store",
            Self::Custody => "custody",
            Self::DeliveryStage => "delivery_stage",
            Self::Filesystem => "filesystem",
            Self::Firewall => "firewall",
            Self::FirstFinderStage => "first_finder_stage",
            Self::IdentityStage => "identity_stage",
            Self::InstallStage => "install_stage",
            Self::Lifecycle => "lifecycle",
            Self::OperatorEscalation => "operator_escalation",
            Self::Payment => "payment",
            Self::PublishStage => "publish_stage",
            Self::Redirect => "redirect",
            Self::ResolutionStage => "resolution_stage",
            Self::SeedHost => "seed_host",
            Self::Submission => "submission",
        }
    }

    /// Projects this irreversible family to its matching [`OrchestratorFamilyIdentifier`].
    #[must_use]
    pub const fn orchestrator_family(self) -> OrchestratorFamilyIdentifier {
        match self {
            Self::Cas => OrchestratorFamilyIdentifier::Cas,
            Self::ClaimStage => OrchestratorFamilyIdentifier::ClaimStage,
            Self::CredentialStore => OrchestratorFamilyIdentifier::CredentialStore,
            Self::Custody => OrchestratorFamilyIdentifier::Custody,
            Self::DeliveryStage => OrchestratorFamilyIdentifier::DeliveryStage,
            Self::Filesystem => OrchestratorFamilyIdentifier::Filesystem,
            Self::Firewall => OrchestratorFamilyIdentifier::Firewall,
            Self::FirstFinderStage => OrchestratorFamilyIdentifier::FirstFinderStage,
            Self::IdentityStage => OrchestratorFamilyIdentifier::IdentityStage,
            Self::InstallStage => OrchestratorFamilyIdentifier::InstallStage,
            Self::Lifecycle => OrchestratorFamilyIdentifier::Lifecycle,
            Self::OperatorEscalation => OrchestratorFamilyIdentifier::OperatorEscalation,
            Self::Payment => OrchestratorFamilyIdentifier::Payment,
            Self::PublishStage => OrchestratorFamilyIdentifier::PublishStage,
            Self::Redirect => OrchestratorFamilyIdentifier::Redirect,
            Self::ResolutionStage => OrchestratorFamilyIdentifier::ResolutionStage,
            Self::SeedHost => OrchestratorFamilyIdentifier::SeedHost,
            Self::Submission => OrchestratorFamilyIdentifier::Submission,
        }
    }

    /// Projects this irreversible family to its [`EscalatedCapabilityKind`].
    #[must_use]
    pub const fn escalated_capability(self) -> EscalatedCapabilityKind {
        match self {
            Self::Cas => EscalatedCapabilityKind::ContentAddressedCas,
            Self::ClaimStage => EscalatedCapabilityKind::ClaimStage,
            Self::CredentialStore => EscalatedCapabilityKind::OsCredentialStore,
            Self::Custody => EscalatedCapabilityKind::KeyringCustody,
            Self::DeliveryStage => EscalatedCapabilityKind::DeliveryStage,
            Self::Filesystem => EscalatedCapabilityKind::FilesystemCommit,
            Self::Firewall => EscalatedCapabilityKind::HostFirewall,
            Self::FirstFinderStage => EscalatedCapabilityKind::FirstFinderStage,
            Self::IdentityStage => EscalatedCapabilityKind::IdentityStage,
            Self::InstallStage => EscalatedCapabilityKind::InstallStage,
            Self::Lifecycle => EscalatedCapabilityKind::ServiceLifecycle,
            Self::OperatorEscalation => EscalatedCapabilityKind::IdempotencyCustody,
            Self::Payment => EscalatedCapabilityKind::PaymentLock,
            Self::PublishStage => EscalatedCapabilityKind::PublishStage,
            Self::Redirect => EscalatedCapabilityKind::PackageManagerRedirect,
            Self::ResolutionStage => EscalatedCapabilityKind::ResolutionStage,
            Self::SeedHost => EscalatedCapabilityKind::SeedHostHolding,
            Self::Submission => EscalatedCapabilityKind::IntentSubmission,
        }
    }

    /// Projects this irreversible family to its default [`DegradedDependencyKind`].
    #[must_use]
    pub const fn default_degraded_dependency(self) -> DegradedDependencyKind {
        match self {
            Self::Cas | Self::Filesystem => DegradedDependencyKind::LocalFilesystem,
            Self::ClaimStage => DegradedDependencyKind::ClaimVerifierService,
            Self::CredentialStore | Self::Custody => DegradedDependencyKind::OsKeyring,
            Self::DeliveryStage
            | Self::FirstFinderStage
            | Self::IdentityStage
            | Self::Payment
            | Self::PublishStage
            | Self::ResolutionStage => DegradedDependencyKind::ChainRpcQuorum,
            Self::Firewall => DegradedDependencyKind::FirewallSubsystem,
            Self::InstallStage | Self::Lifecycle => DegradedDependencyKind::OsServiceManager,
            Self::OperatorEscalation => DegradedDependencyKind::LocalIpcChannel,
            Self::Redirect => DegradedDependencyKind::PackageToolchain,
            Self::SeedHost => DegradedDependencyKind::SwarmSeedPeer,
            Self::Submission => DegradedDependencyKind::SponsoredRelayer,
        }
    }

    /// Projects this irreversible family to its default safe non-bypass [`OperatorRecoveryAction`].
    #[must_use]
    pub const fn default_recovery_action(self) -> OperatorRecoveryAction {
        match self {
            Self::Cas | Self::Filesystem => OperatorRecoveryAction::InspectStoreRootPermissions,
            Self::ClaimStage
            | Self::DeliveryStage
            | Self::FirstFinderStage
            | Self::Payment
            | Self::PublishStage
            | Self::Submission => OperatorRecoveryAction::ReconcilePendingChainSettlement,
            Self::CredentialStore | Self::Custody | Self::IdentityStage => {
                OperatorRecoveryAction::VerifyCustodyRootDevice
            }
            Self::Firewall
            | Self::InstallStage
            | Self::Lifecycle
            | Self::OperatorEscalation
            | Self::SeedHost => OperatorRecoveryAction::RunGuidedRepair,
            Self::Redirect => OperatorRecoveryAction::RevertPackageRedirectCleanly,
            Self::ResolutionStage => OperatorRecoveryAction::RestoreQuorumRpcConnectivity,
        }
    }
}

impl CompleterPassTargetKind {
    /// All `3` closed pass-target kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::SagaRunsBatch,
        Self::StageLeasesBatch,
        Self::DirectStageReconcile,
    ];

    /// Canonical lowercase snake-case target-kind spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SagaRunsBatch => "saga_runs_batch",
            Self::StageLeasesBatch => "stage_leases_batch",
            Self::DirectStageReconcile => "direct_stage_reconcile",
        }
    }
}

impl CompleterRecordOutcomeKind {
    /// All `9` closed per-record outcome kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::SagaConverged,
        Self::StageReconciled,
        Self::StageBatchWithEscalations,
        Self::AlreadyEscalatedDispatched,
        Self::DeferredLiveLease,
        Self::SkippedAbsent,
        Self::DeferredDrainDeadline,
        Self::EscalatedToOperator,
        Self::EscalationDispatchFailed,
    ];

    /// Canonical lowercase snake-case outcome-kind spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SagaConverged => "saga_converged",
            Self::StageReconciled => "stage_reconciled",
            Self::StageBatchWithEscalations => "stage_batch_with_escalations",
            Self::AlreadyEscalatedDispatched => "already_escalated_dispatched",
            Self::DeferredLiveLease => "deferred_live_lease",
            Self::SkippedAbsent => "skipped_absent",
            Self::DeferredDrainDeadline => "deferred_drain_deadline",
            Self::EscalatedToOperator => "escalated_to_operator",
            Self::EscalationDispatchFailed => "escalation_dispatch_failed",
        }
    }
}

impl CompleterInternalFailureKind {
    /// All `12` closed completer-originated failure kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 12] = [
        Self::InvalidRunKeyScope,
        Self::ScanBatchLimitOutOfBounds,
        Self::InvalidEscalationConfig,
        Self::MissingSagaRunnerDeps,
        Self::MissingStageReconcilerDeps,
        Self::MissingSagaBinding,
        Self::MissingStageBinding,
        Self::ClockTimestampDecode,
        Self::UnexpectedStoreOutput,
        Self::StoreTableMismatch,
        Self::StoreBatchLimitExceeded,
        Self::UnexpectedTableEntry,
    ];

    /// Canonical lowercase snake-case internal-failure spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidRunKeyScope => "invalid_run_key_scope",
            Self::ScanBatchLimitOutOfBounds => "scan_batch_limit_out_of_bounds",
            Self::InvalidEscalationConfig => "invalid_escalation_config",
            Self::MissingSagaRunnerDeps => "missing_saga_runner_deps",
            Self::MissingStageReconcilerDeps => "missing_stage_reconciler_deps",
            Self::MissingSagaBinding => "missing_saga_binding",
            Self::MissingStageBinding => "missing_stage_binding",
            Self::ClockTimestampDecode => "clock_timestamp_decode",
            Self::UnexpectedStoreOutput => "unexpected_store_output",
            Self::StoreTableMismatch => "store_table_mismatch",
            Self::StoreBatchLimitExceeded => "store_batch_limit_exceeded",
            Self::UnexpectedTableEntry => "unexpected_table_entry",
        }
    }
}

impl CompleterEscalationFailureStage {
    /// All `4` closed escalation-dispatch failure stages in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::KeyDerivation,
        Self::AlertConstruction,
        Self::OperatorEscalationCall,
        Self::SagaAlertCheckpoint,
    ];

    /// Canonical lowercase snake-case failure-stage spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyDerivation => "key_derivation",
            Self::AlertConstruction => "alert_construction",
            Self::OperatorEscalationCall => "operator_escalation_call",
            Self::SagaAlertCheckpoint => "saga_alert_checkpoint",
        }
    }
}

impl Display for CompleterInternalError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "completer internal failure {} (target={}",
            self.kind.name(),
            self.target_kind.name()
        )?;
        if let Some(family) = self.family {
            write!(f, ", family={}", family.name())?;
        }
        if let Some(key) = self.record_key {
            write!(
                f,
                ", key_scope={}, issued_at_unix_millis={}",
                key.scope_kind().name(),
                key.issued_at_unix_millis()
            )?;
        }
        f.write_str(")")
    }
}

impl Error for CompleterInternalError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl<'a> IrreversibleFamilyReconcileDeps<'a> {
    /// Constructs an all-`None` collaborator registry for least-authority wiring.
    #[must_use]
    pub const fn empty(_params: EmptyIrreversibleFamilyReconcileDepsParams) -> Self {
        Self {
            cas: None,
            claim_stage: None,
            credential_store: None,
            custody: None,
            delivery_stage: None,
            filesystem: None,
            firewall: None,
            first_finder_stage: None,
            identity_stage: None,
            install_stage: None,
            lifecycle: None,
            operator_escalation: None,
            payment: None,
            publish_stage: None,
            redirect: None,
            resolution_stage: None,
            seed_host: None,
            submission: None,
        }
    }

    pub(super) fn registered_family_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        let slots: [(bool, CompleterIrreversibleFamilyIdentifier); 18] = [
            (
                self.cas.is_some(),
                CompleterIrreversibleFamilyIdentifier::Cas,
            ),
            (
                self.claim_stage.is_some(),
                CompleterIrreversibleFamilyIdentifier::ClaimStage,
            ),
            (
                self.credential_store.is_some(),
                CompleterIrreversibleFamilyIdentifier::CredentialStore,
            ),
            (
                self.custody.is_some(),
                CompleterIrreversibleFamilyIdentifier::Custody,
            ),
            (
                self.delivery_stage.is_some(),
                CompleterIrreversibleFamilyIdentifier::DeliveryStage,
            ),
            (
                self.filesystem.is_some(),
                CompleterIrreversibleFamilyIdentifier::Filesystem,
            ),
            (
                self.firewall.is_some(),
                CompleterIrreversibleFamilyIdentifier::Firewall,
            ),
            (
                self.first_finder_stage.is_some(),
                CompleterIrreversibleFamilyIdentifier::FirstFinderStage,
            ),
            (
                self.identity_stage.is_some(),
                CompleterIrreversibleFamilyIdentifier::IdentityStage,
            ),
            (
                self.install_stage.is_some(),
                CompleterIrreversibleFamilyIdentifier::InstallStage,
            ),
            (
                self.lifecycle.is_some(),
                CompleterIrreversibleFamilyIdentifier::Lifecycle,
            ),
            (
                self.operator_escalation.is_some(),
                CompleterIrreversibleFamilyIdentifier::OperatorEscalation,
            ),
            (
                self.payment.is_some(),
                CompleterIrreversibleFamilyIdentifier::Payment,
            ),
            (
                self.publish_stage.is_some(),
                CompleterIrreversibleFamilyIdentifier::PublishStage,
            ),
            (
                self.redirect.is_some(),
                CompleterIrreversibleFamilyIdentifier::Redirect,
            ),
            (
                self.resolution_stage.is_some(),
                CompleterIrreversibleFamilyIdentifier::ResolutionStage,
            ),
            (
                self.seed_host.is_some(),
                CompleterIrreversibleFamilyIdentifier::SeedHost,
            ),
            (
                self.submission.is_some(),
                CompleterIrreversibleFamilyIdentifier::Submission,
            ),
        ];
        for (present, family) in slots {
            if present {
                names.push(family.name());
            }
        }
        names
    }
}

impl Debug for IrreversibleFamilyReconcileDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrreversibleFamilyReconcileDeps")
            .field("registered_families", &self.registered_family_names())
            .finish()
    }
}

impl Debug for CompleterDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompleterDeps")
            .field("clock", &self.clock)
            .field("idempotency_store", &self.idempotency_store)
            .field(
                "operator_escalation_member_count",
                &self.operator_escalation.members.len(),
            )
            .field("has_saga_runner", &self.saga_runner.is_some())
            .field("stage_reconcilers", &self.stage_reconcilers)
            .finish()
    }
}
