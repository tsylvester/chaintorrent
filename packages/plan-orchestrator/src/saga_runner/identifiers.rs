//! Closed-set identifier constants and spellings, [`SagaRunnerInternalError`] formatting, [`SagaFamilyCallDeps::empty`], and secret-free `Debug` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::error::OrchestratorFamilyIdentifier;

use super::interface::{
    EmptySagaFamilyCallDepsParams, FreshSagaRunInput, QueuedSingleUseInput,
    ReconcileLapsedSagaInput, SagaCompletionStatus, SagaExecutionMode, SagaExecutionModeKind,
    SagaExecutionPhase, SagaInternalFailureKind, SagaRunOutput, SagaRunnerInternalError,
    SagaRunnerPayload,
};
use super::interface_deps::{SagaFamilyCallDeps, SagaRunnerDeps};
use super::interface_io::{StageCallInvocation, StageCallOutput};

impl SagaExecutionPhase {
    /// All closed [`SagaExecutionPhase`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 6] = [
        Self::Preflight,
        Self::Forward,
        Self::DrainAbandoned,
        Self::Compensation,
        Self::Finalization,
        Self::LapsedReconciliation,
    ];

    /// Returns the canonical lowercase snake-case spelling of this execution phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Forward => "forward",
            Self::DrainAbandoned => "drain_abandoned",
            Self::Compensation => "compensation",
            Self::Finalization => "finalization",
            Self::LapsedReconciliation => "lapsed_reconciliation",
        }
    }
}

impl SagaExecutionModeKind {
    /// All closed [`SagaExecutionModeKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ReconcileLapsed];

    /// Returns the canonical lowercase snake-case spelling of this execution mode kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ReconcileLapsed => "reconcile_lapsed",
        }
    }
}

impl SagaCompletionStatus {
    /// All closed [`SagaCompletionStatus`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [
        Self::Finished,
        Self::ConvergedCompleted,
        Self::ConvergedCompensated,
    ];

    /// Returns the canonical lowercase snake-case spelling of this completion status.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Finished => "finished",
            Self::ConvergedCompleted => "converged_completed",
            Self::ConvergedCompensated => "converged_compensated",
        }
    }
}

impl SagaInternalFailureKind {
    /// All closed [`SagaInternalFailureKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 13] = [
        Self::MissingFamilyCallDeps,
        Self::MissingStageInvocation,
        Self::MissingCompensationInvocation,
        Self::MissingFinalizerInvocation,
        Self::InvalidRunKeyScope,
        Self::MissingSagaCustodyConfig,
        Self::MissingAtRestCipherConfig,
        Self::CompensableStageLimitExceeded,
        Self::QueuedSingleUseLimitExceeded,
        Self::DrainDeadlineElapsed,
        Self::ClockTimestampDecode,
        Self::SagaProgressRecordBuild,
        Self::AlreadyEscalatedUnresolvable,
    ];

    /// Returns the canonical lowercase snake-case spelling of this internal failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissingFamilyCallDeps => "missing_family_call_deps",
            Self::MissingStageInvocation => "missing_stage_invocation",
            Self::MissingCompensationInvocation => "missing_compensation_invocation",
            Self::MissingFinalizerInvocation => "missing_finalizer_invocation",
            Self::InvalidRunKeyScope => "invalid_run_key_scope",
            Self::MissingSagaCustodyConfig => "missing_saga_custody_config",
            Self::MissingAtRestCipherConfig => "missing_at_rest_cipher_config",
            Self::CompensableStageLimitExceeded => "compensable_stage_limit_exceeded",
            Self::QueuedSingleUseLimitExceeded => "queued_single_use_limit_exceeded",
            Self::DrainDeadlineElapsed => "drain_deadline_elapsed",
            Self::ClockTimestampDecode => "clock_timestamp_decode",
            Self::SagaProgressRecordBuild => "saga_progress_record_build",
            Self::AlreadyEscalatedUnresolvable => "already_escalated_unresolvable",
        }
    }
}

impl Display for SagaRunnerInternalError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "saga runner internal failure: kind={}, phase={}",
            self.kind.name(),
            self.phase.name()
        )?;
        if let Some(ref stage_id) = self.stage_id {
            write!(f, ", stage_id={stage_id}")?;
        }
        if let Some(family) = self.family {
            write!(f, ", family={}", family.name())?;
        }
        Ok(())
    }
}

impl Error for SagaRunnerInternalError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl SagaExecutionMode<'_> {
    /// Projects this execution mode onto its closed [`SagaExecutionModeKind`].
    #[must_use]
    pub const fn kind(&self) -> SagaExecutionModeKind {
        match self {
            Self::FreshRun(_) => SagaExecutionModeKind::Fresh,
            Self::ReconcileLapsed(_) => SagaExecutionModeKind::ReconcileLapsed,
        }
    }
}

impl SagaFamilyCallDeps<'_> {
    /// Infallibly constructs an empty [`SagaFamilyCallDeps`] with all `43` optional slots set to `None`.
    #[must_use]
    pub const fn empty(_params: EmptySagaFamilyCallDepsParams) -> Self {
        Self {
            artifact_verifier: None,
            cas: None,
            chain: None,
            chain_forms: None,
            cipher: None,
            claim_stage: None,
            claim_verifier: None,
            consumption_stage: None,
            credential_store: None,
            custody: None,
            delivery_stage: None,
            discovery: None,
            entropy: None,
            envelope: None,
            filesystem: None,
            firewall: None,
            first_finder_stage: None,
            hashing: None,
            identity: None,
            identity_stage: None,
            ingest: None,
            install_stage: None,
            ipc: None,
            kdf: None,
            kem: None,
            lifecycle: None,
            operator_escalation: None,
            package_host: None,
            pairing_stage: None,
            payment: None,
            platform_paths: None,
            proof: None,
            publish_stage: None,
            publisher_proof: None,
            redirect: None,
            resolution_stage: None,
            seed_host: None,
            sidecar_stage: None,
            signature: None,
            storage: None,
            submission: None,
            transport: None,
            wallet: None,
        }
    }

    fn populated_family_names(&self) -> Vec<&'static str> {
        let entries: [(bool, OrchestratorFamilyIdentifier); 43] = [
            (
                self.artifact_verifier.is_some(),
                OrchestratorFamilyIdentifier::ArtifactVerifier,
            ),
            (self.cas.is_some(), OrchestratorFamilyIdentifier::Cas),
            (self.chain.is_some(), OrchestratorFamilyIdentifier::Chain),
            (
                self.chain_forms.is_some(),
                OrchestratorFamilyIdentifier::ChainForms,
            ),
            (self.cipher.is_some(), OrchestratorFamilyIdentifier::Cipher),
            (
                self.claim_stage.is_some(),
                OrchestratorFamilyIdentifier::ClaimStage,
            ),
            (
                self.claim_verifier.is_some(),
                OrchestratorFamilyIdentifier::ClaimVerifier,
            ),
            (
                self.consumption_stage.is_some(),
                OrchestratorFamilyIdentifier::ConsumptionStage,
            ),
            (
                self.credential_store.is_some(),
                OrchestratorFamilyIdentifier::CredentialStore,
            ),
            (
                self.custody.is_some(),
                OrchestratorFamilyIdentifier::Custody,
            ),
            (
                self.delivery_stage.is_some(),
                OrchestratorFamilyIdentifier::DeliveryStage,
            ),
            (
                self.discovery.is_some(),
                OrchestratorFamilyIdentifier::Discovery,
            ),
            (
                self.entropy.is_some(),
                OrchestratorFamilyIdentifier::Entropy,
            ),
            (
                self.envelope.is_some(),
                OrchestratorFamilyIdentifier::Envelope,
            ),
            (
                self.filesystem.is_some(),
                OrchestratorFamilyIdentifier::Filesystem,
            ),
            (
                self.firewall.is_some(),
                OrchestratorFamilyIdentifier::Firewall,
            ),
            (
                self.first_finder_stage.is_some(),
                OrchestratorFamilyIdentifier::FirstFinderStage,
            ),
            (
                self.hashing.is_some(),
                OrchestratorFamilyIdentifier::Hashing,
            ),
            (
                self.identity.is_some(),
                OrchestratorFamilyIdentifier::Identity,
            ),
            (
                self.identity_stage.is_some(),
                OrchestratorFamilyIdentifier::IdentityStage,
            ),
            (self.ingest.is_some(), OrchestratorFamilyIdentifier::Ingest),
            (
                self.install_stage.is_some(),
                OrchestratorFamilyIdentifier::InstallStage,
            ),
            (self.ipc.is_some(), OrchestratorFamilyIdentifier::Ipc),
            (self.kdf.is_some(), OrchestratorFamilyIdentifier::Kdf),
            (self.kem.is_some(), OrchestratorFamilyIdentifier::Kem),
            (
                self.lifecycle.is_some(),
                OrchestratorFamilyIdentifier::Lifecycle,
            ),
            (
                self.operator_escalation.is_some(),
                OrchestratorFamilyIdentifier::OperatorEscalation,
            ),
            (
                self.package_host.is_some(),
                OrchestratorFamilyIdentifier::PackageHost,
            ),
            (
                self.pairing_stage.is_some(),
                OrchestratorFamilyIdentifier::PairingStage,
            ),
            (
                self.payment.is_some(),
                OrchestratorFamilyIdentifier::Payment,
            ),
            (
                self.platform_paths.is_some(),
                OrchestratorFamilyIdentifier::PlatformPaths,
            ),
            (self.proof.is_some(), OrchestratorFamilyIdentifier::Proof),
            (
                self.publish_stage.is_some(),
                OrchestratorFamilyIdentifier::PublishStage,
            ),
            (
                self.publisher_proof.is_some(),
                OrchestratorFamilyIdentifier::PublisherProof,
            ),
            (
                self.redirect.is_some(),
                OrchestratorFamilyIdentifier::Redirect,
            ),
            (
                self.resolution_stage.is_some(),
                OrchestratorFamilyIdentifier::ResolutionStage,
            ),
            (
                self.seed_host.is_some(),
                OrchestratorFamilyIdentifier::SeedHost,
            ),
            (
                self.sidecar_stage.is_some(),
                OrchestratorFamilyIdentifier::SidecarStage,
            ),
            (
                self.signature.is_some(),
                OrchestratorFamilyIdentifier::Signature,
            ),
            (
                self.storage.is_some(),
                OrchestratorFamilyIdentifier::Storage,
            ),
            (
                self.submission.is_some(),
                OrchestratorFamilyIdentifier::Submission,
            ),
            (
                self.transport.is_some(),
                OrchestratorFamilyIdentifier::Transport,
            ),
            (self.wallet.is_some(), OrchestratorFamilyIdentifier::Wallet),
        ];
        entries
            .into_iter()
            .filter_map(|(present, family)| present.then_some(family.name()))
            .collect()
    }
}

impl Debug for SagaFamilyCallDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SagaFamilyCallDeps")
            .field("populated_families", &self.populated_family_names())
            .finish()
    }
}

impl Debug for SagaRunnerDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SagaRunnerDeps")
            .field("clock", &self.clock)
            .field("has_idempotency_store", &self.idempotency_store.is_some())
            .field("has_at_rest_cipher", &self.at_rest_cipher.is_some())
            .field("family_calls", &self.family_calls)
            .finish()
    }
}

impl Debug for QueuedSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueuedSingleUseInput")
            .field("slot_name", &self.slot_name)
            .field("custody_slot_index", &self.custody_slot_index)
            .field("encrypt_in_flight", &self.encrypt_in_flight)
            .field("form_descriptor", &self.wrapper.form_descriptor())
            .finish()
    }
}

impl Debug for StageCallInvocation<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageCallInvocation")
            .field("family", &self.family().name())
            .field("stage_idempotency_key", &self.stage_idempotency_key())
            .finish()
    }
}

impl Debug for StageCallOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageCallOutput")
            .field("family", &self.family().name())
            .finish()
    }
}

impl Debug for FreshSagaRunInput<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreshSagaRunInput")
            .field("forward_invocations", &self.forward_invocations)
            .field("compensation_invocations", &self.compensation_invocations)
            .field("finalizer_invocations", &self.finalizer_invocations)
            .field("queued_single_use_inputs", &self.queued_single_use_inputs)
            .finish()
    }
}

impl Debug for ReconcileLapsedSagaInput<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconcileLapsedSagaInput")
            .field("compensation_invocations", &self.compensation_invocations)
            .field("finalizer_invocations", &self.finalizer_invocations)
            .finish()
    }
}

impl Debug for SagaExecutionMode<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FreshRun(inner) => f.debug_tuple("FreshRun").field(inner).finish(),
            Self::ReconcileLapsed(inner) => f.debug_tuple("ReconcileLapsed").field(inner).finish(),
        }
    }
}

impl Debug for SagaRunnerPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SagaRunnerPayload")
            .field("mode", &self.mode)
            .finish()
    }
}

impl Debug for SagaRunOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SagaRunOutput")
            .field("plan_name", &self.plan_name)
            .field("run_idempotency_key", &self.run_idempotency_key)
            .field("completion_status", &self.completion_status)
            .field("active_fencing_token", &self.active_fencing_token)
            .field("final_progress", &self.final_progress)
            .field("stage_outputs", &self.stage_outputs)
            .field("compensation_outputs", &self.compensation_outputs)
            .field("finalizer_outputs", &self.finalizer_outputs)
            .field(
                "custody_commit_receipt_count",
                &self.custody_commit_receipts.len(),
            )
            .field("erasure_receipt_count", &self.erasure_receipts.len())
            .field("started_at_unix_millis", &self.started_at_unix_millis)
            .field("completed_at_unix_millis", &self.completed_at_unix_millis)
            .finish()
    }
}
