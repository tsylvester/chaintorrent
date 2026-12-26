//! Implementations for `46`-family stage I/O family projections and sealed [`FoldedStage`]/[`FoldedPlan`] accessors for [`super`].

use std::collections::BTreeSet;

use crate::error::{OrchestratorFamilyIdentifier, StageId};
use crate::plan_intake::{
    AdmittedEdgeSet, AdmittedMemberSelection, AdmittedPlanCompatibilityBinding,
    PlanDocumentVersion, PlanName,
};

use super::interface::{
    FoldedFinalitySummary, FoldedPlan, FoldedStage, FoldedStageMap, SecretSlotFormMap,
    SingleUseConsumerMap, SingleUseEdgeBinding, SingleUseSlotFormMap, StageEffectProfile,
    StageSagaHandlerWiring,
};
use super::interface_stage_input::StageAcceptanceInput;
use super::interface_stage_output::FoldedStageOutputForms;

impl StageAcceptanceInput {
    /// Projects this closed `46`-family acceptance input onto its owning [`OrchestratorFamilyIdentifier`].
    #[must_use]
    pub const fn family(&self) -> OrchestratorFamilyIdentifier {
        match self {
            Self::ArtifactVerifier { .. } => OrchestratorFamilyIdentifier::ArtifactVerifier,
            Self::AtRestCipher { .. } => OrchestratorFamilyIdentifier::AtRestCipher,
            Self::Cas { .. } => OrchestratorFamilyIdentifier::Cas,
            Self::Chain { .. } => OrchestratorFamilyIdentifier::Chain,
            Self::ChainForms { .. } => OrchestratorFamilyIdentifier::ChainForms,
            Self::Cipher { .. } => OrchestratorFamilyIdentifier::Cipher,
            Self::ClaimStage { .. } => OrchestratorFamilyIdentifier::ClaimStage,
            Self::ClaimVerifier { .. } => OrchestratorFamilyIdentifier::ClaimVerifier,
            Self::Clock { .. } => OrchestratorFamilyIdentifier::Clock,
            Self::ConsumptionStage { .. } => OrchestratorFamilyIdentifier::ConsumptionStage,
            Self::CredentialStore { .. } => OrchestratorFamilyIdentifier::CredentialStore,
            Self::Custody { .. } => OrchestratorFamilyIdentifier::Custody,
            Self::DeliveryStage { .. } => OrchestratorFamilyIdentifier::DeliveryStage,
            Self::Discovery { .. } => OrchestratorFamilyIdentifier::Discovery,
            Self::Entropy { .. } => OrchestratorFamilyIdentifier::Entropy,
            Self::Envelope { .. } => OrchestratorFamilyIdentifier::Envelope,
            Self::Filesystem { .. } => OrchestratorFamilyIdentifier::Filesystem,
            Self::Firewall { .. } => OrchestratorFamilyIdentifier::Firewall,
            Self::FirstFinderStage { .. } => OrchestratorFamilyIdentifier::FirstFinderStage,
            Self::Hashing { .. } => OrchestratorFamilyIdentifier::Hashing,
            Self::IdempotencyStore { .. } => OrchestratorFamilyIdentifier::IdempotencyStore,
            Self::Identity { .. } => OrchestratorFamilyIdentifier::Identity,
            Self::IdentityStage { .. } => OrchestratorFamilyIdentifier::IdentityStage,
            Self::Ingest { .. } => OrchestratorFamilyIdentifier::Ingest,
            Self::InstallStage { .. } => OrchestratorFamilyIdentifier::InstallStage,
            Self::Ipc { .. } => OrchestratorFamilyIdentifier::Ipc,
            Self::Kdf { .. } => OrchestratorFamilyIdentifier::Kdf,
            Self::Kem { .. } => OrchestratorFamilyIdentifier::Kem,
            Self::Lifecycle { .. } => OrchestratorFamilyIdentifier::Lifecycle,
            Self::OperatorEscalation { .. } => OrchestratorFamilyIdentifier::OperatorEscalation,
            Self::PackageHost { .. } => OrchestratorFamilyIdentifier::PackageHost,
            Self::PairingStage { .. } => OrchestratorFamilyIdentifier::PairingStage,
            Self::Payment { .. } => OrchestratorFamilyIdentifier::Payment,
            Self::PlatformPaths { .. } => OrchestratorFamilyIdentifier::PlatformPaths,
            Self::Proof { .. } => OrchestratorFamilyIdentifier::Proof,
            Self::PublishStage { .. } => OrchestratorFamilyIdentifier::PublishStage,
            Self::PublisherProof { .. } => OrchestratorFamilyIdentifier::PublisherProof,
            Self::Redirect { .. } => OrchestratorFamilyIdentifier::Redirect,
            Self::ResolutionStage { .. } => OrchestratorFamilyIdentifier::ResolutionStage,
            Self::SeedHost { .. } => OrchestratorFamilyIdentifier::SeedHost,
            Self::SidecarStage { .. } => OrchestratorFamilyIdentifier::SidecarStage,
            Self::Signature { .. } => OrchestratorFamilyIdentifier::Signature,
            Self::Storage { .. } => OrchestratorFamilyIdentifier::Storage,
            Self::Submission { .. } => OrchestratorFamilyIdentifier::Submission,
            Self::Transport { .. } => OrchestratorFamilyIdentifier::Transport,
            Self::Wallet { .. } => OrchestratorFamilyIdentifier::Wallet,
        }
    }
}

impl FoldedStageOutputForms {
    /// Projects this closed `46`-family computed output form onto its owning [`OrchestratorFamilyIdentifier`].
    #[must_use]
    pub const fn family(&self) -> OrchestratorFamilyIdentifier {
        match self {
            Self::ArtifactVerifier(_) => OrchestratorFamilyIdentifier::ArtifactVerifier,
            Self::AtRestCipher(_) => OrchestratorFamilyIdentifier::AtRestCipher,
            Self::Cas(_) => OrchestratorFamilyIdentifier::Cas,
            Self::Chain(_) => OrchestratorFamilyIdentifier::Chain,
            Self::ChainForms(_) => OrchestratorFamilyIdentifier::ChainForms,
            Self::Cipher(_) => OrchestratorFamilyIdentifier::Cipher,
            Self::ClaimStage(_) => OrchestratorFamilyIdentifier::ClaimStage,
            Self::ClaimVerifier(_) => OrchestratorFamilyIdentifier::ClaimVerifier,
            Self::Clock(_) => OrchestratorFamilyIdentifier::Clock,
            Self::ConsumptionStage(_) => OrchestratorFamilyIdentifier::ConsumptionStage,
            Self::CredentialStore(_) => OrchestratorFamilyIdentifier::CredentialStore,
            Self::Custody(_) => OrchestratorFamilyIdentifier::Custody,
            Self::DeliveryStage(_) => OrchestratorFamilyIdentifier::DeliveryStage,
            Self::Discovery(_) => OrchestratorFamilyIdentifier::Discovery,
            Self::Entropy(_) => OrchestratorFamilyIdentifier::Entropy,
            Self::Envelope(_) => OrchestratorFamilyIdentifier::Envelope,
            Self::Filesystem(_) => OrchestratorFamilyIdentifier::Filesystem,
            Self::Firewall(_) => OrchestratorFamilyIdentifier::Firewall,
            Self::FirstFinderStage(_) => OrchestratorFamilyIdentifier::FirstFinderStage,
            Self::Hashing(_) => OrchestratorFamilyIdentifier::Hashing,
            Self::IdempotencyStore(_) => OrchestratorFamilyIdentifier::IdempotencyStore,
            Self::Identity(_) => OrchestratorFamilyIdentifier::Identity,
            Self::IdentityStage(_) => OrchestratorFamilyIdentifier::IdentityStage,
            Self::Ingest(_) => OrchestratorFamilyIdentifier::Ingest,
            Self::InstallStage(_) => OrchestratorFamilyIdentifier::InstallStage,
            Self::Ipc(_) => OrchestratorFamilyIdentifier::Ipc,
            Self::Kdf(_) => OrchestratorFamilyIdentifier::Kdf,
            Self::Kem(_) => OrchestratorFamilyIdentifier::Kem,
            Self::Lifecycle(_) => OrchestratorFamilyIdentifier::Lifecycle,
            Self::OperatorEscalation(_) => OrchestratorFamilyIdentifier::OperatorEscalation,
            Self::PackageHost(_) => OrchestratorFamilyIdentifier::PackageHost,
            Self::PairingStage(_) => OrchestratorFamilyIdentifier::PairingStage,
            Self::Payment(_) => OrchestratorFamilyIdentifier::Payment,
            Self::PlatformPaths(_) => OrchestratorFamilyIdentifier::PlatformPaths,
            Self::Proof(_) => OrchestratorFamilyIdentifier::Proof,
            Self::PublishStage(_) => OrchestratorFamilyIdentifier::PublishStage,
            Self::PublisherProof(_) => OrchestratorFamilyIdentifier::PublisherProof,
            Self::Redirect(_) => OrchestratorFamilyIdentifier::Redirect,
            Self::ResolutionStage(_) => OrchestratorFamilyIdentifier::ResolutionStage,
            Self::SeedHost(_) => OrchestratorFamilyIdentifier::SeedHost,
            Self::SidecarStage(_) => OrchestratorFamilyIdentifier::SidecarStage,
            Self::Signature(_) => OrchestratorFamilyIdentifier::Signature,
            Self::Storage(_) => OrchestratorFamilyIdentifier::Storage,
            Self::Submission(_) => OrchestratorFamilyIdentifier::Submission,
            Self::Transport(_) => OrchestratorFamilyIdentifier::Transport,
            Self::Wallet(_) => OrchestratorFamilyIdentifier::Wallet,
        }
    }
}

impl FoldedStage {
    /// Returns this stage's validated [`StageId`].
    #[must_use]
    pub const fn stage_id(&self) -> &StageId {
        &self.stage_id
    }

    /// Returns this stage's admitted member selection.
    #[must_use]
    pub const fn selection(&self) -> AdmittedMemberSelection {
        self.selection
    }

    /// Returns this stage's owning [`OrchestratorFamilyIdentifier`].
    #[must_use]
    pub const fn family(&self) -> OrchestratorFamilyIdentifier {
        self.selection.family()
    }

    /// Borrows this stage's computed [`FoldedStageOutputForms`].
    #[must_use]
    pub const fn accepted_output(&self) -> &FoldedStageOutputForms {
        &self.accepted_output
    }

    /// Returns this stage's authoritative [`StageEffectProfile`].
    #[must_use]
    pub const fn effect_profile(&self) -> StageEffectProfile {
        self.effect_profile
    }

    /// Returns this stage's [`StageSagaHandlerWiring`].
    #[must_use]
    pub const fn saga_wiring(&self) -> StageSagaHandlerWiring {
        self.saga_wiring
    }

    /// Returns whether this stage explicitly admits crash repetition.
    #[must_use]
    pub const fn admits_crash_repetition(&self) -> bool {
        self.admits_crash_repetition
    }

    /// Borrows this stage's produced single-use slot map.
    #[must_use]
    pub const fn produced_single_use_slots(&self) -> &SingleUseSlotFormMap {
        &self.produced_single_use_slots
    }

    /// Borrows the single-use edges consumed by this stage.
    #[must_use]
    pub const fn consumed_single_use_edges(&self) -> &BTreeSet<SingleUseEdgeBinding> {
        &self.consumed_single_use_edges
    }

    /// Borrows this stage's produced secret slot map.
    #[must_use]
    pub const fn produced_secret_slots(&self) -> &SecretSlotFormMap {
        &self.produced_secret_slots
    }

    /// Borrows this stage's consumed secret slot map.
    #[must_use]
    pub const fn consumed_secret_slots(&self) -> &SecretSlotFormMap {
        &self.consumed_secret_slots
    }

    /// Borrows the set of stages strictly downstream of this stage in the DAG.
    #[must_use]
    pub const fn strictly_downstream_stages(&self) -> &BTreeSet<StageId> {
        &self.strictly_downstream_stages
    }
}

impl FoldedPlan {
    /// Returns the admitted plan name.
    #[must_use]
    pub const fn plan_name(&self) -> &PlanName {
        &self.plan_name
    }

    /// Returns the admitted plan schema version.
    #[must_use]
    pub const fn schema_version(&self) -> PlanDocumentVersion {
        self.schema_version
    }

    /// Returns the optional compatibility-suite binding.
    #[must_use]
    pub const fn compatibility_suite(&self) -> Option<AdmittedPlanCompatibilityBinding> {
        self.compatibility_suite
    }

    /// Returns the canonical deterministic Kahn topological stage order.
    #[must_use]
    pub fn topological_stage_order(&self) -> &[StageId] {
        &self.topological_stage_order
    }

    /// Returns the forward topological order of `Compensable` stages for saga finalization.
    #[must_use]
    pub fn compensable_stage_order(&self) -> &[StageId] {
        &self.compensable_stage_order
    }

    /// Returns the reverse topological order of `Compensable` stages for saga compensation.
    #[must_use]
    pub fn reverse_compensable_stage_order(&self) -> &[StageId] {
        &self.reverse_compensable_stage_order
    }

    /// Returns the deepest-first member construction order propagated from `DeclarationCollectionEnvelope`.
    #[must_use]
    pub fn deepest_first_construction_order(&self) -> &[AdmittedMemberSelection] {
        &self.deepest_first_construction_order
    }

    /// Borrows the folded stages map keyed by [`StageId`].
    #[must_use]
    pub const fn stages(&self) -> &FoldedStageMap {
        &self.stages
    }

    /// Looks up one folded stage by [`StageId`].
    #[must_use]
    pub fn stage(&self, stage_id: &StageId) -> Option<&FoldedStage> {
        self.stages.get(stage_id)
    }

    /// Borrows the admitted DAG edge set.
    #[must_use]
    pub const fn edges(&self) -> &AdmittedEdgeSet {
        &self.edges
    }

    /// Borrows the DAG-wide single-use consumer map.
    #[must_use]
    pub const fn single_use_consumers(&self) -> &SingleUseConsumerMap {
        &self.single_use_consumers
    }

    /// Returns the checked finality and refusal-capability summary counts.
    #[must_use]
    pub const fn finality_summary(&self) -> FoldedFinalitySummary {
        self.finality_summary
    }

    /// Returns whether this folded plan contains at least one `Compensable` stage.
    #[must_use]
    pub const fn has_compensable_stages(&self) -> bool {
        !self.compensable_stage_order.is_empty()
    }

    /// Returns whether this folded plan contains at least one post-admission refusal-capable stage.
    #[must_use]
    pub const fn has_refusal_capable_stages(&self) -> bool {
        self.finality_summary.refusal_capable_count > 0
    }
}
