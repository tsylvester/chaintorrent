//! Exhaustive `46`-family projections (`family` and `stage_idempotency_key`) for [`StageCallInvocation`] and [`StageCallOutput`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::error::OrchestratorFamilyIdentifier;

use super::interface_io::{StageCallInvocation, StageCallOutput};

impl StageCallInvocation<'_> {
    /// Projects this closed `46`-family stage invocation onto its owning [`OrchestratorFamilyIdentifier`].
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

    /// Projects the carried [`StageIdempotencyKey`] across all `46` families, returning `None` solely when `Chain`'s observation context carries `None`.
    #[must_use]
    pub fn stage_idempotency_key(&self) -> Option<StageIdempotencyKey> {
        match self {
            Self::ArtifactVerifier { payload, .. } => Some(
                payload
                    .execution_context
                    .execution_idempotency_key()
                    .into_stage_idempotency_key(),
            ),
            Self::AtRestCipher { payload, .. } => Some(payload.idempotency_key),
            Self::Cas { payload, .. } => Some(payload.idempotency_key),
            Self::Chain { payload, .. } => payload.observation_context.stage_idempotency_key(),
            Self::ChainForms { payload, .. } => Some(payload.idempotency_key),
            Self::Cipher { payload, .. } => Some(payload.idempotency_key),
            Self::ClaimStage { payload, .. } => {
                Some(payload.idempotency_key().into_stage_idempotency_key())
            }
            Self::ClaimVerifier { payload, .. } => Some(
                payload
                    .context
                    .idempotency_key()
                    .into_stage_idempotency_key(),
            ),
            Self::Clock { payload, .. } => Some(payload.idempotency_key),
            Self::ConsumptionStage { payload, .. } => Some(
                payload
                    .execution_context
                    .run_key()
                    .into_stage_idempotency_key(),
            ),
            Self::CredentialStore { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Custody { payload, .. } => Some(payload.idempotency_key),
            Self::DeliveryStage { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Discovery { payload, .. } => Some(payload.invocation.idempotency_key),
            Self::Entropy { payload, .. } => Some(payload.idempotency_key),
            Self::Envelope { payload, .. } => Some(payload.idempotency_key),
            Self::Filesystem { payload, .. } => Some(payload.idempotency_key),
            Self::Firewall { payload, .. } => Some(payload.idempotency_key),
            Self::FirstFinderStage { payload, .. } => {
                Some(payload.idempotency_key().into_stage_idempotency_key())
            }
            Self::Hashing { payload, .. } => Some(payload.idempotency_key),
            Self::IdempotencyStore { payload, .. } => Some(payload.execution_context.run_key),
            Self::Identity { payload, .. } => Some(payload.idempotency_key),
            Self::IdentityStage { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Ingest { payload, .. } => Some(payload.stage_idempotency_key),
            Self::InstallStage { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Ipc { payload, .. } => Some(payload.idempotency_key),
            Self::Kdf { payload, .. } => Some(payload.stage_key),
            Self::Kem { payload, .. } => Some(payload.idempotency_key),
            Self::Lifecycle { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::OperatorEscalation { payload, .. } => Some(payload.idempotency_key),
            Self::PackageHost { payload, .. } => Some(payload.idempotency_key),
            Self::PairingStage { payload, .. } => {
                Some(payload.metadata.execution_key.into_stage_idempotency_key())
            }
            Self::Payment { payload, .. } => {
                Some(payload.context.idempotency_key.into_stage_idempotency_key())
            }
            Self::PlatformPaths { payload, .. } => {
                Some(payload.execution_key.into_stage_idempotency_key())
            }
            Self::Proof { payload, .. } => Some(payload.context.idempotency_key),
            Self::PublishStage { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::PublisherProof { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Redirect { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::ResolutionStage { payload, .. } => Some(
                payload
                    .execution_context
                    .idempotency_key()
                    .into_stage_idempotency_key(),
            ),
            Self::SeedHost { payload, .. } => Some(payload.idempotency_key),
            Self::SidecarStage { payload, .. } => Some(payload.idempotency_key),
            Self::Signature { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Storage { payload, .. } => Some(payload.idempotency_key),
            Self::Submission { payload, .. } => {
                Some(payload.idempotency_key.into_stage_idempotency_key())
            }
            Self::Transport { payload, .. } => Some(payload.execution_context.idempotency_key),
            Self::Wallet { payload, .. } => Some(
                payload
                    .execution_context
                    .execution_idempotency_key()
                    .into_stage_idempotency_key(),
            ),
        }
    }
}

impl StageCallOutput {
    /// Projects this closed `46`-family stage output onto its owning [`OrchestratorFamilyIdentifier`].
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
