//! Exhaustive `46`-family `AdmittedMemberSelection` projections and boundary spelling admissions plus `PlanCompatibilityReleaseBinding` projections for [`super`].

use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
use at_rest_cipher_port::declaration::AtRestCipherIdentifier;
use cas_port::declaration::CasIdentifier;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::ledger_views::ChainIdentifier;
use cipher_port::declaration::CipherIdentifier;
use claim_stage_port::declaration::ClaimStageIdentifier;
use claim_verifier_port::declaration::ClaimVerifierIdentifier;
use clock_port::declaration::ClockIdentifier;
use consumption_stage_port::declaration::ConsumptionStageIdentifier;
use credential_store_port::declaration::CredentialStoreIdentifier;
use custody_port::declaration::CustodyIdentifier;
use delivery_stage_port::declaration::DeliveryStageIdentifier;
use discovery_port::declaration::DiscoveryIdentifier;
use entropy_port::declaration::EntropyIdentifier;
use envelope_port::declaration::EnvelopeIdentifier;
use filesystem_port::declaration::FilesystemIdentifier;
use firewall_port::declaration::FirewallIdentifier;
use first_finder_stage_port::declaration::FirstFinderStageIdentifier;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use identity_port::declaration::IdentityIdentifier;
use identity_stage_port::declaration::IdentityStageIdentifier;
use ingest_port::declaration::IngestIdentifier;
use install_stage_port::declaration::InstallStageIdentifier;
use ipc_port::declaration::IpcIdentifier;
use kdf_port::declaration::KdfIdentifier;
use kem_port::declaration::KemIdentifier;
use lifecycle_port::declaration::LifecycleIdentifier;
use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use package_host_port::declaration::PackageHostIdentifier;
use pairing_stage_port::declaration::PairingStageIdentifier;
use payment_port::declaration::PaymentIdentifier;
use platform_paths_port::declaration::PlatformPathsIdentifier;
use proof_port::declaration::DeliveryProofIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use publish_stage_port::declaration::PublishStageIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::RedirectIdentifier;
use resolution_stage_port::declaration::ResolutionStageIdentifier;
use seed_host_port::declaration::SeedHostIdentifier;
use sidecar_stage_port::declaration::SidecarStageIdentifier;
use signature_port::declaration::SignatureIdentifier;
use storage_port::declaration::StorageIdentifier;
use submission_port::declaration::SubmissionIdentifier;
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::error::{
    ConfigurationRefusal, OrchestratorFamilyIdentifier, ValidatedIntakeConfigurationRefusalDetail,
    ValidatedIntakeConfigurationRefusalParams,
};

use super::interface_document::PlanCompatibilityReleaseBinding;
use super::interface_selection::{
    AdmittedMemberSelection, MemberSpellingAdmissionParams, MemberSpellingAdmissionReturn,
};

fn admit_credential_store_name(name: &str) -> Option<CredentialStoreIdentifier> {
    CredentialStoreIdentifier::ALL
        .into_iter()
        .find(|candidate| candidate.name() == name)
}

impl AdmittedMemberSelection {
    /// Projects this closed member selection onto its owning [`OrchestratorFamilyIdentifier`].
    #[must_use]
    pub const fn family(self) -> OrchestratorFamilyIdentifier {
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

    /// Returns the canonical lowercase member spelling by delegating to the inner upstream identifier's `name`.
    #[must_use]
    pub fn member_name(self) -> &'static str {
        match self {
            Self::ArtifactVerifier(id) => id.name(),
            Self::AtRestCipher(id) => id.name(),
            Self::Cas(id) => id.name(),
            Self::Chain(id) => id.name(),
            Self::ChainForms(id) => id.name(),
            Self::Cipher(id) => id.name(),
            Self::ClaimStage(id) => id.name(),
            Self::ClaimVerifier(id) => id.name(),
            Self::Clock(id) => id.name(),
            Self::ConsumptionStage(id) => id.name(),
            Self::CredentialStore(id) => id.name(),
            Self::Custody(id) => id.name(),
            Self::DeliveryStage(id) => id.name(),
            Self::Discovery(id) => id.name(),
            Self::Entropy(id) => id.name(),
            Self::Envelope(id) => id.name(),
            Self::Filesystem(id) => id.name(),
            Self::Firewall(id) => id.name(),
            Self::FirstFinderStage(id) => id.name(),
            Self::Hashing(id) => id.name(),
            Self::IdempotencyStore(id) => id.name(),
            Self::Identity(id) => id.name(),
            Self::IdentityStage(id) => id.name(),
            Self::Ingest(id) => id.name(),
            Self::InstallStage(id) => id.name(),
            Self::Ipc(id) => id.name(),
            Self::Kdf(id) => id.name(),
            Self::Kem(id) => id.name(),
            Self::Lifecycle(id) => id.name(),
            Self::OperatorEscalation(id) => id.name(),
            Self::PackageHost(id) => id.name(),
            Self::PairingStage(id) => id.name(),
            Self::Payment(id) => id.name(),
            Self::PlatformPaths(id) => id.name(),
            Self::Proof(id) => id.name(),
            Self::PublishStage(id) => id.name(),
            Self::PublisherProof(id) => id.name(),
            Self::Redirect(id) => id.name(),
            Self::ResolutionStage(id) => id.name(),
            Self::SeedHost(id) => id.name(),
            Self::SidecarStage(id) => id.name(),
            Self::Signature(id) => id.name(),
            Self::Storage(id) => id.name(),
            Self::Submission(id) => id.name(),
            Self::Transport(id) => id.name(),
            Self::Wallet(id) => id.name(),
        }
    }

    /// Admits an untrusted member spelling against the exact upstream family port named by `params.family`.
    pub fn try_from_family_and_name(
        params: MemberSpellingAdmissionParams<'_>,
    ) -> MemberSpellingAdmissionReturn {
        let spelling = params.member_spelling;
        let admitted = match params.family {
            OrchestratorFamilyIdentifier::ArtifactVerifier => {
                ArtifactVerifierIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::ArtifactVerifier)
            }
            OrchestratorFamilyIdentifier::AtRestCipher => {
                AtRestCipherIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::AtRestCipher)
            }
            OrchestratorFamilyIdentifier::Cas => {
                CasIdentifier::try_from_name(spelling).ok().map(Self::Cas)
            }
            OrchestratorFamilyIdentifier::Chain => ChainIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Chain),
            OrchestratorFamilyIdentifier::ChainForms => {
                ChainFormsIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::ChainForms)
            }
            OrchestratorFamilyIdentifier::Cipher => CipherIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Cipher),
            OrchestratorFamilyIdentifier::ClaimStage => {
                ClaimStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::ClaimStage)
            }
            OrchestratorFamilyIdentifier::ClaimVerifier => {
                ClaimVerifierIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::ClaimVerifier)
            }
            OrchestratorFamilyIdentifier::Clock => {
                ClockIdentifier::from_name(spelling).ok().map(Self::Clock)
            }
            OrchestratorFamilyIdentifier::ConsumptionStage => {
                ConsumptionStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::ConsumptionStage)
            }
            OrchestratorFamilyIdentifier::CredentialStore => {
                admit_credential_store_name(spelling).map(Self::CredentialStore)
            }
            OrchestratorFamilyIdentifier::Custody => CustodyIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Custody),
            OrchestratorFamilyIdentifier::DeliveryStage => {
                DeliveryStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::DeliveryStage)
            }
            OrchestratorFamilyIdentifier::Discovery => DiscoveryIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Discovery),
            OrchestratorFamilyIdentifier::Entropy => EntropyIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Entropy),
            OrchestratorFamilyIdentifier::Envelope => EnvelopeIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Envelope),
            OrchestratorFamilyIdentifier::Filesystem => {
                FilesystemIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::Filesystem)
            }
            OrchestratorFamilyIdentifier::Firewall => FirewallIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Firewall),
            OrchestratorFamilyIdentifier::FirstFinderStage => {
                FirstFinderStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::FirstFinderStage)
            }
            OrchestratorFamilyIdentifier::Hashing => HashingIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Hashing),
            OrchestratorFamilyIdentifier::IdempotencyStore => {
                IdempotencyStoreIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::IdempotencyStore)
            }
            OrchestratorFamilyIdentifier::Identity => IdentityIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Identity),
            OrchestratorFamilyIdentifier::IdentityStage => {
                IdentityStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::IdentityStage)
            }
            OrchestratorFamilyIdentifier::Ingest => IngestIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Ingest),
            OrchestratorFamilyIdentifier::InstallStage => {
                InstallStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::InstallStage)
            }
            OrchestratorFamilyIdentifier::Ipc => {
                IpcIdentifier::try_from_name(spelling).ok().map(Self::Ipc)
            }
            OrchestratorFamilyIdentifier::Kdf => {
                KdfIdentifier::try_from_name(spelling).ok().map(Self::Kdf)
            }
            OrchestratorFamilyIdentifier::Kem => {
                KemIdentifier::try_from_name(spelling).ok().map(Self::Kem)
            }
            OrchestratorFamilyIdentifier::Lifecycle => LifecycleIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Lifecycle),
            OrchestratorFamilyIdentifier::OperatorEscalation => {
                OperatorEscalationIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::OperatorEscalation)
            }
            OrchestratorFamilyIdentifier::PackageHost => {
                PackageHostIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::PackageHost)
            }
            OrchestratorFamilyIdentifier::PairingStage => {
                PairingStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::PairingStage)
            }
            OrchestratorFamilyIdentifier::Payment => PaymentIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Payment),
            OrchestratorFamilyIdentifier::PlatformPaths => {
                PlatformPathsIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::PlatformPaths)
            }
            OrchestratorFamilyIdentifier::Proof => DeliveryProofIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Proof),
            OrchestratorFamilyIdentifier::PublishStage => {
                PublishStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::PublishStage)
            }
            OrchestratorFamilyIdentifier::PublisherProof => {
                PublisherProofIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::PublisherProof)
            }
            OrchestratorFamilyIdentifier::Redirect => RedirectIdentifier::from_name(spelling)
                .ok()
                .map(Self::Redirect),
            OrchestratorFamilyIdentifier::ResolutionStage => {
                ResolutionStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::ResolutionStage)
            }
            OrchestratorFamilyIdentifier::SeedHost => SeedHostIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::SeedHost),
            OrchestratorFamilyIdentifier::SidecarStage => {
                SidecarStageIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::SidecarStage)
            }
            OrchestratorFamilyIdentifier::Signature => SignatureIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Signature),
            OrchestratorFamilyIdentifier::Storage => StorageIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Storage),
            OrchestratorFamilyIdentifier::Submission => {
                SubmissionIdentifier::try_from_name(spelling)
                    .ok()
                    .map(Self::Submission)
            }
            OrchestratorFamilyIdentifier::Transport => TransportIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Transport),
            OrchestratorFamilyIdentifier::Wallet => WalletIdentifier::try_from_name(spelling)
                .ok()
                .map(Self::Wallet),
        };

        admitted.ok_or_else(|| {
            ConfigurationRefusal::from_intake(ValidatedIntakeConfigurationRefusalParams {
                detail: ValidatedIntakeConfigurationRefusalDetail::UnknownMember {
                    stage_id: params.stage_id,
                    family: params.family,
                    spelling_byte_length: spelling.len(),
                },
            })
        })
    }
}

impl PlanCompatibilityReleaseBinding {
    /// Projects this closed compatibility release binding onto its [`ReleaseCompatibilitySetFormDescriptor`].
    #[must_use]
    pub const fn release_set_form(self) -> ReleaseCompatibilitySetFormDescriptor {
        match self {
            Self::DualStagePurePostQuantumLattice
            | Self::DualStageHybridDualCombiner { .. }
            | Self::DualStageClassicalPairingLaunch { .. } => {
                ReleaseCompatibilitySetFormDescriptor::DualStage
            }
            Self::PostQuantumOnlyPurePostQuantumLattice
            | Self::PostQuantumOnlyHybridDualCombiner { .. } => {
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
            }
        }
    }

    /// Projects this closed compatibility release binding onto its [`CompatibilityStatementFormDescriptor`].
    #[must_use]
    pub const fn statement_form(self) -> CompatibilityStatementFormDescriptor {
        match self {
            Self::DualStagePurePostQuantumLattice | Self::PostQuantumOnlyPurePostQuantumLattice => {
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice
            }
            Self::DualStageHybridDualCombiner { .. }
            | Self::PostQuantumOnlyHybridDualCombiner { .. } => {
                CompatibilityStatementFormDescriptor::HybridDualCombiner
            }
            Self::DualStageClassicalPairingLaunch { .. } => {
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
            }
        }
    }

    /// Returns the paired [`SuiteHashToScalarIdentifier`] when this binding uses pairing collaborators.
    #[must_use]
    pub const fn hash_to_scalar(self) -> Option<SuiteHashToScalarIdentifier> {
        match self {
            Self::DualStagePurePostQuantumLattice | Self::PostQuantumOnlyPurePostQuantumLattice => {
                None
            }
            Self::DualStageHybridDualCombiner { hash_to_scalar, .. }
            | Self::DualStageClassicalPairingLaunch { hash_to_scalar, .. }
            | Self::PostQuantumOnlyHybridDualCombiner { hash_to_scalar, .. } => {
                Some(hash_to_scalar)
            }
        }
    }

    /// Returns the paired [`SuiteTargetGroupEncodingIdentifier`] when this binding uses pairing collaborators.
    #[must_use]
    pub const fn target_group_encoding(self) -> Option<SuiteTargetGroupEncodingIdentifier> {
        match self {
            Self::DualStagePurePostQuantumLattice | Self::PostQuantumOnlyPurePostQuantumLattice => {
                None
            }
            Self::DualStageHybridDualCombiner {
                target_group_encoding,
                ..
            }
            | Self::DualStageClassicalPairingLaunch {
                target_group_encoding,
                ..
            }
            | Self::PostQuantumOnlyHybridDualCombiner {
                target_group_encoding,
                ..
            } => Some(target_group_encoding),
        }
    }
}
