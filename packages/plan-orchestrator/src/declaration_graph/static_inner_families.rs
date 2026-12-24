//! Exhaustive `19`-family intrinsic inner-family projections for [`StaticMemberDeclaration`] in [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::AtRestInnerDependencyKind;
use claim_stage_port::declaration::ClaimStageInnerCapability;
use consumption_stage_port::declaration::ConsumptionInnerFamilyKind;
use delivery_stage_port::declaration::DeliveryStageInnerFamilyRole;
use discovery_port::declaration::DiscoveryInnerServiceExpectation;
use first_finder_stage_port::declaration::FirstFinderInnerFamilySelection;
use identity_stage_port::declaration::IdentityStageInnerFamilySelection;
use ingest_port::declaration::IngestInnerSelection;
use install_stage_port::declaration::InstallStageInnerFamilyKind;
use operator_escalation_port::declaration::OperatorEscalationInnerDependencyKind;
use package_host_port::declaration::PackageHostInnerSelection;
use pairing_stage_port::declaration::PairingInnerCollaborator;
use publish_stage_port::declaration::PublishStageInnerFamilyKind;
use resolution_stage_port::declaration::ResolutionInnerFamilySlot;
use seed_host_port::declaration::SeedHostInnerFamilyKind;
use sidecar_stage_port::declaration::SidecarRequiredInnerFamily;
use signature_port::declaration::SignatureCollaboratorSet;
use storage_port::declaration::StorageInnerBackingKind;
use wallet_port::declaration::WalletInnerFamilyKind;

use crate::error::OrchestratorFamilyIdentifier;

use super::interface_static::StaticMemberDeclaration;

fn map_at_rest_inner(kind: AtRestInnerDependencyKind) -> OrchestratorFamilyIdentifier {
    match kind {
        AtRestInnerDependencyKind::ProcessEntropy => OrchestratorFamilyIdentifier::Entropy,
        AtRestInnerDependencyKind::ProcessClock => OrchestratorFamilyIdentifier::Clock,
    }
}

fn map_claim_stage_inner(cap: ClaimStageInnerCapability) -> OrchestratorFamilyIdentifier {
    match cap {
        ClaimStageInnerCapability::ChainLedger => OrchestratorFamilyIdentifier::Chain,
        ClaimStageInnerCapability::ClaimVerifier => OrchestratorFamilyIdentifier::ClaimVerifier,
        ClaimStageInnerCapability::IntentSubmission => OrchestratorFamilyIdentifier::Submission,
        ClaimStageInnerCapability::SidecarGate => OrchestratorFamilyIdentifier::SidecarStage,
        ClaimStageInnerCapability::IdempotencyStore => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
        ClaimStageInnerCapability::DeliveryProver => OrchestratorFamilyIdentifier::Proof,
    }
}

fn map_consumption_stage_inner(kind: ConsumptionInnerFamilyKind) -> OrchestratorFamilyIdentifier {
    match kind {
        ConsumptionInnerFamilyKind::ChainQuorumRead => OrchestratorFamilyIdentifier::Chain,
        ConsumptionInnerFamilyKind::ClockFreshness => OrchestratorFamilyIdentifier::Clock,
        ConsumptionInnerFamilyKind::DeviceSignature => OrchestratorFamilyIdentifier::Signature,
        ConsumptionInnerFamilyKind::SidecarPreDecapsulation => {
            OrchestratorFamilyIdentifier::SidecarStage
        }
        ConsumptionInnerFamilyKind::EnvelopeUnwrap => OrchestratorFamilyIdentifier::Envelope,
        ConsumptionInnerFamilyKind::CredentialKem => OrchestratorFamilyIdentifier::Kem,
        ConsumptionInnerFamilyKind::KeyDerivation => OrchestratorFamilyIdentifier::Kdf,
        ConsumptionInnerFamilyKind::PayloadCipher => OrchestratorFamilyIdentifier::Cipher,
        ConsumptionInnerFamilyKind::MerkleHashing => OrchestratorFamilyIdentifier::Hashing,
        ConsumptionInnerFamilyKind::CustodyRead => OrchestratorFamilyIdentifier::Custody,
        ConsumptionInnerFamilyKind::PlaintextCasCommit => OrchestratorFamilyIdentifier::Cas,
    }
}

fn map_delivery_stage_inner(role: DeliveryStageInnerFamilyRole) -> OrchestratorFamilyIdentifier {
    match role {
        DeliveryStageInnerFamilyRole::CredentialKem => OrchestratorFamilyIdentifier::Kem,
        DeliveryStageInnerFamilyRole::RecipientEnvelope => OrchestratorFamilyIdentifier::Envelope,
        DeliveryStageInnerFamilyRole::DeliveryProof => OrchestratorFamilyIdentifier::Proof,
        DeliveryStageInnerFamilyRole::LedgerChain => OrchestratorFamilyIdentifier::Chain,
        DeliveryStageInnerFamilyRole::PaymentSettlement => OrchestratorFamilyIdentifier::Payment,
        DeliveryStageInnerFamilyRole::IntentSubmission => OrchestratorFamilyIdentifier::Submission,
        DeliveryStageInnerFamilyRole::EnvelopeCustody => OrchestratorFamilyIdentifier::Custody,
        DeliveryStageInnerFamilyRole::IdempotencyCustody => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
    }
}

fn map_first_finder_inner(sel: FirstFinderInnerFamilySelection) -> OrchestratorFamilyIdentifier {
    match sel {
        FirstFinderInnerFamilySelection::Ingest => OrchestratorFamilyIdentifier::Ingest,
        FirstFinderInnerFamilySelection::Cas => OrchestratorFamilyIdentifier::Cas,
        FirstFinderInnerFamilySelection::Entropy => OrchestratorFamilyIdentifier::Entropy,
        FirstFinderInnerFamilySelection::AtRestCipher => OrchestratorFamilyIdentifier::AtRestCipher,
        FirstFinderInnerFamilySelection::Signature => OrchestratorFamilyIdentifier::Signature,
        FirstFinderInnerFamilySelection::ChainForms => OrchestratorFamilyIdentifier::ChainForms,
        FirstFinderInnerFamilySelection::Kem => OrchestratorFamilyIdentifier::Kem,
        FirstFinderInnerFamilySelection::Cipher => OrchestratorFamilyIdentifier::Cipher,
        FirstFinderInnerFamilySelection::Hashing => OrchestratorFamilyIdentifier::Hashing,
        FirstFinderInnerFamilySelection::SidecarStage => OrchestratorFamilyIdentifier::SidecarStage,
        FirstFinderInnerFamilySelection::Envelope => OrchestratorFamilyIdentifier::Envelope,
        FirstFinderInnerFamilySelection::Proof => OrchestratorFamilyIdentifier::Proof,
        FirstFinderInnerFamilySelection::Chain => OrchestratorFamilyIdentifier::Chain,
        FirstFinderInnerFamilySelection::Transport => OrchestratorFamilyIdentifier::Transport,
        FirstFinderInnerFamilySelection::Discovery => OrchestratorFamilyIdentifier::Discovery,
        FirstFinderInnerFamilySelection::Submission => OrchestratorFamilyIdentifier::Submission,
        FirstFinderInnerFamilySelection::Custody => OrchestratorFamilyIdentifier::Custody,
        FirstFinderInnerFamilySelection::SeedHost => OrchestratorFamilyIdentifier::SeedHost,
        FirstFinderInnerFamilySelection::IdempotencyStore => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
    }
}

fn map_identity_stage_inner(
    sel: IdentityStageInnerFamilySelection,
) -> OrchestratorFamilyIdentifier {
    match sel {
        IdentityStageInnerFamilySelection::Custody => OrchestratorFamilyIdentifier::Custody,
        IdentityStageInnerFamilySelection::PairingStage => {
            OrchestratorFamilyIdentifier::PairingStage
        }
        IdentityStageInnerFamilySelection::Wallet => OrchestratorFamilyIdentifier::Wallet,
        IdentityStageInnerFamilySelection::Identity => OrchestratorFamilyIdentifier::Identity,
        IdentityStageInnerFamilySelection::Chain => OrchestratorFamilyIdentifier::Chain,
        IdentityStageInnerFamilySelection::Submission => OrchestratorFamilyIdentifier::Submission,
        IdentityStageInnerFamilySelection::IdempotencyStore => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
        IdentityStageInnerFamilySelection::AtRestCipher => {
            OrchestratorFamilyIdentifier::AtRestCipher
        }
    }
}

fn map_ingest_inner(sel: IngestInnerSelection) -> OrchestratorFamilyIdentifier {
    match sel {
        IngestInnerSelection::Hashing => OrchestratorFamilyIdentifier::Hashing,
        IngestInnerSelection::Signature => OrchestratorFamilyIdentifier::Signature,
    }
}

fn map_install_stage_inner(kind: InstallStageInnerFamilyKind) -> OrchestratorFamilyIdentifier {
    match kind {
        InstallStageInnerFamilyKind::PlatformPaths => OrchestratorFamilyIdentifier::PlatformPaths,
        InstallStageInnerFamilyKind::Ipc => OrchestratorFamilyIdentifier::Ipc,
        InstallStageInnerFamilyKind::ArtifactVerifier => {
            OrchestratorFamilyIdentifier::ArtifactVerifier
        }
        InstallStageInnerFamilyKind::Lifecycle => OrchestratorFamilyIdentifier::Lifecycle,
        InstallStageInnerFamilyKind::CredentialStore => {
            OrchestratorFamilyIdentifier::CredentialStore
        }
        InstallStageInnerFamilyKind::Firewall => OrchestratorFamilyIdentifier::Firewall,
        InstallStageInnerFamilyKind::Redirect => OrchestratorFamilyIdentifier::Redirect,
        InstallStageInnerFamilyKind::Cas => OrchestratorFamilyIdentifier::Cas,
        InstallStageInnerFamilyKind::PackageHost => OrchestratorFamilyIdentifier::PackageHost,
        InstallStageInnerFamilyKind::Ingest => OrchestratorFamilyIdentifier::Ingest,
        InstallStageInnerFamilyKind::Custody => OrchestratorFamilyIdentifier::Custody,
        InstallStageInnerFamilyKind::PairingStage => OrchestratorFamilyIdentifier::PairingStage,
        InstallStageInnerFamilyKind::Wallet => OrchestratorFamilyIdentifier::Wallet,
        InstallStageInnerFamilyKind::Identity => OrchestratorFamilyIdentifier::Identity,
        InstallStageInnerFamilyKind::Payment => OrchestratorFamilyIdentifier::Payment,
        InstallStageInnerFamilyKind::Submission => OrchestratorFamilyIdentifier::Submission,
        InstallStageInnerFamilyKind::PublisherProof => OrchestratorFamilyIdentifier::PublisherProof,
        InstallStageInnerFamilyKind::ClaimVerifier => OrchestratorFamilyIdentifier::ClaimVerifier,
        InstallStageInnerFamilyKind::Chain => OrchestratorFamilyIdentifier::Chain,
        InstallStageInnerFamilyKind::Storage => OrchestratorFamilyIdentifier::Storage,
        InstallStageInnerFamilyKind::Transport => OrchestratorFamilyIdentifier::Transport,
        InstallStageInnerFamilyKind::Discovery => OrchestratorFamilyIdentifier::Discovery,
        InstallStageInnerFamilyKind::SeedHost => OrchestratorFamilyIdentifier::SeedHost,
        InstallStageInnerFamilyKind::Hashing => OrchestratorFamilyIdentifier::Hashing,
        InstallStageInnerFamilyKind::Kdf => OrchestratorFamilyIdentifier::Kdf,
        InstallStageInnerFamilyKind::Signature => OrchestratorFamilyIdentifier::Signature,
        InstallStageInnerFamilyKind::ChainForms => OrchestratorFamilyIdentifier::ChainForms,
        InstallStageInnerFamilyKind::Envelope => OrchestratorFamilyIdentifier::Envelope,
        InstallStageInnerFamilyKind::Entropy => OrchestratorFamilyIdentifier::Entropy,
        InstallStageInnerFamilyKind::Filesystem => OrchestratorFamilyIdentifier::Filesystem,
        InstallStageInnerFamilyKind::IdempotencyStore => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
        InstallStageInnerFamilyKind::AtRestCipher => OrchestratorFamilyIdentifier::AtRestCipher,
    }
}

fn map_operator_escalation_inner(
    kind: OperatorEscalationInnerDependencyKind,
) -> OrchestratorFamilyIdentifier {
    match kind {
        OperatorEscalationInnerDependencyKind::IdempotencyStore => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
        OperatorEscalationInnerDependencyKind::ProcessClock => OrchestratorFamilyIdentifier::Clock,
    }
}

fn map_package_host_inner(sel: PackageHostInnerSelection) -> OrchestratorFamilyIdentifier {
    match sel {
        PackageHostInnerSelection::Hashing => OrchestratorFamilyIdentifier::Hashing,
        PackageHostInnerSelection::Storage => OrchestratorFamilyIdentifier::Storage,
        PackageHostInnerSelection::Cas => OrchestratorFamilyIdentifier::Cas,
    }
}

fn map_pairing_stage_inner(collab: PairingInnerCollaborator) -> OrchestratorFamilyIdentifier {
    match collab {
        PairingInnerCollaborator::PairwiseMlKemEnvelopePort => {
            OrchestratorFamilyIdentifier::Envelope
        }
        PairingInnerCollaborator::CsprngEntropyPort => OrchestratorFamilyIdentifier::Entropy,
        PairingInnerCollaborator::TranscriptBoundAtRestCipher => {
            OrchestratorFamilyIdentifier::AtRestCipher
        }
    }
}

fn map_publish_stage_inner(kind: PublishStageInnerFamilyKind) -> OrchestratorFamilyIdentifier {
    match kind {
        PublishStageInnerFamilyKind::Kdf => OrchestratorFamilyIdentifier::Kdf,
        PublishStageInnerFamilyKind::Kem => OrchestratorFamilyIdentifier::Kem,
        PublishStageInnerFamilyKind::Hashing => OrchestratorFamilyIdentifier::Hashing,
        PublishStageInnerFamilyKind::Cipher => OrchestratorFamilyIdentifier::Cipher,
        PublishStageInnerFamilyKind::SidecarStage => OrchestratorFamilyIdentifier::SidecarStage,
        PublishStageInnerFamilyKind::PublisherProof => OrchestratorFamilyIdentifier::PublisherProof,
        PublishStageInnerFamilyKind::Identity => OrchestratorFamilyIdentifier::Identity,
        PublishStageInnerFamilyKind::Chain => OrchestratorFamilyIdentifier::Chain,
        PublishStageInnerFamilyKind::Submission => OrchestratorFamilyIdentifier::Submission,
        PublishStageInnerFamilyKind::SeedHost => OrchestratorFamilyIdentifier::SeedHost,
        PublishStageInnerFamilyKind::Ingest => OrchestratorFamilyIdentifier::Ingest,
        PublishStageInnerFamilyKind::IdempotencyStore => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
    }
}

fn map_resolution_stage_inner(slot: ResolutionInnerFamilySlot) -> OrchestratorFamilyIdentifier {
    match slot {
        ResolutionInnerFamilySlot::Cas => OrchestratorFamilyIdentifier::Cas,
        ResolutionInnerFamilySlot::Ingest => OrchestratorFamilyIdentifier::Ingest,
        ResolutionInnerFamilySlot::ConsumptionStage => {
            OrchestratorFamilyIdentifier::ConsumptionStage
        }
        ResolutionInnerFamilySlot::Chain => OrchestratorFamilyIdentifier::Chain,
        ResolutionInnerFamilySlot::Submission => OrchestratorFamilyIdentifier::Submission,
        ResolutionInnerFamilySlot::Transport => OrchestratorFamilyIdentifier::Transport,
        ResolutionInnerFamilySlot::Discovery => OrchestratorFamilyIdentifier::Discovery,
        ResolutionInnerFamilySlot::SeedHost => OrchestratorFamilyIdentifier::SeedHost,
        ResolutionInnerFamilySlot::Custody => OrchestratorFamilyIdentifier::Custody,
        ResolutionInnerFamilySlot::Storage => OrchestratorFamilyIdentifier::Storage,
        ResolutionInnerFamilySlot::Clock => OrchestratorFamilyIdentifier::Clock,
        ResolutionInnerFamilySlot::IdempotencyStore => {
            OrchestratorFamilyIdentifier::IdempotencyStore
        }
    }
}

fn map_seed_host_inner(kind: SeedHostInnerFamilyKind) -> OrchestratorFamilyIdentifier {
    match kind {
        SeedHostInnerFamilyKind::Filesystem => OrchestratorFamilyIdentifier::Filesystem,
        SeedHostInnerFamilyKind::Storage => OrchestratorFamilyIdentifier::Storage,
        SeedHostInnerFamilyKind::Transport => OrchestratorFamilyIdentifier::Transport,
        SeedHostInnerFamilyKind::Hashing => OrchestratorFamilyIdentifier::Hashing,
        SeedHostInnerFamilyKind::Entropy => OrchestratorFamilyIdentifier::Entropy,
        SeedHostInnerFamilyKind::IdempotencyStore => OrchestratorFamilyIdentifier::IdempotencyStore,
    }
}

fn map_sidecar_stage_inner(fam: SidecarRequiredInnerFamily) -> OrchestratorFamilyIdentifier {
    match fam {
        SidecarRequiredInnerFamily::Hashing => OrchestratorFamilyIdentifier::Hashing,
        SidecarRequiredInnerFamily::Kdf => OrchestratorFamilyIdentifier::Kdf,
        SidecarRequiredInnerFamily::Kem => OrchestratorFamilyIdentifier::Kem,
        SidecarRequiredInnerFamily::PayloadCipher => OrchestratorFamilyIdentifier::Cipher,
    }
}

fn map_wallet_inner(kind: WalletInnerFamilyKind) -> OrchestratorFamilyIdentifier {
    match kind {
        WalletInnerFamilyKind::Signature => OrchestratorFamilyIdentifier::Signature,
    }
}

impl StaticMemberDeclaration {
    /// Projects the deterministic set of inner family identifiers declared by this static declaration.
    #[must_use]
    pub fn intrinsic_inner_families(&self) -> BTreeSet<OrchestratorFamilyIdentifier> {
        match self {
            Self::AtRestCipher(d) => d
                .declared_inner_dependencies()
                .iter()
                .copied()
                .map(map_at_rest_inner)
                .collect(),
            Self::ClaimStage(d) => d
                .inner_capabilities()
                .iter()
                .copied()
                .map(map_claim_stage_inner)
                .collect(),
            Self::ConsumptionStage(d) => d
                .fixed_inner_families()
                .iter()
                .copied()
                .map(map_consumption_stage_inner)
                .collect(),
            Self::DeliveryStage(d) => d
                .inner_family_roles()
                .iter()
                .copied()
                .map(map_delivery_stage_inner)
                .collect(),
            Self::Discovery(d) => match d.inner_service_expectation() {
                DiscoveryInnerServiceExpectation::None => BTreeSet::new(),
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => {
                    BTreeSet::from([OrchestratorFamilyIdentifier::Chain])
                }
            },
            Self::FirstFinderStage(d) => d
                .inner_family_selections()
                .iter()
                .copied()
                .map(map_first_finder_inner)
                .collect(),
            Self::IdentityStage(d) => d
                .inner_family_selections()
                .iter()
                .copied()
                .map(map_identity_stage_inner)
                .collect(),
            Self::Ingest(d) => d
                .fixed_inner_selections()
                .iter()
                .copied()
                .map(map_ingest_inner)
                .collect(),
            Self::InstallStage(d) => d
                .inner_families()
                .iter()
                .copied()
                .map(map_install_stage_inner)
                .collect(),
            Self::OperatorEscalation(d) => d
                .declared_inner_dependencies()
                .iter()
                .copied()
                .map(map_operator_escalation_inner)
                .collect(),
            Self::PackageHost(d) => d
                .fixed_inner_selections()
                .iter()
                .copied()
                .map(map_package_host_inner)
                .collect(),
            Self::PairingStage(d) => d
                .declared_inner_collaborators()
                .iter()
                .copied()
                .map(map_pairing_stage_inner)
                .collect(),
            Self::PublishStage(d) => d
                .fixed_inner_families()
                .iter()
                .copied()
                .map(map_publish_stage_inner)
                .collect(),
            Self::ResolutionStage(d) => d
                .inner_family_slots()
                .iter()
                .copied()
                .map(map_resolution_stage_inner)
                .collect(),
            Self::SeedHost(d) => d
                .declared_inner_families()
                .iter()
                .copied()
                .map(map_seed_host_inner)
                .collect(),
            Self::SidecarStage(d) => d
                .inner_capabilities()
                .required_inner_families
                .iter()
                .copied()
                .map(map_sidecar_stage_inner)
                .collect(),
            Self::Signature(d) => match d.collaborator_set() {
                SignatureCollaboratorSet::None => BTreeSet::new(),
                SignatureCollaboratorSet::RandomSource => {
                    BTreeSet::from([OrchestratorFamilyIdentifier::Entropy])
                }
            },
            Self::Storage(d) => match d.inner_backing() {
                StorageInnerBackingKind::None => BTreeSet::new(),
                StorageInnerBackingKind::ScopedFilesystem => {
                    BTreeSet::from([OrchestratorFamilyIdentifier::Filesystem])
                }
            },
            Self::Wallet(d) => d
                .declared_inner_families()
                .iter()
                .copied()
                .map(map_wallet_inner)
                .collect(),
            Self::ArtifactVerifier(_)
            | Self::Cas(_)
            | Self::ChainForms(_)
            | Self::Cipher(_)
            | Self::ClaimVerifier(_)
            | Self::Clock(_)
            | Self::CredentialStore(_)
            | Self::Custody(_)
            | Self::Entropy(_)
            | Self::Envelope(_)
            | Self::Filesystem(_)
            | Self::Firewall(_)
            | Self::Hashing(_)
            | Self::IdempotencyStore(_)
            | Self::Identity(_)
            | Self::Ipc(_)
            | Self::Kdf(_)
            | Self::Kem(_)
            | Self::Lifecycle(_)
            | Self::Payment(_)
            | Self::PlatformPaths(_)
            | Self::Proof(_)
            | Self::PublisherProof(_)
            | Self::Redirect(_)
            | Self::Submission(_)
            | Self::Transport(_) => BTreeSet::new(),
        }
    }
}
