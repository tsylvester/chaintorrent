//! Collaborator dependency containers [`SagaFamilyCallDeps`] and [`SagaRunnerDeps`] across all `46` upstream family ports for [`super`].

use artifact_verifier_port::call::ArtifactVerifierCallDeps;
use at_rest_cipher_port::call::AtRestCipherCallDeps;
use cas_port::call::CasCallDeps;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::call::ChainCallDeps;
use cipher_port::call::CipherCallDeps;
use claim_stage_port::call::ClaimStageCallDeps;
use claim_verifier_port::call::ClaimVerifierCallDeps;
use clock_port::call::CallClockDeps;
use consumption_stage_port::call::ConsumptionStageCallDeps;
use credential_store_port::call::CredentialStoreCallDeps;
use custody_port::call::CustodyCallDeps;
use delivery_stage_port::call::DeliveryStageCallDeps;
use discovery_port::call::DiscoveryCallDeps;
use entropy_port::call::EntropyCallDeps;
use envelope_port::call::EnvelopeCallDeps;
use filesystem_port::call::CallFilesystemDeps;
use firewall_port::call::FirewallCallDeps;
use first_finder_stage_port::call::FirstFinderStageCallDeps;
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use identity_port::call::IdentityCallDeps;
use identity_stage_port::call::IdentityStageCallDeps;
use ingest_port::call::IngestCallDeps;
use install_stage_port::call::InstallStageCallDeps;
use ipc_port::call::IpcCallDeps;
use kdf_port::call::KdfCallDeps;
use kem_port::call::KemCallDeps;
use lifecycle_port::call::LifecycleCallDeps;
use operator_escalation_port::call::OperatorEscalationCallDeps;
use package_host_port::call::PackageHostCallDeps;
use pairing_stage_port::call::PairingStageCallDeps;
use payment_port::call::PaymentCallDeps;
use platform_paths_port::call::PlatformPathsCallDeps;
use proof_port::call::DeliveryProofCallDeps;
use publish_stage_port::call::PublishStageCallDeps;
use publisher_proof_port::call::PublisherProofCallDeps;
use redirect_port::call::RedirectCallDeps;
use resolution_stage_port::call::ResolutionStageCallDeps;
use seed_host_port::call::SeedHostCallDeps;
use sidecar_stage_port::call::SidecarStageCallDeps;
use signature_port::call::SignatureCallDeps;
use storage_port::call::StorageCallDeps;
use submission_port::call::SubmissionCallDeps;
use transport_port::call::TransportCallDeps;
use wallet_port::call::WalletCallDeps;

/// Least-authority optional collaborator registry covering all `43` non-infrastructure upstream family ports.
///
/// # Examples
///
/// ```
/// // Covers: SI-10, BRANCH-DEPS-AND-CUSTODY-SECRET-FREE-DEBUG
/// // Contract: SagaFamilyCallDeps::empty initializes all 43 collaborator slots to None and renders secret-free Debug output listing zero populated families.
/// // Arrange: EmptySagaFamilyCallDepsParams.
/// // Act: construct via SagaFamilyCallDeps::empty and format via std::fmt::Debug.
/// // Assert: Debug output names SagaFamilyCallDeps and reports an empty populated family list.
/// use plan_orchestrator::saga_runner::{EmptySagaFamilyCallDepsParams, SagaFamilyCallDeps};
///
/// // Arrange
/// let params = EmptySagaFamilyCallDepsParams {};
///
/// // Act
/// let deps = SagaFamilyCallDeps::empty(params);
/// let rendered = format!("{deps:?}");
///
/// // Assert
/// assert!(rendered.contains("SagaFamilyCallDeps"));
/// assert!(rendered.contains("[]"));
/// ```
#[derive(Clone, Copy)]
pub struct SagaFamilyCallDeps<'a> {
    /// Optional `artifact-verifier-port` family call dependencies.
    pub artifact_verifier: Option<&'a ArtifactVerifierCallDeps>,
    /// Optional `cas-port` family call dependencies.
    pub cas: Option<&'a CasCallDeps>,
    /// Optional `chain-port` family call dependencies.
    pub chain: Option<&'a ChainCallDeps>,
    /// Optional `chain-forms-port` family call dependencies.
    pub chain_forms: Option<&'a ChainFormsCallDeps>,
    /// Optional `cipher-port` family call dependencies.
    pub cipher: Option<&'a CipherCallDeps>,
    /// Optional `claim-stage-port` family call dependencies.
    pub claim_stage: Option<&'a ClaimStageCallDeps>,
    /// Optional `claim-verifier-port` family call dependencies.
    pub claim_verifier: Option<&'a ClaimVerifierCallDeps>,
    /// Optional `consumption-stage-port` family call dependencies.
    pub consumption_stage: Option<&'a ConsumptionStageCallDeps>,
    /// Optional `credential-store-port` family call dependencies.
    pub credential_store: Option<&'a CredentialStoreCallDeps>,
    /// Optional `custody-port` family call dependencies.
    pub custody: Option<&'a CustodyCallDeps>,
    /// Optional `delivery-stage-port` family call dependencies.
    pub delivery_stage: Option<&'a DeliveryStageCallDeps>,
    /// Optional `discovery-port` family call dependencies.
    pub discovery: Option<&'a DiscoveryCallDeps>,
    /// Optional `entropy-port` family call dependencies.
    pub entropy: Option<&'a EntropyCallDeps>,
    /// Optional `envelope-port` family call dependencies.
    pub envelope: Option<&'a EnvelopeCallDeps>,
    /// Optional `filesystem-port` family call dependencies.
    pub filesystem: Option<&'a CallFilesystemDeps<'a>>,
    /// Optional `firewall-port` family call dependencies.
    pub firewall: Option<&'a FirewallCallDeps>,
    /// Optional `first-finder-stage-port` family call dependencies.
    pub first_finder_stage: Option<&'a FirstFinderStageCallDeps>,
    /// Optional `hashing-port` family call dependencies.
    pub hashing: Option<&'a HashingCallDeps>,
    /// Optional `identity-port` family call dependencies.
    pub identity: Option<&'a IdentityCallDeps>,
    /// Optional `identity-stage-port` family call dependencies.
    pub identity_stage: Option<&'a IdentityStageCallDeps>,
    /// Optional `ingest-port` family call dependencies.
    pub ingest: Option<&'a IngestCallDeps>,
    /// Optional `install-stage-port` family call dependencies.
    pub install_stage: Option<&'a InstallStageCallDeps<'a>>,
    /// Optional `ipc-port` family call dependencies.
    pub ipc: Option<&'a IpcCallDeps>,
    /// Optional `kdf-port` family call dependencies.
    pub kdf: Option<&'a KdfCallDeps>,
    /// Optional `kem-port` family call dependencies.
    pub kem: Option<&'a KemCallDeps>,
    /// Optional `lifecycle-port` family call dependencies.
    pub lifecycle: Option<&'a LifecycleCallDeps>,
    /// Optional `operator-escalation-port` family call dependencies.
    pub operator_escalation: Option<&'a OperatorEscalationCallDeps>,
    /// Optional `package-host-port` family call dependencies.
    pub package_host: Option<&'a PackageHostCallDeps>,
    /// Optional `pairing-stage-port` family call dependencies.
    pub pairing_stage: Option<&'a PairingStageCallDeps>,
    /// Optional `payment-port` family call dependencies.
    pub payment: Option<&'a PaymentCallDeps>,
    /// Optional `platform-paths-port` family call dependencies.
    pub platform_paths: Option<&'a PlatformPathsCallDeps>,
    /// Optional `proof-port` family call dependencies.
    pub proof: Option<&'a DeliveryProofCallDeps>,
    /// Optional `publish-stage-port` family call dependencies.
    pub publish_stage: Option<&'a PublishStageCallDeps>,
    /// Optional `publisher-proof-port` family call dependencies.
    pub publisher_proof: Option<&'a PublisherProofCallDeps>,
    /// Optional `redirect-port` family call dependencies.
    pub redirect: Option<&'a RedirectCallDeps>,
    /// Optional `resolution-stage-port` family call dependencies.
    pub resolution_stage: Option<&'a ResolutionStageCallDeps>,
    /// Optional `seed-host-port` family call dependencies.
    pub seed_host: Option<&'a SeedHostCallDeps>,
    /// Optional `sidecar-stage-port` family call dependencies.
    pub sidecar_stage: Option<&'a SidecarStageCallDeps>,
    /// Optional `signature-port` family call dependencies.
    pub signature: Option<&'a SignatureCallDeps>,
    /// Optional `storage-port` family call dependencies.
    pub storage: Option<&'a StorageCallDeps>,
    /// Optional `submission-port` family call dependencies.
    pub submission: Option<&'a SubmissionCallDeps<'a>>,
    /// Optional `transport-port` family call dependencies.
    pub transport: Option<&'a TransportCallDeps>,
    /// Optional `wallet-port` family call dependencies.
    pub wallet: Option<&'a WalletCallDeps>,
}

/// Collaborator container consumed by [`super::run_saga`], pairing mandatory `clock-port` access with optional custody stores and least-authority family call dependencies.
#[derive(Clone, Copy)]
pub struct SagaRunnerDeps<'a> {
    /// Mandatory `clock-port` collaborator for wall-clock timestamps, monotonic drain deadlines, and `Clock` stages.
    pub clock: &'a CallClockDeps,
    /// Optional `idempotency-store-port` collaborator (required for compensable plans, lapsed reconciliation, and `IdempotencyStore` stages).
    pub idempotency_store: Option<&'a IdempotencyStoreCallDeps>,
    /// Optional `at-rest-cipher-port` collaborator (required for in-flight single-use encryption and `AtRestCipher` stages).
    pub at_rest_cipher: Option<&'a AtRestCipherCallDeps>,
    /// Least-authority optional collaborators for all `43` remaining upstream family ports.
    pub family_calls: SagaFamilyCallDeps<'a>,
}
