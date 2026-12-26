//! Closed `46`-family computed output-form union ([`FoldedStageOutputForms`]) for [`super`].

use artifact_verifier_port::declaration::ArtifactVerifierOutputForms;
use at_rest_cipher_port::declaration::AtRestComputedOutputForms;
use cas_port::declaration::CasOutputSlotForms;
use chain_forms_port::declaration::ChainFormsOperationOutputForms;
use chain_port::declaration::ChainOutputForms;
use cipher_port::acceptance::CipherAcceptedOutputForms;
use claim_stage_port::acceptance::ClaimStageOutputForms;
use claim_verifier_port::declaration::ClaimVerifierOutputFormDescriptor;
use clock_port::acceptance::AcceptedClockForms;
use consumption_stage_port::declaration::ConsumptionOutputFormDescriptor;
use credential_store_port::declaration::CredentialStoreOutputSlotForms;
use custody_port::declaration::CustodyOutputFormDescriptor;
use delivery_stage_port::acceptance::DeliveryStageOutputForms;
use discovery_port::acceptance::DiscoveryAcceptedForms;
use entropy_port::declaration::EntropyOutputForms;
use envelope_port::declaration::EnvelopeOutputForms;
use filesystem_port::declaration::FilesystemOutputFormDescriptor;
use firewall_port::acceptance::FirewallAcceptedForms;
use first_finder_stage_port::acceptance::FirstFinderStageAcceptedOutputForms;
use hashing_port::declaration::HashingOutputForm;
use idempotency_store_port::declaration::IdempotencyStoreOutputForm;
use identity_port::declaration::IdentityOutputSlotForms;
use identity_stage_port::declaration::IdentityStageOutputFormBundle;
use ingest_port::acceptance::IngestAcceptedComposition;
use install_stage_port::acceptance::InstallStageOutputForms;
use ipc_port::acceptance::IpcAcceptedForms;
use kdf_port::acceptance::KdfAcceptedForms;
use kem_port::declaration::KemOutputSlotForms;
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use operator_escalation_port::acceptance::OperatorEscalationAcceptedForms;
use package_host_port::acceptance::PackageHostAcceptedForms;
use pairing_stage_port::declaration::PairingStageOutputForms;
use payment_port::acceptance::PaymentAcceptedForms;
use platform_paths_port::declaration::PlatformPathsOutputForms;
use proof_port::acceptance::DeliveryProofAcceptedForms;
use publish_stage_port::declaration::PublishStageOutputForms;
use publisher_proof_port::acceptance::PublisherProofAcceptedForms;
use redirect_port::declaration::RedirectOutputSlotForms;
use resolution_stage_port::declaration::ResolutionStageOutputForm;
use seed_host_port::declaration::SeedHostOutputForm;
use sidecar_stage_port::acceptance::SidecarStageAcceptedForms;
use signature_port::acceptance::SignatureAcceptedForms;
use storage_port::acceptance::StorageAcceptedForms;
use submission_port::acceptance::SubmissionAcceptedOutputForms;
use transport_port::acceptance::TransportAcceptedComposition;
use wallet_port::declaration::WalletOutputForms;

/// Closed `46`-family computed output-form union declared in strictly ascending [`crate::error::OrchestratorFamilyIdentifier::ALL`] order (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldedStageOutputForms {
    /// Accepted output forms for `artifact-verifier-port`.
    ArtifactVerifier(Box<ArtifactVerifierOutputForms>),
    /// Accepted output forms for `at-rest-cipher-port`.
    AtRestCipher(Box<AtRestComputedOutputForms>),
    /// Accepted output forms for `cas-port`.
    Cas(Box<CasOutputSlotForms>),
    /// Accepted output forms for `chain-port`.
    Chain(Box<ChainOutputForms>),
    /// Accepted output forms for `chain-forms-port`.
    ChainForms(Box<ChainFormsOperationOutputForms>),
    /// Accepted output forms for `cipher-port`.
    Cipher(Box<CipherAcceptedOutputForms>),
    /// Accepted output forms for `claim-stage-port`.
    ClaimStage(Box<ClaimStageOutputForms>),
    /// Accepted output forms for `claim-verifier-port`.
    ClaimVerifier(Box<ClaimVerifierOutputFormDescriptor>),
    /// Accepted output forms for `clock-port`.
    Clock(Box<AcceptedClockForms>),
    /// Accepted output forms for `consumption-stage-port`.
    ConsumptionStage(Box<ConsumptionOutputFormDescriptor>),
    /// Accepted output forms for `credential-store-port`.
    CredentialStore(Box<CredentialStoreOutputSlotForms>),
    /// Accepted output forms for `custody-port`.
    Custody(Box<CustodyOutputFormDescriptor>),
    /// Accepted output forms for `delivery-stage-port`.
    DeliveryStage(Box<DeliveryStageOutputForms>),
    /// Accepted output forms for `discovery-port`.
    Discovery(Box<DiscoveryAcceptedForms>),
    /// Accepted output forms for `entropy-port`.
    Entropy(Box<EntropyOutputForms>),
    /// Accepted output forms for `envelope-port`.
    Envelope(Box<EnvelopeOutputForms>),
    /// Accepted output forms for `filesystem-port`.
    Filesystem(Box<FilesystemOutputFormDescriptor>),
    /// Accepted output forms for `firewall-port`.
    Firewall(Box<FirewallAcceptedForms>),
    /// Accepted output forms for `first-finder-stage-port`.
    FirstFinderStage(Box<FirstFinderStageAcceptedOutputForms>),
    /// Accepted output forms for `hashing-port`.
    Hashing(Box<HashingOutputForm>),
    /// Accepted output forms for `idempotency-store-port`.
    IdempotencyStore(Box<IdempotencyStoreOutputForm>),
    /// Accepted output forms for `identity-port`.
    Identity(Box<IdentityOutputSlotForms>),
    /// Accepted output forms for `identity-stage-port`.
    IdentityStage(Box<IdentityStageOutputFormBundle>),
    /// Accepted output forms for `ingest-port`.
    Ingest(Box<IngestAcceptedComposition>),
    /// Accepted output forms for `install-stage-port`.
    InstallStage(Box<InstallStageOutputForms>),
    /// Accepted output forms for `ipc-port`.
    Ipc(Box<IpcAcceptedForms>),
    /// Accepted output forms for `kdf-port`.
    Kdf(Box<KdfAcceptedForms>),
    /// Accepted output forms for `kem-port`.
    Kem(Box<KemOutputSlotForms>),
    /// Accepted output forms for `lifecycle-port`.
    Lifecycle(Box<LifecycleAcceptedForms>),
    /// Accepted output forms for `operator-escalation-port`.
    OperatorEscalation(Box<OperatorEscalationAcceptedForms>),
    /// Accepted output forms for `package-host-port`.
    PackageHost(Box<PackageHostAcceptedForms>),
    /// Accepted output forms for `pairing-stage-port`.
    PairingStage(Box<PairingStageOutputForms>),
    /// Accepted output forms for `payment-port`.
    Payment(Box<PaymentAcceptedForms>),
    /// Accepted output forms for `platform-paths-port`.
    PlatformPaths(Box<PlatformPathsOutputForms>),
    /// Accepted output forms for `proof-port`.
    Proof(Box<DeliveryProofAcceptedForms>),
    /// Accepted output forms for `publish-stage-port`.
    PublishStage(Box<PublishStageOutputForms>),
    /// Accepted output forms for `publisher-proof-port`.
    PublisherProof(Box<PublisherProofAcceptedForms>),
    /// Accepted output forms for `redirect-port`.
    Redirect(Box<RedirectOutputSlotForms>),
    /// Accepted output forms for `resolution-stage-port`.
    ResolutionStage(Box<ResolutionStageOutputForm>),
    /// Accepted output forms for `seed-host-port`.
    SeedHost(Box<SeedHostOutputForm>),
    /// Accepted output forms for `sidecar-stage-port`.
    SidecarStage(Box<SidecarStageAcceptedForms>),
    /// Accepted output forms for `signature-port`.
    Signature(Box<SignatureAcceptedForms>),
    /// Accepted output forms for `storage-port`.
    Storage(Box<StorageAcceptedForms>),
    /// Accepted output forms for `submission-port`.
    Submission(Box<SubmissionAcceptedOutputForms>),
    /// Accepted output forms for `transport-port`.
    Transport(Box<TransportAcceptedComposition>),
    /// Accepted output forms for `wallet-port`.
    Wallet(Box<WalletOutputForms>),
}
