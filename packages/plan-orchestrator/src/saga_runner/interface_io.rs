//! Closed `46`-family stage invocation and output unions ([`StageCallInvocation`] and [`StageCallOutput`]) for [`super`].

use artifact_verifier_port::call::{ArtifactVerifierCallParams, ArtifactVerifierCallPayload};
use artifact_verifier_port::declaration::ArtifactVerifierOutput;
use at_rest_cipher_port::call::AtRestCipherCallParams;
use at_rest_cipher_port::port::{AtRestCipherOutput, AtRestCipherPayload};
use cas_port::call::CasCallParams;
use cas_port::port::{CasCallPayload, CasOutput};
use chain_forms_port::call::{ChainFormsCallParams, ChainFormsCallPayload};
use chain_forms_port::port::ChainFormsOutput;
use chain_port::call::{ChainCallOutput, ChainCallParams, ChainCallPayload};
use cipher_port::call::{CipherCallParams, CipherCallPayload};
use cipher_port::port::CipherOutput;
use claim_stage_port::call::{ClaimStageCallParams, ClaimStageCallPayload};
use claim_stage_port::port::ClaimStageOutput;
use claim_verifier_port::call::ClaimVerifierCallParams;
use claim_verifier_port::declaration::{ClaimVerifierOutput, ClaimVerifierPayload};
use clock_port::call::{CallClockParams, CallClockPayload};
use clock_port::declaration::ClockTimestampProduct;
use consumption_stage_port::call::ConsumptionStageCallParams;
use consumption_stage_port::declaration::{ConsumptionStageOutput, ConsumptionStagePayload};
use credential_store_port::call::{CredentialStoreCallParams, CredentialStoreCallPayload};
use credential_store_port::port::CredentialStoreOutput;
use custody_port::call::{CustodyCallParams, CustodyCallPayload};
use custody_port::port::CustodyFamilyOutput;
use delivery_stage_port::call::DeliveryStageCallParams;
use delivery_stage_port::port::{DeliveryStageOutput, DeliveryStagePortPayload};
use discovery_port::call::{DiscoveryCallParams, DiscoveryCallPayload, DiscoveryOutput};
use entropy_port::call::EntropyCallParams;
use entropy_port::declaration::EntropyOutput;
use entropy_port::port::EntropyPortPayload;
use envelope_port::call::{EnvelopeCallOutput, EnvelopeCallParams, EnvelopeCallPayload};
use filesystem_port::call::FilesystemCallParams;
use filesystem_port::port::{FilesystemOutput, FilesystemPortCallPayload};
use firewall_port::call::{FirewallCallParams, FirewallCallPayload};
use firewall_port::port::FirewallOutput;
use first_finder_stage_port::call::{FirstFinderStageCallParams, FirstFinderStageCallPayload};
use first_finder_stage_port::port::FirstFinderStageOutput;
use hashing_port::call::HashingCallParams;
use hashing_port::declaration::HashingOutput;
use hashing_port::port::HashingPortPayload;
use idempotency_store_port::call::{IdempotencyStoreCallParams, IdempotencyStoreCallPayload};
use idempotency_store_port::port::IdempotencyStoreOutput;
use identity_port::declaration::{IdentityCallParams, IdentityCallPayload, IdentityPortOutput};
use identity_stage_port::declaration::{
    IdentityStageCallParams, IdentityStageOutput, IdentityStagePayload,
};
use ingest_port::call::{IngestCallParams, IngestCallPayload};
use ingest_port::port::IngestOutput;
use install_stage_port::call::InstallStageCallParams;
use install_stage_port::port::{InstallStageOutput, InstallStagePortPayload};
use ipc_port::call::{IpcCallParams, IpcCallPayload};
use ipc_port::port::IpcOutput;
use kdf_port::call::KdfCallParams;
use kdf_port::port::{KdfOutput, KdfPayload};
use kem_port::call::{KemCallParams, KemCallPayload};
use kem_port::port::KemPortOutput;
use lifecycle_port::call::LifecycleCallParams;
use lifecycle_port::declaration::LifecycleFamilyOutput;
use lifecycle_port::port::LifecyclePayload;
use operator_escalation_port::call::{OperatorEscalationCallParams, OperatorEscalationCallPayload};
use operator_escalation_port::port::OperatorEscalationOutput;
use package_host_port::call::{PackageHostCallParams, PackageHostCallPayload};
use package_host_port::port::PackageHostOutput;
use pairing_stage_port::call::PairingStageCallParams;
use pairing_stage_port::port::{PairingStageOutput, PairingStagePayload};
use payment_port::call::PaymentCallParams;
use payment_port::declaration::{PaymentCallPayload, PaymentSettlementOutput};
use platform_paths_port::call::{PlatformPathsCallParams, PlatformPathsCallPayload};
use platform_paths_port::port::DiscoveredPlatformPaths;
use proof_port::call::{DeliveryProofCallParams, DeliveryProofCallPayload};
use proof_port::port::DeliveryProofOperationOutput;
use publish_stage_port::call::PublishStageCallParams;
use publish_stage_port::port::{PublishStageOutput, PublishStagePayload};
use publisher_proof_port::call::{PublisherProofCallParams, PublisherProofCallPayload};
use publisher_proof_port::declaration::PublisherProofVerdictProduct;
use redirect_port::call::RedirectCallParams;
use redirect_port::declaration::{RedirectExecutionPayload, RedirectOutput};
use resolution_stage_port::declaration::{
    ResolutionStageCallParams, ResolutionStageOutput, ResolutionStagePayload,
};
use seed_host_port::call::{SeedHostCallParams, SeedHostCallPayload};
use seed_host_port::declaration::SeedHostOutput;
use sidecar_stage_port::call::{SidecarStageCallParams, SidecarStageCallPayload};
use sidecar_stage_port::port::SidecarStageOutput;
use signature_port::call::{SignatureCallOutput, SignatureCallParams, SignatureCallPayload};
use storage_port::call::StorageCallParams;
use storage_port::port::{StorageOutput, StoragePayload};
use submission_port::call::SubmissionCallParams;
use submission_port::port::{SubmissionOutput, SubmissionPortPayload};
use transport_port::call::{TransportCallParams, TransportCallPayload};
use transport_port::declaration::TransportFamilyOutput;
use wallet_port::call::{WalletCallParams, WalletCallPayload};
use wallet_port::declaration::WalletOutput;

/// Move-only closed `46`-family stage invocation union ordered identically to [`crate::error::OrchestratorFamilyIdentifier::ALL`].
pub enum StageCallInvocation<'a> {
    /// `artifact-verifier-port` stage invocation.
    ArtifactVerifier {
        /// Family call parameters.
        params: Box<ArtifactVerifierCallParams>,
        /// Family call payload.
        payload: Box<ArtifactVerifierCallPayload>,
    },
    /// `at-rest-cipher-port` stage invocation.
    AtRestCipher {
        /// Family call parameters.
        params: Box<AtRestCipherCallParams>,
        /// Family call payload.
        payload: Box<AtRestCipherPayload>,
    },
    /// `cas-port` stage invocation.
    Cas {
        /// Family call parameters.
        params: Box<CasCallParams>,
        /// Family call payload.
        payload: Box<CasCallPayload>,
    },
    /// `chain-port` stage invocation.
    Chain {
        /// Family call parameters.
        params: Box<ChainCallParams>,
        /// Family call payload.
        payload: Box<ChainCallPayload<'a>>,
    },
    /// `chain-forms-port` stage invocation.
    ChainForms {
        /// Family call parameters.
        params: Box<ChainFormsCallParams>,
        /// Family call payload.
        payload: Box<ChainFormsCallPayload>,
    },
    /// `cipher-port` stage invocation.
    Cipher {
        /// Family call parameters.
        params: Box<CipherCallParams>,
        /// Family call payload.
        payload: Box<CipherCallPayload>,
    },
    /// `claim-stage-port` stage invocation.
    ClaimStage {
        /// Family call parameters.
        params: Box<ClaimStageCallParams>,
        /// Family call payload.
        payload: Box<ClaimStageCallPayload>,
    },
    /// `claim-verifier-port` stage invocation.
    ClaimVerifier {
        /// Family call parameters.
        params: Box<ClaimVerifierCallParams>,
        /// Family call payload.
        payload: Box<ClaimVerifierPayload>,
    },
    /// `clock-port` stage invocation.
    Clock {
        /// Family call parameters.
        params: Box<CallClockParams>,
        /// Family call payload.
        payload: Box<CallClockPayload>,
    },
    /// `consumption-stage-port` stage invocation.
    ConsumptionStage {
        /// Family call parameters.
        params: Box<ConsumptionStageCallParams>,
        /// Family call payload.
        payload: Box<ConsumptionStagePayload>,
    },
    /// `credential-store-port` stage invocation.
    CredentialStore {
        /// Family call parameters.
        params: Box<CredentialStoreCallParams>,
        /// Family call payload.
        payload: Box<CredentialStoreCallPayload>,
    },
    /// `custody-port` stage invocation.
    Custody {
        /// Family call parameters.
        params: Box<CustodyCallParams>,
        /// Family call payload.
        payload: Box<CustodyCallPayload>,
    },
    /// `delivery-stage-port` stage invocation.
    DeliveryStage {
        /// Family call parameters.
        params: Box<DeliveryStageCallParams>,
        /// Family call payload.
        payload: Box<DeliveryStagePortPayload>,
    },
    /// `discovery-port` stage invocation.
    Discovery {
        /// Family call parameters.
        params: Box<DiscoveryCallParams>,
        /// Family call payload.
        payload: Box<DiscoveryCallPayload>,
    },
    /// `entropy-port` stage invocation.
    Entropy {
        /// Family call parameters.
        params: Box<EntropyCallParams>,
        /// Family call payload.
        payload: Box<EntropyPortPayload>,
    },
    /// `envelope-port` stage invocation.
    Envelope {
        /// Family call parameters.
        params: Box<EnvelopeCallParams>,
        /// Family call payload.
        payload: Box<EnvelopeCallPayload>,
    },
    /// `filesystem-port` stage invocation.
    Filesystem {
        /// Family call parameters.
        params: Box<FilesystemCallParams>,
        /// Family call payload.
        payload: Box<FilesystemPortCallPayload>,
    },
    /// `firewall-port` stage invocation.
    Firewall {
        /// Family call parameters.
        params: Box<FirewallCallParams>,
        /// Family call payload.
        payload: Box<FirewallCallPayload>,
    },
    /// `first-finder-stage-port` stage invocation.
    FirstFinderStage {
        /// Family call parameters.
        params: Box<FirstFinderStageCallParams>,
        /// Family call payload.
        payload: Box<FirstFinderStageCallPayload>,
    },
    /// `hashing-port` stage invocation.
    Hashing {
        /// Family call parameters.
        params: Box<HashingCallParams>,
        /// Family call payload.
        payload: Box<HashingPortPayload>,
    },
    /// `idempotency-store-port` stage invocation.
    IdempotencyStore {
        /// Family call parameters.
        params: Box<IdempotencyStoreCallParams>,
        /// Family call payload.
        payload: Box<IdempotencyStoreCallPayload>,
    },
    /// `identity-port` stage invocation.
    Identity {
        /// Family call parameters.
        params: Box<IdentityCallParams>,
        /// Family call payload.
        payload: Box<IdentityCallPayload>,
    },
    /// `identity-stage-port` stage invocation.
    IdentityStage {
        /// Family call parameters.
        params: Box<IdentityStageCallParams>,
        /// Family call payload.
        payload: Box<IdentityStagePayload>,
    },
    /// `ingest-port` stage invocation.
    Ingest {
        /// Family call parameters.
        params: Box<IngestCallParams>,
        /// Family call payload.
        payload: Box<IngestCallPayload>,
    },
    /// `install-stage-port` stage invocation.
    InstallStage {
        /// Family call parameters.
        params: Box<InstallStageCallParams>,
        /// Family call payload.
        payload: Box<InstallStagePortPayload>,
    },
    /// `ipc-port` stage invocation.
    Ipc {
        /// Family call parameters.
        params: Box<IpcCallParams>,
        /// Family call payload.
        payload: Box<IpcCallPayload>,
    },
    /// `kdf-port` stage invocation.
    Kdf {
        /// Family call parameters.
        params: Box<KdfCallParams>,
        /// Family call payload.
        payload: Box<KdfPayload>,
    },
    /// `kem-port` stage invocation.
    Kem {
        /// Family call parameters.
        params: Box<KemCallParams>,
        /// Family call payload.
        payload: Box<KemCallPayload>,
    },
    /// `lifecycle-port` stage invocation.
    Lifecycle {
        /// Family call parameters.
        params: Box<LifecycleCallParams>,
        /// Family call payload.
        payload: Box<LifecyclePayload>,
    },
    /// `operator-escalation-port` stage invocation.
    OperatorEscalation {
        /// Family call parameters.
        params: Box<OperatorEscalationCallParams>,
        /// Family call payload.
        payload: Box<OperatorEscalationCallPayload>,
    },
    /// `package-host-port` stage invocation.
    PackageHost {
        /// Family call parameters.
        params: Box<PackageHostCallParams>,
        /// Family call payload.
        payload: Box<PackageHostCallPayload>,
    },
    /// `pairing-stage-port` stage invocation.
    PairingStage {
        /// Family call parameters.
        params: Box<PairingStageCallParams>,
        /// Family call payload.
        payload: Box<PairingStagePayload>,
    },
    /// `payment-port` stage invocation.
    Payment {
        /// Family call parameters.
        params: Box<PaymentCallParams>,
        /// Family call payload.
        payload: Box<PaymentCallPayload>,
    },
    /// `platform-paths-port` stage invocation.
    PlatformPaths {
        /// Family call parameters.
        params: Box<PlatformPathsCallParams>,
        /// Family call payload.
        payload: Box<PlatformPathsCallPayload>,
    },
    /// `proof-port` stage invocation.
    Proof {
        /// Family call parameters.
        params: Box<DeliveryProofCallParams>,
        /// Family call payload.
        payload: Box<DeliveryProofCallPayload>,
    },
    /// `publish-stage-port` stage invocation.
    PublishStage {
        /// Family call parameters.
        params: Box<PublishStageCallParams>,
        /// Family call payload.
        payload: Box<PublishStagePayload>,
    },
    /// `publisher-proof-port` stage invocation.
    PublisherProof {
        /// Family call parameters.
        params: Box<PublisherProofCallParams>,
        /// Family call payload.
        payload: Box<PublisherProofCallPayload>,
    },
    /// `redirect-port` stage invocation.
    Redirect {
        /// Family call parameters.
        params: Box<RedirectCallParams>,
        /// Family call payload.
        payload: Box<RedirectExecutionPayload>,
    },
    /// `resolution-stage-port` stage invocation.
    ResolutionStage {
        /// Family call parameters.
        params: Box<ResolutionStageCallParams>,
        /// Family call payload.
        payload: Box<ResolutionStagePayload>,
    },
    /// `seed-host-port` stage invocation.
    SeedHost {
        /// Family call parameters.
        params: Box<SeedHostCallParams>,
        /// Family call payload.
        payload: Box<SeedHostCallPayload>,
    },
    /// `sidecar-stage-port` stage invocation.
    SidecarStage {
        /// Family call parameters.
        params: Box<SidecarStageCallParams>,
        /// Family call payload.
        payload: Box<SidecarStageCallPayload>,
    },
    /// `signature-port` stage invocation.
    Signature {
        /// Family call parameters.
        params: Box<SignatureCallParams>,
        /// Family call payload.
        payload: Box<SignatureCallPayload>,
    },
    /// `storage-port` stage invocation.
    Storage {
        /// Family call parameters.
        params: Box<StorageCallParams>,
        /// Family call payload.
        payload: Box<StoragePayload>,
    },
    /// `submission-port` stage invocation.
    Submission {
        /// Family call parameters.
        params: Box<SubmissionCallParams>,
        /// Family call payload.
        payload: Box<SubmissionPortPayload>,
    },
    /// `transport-port` stage invocation.
    Transport {
        /// Family call parameters.
        params: Box<TransportCallParams>,
        /// Family call payload.
        payload: Box<TransportCallPayload>,
    },
    /// `wallet-port` stage invocation.
    Wallet {
        /// Family call parameters.
        params: Box<WalletCallParams>,
        /// Family call payload.
        payload: Box<WalletCallPayload>,
    },
}

/// Move-only closed `46`-family stage output union ordered identically to [`crate::error::OrchestratorFamilyIdentifier::ALL`].
pub enum StageCallOutput {
    /// `artifact-verifier-port` stage output.
    ArtifactVerifier(Box<ArtifactVerifierOutput>),
    /// `at-rest-cipher-port` stage output.
    AtRestCipher(Box<AtRestCipherOutput>),
    /// `cas-port` stage output.
    Cas(Box<CasOutput>),
    /// `chain-port` stage output.
    Chain(Box<ChainCallOutput>),
    /// `chain-forms-port` stage output.
    ChainForms(Box<ChainFormsOutput>),
    /// `cipher-port` stage output.
    Cipher(Box<CipherOutput>),
    /// `claim-stage-port` stage output.
    ClaimStage(Box<ClaimStageOutput>),
    /// `claim-verifier-port` stage output.
    ClaimVerifier(Box<ClaimVerifierOutput>),
    /// `clock-port` stage output.
    Clock(Box<ClockTimestampProduct>),
    /// `consumption-stage-port` stage output.
    ConsumptionStage(Box<ConsumptionStageOutput>),
    /// `credential-store-port` stage output.
    CredentialStore(Box<CredentialStoreOutput>),
    /// `custody-port` stage output.
    Custody(Box<CustodyFamilyOutput>),
    /// `delivery-stage-port` stage output.
    DeliveryStage(Box<DeliveryStageOutput>),
    /// `discovery-port` stage output.
    Discovery(Box<DiscoveryOutput>),
    /// `entropy-port` stage output.
    Entropy(Box<EntropyOutput>),
    /// `envelope-port` stage output.
    Envelope(Box<EnvelopeCallOutput>),
    /// `filesystem-port` stage output.
    Filesystem(Box<FilesystemOutput>),
    /// `firewall-port` stage output.
    Firewall(Box<FirewallOutput>),
    /// `first-finder-stage-port` stage output.
    FirstFinderStage(Box<FirstFinderStageOutput>),
    /// `hashing-port` stage output.
    Hashing(Box<HashingOutput>),
    /// `idempotency-store-port` stage output.
    IdempotencyStore(Box<IdempotencyStoreOutput>),
    /// `identity-port` stage output.
    Identity(Box<IdentityPortOutput>),
    /// `identity-stage-port` stage output.
    IdentityStage(Box<IdentityStageOutput>),
    /// `ingest-port` stage output.
    Ingest(Box<IngestOutput>),
    /// `install-stage-port` stage output.
    InstallStage(Box<InstallStageOutput>),
    /// `ipc-port` stage output.
    Ipc(Box<IpcOutput>),
    /// `kdf-port` stage output.
    Kdf(Box<KdfOutput>),
    /// `kem-port` stage output.
    Kem(Box<KemPortOutput>),
    /// `lifecycle-port` stage output.
    Lifecycle(Box<LifecycleFamilyOutput>),
    /// `operator-escalation-port` stage output.
    OperatorEscalation(Box<OperatorEscalationOutput>),
    /// `package-host-port` stage output.
    PackageHost(Box<PackageHostOutput>),
    /// `pairing-stage-port` stage output.
    PairingStage(Box<PairingStageOutput>),
    /// `payment-port` stage output.
    Payment(Box<PaymentSettlementOutput>),
    /// `platform-paths-port` stage output.
    PlatformPaths(Box<DiscoveredPlatformPaths>),
    /// `proof-port` stage output.
    Proof(Box<DeliveryProofOperationOutput>),
    /// `publish-stage-port` stage output.
    PublishStage(Box<PublishStageOutput>),
    /// `publisher-proof-port` stage output.
    PublisherProof(Box<PublisherProofVerdictProduct>),
    /// `redirect-port` stage output.
    Redirect(Box<RedirectOutput>),
    /// `resolution-stage-port` stage output.
    ResolutionStage(Box<ResolutionStageOutput>),
    /// `seed-host-port` stage output.
    SeedHost(Box<SeedHostOutput>),
    /// `sidecar-stage-port` stage output.
    SidecarStage(Box<SidecarStageOutput>),
    /// `signature-port` stage output.
    Signature(Box<SignatureCallOutput>),
    /// `storage-port` stage output.
    Storage(Box<StorageOutput>),
    /// `submission-port` stage output.
    Submission(Box<SubmissionOutput>),
    /// `transport-port` stage output.
    Transport(Box<TransportFamilyOutput>),
    /// `wallet-port` stage output.
    Wallet(Box<WalletOutput>),
}
