//! Dependency-bundle `<Type>Overrides` and `build_<type>` builders for [`super`].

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

use super::interface::EmptySagaFamilyCallDepsParams;
use super::interface_deps::{SagaFamilyCallDeps, SagaRunnerDeps};

/// Override bundle for [`build_saga_family_call_deps`].
#[derive(Clone, Copy, Default)]
pub struct SagaFamilyCallDepsOverrides<'a> {
    /// Optional override for `artifact_verifier`.
    pub artifact_verifier: Option<&'a ArtifactVerifierCallDeps>,
    /// Optional override for `cas`.
    pub cas: Option<&'a CasCallDeps>,
    /// Optional override for `chain`.
    pub chain: Option<&'a ChainCallDeps>,
    /// Optional override for `chain_forms`.
    pub chain_forms: Option<&'a ChainFormsCallDeps>,
    /// Optional override for `cipher`.
    pub cipher: Option<&'a CipherCallDeps>,
    /// Optional override for `claim_stage`.
    pub claim_stage: Option<&'a ClaimStageCallDeps>,
    /// Optional override for `claim_verifier`.
    pub claim_verifier: Option<&'a ClaimVerifierCallDeps>,
    /// Optional override for `consumption_stage`.
    pub consumption_stage: Option<&'a ConsumptionStageCallDeps>,
    /// Optional override for `credential_store`.
    pub credential_store: Option<&'a CredentialStoreCallDeps>,
    /// Optional override for `custody`.
    pub custody: Option<&'a CustodyCallDeps>,
    /// Optional override for `delivery_stage`.
    pub delivery_stage: Option<&'a DeliveryStageCallDeps>,
    /// Optional override for `discovery`.
    pub discovery: Option<&'a DiscoveryCallDeps>,
    /// Optional override for `entropy`.
    pub entropy: Option<&'a EntropyCallDeps>,
    /// Optional override for `envelope`.
    pub envelope: Option<&'a EnvelopeCallDeps>,
    /// Optional override for `filesystem`.
    pub filesystem: Option<&'a CallFilesystemDeps<'a>>,
    /// Optional override for `firewall`.
    pub firewall: Option<&'a FirewallCallDeps>,
    /// Optional override for `first_finder_stage`.
    pub first_finder_stage: Option<&'a FirstFinderStageCallDeps>,
    /// Optional override for `hashing`.
    pub hashing: Option<&'a HashingCallDeps>,
    /// Optional override for `identity`.
    pub identity: Option<&'a IdentityCallDeps>,
    /// Optional override for `identity_stage`.
    pub identity_stage: Option<&'a IdentityStageCallDeps>,
    /// Optional override for `ingest`.
    pub ingest: Option<&'a IngestCallDeps>,
    /// Optional override for `install_stage`.
    pub install_stage: Option<&'a InstallStageCallDeps<'a>>,
    /// Optional override for `ipc`.
    pub ipc: Option<&'a IpcCallDeps>,
    /// Optional override for `kdf`.
    pub kdf: Option<&'a KdfCallDeps>,
    /// Optional override for `kem`.
    pub kem: Option<&'a KemCallDeps>,
    /// Optional override for `lifecycle`.
    pub lifecycle: Option<&'a LifecycleCallDeps>,
    /// Optional override for `operator_escalation`.
    pub operator_escalation: Option<&'a OperatorEscalationCallDeps>,
    /// Optional override for `package_host`.
    pub package_host: Option<&'a PackageHostCallDeps>,
    /// Optional override for `pairing_stage`.
    pub pairing_stage: Option<&'a PairingStageCallDeps>,
    /// Optional override for `payment`.
    pub payment: Option<&'a PaymentCallDeps>,
    /// Optional override for `platform_paths`.
    pub platform_paths: Option<&'a PlatformPathsCallDeps>,
    /// Optional override for `proof`.
    pub proof: Option<&'a DeliveryProofCallDeps>,
    /// Optional override for `publish_stage`.
    pub publish_stage: Option<&'a PublishStageCallDeps>,
    /// Optional override for `publisher_proof`.
    pub publisher_proof: Option<&'a PublisherProofCallDeps>,
    /// Optional override for `redirect`.
    pub redirect: Option<&'a RedirectCallDeps>,
    /// Optional override for `resolution_stage`.
    pub resolution_stage: Option<&'a ResolutionStageCallDeps>,
    /// Optional override for `seed_host`.
    pub seed_host: Option<&'a SeedHostCallDeps>,
    /// Optional override for `sidecar_stage`.
    pub sidecar_stage: Option<&'a SidecarStageCallDeps>,
    /// Optional override for `signature`.
    pub signature: Option<&'a SignatureCallDeps>,
    /// Optional override for `storage`.
    pub storage: Option<&'a StorageCallDeps>,
    /// Optional override for `submission`.
    pub submission: Option<&'a SubmissionCallDeps<'a>>,
    /// Optional override for `transport`.
    pub transport: Option<&'a TransportCallDeps>,
    /// Optional override for `wallet`.
    pub wallet: Option<&'a WalletCallDeps>,
}

/// Builds a [`SagaFamilyCallDeps`] defaulting all `43` optional slots to `None`.
#[must_use]
pub const fn build_saga_family_call_deps<'a>(
    overrides: SagaFamilyCallDepsOverrides<'a>,
) -> SagaFamilyCallDeps<'a> {
    SagaFamilyCallDeps {
        artifact_verifier: overrides.artifact_verifier,
        cas: overrides.cas,
        chain: overrides.chain,
        chain_forms: overrides.chain_forms,
        cipher: overrides.cipher,
        claim_stage: overrides.claim_stage,
        claim_verifier: overrides.claim_verifier,
        consumption_stage: overrides.consumption_stage,
        credential_store: overrides.credential_store,
        custody: overrides.custody,
        delivery_stage: overrides.delivery_stage,
        discovery: overrides.discovery,
        entropy: overrides.entropy,
        envelope: overrides.envelope,
        filesystem: overrides.filesystem,
        firewall: overrides.firewall,
        first_finder_stage: overrides.first_finder_stage,
        hashing: overrides.hashing,
        identity: overrides.identity,
        identity_stage: overrides.identity_stage,
        ingest: overrides.ingest,
        install_stage: overrides.install_stage,
        ipc: overrides.ipc,
        kdf: overrides.kdf,
        kem: overrides.kem,
        lifecycle: overrides.lifecycle,
        operator_escalation: overrides.operator_escalation,
        package_host: overrides.package_host,
        pairing_stage: overrides.pairing_stage,
        payment: overrides.payment,
        platform_paths: overrides.platform_paths,
        proof: overrides.proof,
        publish_stage: overrides.publish_stage,
        publisher_proof: overrides.publisher_proof,
        redirect: overrides.redirect,
        resolution_stage: overrides.resolution_stage,
        seed_host: overrides.seed_host,
        sidecar_stage: overrides.sidecar_stage,
        signature: overrides.signature,
        storage: overrides.storage,
        submission: overrides.submission,
        transport: overrides.transport,
        wallet: overrides.wallet,
    }
}

/// Override bundle for [`build_saga_runner_deps`].
#[derive(Clone, Copy, Default)]
pub struct SagaRunnerDepsOverrides<'a> {
    /// Optional override for `idempotency_store`.
    pub idempotency_store: Option<Option<&'a IdempotencyStoreCallDeps>>,
    /// Optional override for `at_rest_cipher`.
    pub at_rest_cipher: Option<Option<&'a AtRestCipherCallDeps>>,
    /// Optional override for `family_calls`.
    pub family_calls: Option<SagaFamilyCallDeps<'a>>,
}

/// Builds a [`SagaRunnerDeps`] taking a handed `clock` collaborator ahead of `overrides`.
#[must_use]
pub const fn build_saga_runner_deps<'a>(
    clock: &'a CallClockDeps,
    overrides: SagaRunnerDepsOverrides<'a>,
) -> SagaRunnerDeps<'a> {
    SagaRunnerDeps {
        clock,
        idempotency_store: match overrides.idempotency_store {
            Some(store) => store,
            None => None,
        },
        at_rest_cipher: match overrides.at_rest_cipher {
            Some(cipher) => cipher,
            None => None,
        },
        family_calls: match overrides.family_calls {
            Some(family_calls) => family_calls,
            None => SagaFamilyCallDeps::empty(EmptySagaFamilyCallDepsParams {}),
        },
    }
}
