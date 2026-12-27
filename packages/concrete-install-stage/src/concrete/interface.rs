//! Public `'static` collaborator bindings, move-only [`InstallCoordinatorDeps`] and [`InstallCoordinatorConstructorParams`], post-fold [`InstallCoordinatorRuntimeConfig`], return alias, and [`InstallStageCoordinator`] surface for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use artifact_verifier_port::call::{ArtifactVerifierCallDeps, ArtifactVerifierCallParams};
use at_rest_cipher_port::call::{AtRestCipherCallDeps, AtRestCipherCallParams};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use cas_port::call::{CasCallDeps, CasCallParams};
use cas_port::reconcile::CasReconcileDeps;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::call::ChainCallDeps;
use claim_verifier_port::call::ClaimVerifierCallDeps;
use credential_store_port::call::{CredentialStoreCallDeps, CredentialStoreCallParams};
use credential_store_port::reconcile::CredentialStoreReconcileDeps;
use custody_port::call::{CustodyCallDeps, CustodyCallParams};
use custody_port::reconcile::CustodyReconcileDeps;
use discovery_port::call::DiscoveryCallDeps;
use entropy_port::call::EntropyCallDeps;
use envelope_port::call::EnvelopeCallDeps;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemIdentifier};
use filesystem_port::port::IFilesystemPort;
use filesystem_port::reconcile::ReconcileFilesystemStageDeps;
use firewall_port::call::{FirewallCallDeps, FirewallCallParams};
use firewall_port::reconcile::ReconcileFirewallDeps;
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use identity_port::call::IdentityCallDeps;
use identity_port::declaration::IdentityCallParams;
use ingest_port::call::{IngestCallDeps, IngestCallParams};
use install_stage_port::declaration::InstallStageMemberDeclaration;
use ipc_port::call::{IpcCallDeps, IpcCallParams};
use kdf_port::call::KdfCallDeps;
use lifecycle_port::call::{LifecycleCallDeps, LifecycleCallParams};
use lifecycle_port::reconcile::LifecycleReconcileDeps;
use package_host_port::call::{PackageHostCallDeps, PackageHostCallParams};
use pairing_stage_port::call::PairingStageCallDeps;
use payment_port::call::PaymentCallDeps;
use payment_port::reconcile::PaymentReconcileDeps;
use platform_paths_port::call::{PlatformPathsCallDeps, PlatformPathsCallParams};
use protocol_products::merkle_commitment::MerkleRoot;
use publisher_proof_port::call::PublisherProofCallDeps;
use redirect_port::call::{RedirectCallDeps, RedirectCallParams};
use redirect_port::reconcile::RedirectReconcileDeps;
use seed_host_port::call::SeedHostCallDeps;
use seed_host_port::reconcile::SeedHostReconcileDeps;
use signature_port::call::SignatureCallDeps;
use storage_port::call::{StorageCallDeps, StorageCallParams};
use submission_port::declaration::SubmissionIdentifier;
use submission_port::reconcile::{SharedSubmissionPort, SubmissionReconcileDeps};
use transport_port::call::TransportCallDeps;
use wallet_port::call::WalletCallDeps;

use crate::error::InstallCoordinatorError;
use crate::settings::Settings;

/// Owned `'static` collaborator binding pairing a pre-fold [`FilesystemDeclaration`] with a shared [`IFilesystemPort`] handle so [`InstallStageCoordinator`] remains `'static` while materializing borrowed `CallFilesystemDeps<'_>` on the stack per invocation (`SI-05`).
#[derive(Clone)]
pub struct OwnedFilesystemMemberBinding {
    /// Pre-fold least-authority filesystem member declaration.
    pub declaration: FilesystemDeclaration,
    /// Shared dynamically dispatchable [`IFilesystemPort`] handle.
    pub port: Arc<dyn IFilesystemPort>,
}

impl Debug for OwnedFilesystemMemberBinding {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedFilesystemMemberBinding")
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IFilesystemPort>")
            .finish()
    }
}

/// Owned `'static` ordered map keying [`SharedSubmissionPort`] handles by [`SubmissionIdentifier`] so [`InstallStageCoordinator`] materializes borrowed `SubmissionCallDeps<'_>` per invocation when `FullNetworked` submission dispatch is active.
pub type OwnedSubmissionMemberMap = BTreeMap<SubmissionIdentifier, SharedSubmissionPort>;

/// Post-fold move-only collaborator bundle holding all `32` declared inner family-call tables and optional lapsed-lease reconcilers for [`InstallStageCoordinator`] (`SI-01@v3`..`SI-20@v3`, `IC-01@v3`..`IC-08@v3`).
///
/// Omits `Clone`, `Copy`, and production `Default`; implements secret-free metadata-only [`Debug`] formatting registered identifier/presence metadata without requiring `Debug` on inner trait objects.
pub struct InstallCoordinatorDeps {
    /// `entropy-port` family-call table.
    pub entropy: EntropyCallDeps,
    /// Owned `'static` `filesystem-port` member bindings keyed by [`FilesystemIdentifier`].
    pub filesystem_members: BTreeMap<FilesystemIdentifier, OwnedFilesystemMemberBinding>,
    /// `idempotency-store-port` family-call table.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// `at-rest-cipher-port` family-call table.
    pub at_rest_cipher: AtRestCipherCallDeps,
    /// Optional `filesystem-port` lapsed-lease reconciler collaborator table.
    pub filesystem_reconcile: Option<ReconcileFilesystemStageDeps>,
    /// `hashing-port` family-call table.
    pub hashing: HashingCallDeps,
    /// `kdf-port` family-call table.
    pub kdf: KdfCallDeps,
    /// `signature-port` family-call table.
    pub signature: SignatureCallDeps,
    /// `chain-forms-port` family-call table.
    pub chain_forms: ChainFormsCallDeps,
    /// `envelope-port` family-call table.
    pub envelope: EnvelopeCallDeps,
    /// Optional `chain-port` family-call table (`None` for `CacheOnly` zero-network installs).
    pub chain: Option<ChainCallDeps>,
    /// `storage-port` family-call table.
    pub storage: StorageCallDeps,
    /// `transport-port` family-call table.
    pub transport: TransportCallDeps,
    /// `discovery-port` family-call table.
    pub discovery: DiscoveryCallDeps,
    /// `seed-host-port` family-call table.
    pub seed_host: SeedHostCallDeps,
    /// Optional `seed-host-port` lapsed-lease reconciler collaborator table.
    pub seed_host_reconcile: Option<SeedHostReconcileDeps>,
    /// `platform-paths-port` family-call table.
    pub platform_paths: PlatformPathsCallDeps,
    /// `ipc-port` family-call table.
    pub ipc: IpcCallDeps,
    /// `artifact-verifier-port` family-call table.
    pub artifact_verifier: ArtifactVerifierCallDeps,
    /// `lifecycle-port` family-call table.
    pub lifecycle: LifecycleCallDeps,
    /// `credential-store-port` family-call table.
    pub credential_store: CredentialStoreCallDeps,
    /// `firewall-port` family-call table.
    pub firewall: FirewallCallDeps,
    /// `redirect-port` family-call table.
    pub redirect: RedirectCallDeps,
    /// Optional `lifecycle-port` lapsed-lease reconciler collaborator table.
    pub lifecycle_reconcile: Option<LifecycleReconcileDeps>,
    /// Optional `credential-store-port` lapsed-lease reconciler collaborator table.
    pub credential_store_reconcile: Option<CredentialStoreReconcileDeps>,
    /// Optional `firewall-port` lapsed-lease reconciler collaborator table.
    pub firewall_reconcile: Option<ReconcileFirewallDeps>,
    /// Optional `redirect-port` lapsed-lease reconciler collaborator table.
    pub redirect_reconcile: Option<RedirectReconcileDeps>,
    /// `cas-port` family-call table.
    pub cas: CasCallDeps,
    /// `package-host-port` family-call table.
    pub package_host: PackageHostCallDeps,
    /// `ingest-port` family-call table.
    pub ingest: IngestCallDeps,
    /// Optional `cas-port` lapsed-lease reconciler collaborator table.
    pub cas_reconcile: Option<CasReconcileDeps>,
    /// `custody-port` family-call table.
    pub custody: CustodyCallDeps,
    /// `pairing-stage-port` family-call table.
    pub pairing_stage: PairingStageCallDeps,
    /// `wallet-port` family-call table.
    pub wallet: WalletCallDeps,
    /// `identity-port` family-call table.
    pub identity: IdentityCallDeps,
    /// Optional `custody-port` lapsed-lease reconciler collaborator table.
    pub custody_reconcile: Option<CustodyReconcileDeps>,
    /// `payment-port` family-call table.
    pub payment: PaymentCallDeps,
    /// Owned `'static` `submission-port` member handles keyed by [`SubmissionIdentifier`].
    pub submission_members: OwnedSubmissionMemberMap,
    /// `publisher-proof-port` family-call table.
    pub publisher_proof: PublisherProofCallDeps,
    /// `claim-verifier-port` family-call table.
    pub claim_verifier: ClaimVerifierCallDeps,
    /// Optional `payment-port` lapsed-lease reconciler collaborator table.
    pub payment_reconcile: Option<PaymentReconcileDeps>,
    /// Optional `submission-port` lapsed-lease reconciler collaborator table.
    pub submission_reconcile: Option<SubmissionReconcileDeps>,
}

impl Debug for InstallCoordinatorDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let entropy_ids: Vec<_> = self.entropy.members.keys().copied().collect();
        let filesystem_ids: Vec<_> = self.filesystem_members.keys().copied().collect();
        let store_ids: Vec<_> = self.idempotency_store.members.keys().copied().collect();
        let cipher_ids: Vec<_> = self.at_rest_cipher.members.keys().copied().collect();
        let hashing_ids: Vec<_> = self.hashing.members.keys().copied().collect();
        let kdf_ids: Vec<_> = self.kdf.members.keys().copied().collect();
        let signature_ids: Vec<_> = self.signature.members.keys().copied().collect();
        let chain_forms_ids: Vec<_> = self.chain_forms.members.keys().copied().collect();
        let envelope_ids: Vec<_> = self.envelope.members.keys().copied().collect();
        let transport_ids: Vec<_> = self.transport.members.keys().copied().collect();
        let discovery_ids: Vec<_> = self.discovery.members.keys().copied().collect();
        let seed_host_ids: Vec<_> = self.seed_host.members.keys().copied().collect();
        let ipc_ids: Vec<_> = self.ipc.members.keys().copied().collect();
        let lifecycle_ids: Vec<_> = self.lifecycle.members.keys().copied().collect();
        let credential_store_ids: Vec<_> = self.credential_store.members.keys().copied().collect();
        let cas_ids: Vec<_> = self.cas.members.keys().copied().collect();
        let package_host_ids: Vec<_> = self.package_host.members().keys().copied().collect();
        let custody_ids: Vec<_> = self.custody.members.keys().copied().collect();
        let pairing_stage_ids: Vec<_> = self.pairing_stage.members.keys().copied().collect();
        let wallet_ids: Vec<_> = self.wallet.members.keys().copied().collect();
        let identity_ids: Vec<_> = self.identity.members.keys().copied().collect();
        let payment_ids: Vec<_> = self.payment.members.keys().copied().collect();
        let submission_ids: Vec<_> = self.submission_members.keys().copied().collect();
        let publisher_proof_ids: Vec<_> = self.publisher_proof.members.keys().copied().collect();
        let claim_verifier_ids: Vec<_> = self.claim_verifier.members.keys().copied().collect();
        f.debug_struct("InstallCoordinatorDeps")
            .field("entropy", &entropy_ids)
            .field("filesystem_members", &filesystem_ids)
            .field("idempotency_store", &store_ids)
            .field("at_rest_cipher", &cipher_ids)
            .field("filesystem_reconcile", &self.filesystem_reconcile.is_some())
            .field("hashing", &hashing_ids)
            .field("kdf", &kdf_ids)
            .field("signature", &signature_ids)
            .field("chain_forms", &chain_forms_ids)
            .field("envelope", &envelope_ids)
            .field("chain", &self.chain.is_some())
            .field("storage", &true)
            .field("transport", &transport_ids)
            .field("discovery", &discovery_ids)
            .field("seed_host", &seed_host_ids)
            .field("seed_host_reconcile", &self.seed_host_reconcile.is_some())
            .field("platform_paths", &true)
            .field("ipc", &ipc_ids)
            .field("artifact_verifier", &true)
            .field("lifecycle", &lifecycle_ids)
            .field("credential_store", &credential_store_ids)
            .field("firewall", &true)
            .field("redirect", &true)
            .field("lifecycle_reconcile", &self.lifecycle_reconcile.is_some())
            .field(
                "credential_store_reconcile",
                &self.credential_store_reconcile.is_some(),
            )
            .field("firewall_reconcile", &self.firewall_reconcile.is_some())
            .field("redirect_reconcile", &self.redirect_reconcile.is_some())
            .field("cas", &cas_ids)
            .field("package_host", &package_host_ids)
            .field("ingest", &true)
            .field("cas_reconcile", &self.cas_reconcile.is_some())
            .field("custody", &custody_ids)
            .field("pairing_stage", &pairing_stage_ids)
            .field("wallet", &wallet_ids)
            .field("identity", &identity_ids)
            .field("custody_reconcile", &self.custody_reconcile.is_some())
            .field("payment", &payment_ids)
            .field("submission_members", &submission_ids)
            .field("publisher_proof", &publisher_proof_ids)
            .field("claim_verifier", &claim_verifier_ids)
            .field("payment_reconcile", &self.payment_reconcile.is_some())
            .field("submission_reconcile", &self.submission_reconcile.is_some())
            .finish()
    }
}

/// Post-fold runtime execution configuration injected once at construction time by the composition root (`SI-01@v3`..`SI-20@v3`, `IC-01@v3`..`IC-08@v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallCoordinatorRuntimeConfig {
    /// Holder-scoped `idempotency-store-port` call parameters matching `settings.checkpoint_lease_ttl_millis()` and granting `StageLeasesAndOutcomes` + `AcquireStageLease` / `ResumeStageByKey` / `SettleStageOutcome`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Enclosing `IdempotencyScopeKind::SagaRun` run-key attribution.
    pub run_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued call start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub call_started_at_unix_millis: u64,
    /// Active end-to-end readiness probe elapsed duration in milliseconds.
    pub probe_elapsed_millis: u64,
    /// Active configuration registry schema version (`>= MIN_CONFIG_SCHEMA_VERSION`).
    pub config_schema_version: u32,
    /// Optional authenticated pre-change redirect backup snapshot `MerkleRoot`.
    pub prior_redirect_backup_root: Option<MerkleRoot>,
    /// Whether install-time package-manager scripts are enabled (must be `false` under `NpmBootstrap` per `SI-02`).
    pub allow_install_time_scripts: bool,
    /// Optional post-fold `at-rest-cipher-port` seal call parameters.
    pub at_rest_cipher: Option<AtRestCipherCallParams>,
    /// Optional post-fold `platform-paths-port` call parameters.
    pub platform_paths: Option<PlatformPathsCallParams>,
    /// Optional post-fold `storage-port` call parameters.
    pub storage: Option<StorageCallParams>,
    /// Optional post-fold `cas-port` call parameters.
    pub cas: Option<CasCallParams>,
    /// Optional post-fold `artifact-verifier-port` call parameters.
    pub artifact_verifier: Option<ArtifactVerifierCallParams>,
    /// Optional post-fold `lifecycle-port` call parameters.
    pub lifecycle: Option<LifecycleCallParams>,
    /// Optional post-fold `firewall-port` call parameters.
    pub firewall: Option<FirewallCallParams>,
    /// Optional post-fold `redirect-port` call parameters.
    pub redirect: Option<RedirectCallParams>,
    /// Optional post-fold `ipc-port` call parameters.
    pub ipc: Option<IpcCallParams>,
    /// Optional post-fold `package-host-port` call parameters.
    pub package_host: Option<PackageHostCallParams>,
    /// Optional post-fold `ingest-port` call parameters.
    pub ingest: Option<IngestCallParams>,
    /// Optional post-fold `credential-store-port` call parameters.
    pub credential_store: Option<CredentialStoreCallParams>,
    /// Optional post-fold `custody-port` call parameters.
    pub custody: Option<CustodyCallParams>,
    /// Optional post-fold `identity-port` call parameters.
    pub identity: Option<IdentityCallParams>,
    /// Optional installed release sequence floor enforcing monotonic anti-downgrade and rollback rules.
    pub installed_release_sequence_floor: Option<u64>,
}

/// Move-only constructor parameters for [`InstallStageCoordinator::try_new`].
#[derive(Debug)]
pub struct InstallCoordinatorConstructorParams {
    /// Validated pre-fold coordinator configuration settings.
    pub settings: Settings,
    /// Post-fold runtime execution configuration and optional inner-port plan parameters.
    pub runtime_config: InstallCoordinatorRuntimeConfig,
    /// Post-fold move-only collaborator bundle across all `32` declared inner families.
    pub deps: InstallCoordinatorDeps,
}

/// Direct two-arm constructor return alias for [`InstallStageCoordinator::try_new`].
pub type InstallCoordinatorConstructReturn =
    Result<InstallStageCoordinator, InstallCoordinatorError>;

/// `'static` `Send + Sync` concrete implementing `IInstallStagePort` for `InstallStageIdentifier::Coordinator` across all `7` `InstallOperationKind`s (`SI-01@v3`..`SI-20@v3`, `IC-01@v3`..`IC-08@v3`, `XA-03@v4`, `XA-04`).
#[derive(Debug)]
pub struct InstallStageCoordinator {
    pub(super) settings: Settings,
    pub(super) declaration: InstallStageMemberDeclaration,
    pub(super) runtime_config: InstallCoordinatorRuntimeConfig,
    pub(super) deps: InstallCoordinatorDeps,
}

impl InstallStageCoordinator {
    /// Borrows the validated coordinator [`Settings`].
    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Borrows the validated static [`InstallStageMemberDeclaration`] for `InstallStageIdentifier::Coordinator`.
    #[must_use]
    pub const fn declaration(&self) -> &InstallStageMemberDeclaration {
        &self.declaration
    }

    /// Borrows the post-fold [`InstallCoordinatorRuntimeConfig`].
    #[must_use]
    pub const fn runtime_config(&self) -> &InstallCoordinatorRuntimeConfig {
        &self.runtime_config
    }
}
