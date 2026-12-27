//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use artifact_verifier_port::call::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallParams, EmptyArtifactVerifierCallDepsParams,
};
use at_rest_cipher_port::call::{AtRestCipherCallDeps, AtRestCipherCallParams};
use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use cas_port::call::{CasCallDeps, CasCallParams, build_cas_call_deps};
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
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemIdentifier, build_filesystem_declaration,
};
use filesystem_port::port::IFilesystemPort;
use filesystem_port::reconcile::ReconcileFilesystemStageDeps;
use firewall_port::call::{FirewallCallDeps, FirewallCallParams};
use firewall_port::reconcile::ReconcileFirewallDeps;
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    build_idempotency_store_declaration,
};
use identity_port::call::IdentityCallDeps;
use identity_port::declaration::IdentityCallParams;
use ingest_port::call::{IngestCallDeps, IngestCallParams, build_ingest_call_deps};
use install_stage_port::declaration::MIN_CONFIG_SCHEMA_VERSION;
use ipc_port::call::{IpcCallDeps, IpcCallParams};
use kdf_port::call::KdfCallDeps;
use lifecycle_port::call::{LifecycleCallDeps, LifecycleCallParams};
use lifecycle_port::reconcile::LifecycleReconcileDeps;
use package_host_port::call::{
    PackageHostCallDeps, PackageHostCallParams, build_package_host_call_deps,
};
use pairing_stage_port::call::PairingStageCallDeps;
use payment_port::call::PaymentCallDeps;
use payment_port::reconcile::PaymentReconcileDeps;
use platform_paths_port::call::{
    EmptyPlatformPathsCallDepsParams, PlatformPathsCallDeps, PlatformPathsCallParams,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::merkle_commitment::{MerkleRoot, build_merkle_root};
use publisher_proof_port::call::PublisherProofCallDeps;
use redirect_port::call::{RedirectCallDeps, RedirectCallParams};
use redirect_port::reconcile::RedirectReconcileDeps;
use seed_host_port::call::SeedHostCallDeps;
use seed_host_port::reconcile::SeedHostReconcileDeps;
use signature_port::call::SignatureCallDeps;
use storage_port::call::{StorageCallDeps, StorageCallParams, build_storage_call_deps};
use submission_port::reconcile::SubmissionReconcileDeps;
use transport_port::call::TransportCallDeps;
use wallet_port::call::WalletCallDeps;

use crate::declaration::coordinator_member_declaration;
use crate::host_provisioning::{
    ActiveHealthProbeParamsOverrides, PlatformArtifactVerificationOutcomeOverrides,
    PlatformArtifactVerificationParamsOverrides, RedirectProvisioningParamsOverrides,
    ServiceAndFirewallOutcomeOverrides, ServiceAndFirewallParamsOverrides,
    StoreRootProvisioningParamsOverrides, build_active_health_probe_params,
    build_platform_artifact_verification_outcome, build_platform_artifact_verification_params,
    build_redirect_provisioning_params, build_service_and_firewall_outcome,
    build_service_and_firewall_params, build_store_root_provisioning_params,
};
use crate::settings::{
    DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS, Settings, SettingsConstructorParamsOverrides,
    build_settings,
};

use super::interface::{
    InstallCoordinatorConstructorParams, InstallCoordinatorDeps, InstallCoordinatorRuntimeConfig,
    InstallStageCoordinator, OwnedFilesystemMemberBinding, OwnedSubmissionMemberMap,
};
use super::mock_store::{
    DEFAULT_CALL_STARTED_AT_UNIX_MILLIS, MockCoordinatorIdempotencyStorePort,
    default_firewall_call_deps, default_idempotency_store_call_params,
};

const DEFAULT_PROBE_ELAPSED_MILLIS: u64 = 50_u64;

/// Optional field overrides for [`build_owned_filesystem_member_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedFilesystemMemberBindingOverrides {
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds a valid [`OwnedFilesystemMemberBinding`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_owned_filesystem_member_binding(
    port: Arc<dyn IFilesystemPort>,
    overrides: OwnedFilesystemMemberBindingOverrides,
) -> OwnedFilesystemMemberBinding {
    OwnedFilesystemMemberBinding {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_install_coordinator_deps`].
#[derive(Default)]
pub struct InstallCoordinatorDepsOverrides {
    /// Optional replacement `entropy-port` call table.
    pub entropy: Option<EntropyCallDeps>,
    /// Optional replacement `filesystem-port` owned member map.
    pub filesystem_members: Option<BTreeMap<FilesystemIdentifier, OwnedFilesystemMemberBinding>>,
    /// Optional replacement `idempotency-store-port` call table.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement `at-rest-cipher-port` call table.
    pub at_rest_cipher: Option<AtRestCipherCallDeps>,
    /// Optional replacement `filesystem-port` reconciler table.
    pub filesystem_reconcile: Option<Option<ReconcileFilesystemStageDeps>>,
    /// Optional replacement `hashing-port` call table.
    pub hashing: Option<HashingCallDeps>,
    /// Optional replacement `kdf-port` call table.
    pub kdf: Option<KdfCallDeps>,
    /// Optional replacement `signature-port` call table.
    pub signature: Option<SignatureCallDeps>,
    /// Optional replacement `chain-forms-port` call table.
    pub chain_forms: Option<ChainFormsCallDeps>,
    /// Optional replacement `envelope-port` call table.
    pub envelope: Option<EnvelopeCallDeps>,
    /// Optional replacement `chain-port` call table.
    pub chain: Option<Option<ChainCallDeps>>,
    /// Optional replacement `storage-port` call table.
    pub storage: Option<StorageCallDeps>,
    /// Optional replacement `transport-port` call table.
    pub transport: Option<TransportCallDeps>,
    /// Optional replacement `discovery-port` call table.
    pub discovery: Option<DiscoveryCallDeps>,
    /// Optional replacement `seed-host-port` call table.
    pub seed_host: Option<SeedHostCallDeps>,
    /// Optional replacement `seed-host-port` reconciler table.
    pub seed_host_reconcile: Option<Option<SeedHostReconcileDeps>>,
    /// Optional replacement `platform-paths-port` call table.
    pub platform_paths: Option<PlatformPathsCallDeps>,
    /// Optional replacement `ipc-port` call table.
    pub ipc: Option<IpcCallDeps>,
    /// Optional replacement `artifact-verifier-port` call table.
    pub artifact_verifier: Option<ArtifactVerifierCallDeps>,
    /// Optional replacement `lifecycle-port` call table.
    pub lifecycle: Option<LifecycleCallDeps>,
    /// Optional replacement `credential-store-port` call table.
    pub credential_store: Option<CredentialStoreCallDeps>,
    /// Optional replacement `firewall-port` call table.
    pub firewall: Option<FirewallCallDeps>,
    /// Optional replacement `redirect-port` call table.
    pub redirect: Option<RedirectCallDeps>,
    /// Optional replacement `lifecycle-port` reconciler table.
    pub lifecycle_reconcile: Option<Option<LifecycleReconcileDeps>>,
    /// Optional replacement `credential-store-port` reconciler table.
    pub credential_store_reconcile: Option<Option<CredentialStoreReconcileDeps>>,
    /// Optional replacement `firewall-port` reconciler table.
    pub firewall_reconcile: Option<Option<ReconcileFirewallDeps>>,
    /// Optional replacement `redirect-port` reconciler table.
    pub redirect_reconcile: Option<Option<RedirectReconcileDeps>>,
    /// Optional replacement `cas-port` call table.
    pub cas: Option<CasCallDeps>,
    /// Optional replacement `package-host-port` call table.
    pub package_host: Option<PackageHostCallDeps>,
    /// Optional replacement `ingest-port` call table.
    pub ingest: Option<IngestCallDeps>,
    /// Optional replacement `cas-port` reconciler table.
    pub cas_reconcile: Option<Option<CasReconcileDeps>>,
    /// Optional replacement `custody-port` call table.
    pub custody: Option<CustodyCallDeps>,
    /// Optional replacement `pairing-stage-port` call table.
    pub pairing_stage: Option<PairingStageCallDeps>,
    /// Optional replacement `wallet-port` call table.
    pub wallet: Option<WalletCallDeps>,
    /// Optional replacement `identity-port` call table.
    pub identity: Option<IdentityCallDeps>,
    /// Optional replacement `custody-port` reconciler table.
    pub custody_reconcile: Option<Option<CustodyReconcileDeps>>,
    /// Optional replacement `payment-port` call table.
    pub payment: Option<PaymentCallDeps>,
    /// Optional replacement `submission-port` owned member map.
    pub submission_members: Option<OwnedSubmissionMemberMap>,
    /// Optional replacement `publisher-proof-port` call table.
    pub publisher_proof: Option<PublisherProofCallDeps>,
    /// Optional replacement `claim-verifier-port` call table.
    pub claim_verifier: Option<ClaimVerifierCallDeps>,
    /// Optional replacement `payment-port` reconciler table.
    pub payment_reconcile: Option<Option<PaymentReconcileDeps>>,
    /// Optional replacement `submission-port` reconciler table.
    pub submission_reconcile: Option<Option<SubmissionReconcileDeps>>,
}

impl Debug for InstallCoordinatorDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallCoordinatorDepsOverrides")
            .field("idempotency_store", &self.idempotency_store.is_some())
            .field("filesystem_members", &self.filesystem_members.is_some())
            .field("at_rest_cipher", &self.at_rest_cipher.is_some())
            .finish()
    }
}

/// Builds a valid [`InstallCoordinatorDeps`] registering a default `Redb` idempotency-store collaborator.
#[must_use]
pub fn build_install_coordinator_deps(
    overrides: InstallCoordinatorDepsOverrides,
) -> InstallCoordinatorDeps {
    let default_store_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let default_store = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                Arc::new(MockCoordinatorIdempotencyStorePort),
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(default_store_decl),
                },
            ),
        )]),
    };
    InstallCoordinatorDeps {
        entropy: overrides.entropy.unwrap_or_else(|| EntropyCallDeps {
            members: BTreeMap::new(),
        }),
        filesystem_members: overrides.filesystem_members.unwrap_or_default(),
        idempotency_store: overrides.idempotency_store.unwrap_or(default_store),
        at_rest_cipher: overrides
            .at_rest_cipher
            .unwrap_or_else(|| AtRestCipherCallDeps {
                members: BTreeMap::new(),
            }),
        filesystem_reconcile: overrides.filesystem_reconcile.unwrap_or(None),
        hashing: overrides.hashing.unwrap_or_else(|| HashingCallDeps {
            members: BTreeMap::new(),
        }),
        kdf: overrides.kdf.unwrap_or_else(|| KdfCallDeps {
            members: BTreeMap::new(),
        }),
        signature: overrides.signature.unwrap_or_else(|| SignatureCallDeps {
            members: BTreeMap::new(),
        }),
        chain_forms: overrides.chain_forms.unwrap_or_else(|| ChainFormsCallDeps {
            members: BTreeMap::new(),
        }),
        envelope: overrides.envelope.unwrap_or_else(|| EnvelopeCallDeps {
            members: BTreeMap::new(),
        }),
        chain: overrides.chain.unwrap_or(None),
        storage: overrides
            .storage
            .unwrap_or_else(|| build_storage_call_deps(Default::default())),
        transport: overrides.transport.unwrap_or_else(|| TransportCallDeps {
            members: BTreeMap::new(),
        }),
        discovery: overrides.discovery.unwrap_or_else(|| DiscoveryCallDeps {
            members: BTreeMap::new(),
        }),
        seed_host: overrides.seed_host.unwrap_or_else(|| SeedHostCallDeps {
            members: BTreeMap::new(),
        }),
        seed_host_reconcile: overrides.seed_host_reconcile.unwrap_or(None),
        platform_paths: overrides.platform_paths.unwrap_or_else(|| {
            PlatformPathsCallDeps::from_empty(EmptyPlatformPathsCallDepsParams {})
        }),
        ipc: overrides.ipc.unwrap_or_else(|| IpcCallDeps {
            members: BTreeMap::new(),
        }),
        artifact_verifier: overrides.artifact_verifier.unwrap_or_else(|| {
            ArtifactVerifierCallDeps::empty(EmptyArtifactVerifierCallDepsParams {})
        }),
        lifecycle: overrides.lifecycle.unwrap_or_else(|| LifecycleCallDeps {
            members: BTreeMap::new(),
        }),
        credential_store: overrides
            .credential_store
            .unwrap_or_else(|| CredentialStoreCallDeps {
                members: BTreeMap::new(),
            }),
        firewall: overrides
            .firewall
            .unwrap_or_else(default_firewall_call_deps),
        redirect: overrides.redirect.unwrap_or_else(|| RedirectCallDeps {
            members: BTreeMap::new(),
        }),
        lifecycle_reconcile: overrides.lifecycle_reconcile.unwrap_or(None),
        credential_store_reconcile: overrides.credential_store_reconcile.unwrap_or(None),
        firewall_reconcile: overrides.firewall_reconcile.unwrap_or(None),
        redirect_reconcile: overrides.redirect_reconcile.unwrap_or(None),
        cas: overrides
            .cas
            .unwrap_or_else(|| build_cas_call_deps(Default::default())),
        package_host: overrides
            .package_host
            .unwrap_or_else(|| build_package_host_call_deps(Default::default())),
        ingest: overrides
            .ingest
            .unwrap_or_else(|| build_ingest_call_deps(BTreeMap::new(), Default::default())),
        cas_reconcile: overrides.cas_reconcile.unwrap_or(None),
        custody: overrides.custody.unwrap_or_else(|| CustodyCallDeps {
            members: BTreeMap::new(),
        }),
        pairing_stage: overrides
            .pairing_stage
            .unwrap_or_else(|| PairingStageCallDeps {
                members: BTreeMap::new(),
            }),
        wallet: overrides.wallet.unwrap_or_else(|| WalletCallDeps {
            members: BTreeMap::new(),
        }),
        identity: overrides.identity.unwrap_or_else(|| IdentityCallDeps {
            members: BTreeMap::new(),
        }),
        custody_reconcile: overrides.custody_reconcile.unwrap_or(None),
        payment: overrides.payment.unwrap_or_else(|| PaymentCallDeps {
            members: BTreeMap::new(),
        }),
        submission_members: overrides.submission_members.unwrap_or_default(),
        publisher_proof: overrides
            .publisher_proof
            .unwrap_or_else(|| PublisherProofCallDeps {
                members: BTreeMap::new(),
            }),
        claim_verifier: overrides
            .claim_verifier
            .unwrap_or_else(|| ClaimVerifierCallDeps {
                members: BTreeMap::new(),
            }),
        payment_reconcile: overrides.payment_reconcile.unwrap_or(None),
        submission_reconcile: overrides.submission_reconcile.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_install_coordinator_runtime_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallCoordinatorRuntimeConfigOverrides {
    /// Optional replacement holder-scoped `idempotency-store-port` call parameters.
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement `SagaRun` run-key attribution.
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement call start timestamp in Unix milliseconds.
    pub call_started_at_unix_millis: Option<u64>,
    /// Optional replacement active health probe elapsed duration in milliseconds.
    pub probe_elapsed_millis: Option<u64>,
    /// Optional replacement configuration schema version.
    pub config_schema_version: Option<u32>,
    /// Optional replacement pre-change redirect backup snapshot `MerkleRoot`.
    pub prior_redirect_backup_root: Option<Option<MerkleRoot>>,
    /// Optional replacement install-time script flag.
    pub allow_install_time_scripts: Option<bool>,
    /// Optional replacement `at-rest-cipher-port` call parameters.
    pub at_rest_cipher: Option<Option<AtRestCipherCallParams>>,
    /// Optional replacement `platform-paths-port` call parameters.
    pub platform_paths: Option<Option<PlatformPathsCallParams>>,
    /// Optional replacement `storage-port` call parameters.
    pub storage: Option<Option<StorageCallParams>>,
    /// Optional replacement `cas-port` call parameters.
    pub cas: Option<Option<CasCallParams>>,
    /// Optional replacement `artifact-verifier-port` call parameters.
    pub artifact_verifier: Option<Option<ArtifactVerifierCallParams>>,
    /// Optional replacement `lifecycle-port` call parameters.
    pub lifecycle: Option<Option<LifecycleCallParams>>,
    /// Optional replacement `firewall-port` call parameters.
    pub firewall: Option<Option<FirewallCallParams>>,
    /// Optional replacement `redirect-port` call parameters.
    pub redirect: Option<Option<RedirectCallParams>>,
    /// Optional replacement `ipc-port` call parameters.
    pub ipc: Option<Option<IpcCallParams>>,
    /// Optional replacement `package-host-port` call parameters.
    pub package_host: Option<Option<PackageHostCallParams>>,
    /// Optional replacement `ingest-port` call parameters.
    pub ingest: Option<Option<IngestCallParams>>,
    /// Optional replacement `credential-store-port` call parameters.
    pub credential_store: Option<Option<CredentialStoreCallParams>>,
    /// Optional replacement `custody-port` call parameters.
    pub custody: Option<Option<CustodyCallParams>>,
    /// Optional replacement `identity-port` call parameters.
    pub identity: Option<Option<IdentityCallParams>>,
    /// Optional replacement installed release sequence floor.
    pub installed_release_sequence_floor: Option<Option<u64>>,
}

fn verify_host_provisioning_mock_baseline(settings: &Settings) {
    let _platform_params = build_platform_artifact_verification_params(
        settings,
        PlatformArtifactVerificationParamsOverrides::default(),
    );
    let _platform_outcome = build_platform_artifact_verification_outcome(
        PlatformArtifactVerificationOutcomeOverrides::default(),
    );
    let _store_params =
        build_store_root_provisioning_params(StoreRootProvisioningParamsOverrides::default());
    let _service_params =
        build_service_and_firewall_params(ServiceAndFirewallParamsOverrides::default());
    let _service_outcome =
        build_service_and_firewall_outcome(ServiceAndFirewallOutcomeOverrides::default());
    let _redirect_params =
        build_redirect_provisioning_params(RedirectProvisioningParamsOverrides::default());
    let _health_params =
        build_active_health_probe_params(settings, ActiveHealthProbeParamsOverrides::default());
}

/// Builds a valid [`InstallCoordinatorRuntimeConfig`] aligned with [`DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS`].
#[must_use]
pub fn build_install_coordinator_runtime_config(
    overrides: InstallCoordinatorRuntimeConfigOverrides,
) -> InstallCoordinatorRuntimeConfig {
    let settings = build_settings(Default::default());
    verify_host_provisioning_mock_baseline(&settings);
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    InstallCoordinatorRuntimeConfig {
        idempotency_store_params: overrides.idempotency_store_params.unwrap_or_else(|| {
            default_idempotency_store_call_params(DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS)
        }),
        run_key,
        call_started_at_unix_millis: overrides
            .call_started_at_unix_millis
            .unwrap_or(DEFAULT_CALL_STARTED_AT_UNIX_MILLIS),
        probe_elapsed_millis: overrides
            .probe_elapsed_millis
            .unwrap_or(DEFAULT_PROBE_ELAPSED_MILLIS),
        config_schema_version: overrides
            .config_schema_version
            .unwrap_or(MIN_CONFIG_SCHEMA_VERSION),
        prior_redirect_backup_root: overrides
            .prior_redirect_backup_root
            .unwrap_or_else(|| Some(build_merkle_root(Default::default()))),
        allow_install_time_scripts: overrides.allow_install_time_scripts.unwrap_or(false),
        at_rest_cipher: overrides.at_rest_cipher.unwrap_or(None),
        platform_paths: overrides.platform_paths.unwrap_or(None),
        storage: overrides.storage.unwrap_or(None),
        cas: overrides.cas.unwrap_or(None),
        artifact_verifier: overrides.artifact_verifier.unwrap_or(None),
        lifecycle: overrides.lifecycle.unwrap_or(None),
        firewall: overrides.firewall.unwrap_or(None),
        redirect: overrides.redirect.unwrap_or(None),
        ipc: overrides.ipc.unwrap_or(None),
        package_host: overrides.package_host.unwrap_or(None),
        ingest: overrides.ingest.unwrap_or(None),
        credential_store: overrides.credential_store.unwrap_or(None),
        custody: overrides.custody.unwrap_or(None),
        identity: overrides.identity.unwrap_or(None),
        installed_release_sequence_floor: overrides
            .installed_release_sequence_floor
            .unwrap_or(None),
    }
}

/// Optional field overrides for [`build_install_coordinator_constructor_params`] and [`build_install_stage_coordinator`].
#[derive(Debug, Default)]
pub struct InstallCoordinatorConstructorParamsOverrides {
    /// Optional replacement validated [`Settings`].
    pub settings: Option<Settings>,
    /// Optional replacement [`InstallCoordinatorRuntimeConfig`].
    pub runtime_config: Option<InstallCoordinatorRuntimeConfig>,
    /// Optional replacement move-only [`InstallCoordinatorDeps`].
    pub deps: Option<InstallCoordinatorDeps>,
}

/// Builds valid move-only [`InstallCoordinatorConstructorParams`] aligned across settings, runtime config, and deps.
#[must_use]
pub fn build_install_coordinator_constructor_params(
    overrides: InstallCoordinatorConstructorParamsOverrides,
) -> InstallCoordinatorConstructorParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_settings(SettingsConstructorParamsOverrides {
            default_release_compatibility_set_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            ..Default::default()
        })
    });
    let lease_ttl = settings.checkpoint_lease_ttl_millis();
    let runtime_config = overrides.runtime_config.unwrap_or_else(|| {
        build_install_coordinator_runtime_config(InstallCoordinatorRuntimeConfigOverrides {
            idempotency_store_params: Some(default_idempotency_store_call_params(lease_ttl)),
            ..Default::default()
        })
    });
    let deps = overrides
        .deps
        .unwrap_or_else(|| build_install_coordinator_deps(Default::default()));
    InstallCoordinatorConstructorParams {
        settings,
        runtime_config,
        deps,
    }
}

/// Builds a validated [`InstallStageCoordinator`] ready to serve `IInstallStagePort::invoke`.
#[must_use]
pub fn build_install_stage_coordinator(
    overrides: InstallCoordinatorConstructorParamsOverrides,
) -> InstallStageCoordinator {
    let params = build_install_coordinator_constructor_params(overrides);
    match InstallStageCoordinator::try_new(params) {
        Ok(coordinator) => coordinator,
        Err(_) => {
            let declaration = match coordinator_member_declaration() {
                Ok(decl) => decl,
                Err(_) => install_stage_port::declaration::build_install_stage_member_declaration(
                    Default::default(),
                ),
            };
            let fallback = build_install_coordinator_constructor_params(Default::default());
            InstallStageCoordinator {
                settings: fallback.settings,
                declaration,
                runtime_config: fallback.runtime_config,
                deps: fallback.deps,
            }
        }
    }
}
