//! Reusable test-harness collaborator wiring, async runner, and payload builders for `host_provisioning` unit tests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use artifact_verifier_port::call::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallParams, ArtifactVerifierCallPayload,
    SingleArtifactVerifierMemberDepsParams, build_artifact_verifier_call_params,
    build_artifact_verifier_call_payload, build_registered_artifact_verifier_member,
};
use cas_port::call::{
    CasCallDeps, CasCallDepsOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_registered_member,
};
use cas_port::declaration::CasIdentifier;
use cas_port::port::build_cas_call_payload;
use cas_port::reconcile::CasReconcileDeps;
use credential_store_port::call::{
    CredentialStoreCallDeps, CredentialStoreMemberHandle, build_credential_store_call_params,
    build_credential_store_call_payload,
};
use credential_store_port::declaration::CredentialStoreIdentifier;
use credential_store_port::reconcile::CredentialStoreReconcileDeps;
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemMemberBinding, build_filesystem_call_params,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemIdentifier, build_filesystem_declaration,
};
use filesystem_port::port::build_filesystem_port_call_payload;
use filesystem_port::reconcile::ReconcileFilesystemStageDeps;
use firewall_port::call::{
    FirewallCallDeps, FirewallCallDepsConstructorParamsOverrides, FirewallPortHandle,
    build_firewall_call_deps, build_firewall_call_params, build_firewall_call_payload,
    build_firewall_registered_member,
};
use firewall_port::reconcile::ReconcileFirewallDeps;
use ingest_port::call::{
    IngestCallDeps, build_ingest_call_deps, build_ingest_call_params, build_ingest_call_payload,
    build_ingest_registered_member,
};
use ingest_port::declaration::IngestIdentifier;
use install_stage_port::declaration::{InstallStoreRootKind, ServiceLifecycleAction};
use ipc_port::call::{IpcCallDeps, SharedIpcPort, build_ipc_call_params, build_ipc_call_payload};
use ipc_port::declaration::IpcIdentifier;
use lifecycle_port::call::{
    LifecycleCallDeps, build_lifecycle_call_params, build_lifecycle_registered_member,
};
use lifecycle_port::declaration::LifecycleIdentifier;
use lifecycle_port::port::build_lifecycle_payload;
use lifecycle_port::reconcile::LifecycleReconcileDeps;
use package_host_port::call::{
    PackageHostCallDeps, PackageHostCallDepsOverrides, build_package_host_call_deps,
    build_package_host_call_params, build_package_host_call_payload,
    build_package_host_registered_member,
};
use package_host_port::declaration::PackageHostIdentifier;
use platform_paths_port::call::{
    PlatformPathsCallDeps, SinglePlatformPathsMemberDepsParams,
    build_platform_paths_registered_member,
};
use redirect_port::call::{
    RedirectCallDeps, RedirectPortHandle, build_redirect_call_deps, build_redirect_call_params,
};
use redirect_port::declaration::build_redirect_execution_payload;
use redirect_port::reconcile::RedirectReconcileDeps;
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParamsOverrides, build_storage_call_deps,
    build_storage_registered_member,
};
use storage_port::port::build_storage_payload;

use super::test_harness_ports::{
    StubArtifactVerifierPort, StubCredentialStorePort, StubFilesystemPort, StubLifecyclePort,
    StubOutcomeMode, StubPlatformPathsPort, StubStoragePort,
};
use super::test_harness_ports_net::{
    StubCasPort, StubFirewallPort, StubIngestPort, StubIpcPort, StubPackageHostPort,
    StubRedirectPort,
};
use super::{
    ActiveHealthProbePayload, ArtifactVerifierDispatchRequest, FilesystemRootOperationRequest,
    HostProvisioningDeps, HostProvisioningFuture, HostProvisioningResult,
    ServiceLifecycleDispatchStep,
};

pub(super) fn run_future<T>(
    future: HostProvisioningFuture<'_, T>,
) -> Result<HostProvisioningResult<T>, std::io::Error> {
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    Ok(runtime.block_on(future))
}

#[derive(Clone, Copy, Debug)]
pub(super) struct TestPortModes {
    pub(super) platform_paths: StubOutcomeMode,
    pub(super) artifact_verifier: StubOutcomeMode,
    pub(super) filesystem: StubOutcomeMode,
    pub(super) storage: StubOutcomeMode,
    pub(super) lifecycle: StubOutcomeMode,
    pub(super) credential_store: StubOutcomeMode,
    pub(super) firewall: StubOutcomeMode,
    pub(super) redirect: StubOutcomeMode,
    pub(super) cas: StubOutcomeMode,
    pub(super) ipc: StubOutcomeMode,
    pub(super) package_host: StubOutcomeMode,
    pub(super) ingest: StubOutcomeMode,
}

impl TestPortModes {
    pub(super) const fn all_succeed() -> Self {
        Self {
            platform_paths: StubOutcomeMode::Succeed,
            artifact_verifier: StubOutcomeMode::Succeed,
            filesystem: StubOutcomeMode::Succeed,
            storage: StubOutcomeMode::Succeed,
            lifecycle: StubOutcomeMode::Succeed,
            credential_store: StubOutcomeMode::Succeed,
            firewall: StubOutcomeMode::Succeed,
            redirect: StubOutcomeMode::Succeed,
            cas: StubOutcomeMode::Succeed,
            ipc: StubOutcomeMode::Succeed,
            package_host: StubOutcomeMode::Succeed,
            ingest: StubOutcomeMode::Succeed,
        }
    }
}

pub(super) struct TestCallCounters {
    pub(super) artifact_verifier: Arc<AtomicUsize>,
    pub(super) filesystem: Arc<AtomicUsize>,
    pub(super) lifecycle: Arc<AtomicUsize>,
    pub(super) credential_store: Arc<AtomicUsize>,
    pub(super) firewall: Arc<AtomicUsize>,
    pub(super) redirect: Arc<AtomicUsize>,
    pub(super) cas: Arc<AtomicUsize>,
    pub(super) ipc: Arc<AtomicUsize>,
    pub(super) package_host: Arc<AtomicUsize>,
    pub(super) ingest: Arc<AtomicUsize>,
}

impl TestCallCounters {
    fn new() -> Self {
        Self {
            artifact_verifier: Arc::new(AtomicUsize::new(0)),
            filesystem: Arc::new(AtomicUsize::new(0)),
            lifecycle: Arc::new(AtomicUsize::new(0)),
            credential_store: Arc::new(AtomicUsize::new(0)),
            firewall: Arc::new(AtomicUsize::new(0)),
            redirect: Arc::new(AtomicUsize::new(0)),
            cas: Arc::new(AtomicUsize::new(0)),
            ipc: Arc::new(AtomicUsize::new(0)),
            package_host: Arc::new(AtomicUsize::new(0)),
            ingest: Arc::new(AtomicUsize::new(0)),
        }
    }
}

pub(super) struct OwnedFsFixture {
    pub(super) declaration: FilesystemDeclaration,
    pub(super) port: StubFilesystemPort,
}

impl OwnedFsFixture {
    pub(super) fn as_deps(&self) -> CallFilesystemDeps<'_> {
        CallFilesystemDeps {
            members: BTreeMap::from([(
                FilesystemIdentifier::Os,
                FilesystemMemberBinding {
                    declaration: &self.declaration,
                    port: &self.port,
                },
            )]),
        }
    }
}

pub(super) struct OwnedHostDeps {
    pub(super) platform_paths: PlatformPathsCallDeps,
    pub(super) artifact_verifier: ArtifactVerifierCallDeps,
    pub(super) storage: StorageCallDeps,
    pub(super) lifecycle: LifecycleCallDeps,
    pub(super) credential_store: CredentialStoreCallDeps,
    pub(super) firewall: FirewallCallDeps,
    pub(super) redirect: RedirectCallDeps,
    pub(super) cas: CasCallDeps,
    pub(super) ipc: IpcCallDeps,
    pub(super) package_host: PackageHostCallDeps,
    pub(super) ingest: IngestCallDeps,
    pub(super) filesystem_reconcile: Option<ReconcileFilesystemStageDeps>,
    pub(super) lifecycle_reconcile: Option<LifecycleReconcileDeps>,
    pub(super) credential_store_reconcile: Option<CredentialStoreReconcileDeps>,
    pub(super) firewall_reconcile: Option<ReconcileFirewallDeps>,
    pub(super) redirect_reconcile: Option<RedirectReconcileDeps>,
    pub(super) cas_reconcile: Option<CasReconcileDeps>,
    pub(super) counters: TestCallCounters,
}

impl OwnedHostDeps {
    pub(super) fn new(modes: TestPortModes) -> (Self, OwnedFsFixture) {
        let counters = TestCallCounters::new();
        let platform_paths =
            PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
                registered: build_platform_paths_registered_member(
                    Arc::new(StubPlatformPathsPort {
                        mode: modes.platform_paths,
                    }),
                    Default::default(),
                ),
            });
        let artifact_verifier =
            ArtifactVerifierCallDeps::from_single_member(SingleArtifactVerifierMemberDepsParams {
                member: build_registered_artifact_verifier_member(
                    Arc::new(StubArtifactVerifierPort {
                        mode: modes.artifact_verifier,
                        calls: Arc::clone(&counters.artifact_verifier),
                    }),
                    Default::default(),
                ),
            });
        let fs_fixture = OwnedFsFixture {
            declaration: build_filesystem_declaration(Default::default()),
            port: StubFilesystemPort {
                mode: modes.filesystem,
                calls: Arc::clone(&counters.filesystem),
            },
        };
        let storage = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
            members: Some(vec![build_storage_registered_member(
                Arc::new(StubStoragePort {
                    mode: modes.storage,
                }),
                Default::default(),
            )]),
        });
        let lifecycle = LifecycleCallDeps {
            members: BTreeMap::from([(
                LifecycleIdentifier::Systemd,
                build_lifecycle_registered_member(
                    Box::new(StubLifecyclePort {
                        mode: modes.lifecycle,
                        calls: Arc::clone(&counters.lifecycle),
                    }),
                    Default::default(),
                ),
            )]),
        };
        let cs_handle: CredentialStoreMemberHandle = Arc::new(StubCredentialStorePort {
            mode: modes.credential_store,
            calls: Arc::clone(&counters.credential_store),
        });
        let credential_store = CredentialStoreCallDeps {
            members: BTreeMap::from([
                (
                    CredentialStoreIdentifier::MacosKeychain,
                    Arc::clone(&cs_handle),
                ),
                (
                    CredentialStoreIdentifier::WindowsDpapi,
                    Arc::clone(&cs_handle),
                ),
                (CredentialStoreIdentifier::LinuxSecretService, cs_handle),
            ]),
        };
        let fw_handle: FirewallPortHandle = Arc::new(StubFirewallPort {
            mode: modes.firewall,
            calls: Arc::clone(&counters.firewall),
        });
        let fw_default_member = build_firewall_registered_member(fw_handle, Default::default());
        let fw_default_id = build_firewall_call_params(Default::default()).identifier;
        let firewall = build_firewall_call_deps(
            BTreeMap::from([(fw_default_id, fw_default_member)]),
            FirewallCallDepsConstructorParamsOverrides,
        );
        let red_handle: RedirectPortHandle = Arc::new(StubRedirectPort {
            mode: modes.redirect,
            calls: Arc::clone(&counters.redirect),
        });
        let redirect = build_redirect_call_deps(red_handle, Default::default());
        let cas = build_cas_call_deps(CasCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CasIdentifier::Filesystem,
                build_cas_registered_member(
                    Box::new(StubCasPort {
                        mode: modes.cas,
                        calls: Arc::clone(&counters.cas),
                    }),
                    Default::default(),
                ),
            )])),
        });
        let ipc_handle: SharedIpcPort = Arc::new(StubIpcPort {
            mode: modes.ipc,
            calls: Arc::clone(&counters.ipc),
        });
        let ipc = IpcCallDeps {
            members: BTreeMap::from([(IpcIdentifier::UnixSocket, ipc_handle)]),
        };
        let package_host = build_package_host_call_deps(PackageHostCallDepsOverrides {
            members: Some(BTreeMap::from([(
                PackageHostIdentifier::Npm,
                build_package_host_registered_member(
                    Arc::new(StubPackageHostPort {
                        mode: modes.package_host,
                        calls: Arc::clone(&counters.package_host),
                    }),
                    Default::default(),
                ),
            )])),
        });
        let ingest = build_ingest_call_deps(
            BTreeMap::from([(
                IngestIdentifier::Npm,
                build_ingest_registered_member(
                    Arc::new(StubIngestPort {
                        mode: modes.ingest,
                        calls: Arc::clone(&counters.ingest),
                    }),
                    Default::default(),
                ),
            )]),
            Default::default(),
        );
        let owned = Self {
            platform_paths,
            artifact_verifier,
            storage,
            lifecycle,
            credential_store,
            firewall,
            redirect,
            cas,
            ipc,
            package_host,
            ingest,
            filesystem_reconcile: None,
            lifecycle_reconcile: None,
            credential_store_reconcile: None,
            firewall_reconcile: None,
            redirect_reconcile: None,
            cas_reconcile: None,
            counters,
        };
        (owned, fs_fixture)
    }

    pub(super) fn as_deps<'a>(
        &'a self,
        fs_deps: &'a CallFilesystemDeps<'a>,
    ) -> HostProvisioningDeps<'a> {
        HostProvisioningDeps {
            platform_paths: &self.platform_paths,
            artifact_verifier: &self.artifact_verifier,
            filesystem: fs_deps,
            storage: &self.storage,
            lifecycle: &self.lifecycle,
            credential_store: &self.credential_store,
            firewall: &self.firewall,
            redirect: &self.redirect,
            cas: &self.cas,
            ipc: &self.ipc,
            package_host: &self.package_host,
            ingest: &self.ingest,
            filesystem_reconcile: self.filesystem_reconcile.as_ref(),
            lifecycle_reconcile: self.lifecycle_reconcile.as_ref(),
            credential_store_reconcile: self.credential_store_reconcile.as_ref(),
            firewall_reconcile: self.firewall_reconcile.as_ref(),
            redirect_reconcile: self.redirect_reconcile.as_ref(),
            cas_reconcile: self.cas_reconcile.as_ref(),
        }
    }
}

pub(super) fn build_verifier_dispatch() -> ArtifactVerifierDispatchRequest {
    let params: ArtifactVerifierCallParams =
        build_artifact_verifier_call_params(Default::default());
    let payload: ArtifactVerifierCallPayload =
        build_artifact_verifier_call_payload(Default::default());
    ArtifactVerifierDispatchRequest { params, payload }
}

pub(super) fn build_fs_request(root: InstallStoreRootKind) -> FilesystemRootOperationRequest {
    FilesystemRootOperationRequest {
        root,
        params: build_filesystem_call_params(Default::default()),
        payload: build_filesystem_port_call_payload(Default::default()),
    }
}

pub(super) fn build_lifecycle_step(action: ServiceLifecycleAction) -> ServiceLifecycleDispatchStep {
    ServiceLifecycleDispatchStep {
        action,
        params: build_lifecycle_call_params(Default::default()),
        payload: build_lifecycle_payload(Default::default()),
    }
}

pub(super) fn build_default_firewall_dispatch() -> (
    firewall_port::call::FirewallCallParams,
    firewall_port::call::FirewallCallPayload,
) {
    (
        build_firewall_call_params(Default::default()),
        build_firewall_call_payload(Default::default()),
    )
}

pub(super) fn build_default_credential_store_dispatch() -> (
    credential_store_port::call::CredentialStoreCallParams,
    credential_store_port::call::CredentialStoreCallPayload,
) {
    (
        build_credential_store_call_params(Default::default()),
        build_credential_store_call_payload(Default::default()),
    )
}

pub(super) fn build_default_cas_dispatch() -> (
    cas_port::call::CasCallParams,
    cas_port::port::CasCallPayload,
) {
    (
        build_cas_call_params(Default::default()),
        build_cas_call_payload(Default::default()),
    )
}

pub(super) fn build_default_redirect_dispatch() -> (
    redirect_port::call::RedirectCallParams,
    redirect_port::declaration::RedirectExecutionPayload,
) {
    (
        build_redirect_call_params(Default::default()),
        build_redirect_execution_payload(Default::default()),
    )
}

pub(super) fn build_default_storage_payload() -> storage_port::port::StoragePayload {
    build_storage_payload(Default::default())
}

pub(super) fn build_health_probe_payload(
    probe_elapsed_millis: u64,
    include_ingest: bool,
) -> ActiveHealthProbePayload {
    ActiveHealthProbePayload {
        probed_at_unix_millis: 1_740_000_000_500_u64,
        probe_elapsed_millis,
        ipc_probe: (
            build_ipc_call_params(Default::default()),
            build_ipc_call_payload(Default::default()),
        ),
        lifecycle_probe: (
            build_lifecycle_call_params(Default::default()),
            build_lifecycle_payload(Default::default()),
        ),
        cas_probe: (
            build_cas_call_params(Default::default()),
            build_cas_call_payload(Default::default()),
        ),
        package_host_probe: (
            build_package_host_call_params(Default::default()),
            build_package_host_call_payload(Default::default()),
        ),
        ingest_probe: if include_ingest {
            Some((
                build_ingest_call_params(Default::default()),
                build_ingest_call_payload(Default::default()),
            ))
        } else {
            None
        },
    }
}
