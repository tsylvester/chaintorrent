//! Owned `pub(crate)` future/result aliases, borrowed collaborator bundle, parameter structs, move-only payload structs, and outcome structs for [`super`].

use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::pin::Pin;

use artifact_verifier_port::call::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallParams, ArtifactVerifierCallPayload,
};
use artifact_verifier_port::declaration::ArtifactVerifierOutput;
use cas_port::call::{CasCallDeps, CasCallParams};
use cas_port::port::CasCallPayload;
use cas_port::reconcile::{CasReconcileDeps, CasReconcileParams, CasReconcilePayload};
use credential_store_port::call::{
    CredentialStoreCallDeps, CredentialStoreCallParams, CredentialStoreCallPayload,
};
use credential_store_port::reconcile::{
    CredentialStoreReconcileDeps, CredentialStoreReconcileParams, CredentialStoreReconcilePayload,
};
use filesystem_port::call::{CallFilesystemDeps, FilesystemCallParams};
use filesystem_port::port::FilesystemPortCallPayload;
use filesystem_port::reconcile::{
    ReconcileFilesystemStageDeps, ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload,
};
use firewall_port::call::{FirewallCallDeps, FirewallCallParams, FirewallCallPayload};
use firewall_port::reconcile::{
    ReconcileFirewallDeps, ReconcileFirewallParams, ReconcileFirewallPayload,
};
use ingest_port::call::{IngestCallDeps, IngestCallParams, IngestCallPayload};
use install_stage_port::declaration::{
    InstallControlSurface, InstallOperatingMode, InstallOperationKind, InstallStoreRootKind,
    PlatformTargetFormDescriptor, RedirectScopeKind, ServiceFacilityKind, ServiceLifecycleAction,
    UpdateSchemaTransitionKind,
};
use install_stage_port::port::{
    ArtifactBundleInput, PlatformContextInput, RedirectConfigInput, StoreRootLayoutInput,
    UninstallRequestInput,
};
use ipc_port::call::{IpcCallDeps, IpcCallParams, IpcCallPayload};
use lifecycle_port::call::{LifecycleCallDeps, LifecycleCallParams};
use lifecycle_port::port::LifecyclePayload;
use lifecycle_port::reconcile::{
    LifecycleReconcileDeps, LifecycleReconcileParams, LifecycleReconcilePayload,
};
use package_host_port::call::{PackageHostCallDeps, PackageHostCallParams, PackageHostCallPayload};
use platform_paths_port::call::{
    PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload,
};
use protocol_products::merkle_commitment::MerkleRoot;
use redirect_port::call::{RedirectCallDeps, RedirectCallParams};
use redirect_port::declaration::RedirectExecutionPayload;
use redirect_port::reconcile::{
    RedirectReconcileDeps, RedirectReconcileParams, RedirectReconcilePayload,
};
use storage_port::call::{StorageCallDeps, StorageCallParams};
use storage_port::port::StoragePayload;

use crate::error::InstallCoordinatorError;
use crate::settings::Settings;

/// Direct two-arm return alias for host-provisioning operations carrying pointer-sized [`InstallCoordinatorError`] on failure.
pub(crate) type HostProvisioningResult<T> = Result<T, InstallCoordinatorError>;

/// Heap-allocated `Send` future returned by asynchronous host-provisioning entrypoints.
pub(crate) type HostProvisioningFuture<'a, T> =
    Pin<Box<dyn Future<Output = HostProvisioningResult<T>> + Send + 'a>>;

/// Borrowed host-provisioning collaborator bundle holding narrow family-call and optional lapsed-lease reconciliation tables.
#[derive(Clone, Copy)]
pub(crate) struct HostProvisioningDeps<'a> {
    /// Borrowed `platform-paths-port` family-call collaborator table.
    pub platform_paths: &'a PlatformPathsCallDeps,
    /// Borrowed `artifact-verifier-port` family-call collaborator table.
    pub artifact_verifier: &'a ArtifactVerifierCallDeps,
    /// Borrowed `filesystem-port` family-call collaborator table.
    pub filesystem: &'a CallFilesystemDeps<'a>,
    /// Borrowed `storage-port` family-call collaborator table.
    pub storage: &'a StorageCallDeps,
    /// Borrowed `lifecycle-port` family-call collaborator table.
    pub lifecycle: &'a LifecycleCallDeps,
    /// Borrowed `credential-store-port` family-call collaborator table.
    pub credential_store: &'a CredentialStoreCallDeps,
    /// Borrowed `firewall-port` family-call collaborator table.
    pub firewall: &'a FirewallCallDeps,
    /// Borrowed `redirect-port` family-call collaborator table.
    pub redirect: &'a RedirectCallDeps,
    /// Borrowed `cas-port` family-call collaborator table.
    pub cas: &'a CasCallDeps,
    /// Borrowed `ipc-port` family-call collaborator table.
    pub ipc: &'a IpcCallDeps,
    /// Borrowed `package-host-port` family-call collaborator table.
    pub package_host: &'a PackageHostCallDeps,
    /// Borrowed `ingest-port` family-call collaborator table.
    pub ingest: &'a IngestCallDeps,
    /// Optional `filesystem-port` lapsed-lease reconciliation collaborator table.
    pub filesystem_reconcile: Option<&'a ReconcileFilesystemStageDeps>,
    /// Optional `lifecycle-port` lapsed-lease reconciliation collaborator table.
    pub lifecycle_reconcile: Option<&'a LifecycleReconcileDeps>,
    /// Optional `credential-store-port` lapsed-lease reconciliation collaborator table.
    pub credential_store_reconcile: Option<&'a CredentialStoreReconcileDeps>,
    /// Optional `firewall-port` lapsed-lease reconciliation collaborator table.
    pub firewall_reconcile: Option<&'a ReconcileFirewallDeps>,
    /// Optional `redirect-port` lapsed-lease reconciliation collaborator table.
    pub redirect_reconcile: Option<&'a RedirectReconcileDeps>,
    /// Optional `cas-port` lapsed-lease reconciliation collaborator table.
    pub cas_reconcile: Option<&'a CasReconcileDeps>,
}

impl Debug for HostProvisioningDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostProvisioningDeps")
            .field("platform_paths", &true)
            .field("artifact_verifier", &true)
            .field("filesystem", &true)
            .field("storage", &true)
            .field("lifecycle", &true)
            .field("credential_store", &true)
            .field("firewall", &true)
            .field("redirect", &true)
            .field("cas", &true)
            .field("ipc", &true)
            .field("package_host", &true)
            .field("ingest", &true)
            .field("filesystem_reconcile", &self.filesystem_reconcile.is_some())
            .field("lifecycle_reconcile", &self.lifecycle_reconcile.is_some())
            .field(
                "credential_store_reconcile",
                &self.credential_store_reconcile.is_some(),
            )
            .field("firewall_reconcile", &self.firewall_reconcile.is_some())
            .field("redirect_reconcile", &self.redirect_reconcile.is_some())
            .field("cas_reconcile", &self.cas_reconcile.is_some())
            .finish()
    }
}

/// Fixed stage parameters for [`super::verify_platform_and_artifact`] (`SI-03`, `SI-04`, `SI-06`, `SI-17`, `IC-02`, `IC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PlatformArtifactVerificationParams<'a> {
    /// Borrowed validated coordinator settings governing elevation policy and artifact byte ceiling.
    pub settings: &'a Settings,
    /// Active installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Validated target OS, CPU architecture, service facility, and artifact verifier descriptor.
    pub platform: PlatformTargetFormDescriptor,
}

/// Move-only `artifact-verifier-port` dispatch request pairing call parameters with move-only verification payload (`SI-04`, `IC-02`).
#[derive(Debug)]
pub(crate) struct ArtifactVerifierDispatchRequest {
    /// Selected artifact verifier member identifier and fold-admitted verification plan parameters.
    pub params: ArtifactVerifierCallParams,
    /// Move-only verification execution context and signed-artifact input bundle.
    pub payload: ArtifactVerifierCallPayload,
}

/// Move-only runtime payload for [`super::verify_platform_and_artifact`] (`SI-03`, `SI-04`, `SI-06`, `SI-17`, `IC-02`, `IC-03`).
#[derive(Debug)]
pub(crate) struct PlatformArtifactVerificationPayload {
    /// Host platform detection context including detected service facilities and elevation availability.
    pub platform_context: PlatformContextInput,
    /// Optional signed native artifact bundle metadata to authenticate.
    pub artifact_bundle: Option<ArtifactBundleInput>,
    /// Optional installed release sequence floor enforcing monotonic anti-downgrade and rollback rules.
    pub installed_release_sequence_floor: Option<u64>,
    /// Optional configuration schema transition direction during `SignedAtomicUpdate`.
    pub update_schema_transition: Option<UpdateSchemaTransitionKind>,
    /// Optional move-only `artifact-verifier-port` dispatch request required whenever `artifact_bundle` is `Some`.
    pub verifier_dispatch: Option<ArtifactVerifierDispatchRequest>,
}

/// Verified host service facility and optional authenticated artifact attestation outcome (`SI-03`, `SI-04`, `SI-06`, `SI-17`, `IC-02`, `IC-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlatformArtifactVerificationOutcome {
    /// Selected effective host daemon service facility satisfying policy and host availability.
    pub effective_service_facility: ServiceFacilityKind,
    /// Authenticated artifact Merkle root when an artifact bundle was verified.
    pub authenticated_artifact_root: Option<MerkleRoot>,
    /// Verified artifact attestation output returned by `call_artifact_verifier`.
    pub verifier_output: Option<ArtifactVerifierOutput>,
}

/// Fixed stage parameters for [`super::provision_or_migrate_store_roots`] (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StoreRootProvisioningParams {
    /// Active installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Effective host daemon service facility governing unprivileged vs. service-principal permissioning.
    pub effective_service_facility: ServiceFacilityKind,
    /// Selected `platform-paths-port` member identifier and plan parameters.
    pub platform_paths_params: PlatformPathsCallParams,
    /// Selected `storage-port` member identifier and plan parameters.
    pub storage_params: StorageCallParams,
    /// Selected `cas-port` member identifier and plan parameters.
    pub cas_params: CasCallParams,
}

/// Move-only per-root `filesystem-port` operation request executed in ascending [`InstallStoreRootKind`] order (`SI-05`, `SI-14`).
#[derive(Debug)]
pub(crate) struct FilesystemRootOperationRequest {
    /// Logical store root targeted by this filesystem operation.
    pub root: InstallStoreRootKind,
    /// Selected `filesystem-port` member identifier and stage plan parameters.
    pub params: FilesystemCallParams,
    /// Move-only filesystem invocation payload.
    pub payload: FilesystemPortCallPayload,
}

/// Move-only runtime payload for [`super::provision_or_migrate_store_roots`] (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`).
#[derive(Debug)]
pub(crate) struct StoreRootProvisioningPayload {
    /// Six-store-root permission layout, non-coincidence partition assignments, IPC isolation, and migration metadata.
    pub store_root_layout: StoreRootLayoutInput,
    /// Per-call `platform-paths-port` discovery payload.
    pub platform_paths_payload: PlatformPathsCallPayload,
    /// Per-root `filesystem-port` operations sorted and executed in ascending `InstallStoreRootKind` order.
    pub filesystem_requests: Vec<FilesystemRootOperationRequest>,
    /// Move-only `storage-port` invocation payload.
    pub storage_payload: StoragePayload,
    /// Move-only `cas-port` invocation payload.
    pub cas_payload: CasCallPayload,
    /// Optional lapsed-lease `filesystem-port` reconciliation request executed ahead of forward filesystem calls.
    pub reconcile_lapsed_filesystem: Option<(
        ReconcileFilesystemStageParams,
        ReconcileFilesystemStagePayload,
    )>,
    /// Optional lapsed-lease `cas-port` reconciliation request executed ahead of forward CAS calls.
    pub reconcile_lapsed_cas: Option<(CasReconcileParams, CasReconcilePayload)>,
}

/// Move-only chronological OS daemon service lifecycle step executed through `call_lifecycle` (`SI-06`, `IC-03`).
#[derive(Debug)]
pub(crate) struct ServiceLifecycleDispatchStep {
    /// Closed daemon service lifecycle action recorded chronologically upon success.
    pub action: ServiceLifecycleAction,
    /// Selected `lifecycle-port` member identifier and stage plan parameters.
    pub params: LifecycleCallParams,
    /// Move-only `lifecycle-port` invocation payload.
    pub payload: LifecyclePayload,
}

/// Fixed stage parameters for [`super::manage_service_and_firewall`] (`SI-06`, `SI-16`, `SI-17`, `SI-18`, `IC-03`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ServiceAndFirewallParams {
    /// Active installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Effective host daemon service facility.
    pub effective_service_facility: ServiceFacilityKind,
    /// Whether the user explicitly consented to local host firewall rule mutation.
    pub firewall_consent_accepted: bool,
}

/// Move-only runtime payload for [`super::manage_service_and_firewall`] (`SI-06`, `SI-16`, `SI-17`, `SI-18`, `IC-03`, `IC-07`).
#[derive(Debug)]
pub(crate) struct ServiceAndFirewallPayload {
    /// Chronological daemon service lifecycle steps bounded by `MAX_SERVICE_ACTIONS_PER_RUN`.
    pub lifecycle_steps: Vec<ServiceLifecycleDispatchStep>,
    /// Optional consented host firewall invocation executed only when `firewall_consent_accepted` is `true`.
    pub firewall_dispatch: Option<(FirewallCallParams, FirewallCallPayload)>,
    /// Optional `SI-18` uninstall request required on `StatePreservingUninstall`.
    pub uninstall_request: Option<UninstallRequestInput>,
    /// Optional explicit credential-store teardown dispatch executed only when confirmed removal does not preserve identity/recovery.
    pub uninstall_credential_store_dispatch:
        Option<(CredentialStoreCallParams, CredentialStoreCallPayload)>,
    /// Optional explicit plaintext CAS teardown dispatch executed only when confirmed removal does not preserve plaintext CAS.
    pub uninstall_cas_dispatch: Option<(CasCallParams, CasCallPayload)>,
    /// Optional lapsed-lease `lifecycle-port` reconciliation request.
    pub reconcile_lapsed_lifecycle: Option<(LifecycleReconcileParams, LifecycleReconcilePayload)>,
    /// Optional lapsed-lease `credential-store-port` reconciliation request.
    pub reconcile_lapsed_credential_store: Option<(
        CredentialStoreReconcileParams,
        CredentialStoreReconcilePayload,
    )>,
    /// Optional lapsed-lease `firewall-port` reconciliation request.
    pub reconcile_lapsed_firewall: Option<(ReconcileFirewallParams, ReconcileFirewallPayload)>,
}

/// Outcome summary returned by [`super::manage_service_and_firewall`] (`SI-06`, `SI-16`, `SI-17`, `SI-18`, `IC-03`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServiceAndFirewallOutcome {
    /// Chronological daemon service lifecycle actions executed during this call.
    pub service_actions_applied: Vec<ServiceLifecycleAction>,
    /// Whether a consented host firewall rule mutation was applied.
    pub firewall_rule_applied: bool,
    /// Whether user identity and recovery material remained preserved intact.
    pub identity_and_recovery_preserved: bool,
    /// Whether plaintext CAS remained preserved intact.
    pub plaintext_cas_preserved: bool,
}

/// Fixed stage parameters for [`super::apply_or_restore_redirect`] (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RedirectProvisioningParams {
    /// Active installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Fallback redirect scope attributed on `StatePreservingUninstall` backup-missing refusals.
    pub fallback_scope: RedirectScopeKind,
}

/// Move-only runtime payload for [`super::apply_or_restore_redirect`] (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).
#[derive(Debug)]
pub(crate) struct RedirectProvisioningPayload {
    /// Optional package-manager redirect configuration for non-uninstall operations.
    pub redirect_config: Option<RedirectConfigInput>,
    /// Whether `StatePreservingUninstall` requests restoring prior package-manager configuration from backup.
    pub restore_package_manager_config: bool,
    /// Authenticated pre-change backup snapshot `MerkleRoot` required ahead of any redirect mutation or restoration.
    pub prior_backup_snapshot_root: Option<MerkleRoot>,
    /// Optional move-only `redirect-port` call parameters and execution payload.
    pub redirect_dispatch: Option<(RedirectCallParams, RedirectExecutionPayload)>,
    /// Optional lapsed-lease `redirect-port` reconciliation request.
    pub reconcile_lapsed_redirect: Option<(RedirectReconcileParams, RedirectReconcilePayload)>,
}

/// Fixed stage parameters for [`super::probe_active_end_to_end_health`] (`SI-13`, `IC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActiveHealthProbeParams<'a> {
    /// Borrowed validated coordinator settings supplying `active_probe_timeout_millis()`.
    pub settings: &'a Settings,
    /// Active installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Active operating mode (`CacheOnly` never invokes `call_ingest`).
    pub operating_mode: InstallOperatingMode,
    /// Control surface requesting the active end-to-end health report.
    pub control_surface: InstallControlSurface,
    /// Whether non-`Ready` states must fail with `InstallCoordinatorError` (`true`) or return `Ok(HealthReportOutput)` (`false`).
    pub require_ready: bool,
}

/// Move-only runtime payload for [`super::probe_active_end_to_end_health`] (`SI-13`, `IC-08`).
#[derive(Debug)]
pub(crate) struct ActiveHealthProbePayload {
    /// Probe completion timestamp in Unix milliseconds.
    pub probed_at_unix_millis: u64,
    /// Elapsed active probe duration in milliseconds compared against `settings.active_probe_timeout_millis()`.
    pub probe_elapsed_millis: u64,
    /// Active local daemon IPC probe dispatch pair.
    pub ipc_probe: (IpcCallParams, IpcCallPayload),
    /// Active OS service supervisor lifecycle probe dispatch pair.
    pub lifecycle_probe: (LifecycleCallParams, LifecyclePayload),
    /// Active plaintext CAS probe dispatch pair.
    pub cas_probe: (CasCallParams, CasCallPayload),
    /// Active package-host loopback/resolution probe dispatch pair.
    pub package_host_probe: (PackageHostCallParams, PackageHostCallPayload),
    /// Optional active upstream ingest probe dispatch pair (invoked solely in `FullNetworked` mode).
    pub ingest_probe: Option<(IngestCallParams, IngestCallPayload)>,
}
