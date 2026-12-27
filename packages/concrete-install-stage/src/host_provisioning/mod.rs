//! `pub(crate)` host provisioning helper owning platform/artifact verification, atomic six-store-root creation/permissioning and migration, OS service lifecycle and consented firewall rules, reversible npm redirect with pre-change backup, and active 5-state end-to-end health probing.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`], [`install_stage_port::error`], [`install_stage_port::port`], [`install_stage_port::acceptance`]
//! - Process & storage inner ports: [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], [`filesystem_port::call`], [`filesystem_port::reconcile`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], [`storage_port::call`]
//! - Platform boundary inner ports: [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`platform_paths_port::port`], [`platform_paths_port::acceptance`], [`platform_paths_port::call`], [`ipc_port::declaration`], [`ipc_port::error`], [`ipc_port::port`], [`ipc_port::acceptance`], [`ipc_port::call`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`], [`artifact_verifier_port::port`], [`artifact_verifier_port::acceptance`], [`artifact_verifier_port::call`]
//! - Host service & redirect inner ports: [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`lifecycle_port::port`], [`lifecycle_port::acceptance`], [`lifecycle_port::call`], [`lifecycle_port::reconcile`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`credential_store_port::port`], [`credential_store_port::acceptance`], [`credential_store_port::call`], [`credential_store_port::reconcile`], [`firewall_port::declaration`], [`firewall_port::error`], [`firewall_port::port`], [`firewall_port::acceptance`], [`firewall_port::call`], [`firewall_port::reconcile`], [`redirect_port::declaration`], [`redirect_port::error`], [`redirect_port::port`], [`redirect_port::acceptance`], [`redirect_port::call`], [`redirect_port::reconcile`]
//! - CAS, package-host & ingest inner ports: [`cas_port::declaration`], [`cas_port::error`], [`cas_port::port`], [`cas_port::acceptance`], [`cas_port::call`], [`cas_port::reconcile`], [`package_host_port::declaration`], [`package_host_port::error`], [`package_host_port::port`], [`package_host_port::acceptance`], [`package_host_port::call`], [`ingest_port::declaration`], [`ingest_port::error`], [`ingest_port::port`], [`ingest_port::acceptance`], [`ingest_port::call`]
//!
//! This `pub(crate)` helper folder of `concrete-install-stage` carries zero sibling-concrete or adapter production dependencies, zero peer-stage production dependencies, zero `Arc` or `Rc` handles on errors or single-use payloads, zero raw secret bytes in diagnostics, zero lock guards or borrowed cells held across `.await`, and zero production `Default` implementations.
//! It executes host-boundary provisioning operations for `InstallStageIdentifier::Coordinator` strictly through injected family-call and family-reconcile entrypoints (`call_platform_paths`, `call_artifact_verifier`, `call_filesystem`, `reconcile_filesystem_stage`, `call_storage`, `call_lifecycle`, `reconcile_lifecycle`, `call_credential_store`, `reconcile_credential_store`, `invoke_firewall`, `reconcile_firewall`, `call_redirect`, `reconcile_redirect`, `call_cas`, `reconcile_cas`, `call_ipc`, `call_package_host`, and `call_ingest`), confining every inner family error unchanged inside `InstallCoordinatorError` from [`crate::error`] while keeping all single-use custody secrets outside plaintext stores and configuration registries (`SI-03`–`SI-08`, `SI-13`, `SI-14`, `SI-16`–`SI-18`, `IC-02`, `IC-03`, `IC-06`–`IC-08`).
//!
//! Requirements:
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-13`
//! - `SI-14`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `IC-02`
//! - `IC-03`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
//!
//! Architectural surface and owned `pub(crate)` types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Named future and return aliases (returning domain outputs or pointer-sized `InstallCoordinatorError` from [`crate::error`] directly with zero per-function return wrapper):
//!   - `pub(crate) type HostProvisioningResult<T> = Result<T, InstallCoordinatorError>;`
//!   - `pub(crate) type HostProvisioningFuture<'a, T> = Pin<Box<dyn Future<Output = HostProvisioningResult<T>> + Send + 'a>>;`
//! - Borrowed host-provisioning collaborator bundle `pub(crate) struct HostProvisioningDeps<'a>` (`Debug` formatting only non-secret presence metadata without requiring `Debug` on inner trait objects):
//!   - Holds borrowed family-call dependency tables (`platform_paths: &'a PlatformPathsCallDeps`, `artifact_verifier: &'a ArtifactVerifierCallDeps`, `filesystem: &'a CallFilesystemDeps<'a>`, `storage: &'a StorageCallDeps`, `lifecycle: &'a LifecycleCallDeps`, `credential_store: &'a CredentialStoreCallDeps`, `firewall: &'a FirewallCallDeps`, `redirect: &'a RedirectCallDeps`, `cas: &'a CasCallDeps`, `ipc: &'a IpcCallDeps`, `package_host: &'a PackageHostCallDeps`, `ingest: &'a IngestCallDeps`).
//!   - Holds optional lapsed-lease reconciliation dependency tables (`filesystem_reconcile: Option<&'a ReconcileFilesystemStageDeps>`, `lifecycle_reconcile: Option<&'a LifecycleReconcileDeps>`, `credential_store_reconcile: Option<&'a CredentialStoreReconcileDeps>`, `firewall_reconcile: Option<&'a ReconcileFirewallDeps>`, `redirect_reconcile: Option<&'a RedirectReconcileDeps>`, `cas_reconcile: Option<&'a CasReconcileDeps>`).
//!   - Rationale for borrowing narrow family-call tables rather than taking concrete adapters: `concrete-install-stage/concrete` receives post-fold family-call and reconcile tables from the composition root and passes only the host-provisioning subset into this helper, preserving strict inward port-only dependency isolation.
//! - Closed-set fallback projection helper `pub(crate) const fn unprivileged_service_facility_for_os(operating_system: TargetOperatingSystem) -> ServiceFacilityKind` mapping `Linux` to `SystemdUser`, `MacOs` to `LaunchdUserAgent`, and `Windows` to `WindowsScheduledTask` (`SI-03`, `SI-06`, `IC-03`).
//! - Platform & signed-artifact verification types and entrypoint (`SI-03`, `SI-04`, `SI-06`, `SI-17`, `IC-02`, `IC-03`):
//!   - `pub(crate) struct PlatformArtifactVerificationParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub settings: &'a Settings, pub operation: InstallOperationKind, pub platform: PlatformTargetFormDescriptor }` over [`crate::settings`] and [`install_stage_port::declaration`].
//!   - `pub(crate) struct ArtifactVerifierDispatchRequest` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub params: ArtifactVerifierCallParams, pub payload: ArtifactVerifierCallPayload }` over [`artifact_verifier_port::call`].
//!   - `pub(crate) struct PlatformArtifactVerificationPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub platform_context: PlatformContextInput, pub artifact_bundle: Option<ArtifactBundleInput>, pub installed_release_sequence_floor: Option<u64>, pub update_schema_transition: Option<UpdateSchemaTransitionKind>, pub verifier_dispatch: Option<ArtifactVerifierDispatchRequest> }` over [`install_stage_port::port`], [`install_stage_port::declaration`], [`protocol_products::merkle_commitment`], and [`protocol_products::key_commitment`].
//!   - `pub(crate) struct PlatformArtifactVerificationOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub effective_service_facility: ServiceFacilityKind, pub authenticated_artifact_root: Option<MerkleRoot>, pub verifier_output: Option<ArtifactVerifierOutput> }` over [`install_stage_port::declaration`], [`protocol_products::merkle_commitment`], and [`artifact_verifier_port::declaration`].
//!   - `pub(crate) fn verify_platform_and_artifact<'a>(deps: &'a HostProvisioningDeps<'a>, params: PlatformArtifactVerificationParams<'a>, payload: PlatformArtifactVerificationPayload) -> HostProvisioningFuture<'a, PlatformArtifactVerificationOutcome>`.
//! - Atomic six-store-root creation, permissioning, & migration types and entrypoint (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`):
//!   - `pub(crate) struct StoreRootProvisioningParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub operation: InstallOperationKind, pub effective_service_facility: ServiceFacilityKind, pub platform_paths_params: PlatformPathsCallParams, pub storage_params: StorageCallParams, pub cas_params: CasCallParams }` over [`install_stage_port::declaration`], [`platform_paths_port::call`], [`storage_port::call`], and [`cas_port::call`].
//!   - `pub(crate) struct FilesystemRootOperationRequest` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub root: InstallStoreRootKind, pub params: FilesystemCallParams, pub payload: FilesystemPortCallPayload }` over [`install_stage_port::declaration`], [`filesystem_port::call`], and [`filesystem_port::port`].
//!   - `pub(crate) struct StoreRootProvisioningPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub store_root_layout: StoreRootLayoutInput, pub platform_paths_payload: PlatformPathsCallPayload, pub filesystem_requests: Vec<FilesystemRootOperationRequest>, pub storage_payload: StoragePayload, pub cas_payload: CasCallPayload, pub reconcile_lapsed_filesystem: Option<(ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload)>, pub reconcile_lapsed_cas: Option<(CasReconcileParams, CasReconcilePayload)> }` over [`install_stage_port::port`], [`platform_paths_port::call`], [`filesystem_port::reconcile`], [`storage_port::port`], [`cas_port::port`], and [`cas_port::reconcile`].
//!     `filesystem_requests` executes in deterministic ascending `InstallStoreRootKind` order so every `InstallStoreRootKind::ALL` partition is provisioned or migrated atomically with non-coincident paths and principal-scoped permissions (`SI-05`, `SI-14`).
//!   - `pub(crate) fn provision_or_migrate_store_roots<'a>(deps: &'a HostProvisioningDeps<'a>, params: StoreRootProvisioningParams, payload: StoreRootProvisioningPayload) -> HostProvisioningFuture<'a, StoreMigrationReceiptOutput>`.
//! - OS service lifecycle, consented firewall rules, & state-preserving uninstall types and entrypoint (`SI-06`, `SI-16`, `SI-17`, `SI-18`, `IC-03`, `IC-07`):
//!   - `pub(crate) struct ServiceLifecycleDispatchStep` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub action: ServiceLifecycleAction, pub params: LifecycleCallParams, pub payload: LifecyclePayload }` over [`install_stage_port::declaration`], [`lifecycle_port::call`], and [`lifecycle_port::port`].
//!   - `pub(crate) struct ServiceAndFirewallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub operation: InstallOperationKind, pub effective_service_facility: ServiceFacilityKind, pub firewall_consent_accepted: bool }`.
//!   - `pub(crate) struct ServiceAndFirewallPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`):
//!     - Forward & teardown dispatches: `{ pub lifecycle_steps: Vec<ServiceLifecycleDispatchStep>, pub firewall_dispatch: Option<(FirewallCallParams, FirewallCallPayload)>, pub uninstall_request: Option<UninstallRequestInput>, pub uninstall_credential_store_dispatch: Option<(CredentialStoreCallParams, CredentialStoreCallPayload)>, pub uninstall_cas_dispatch: Option<(CasCallParams, CasCallPayload)> }` over [`firewall_port::call`], [`credential_store_port::call`], [`cas_port::call`], and [`install_stage_port::port`].
//!     - Optional lapsed-lease reconciliations: `{ pub reconcile_lapsed_lifecycle: Option<(LifecycleReconcileParams, LifecycleReconcilePayload)>, pub reconcile_lapsed_credential_store: Option<(CredentialStoreReconcileParams, CredentialStoreReconcilePayload)>, pub reconcile_lapsed_firewall: Option<(ReconcileFirewallParams, ReconcileFirewallPayload)> }` over [`lifecycle_port::reconcile`], [`credential_store_port::reconcile`], and [`firewall_port::reconcile`].
//!       `lifecycle_steps` records the chronological daemon service actions executed (bounded by `MAX_SERVICE_ACTIONS_PER_RUN` from [`install_stage_port::port`]).
//!   - `pub(crate) struct ServiceAndFirewallOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub service_actions_applied: Vec<ServiceLifecycleAction>, pub firewall_rule_applied: bool, pub identity_and_recovery_preserved: bool, pub plaintext_cas_preserved: bool }`.
//!   - `pub(crate) fn manage_service_and_firewall<'a>(deps: &'a HostProvisioningDeps<'a>, params: ServiceAndFirewallParams, payload: ServiceAndFirewallPayload) -> HostProvisioningFuture<'a, ServiceAndFirewallOutcome>`.
//! - Reversible npm redirect with pre-change backup & uninstall restore types and entrypoint (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`):
//!   - `pub(crate) struct RedirectProvisioningParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub operation: InstallOperationKind, pub fallback_scope: RedirectScopeKind }`.
//!   - `pub(crate) struct RedirectProvisioningPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub redirect_config: Option<RedirectConfigInput>, pub restore_package_manager_config: bool, pub prior_backup_snapshot_root: Option<MerkleRoot>, pub redirect_dispatch: Option<(RedirectCallParams, RedirectExecutionPayload)>, pub reconcile_lapsed_redirect: Option<(RedirectReconcileParams, RedirectReconcilePayload)> }` over [`install_stage_port::port`], [`protocol_products::merkle_commitment`], [`redirect_port::call`], [`redirect_port::declaration`], and [`redirect_port::reconcile`].
//!   - `pub(crate) fn apply_or_restore_redirect<'a>(deps: &'a HostProvisioningDeps<'a>, params: RedirectProvisioningParams, payload: RedirectProvisioningPayload) -> HostProvisioningFuture<'a, Option<RedirectBackupReceiptOutput>>`.
//! - Active 5-state end-to-end health probing types and entrypoint (`SI-13`, `IC-08`):
//!   - `pub(crate) struct ActiveHealthProbeParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub settings: &'a Settings, pub operation: InstallOperationKind, pub operating_mode: InstallOperatingMode, pub control_surface: InstallControlSurface, pub require_ready: bool }`.
//!   - `pub(crate) struct ActiveHealthProbePayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub probed_at_unix_millis: u64, pub probe_elapsed_millis: u64, pub ipc_probe: (IpcCallParams, IpcCallPayload), pub lifecycle_probe: (LifecycleCallParams, LifecyclePayload), pub cas_probe: (CasCallParams, CasCallPayload), pub package_host_probe: (PackageHostCallParams, PackageHostCallPayload), pub ingest_probe: Option<(IngestCallParams, IngestCallPayload)> }` over [`ipc_port::call`], [`lifecycle_port::call`], [`cas_port::call`], [`package_host_port::call`], and [`ingest_port::call`].
//!   - `pub(crate) fn probe_active_end_to_end_health<'a>(deps: &'a HostProvisioningDeps<'a>, params: ActiveHealthProbeParams<'a>, payload: ActiveHealthProbePayload) -> HostProvisioningFuture<'a, HealthReportOutput>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders in `mock.rs` for `PlatformArtifactVerificationParams`, `PlatformArtifactVerificationOutcome`, `StoreRootProvisioningParams`, `ServiceAndFirewallParams`, `ServiceAndFirewallOutcome`, `RedirectProvisioningParams`, and `ActiveHealthProbeParams`, taking borrowed `&'a Settings` or port-table references as leading handed parameters where required, with zero `Default` bounds on generic parameters and zero mock variants on production identifiers.
//!
//! Branches (`unprivileged_service_facility_for_os`):
//! - `BRANCH-UNPRIVILEGED-FACILITY-PER-OS`: Condition: `operating_system` is any `TargetOperatingSystem` variant (`Linux`, `MacOs`, or `Windows`).
//!   Decision: exhaustive `match` maps `Linux` to `ServiceFacilityKind::SystemdUser`, `MacOs` to `ServiceFacilityKind::LaunchdUserAgent`, and `Windows` to `ServiceFacilityKind::WindowsScheduledTask` (`SI-03`, `SI-06`, `IC-03`).
//!   Dependency: none.
//!   Outcome: returns the OS's persistent unprivileged user `ServiceFacilityKind`.
//!
//! Branches (`verify_platform_and_artifact`):
//! - `BRANCH-PLATFORM-FACILITY-DISALLOWED-BY-POLICY`: Condition: `!params.settings.admits_service_facility(params.platform.service_facility())` (elevated system service requested under `ServiceElevationPolicy::RequireUserServiceOnly`).
//!   Decision: refuses disallowed elevated service selection ahead of artifact verification (`SI-03`, `SI-06`, `IC-03`).
//!   Dependency: `Settings::admits_service_facility` and `Settings::service_elevation_policy` from [`crate::settings`], `PlatformTargetFormDescriptor::service_facility` from [`install_stage_port::declaration`], and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::Declaration(CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy { facility, policy })`, `checkpoint: Some(InstallCheckpointKind::PlatformDetected)`).
//! - `BRANCH-PLATFORM-FACILITY-UNAVAILABLE-WITHOUT-FALLBACK`: Condition: `params.settings.admits_service_facility(requested_facility)` holds, `requested_facility` cannot be used directly (either `!payload.platform_context.detected_service_facilities.contains(&requested_facility)` or `(requested_facility.requires_elevation() && !payload.platform_context.elevation_available)`), and unprivileged fallback does not apply (either `!requested_facility.requires_elevation()`, `params.settings.service_elevation_policy() != ServiceElevationPolicy::PreferUserServiceFallback`, or `!payload.platform_context.detected_service_facilities.contains(&unprivileged_service_facility_for_os(params.platform.operating_system()))`).
//!   Decision: fails closed when no admitted detected OS service facility can satisfy the elevation policy (`SI-03`, `SI-06`, `IC-03`).
//!   Dependency: `ServiceFacilityKind::requires_elevation` from [`install_stage_port::declaration`], `unprivileged_service_facility_for_os`, `Settings::service_elevation_policy` from [`crate::settings`], and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::Declaration(CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy { facility: requested_facility, policy })`, `checkpoint: Some(InstallCheckpointKind::PlatformDetected)`).
//! - `BRANCH-PLATFORM-USER-SERVICE-FALLBACK`: Condition: `params.settings.admits_service_facility(requested_facility)` holds, `requested_facility.requires_elevation()` is `true`, `(!payload.platform_context.detected_service_facilities.contains(&requested_facility) || !payload.platform_context.elevation_available)`, `params.settings.service_elevation_policy() == ServiceElevationPolicy::PreferUserServiceFallback`, and `payload.platform_context.detected_service_facilities.contains(&fallback)` where `fallback = unprivileged_service_facility_for_os(params.platform.operating_system())`.
//!   Decision: selects `effective_service_facility = fallback` (`SystemdUser`, `LaunchdUserAgent`, or `WindowsScheduledTask`) so ordinary-user installs succeed without elevation (`SI-03`, `SI-06`, `IC-03`), then proceeds to artifact verification.
//!   Dependency: `ServiceFacilityKind::requires_elevation`, `unprivileged_service_facility_for_os`, and `Settings::service_elevation_policy`.
//!   Outcome: binds `effective_service_facility` to the unprivileged user facility and continues to artifact verification.
//! - `BRANCH-PLATFORM-DIRECT-FACILITY-SELECTED`: Condition: `params.settings.admits_service_facility(requested_facility)` holds, `payload.platform_context.detected_service_facilities.contains(&requested_facility)`, and (`!requested_facility.requires_elevation()` or `payload.platform_context.elevation_available`).
//!   Decision: selects `effective_service_facility = requested_facility` (`SI-03`, `SI-06`, `IC-03`), then proceeds to artifact verification.
//!   Dependency: `ServiceFacilityKind::requires_elevation`.
//!   Outcome: binds `effective_service_facility` to `requested_facility` and continues to artifact verification.
//! - `BRANCH-ARTIFACT-ABSENT-NO-VERIFICATION`: Condition: `effective_service_facility` is selected and `payload.artifact_bundle` is `None` (operations such as `StoreRootMigration`, `StatePreservingUninstall`, or non-binary `Repair`).
//!   Decision: completes platform detection without invoking `call_artifact_verifier` (`SI-03`, `SI-14`, `SI-16`, `SI-18`).
//!   Dependency: none.
//!   Outcome: returns `Ok(PlatformArtifactVerificationOutcome { effective_service_facility, authenticated_artifact_root: None, verifier_output: None })`.
//! - `BRANCH-ARTIFACT-CEILING-EXCEEDED`: Condition: `effective_service_facility` is selected, `payload.artifact_bundle` is `Some(artifact)`, and `!params.settings.admits_artifact_byte_length(artifact.artifact_byte_length)` (`0` or `> params.settings.max_install_artifact_bytes()`).
//!   Decision: refuses zero-byte or over-ceiling native artifact bundles ahead of cryptographic signature verification (`SI-04`, `IC-02`).
//!   Dependency: `Settings::admits_artifact_byte_length` and `Settings::max_install_artifact_bytes` from [`crate::settings`] and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::ArtifactCeilingExceeded { actual_bytes: artifact.artifact_byte_length, max_bytes }`, `checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated)`).
//! - `BRANCH-ARTIFACT-PLATFORM-OR-VERIFIER-MISMATCH`: Condition: `artifact.artifact_byte_length` is admitted, and either `artifact.operating_system != params.platform.operating_system() || artifact.architecture != params.platform.architecture()` or `artifact.artifact_verifier != params.platform.artifact_verifier()`.
//!   Decision: refuses wrong-OS, wrong-CPU-architecture, or mismatched-verifier artifact bundles before invoking `call_artifact_verifier` (`SI-03`, `SI-04`, `IC-02`).
//!   Dependency: `PlatformTargetFormDescriptor::{operating_system, architecture, artifact_verifier}` from [`install_stage_port::declaration`] and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::Composition(ArtifactPlatformMismatch | ArtifactVerifierMismatch)`, `checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated)`).
//! - `BRANCH-ARTIFACT-RELEASE-SEQUENCE-OR-DISPATCH-INVALID`: Condition: platform and verifier match, and either `artifact.release_sequence < MIN_RELEASE_SEQUENCE`, `payload.installed_release_sequence_floor` is `Some(floor)` with a disallowed downgrade or non-matching rollback sequence (`artifact.release_sequence < floor` on non-rollback operations, `artifact.release_sequence <= floor` on `SignedAtomicUpdate` with `ForwardAdditiveMigration`, or `artifact.release_sequence >= floor` on `SignedAtomicUpdate` with `RollbackPreviousVersion`), or `payload.verifier_dispatch` is `None`.
//!   Decision: refuses zero release sequence, disallowed downgrade, or missing verifier dispatch before activating any binary (`SI-04`, `SI-17`, `IC-02`).
//!   Dependency: `MIN_RELEASE_SEQUENCE` from [`install_stage_port::port`] and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::Composition(MissingRequiredInputSlot { operation: params.operation, slot: InstallStageInputSlot::ArtifactBundle })`, `checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated)`).
//! - `BRANCH-ARTIFACT-VERIFIER-PORT-ERROR`: Condition: all pre-call artifact checks pass, `payload.verifier_dispatch` is `Some(dispatch)`, and `call_artifact_verifier(deps.artifact_verifier, dispatch.params, dispatch.payload).await` returns `Err(err)`.
//!   Decision: confines `ArtifactVerifierError` unchanged inside `InstallCoordinatorInnerError::ArtifactVerifier` so tampered digests, invalid signatures, revoked signers, and verifier unavailability preserve exact disposition and reference downcasting (`SI-04`, `SI-17`, `IC-02`).
//!   Dependency: `call_artifact_verifier` from [`artifact_verifier_port::call`] and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining `ArtifactVerifierError` (`checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated)`).
//! - `BRANCH-ARTIFACT-VERIFIED-SUCCESS`: Condition: `call_artifact_verifier(deps.artifact_verifier, dispatch.params, dispatch.payload).await` returns `Ok(verifier_output)`.
//!   Decision: admits the authenticated native artifact bundle alongside `effective_service_facility` and `artifact.artifact_root` (`SI-03`, `SI-04`, `SI-17`, `IC-02`).
//!   Dependency: `call_artifact_verifier` from [`artifact_verifier_port::call`].
//!   Outcome: returns `Ok(PlatformArtifactVerificationOutcome { effective_service_facility, authenticated_artifact_root: Some(artifact.artifact_root), verifier_output: Some(verifier_output) })`.
//!
//! Branches (`provision_or_migrate_store_roots`):
//! - `BRANCH-STORE-ROOT-ASSIGNMENT-INCOMPLETE`: Condition: scanning `InstallStoreRootKind::ALL` in canonical ascending order finds a `missing_root` absent from `payload.store_root_layout.root_target_assignments`.
//!   Decision: refuses incomplete six-store-root partition assignments ahead of path discovery or filesystem mutation (`SI-05`, `SI-14`, `IC-07`).
//!   Dependency: `BTreeMap::get` and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::Composition(StoreRootAssignmentIncomplete { missing_root })`, `checkpoint: Some(InstallCheckpointKind::StoresProvisioned)`).
//! - `BRANCH-STORE-ROOT-NON-COINCIDENCE-VIOLATED`: Condition: all six roots are assigned and either scanning `InstallStoreRootKind::ALL` in ascending order finds two distinct roots `first_root < second_root` mapped to the same target partition, or `!payload.store_root_layout.ipc_isolated_from_store_roots`.
//!   Decision: refuses coinciding store roots or IPC-to-store-root collision fail-closed ahead of directory creation (`SI-05`, `SI-14`).
//!   Dependency: `BTreeMap::insert` and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::StoreRootNonCoincidenceViolated { first_root, second_root }`, `checkpoint: Some(InstallCheckpointKind::StoresProvisioned)`).
//! - `BRANCH-STORE-ROOT-UNPRIVILEGED-SCOPE-CONFLICT`: Condition: six-root non-coincidence and IPC isolation hold, `!params.effective_service_facility.requires_elevation()`, and scanning `InstallStoreRootKind::ALL` in ascending order followed by `ipc_endpoint_scope` finds `StorePermissionScope::ServicePrincipalScoped`.
//!   Decision: enforces `StorePermissionScope::CurrentPrincipalOnly` across all six store roots and the IPC endpoint whenever an unprivileged user service facility is active (`SI-05`, `SI-06`, `IC-03`).
//!   Dependency: `ServiceFacilityKind::requires_elevation`, `StoreRootLayoutFormDescriptor::{root_scopes, ipc_endpoint_scope}`, `InstallStoreRootKind::name` from [`install_stage_port::declaration`], and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::Declaration(CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope { target })`, `checkpoint: Some(InstallCheckpointKind::StoresProvisioned)`).
//! - `BRANCH-STORE-ROOT-PLATFORM-PATHS-ERROR`: Condition: layout and permission checks pass and `call_platform_paths(deps.platform_paths, params.platform_paths_params, payload.platform_paths_payload).await` returns `Err(err)`.
//!   Decision: confines `PlatformPathsError` unchanged inside `InstallCoordinatorInnerError::PlatformPaths` (`SI-03`, `SI-05`).
//!   Dependency: `call_platform_paths` from [`platform_paths_port::call`] and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining `PlatformPathsError` (`checkpoint: Some(InstallCheckpointKind::StoresProvisioned)`).
//! - `BRANCH-STORE-ROOT-FILESYSTEM-RECONCILE-ERROR`: Condition: `call_platform_paths` succeeds, `payload.reconcile_lapsed_filesystem` is `Some((rec_params, rec_payload))`, and either `deps.filesystem_reconcile` is `None` or `reconcile_filesystem_stage(rec_deps, rec_params, rec_payload).await` returns `Err(err)`.
//!   Decision: when `deps.filesystem_reconcile` is `None` or `err` carries no inner `FilesystemError`, fails closed with `InstallCoordinatorRefusal::CheckpointSequenceViolation { expected_checkpoint: InstallCheckpointKind::StoresProvisioned, observed_checkpoint: None }`; when `err` carries `FilesystemReconcileError::FilesystemPort(fs_err)` or `TargetProbePort(fs_err)`, confines `fs_err` unchanged inside `InstallCoordinatorInnerError::Filesystem` (`SI-14`, `IC-07`).
//!   Dependency: `reconcile_filesystem_stage` from [`filesystem_port::reconcile`] and `InstallCoordinatorError::{from_refusal, from_inner_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`checkpoint: Some(InstallCheckpointKind::StoresProvisioned)`).
//! - `BRANCH-STORE-ROOT-FILESYSTEM-CALL-ERROR`: Condition: path discovery and any lapsed filesystem reconciliation succeed, and executing `call_filesystem(deps.filesystem, req.params, req.payload).await` across `payload.filesystem_requests` (sorted by `req.root` in ascending `InstallStoreRootKind` order) returns `Err(err)`.
//!   Decision: confines `FilesystemError` unchanged inside `InstallCoordinatorInnerError::Filesystem` (`SI-05`, `SI-14`, `SI-16`, `IC-07`).
//!   Dependency: `call_filesystem` from [`filesystem_port::call`] and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining `FilesystemError` (`checkpoint: Some(InstallCheckpointKind::StoresProvisioned)`).
//! - `BRANCH-STORE-ROOT-STORAGE-OR-CAS-ERROR`: Condition: all filesystem root calls succeed, and either `call_storage(deps.storage, params.storage_params, payload.storage_payload).await` returns `Err(storage_err)`, `payload.reconcile_lapsed_cas` is `Some((cas_rec_params, cas_rec_payload))` with missing `deps.cas_reconcile` or `reconcile_cas` returning `Err(rec_err)`, or `call_cas(deps.cas, params.cas_params, payload.cas_payload).await` returns `Err(cas_err)`.
//!   Decision: confines `StorageError` inside `InstallCoordinatorInnerError::Storage` or `CasError` inside `InstallCoordinatorInnerError::Cas` (destructuring `CasReconcileError::SettledCasFailure(settled)` for `settled.cas_error` or `CasReconcileError::UnresolvedInFlight(unresolved)` with `CasReconcileUnresolvedCause::CasExecution(cas_err)` for `*cas_err`, and mapping missing reconcile deps or non-port CAS reconciliation conflicts to `InstallCoordinatorRefusal::CheckpointSequenceViolation`) (`SI-05`, `SI-14`, `IC-07`).
//!   Dependency: `call_storage` from [`storage_port::call`], `reconcile_cas` from [`cas_port::reconcile`], `call_cas` from [`cas_port::call`], and `InstallCoordinatorError::{from_inner_error, from_refusal}` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`checkpoint: Some(InstallCheckpointKind::StoresProvisioned)`).
//! - `BRANCH-STORE-ROOT-PROVISIONED-SUCCESS`: Condition: six-root non-coincidence, permission scoping, `call_platform_paths`, optional `reconcile_filesystem_stage`, all `call_filesystem` root operations, `call_storage`, optional `reconcile_cas`, and `call_cas` all succeed.
//!   Decision: computes `provisioned_or_migrated_roots` (`payload.store_root_layout.repointed_roots` when `params.operation == InstallOperationKind::StoreRootMigration` and non-empty, otherwise all six `InstallStoreRootKind::ALL` roots) and `existing_user_data_preserved` (`params.operation.preserves_existing_user_state() && payload.store_root_layout.preserve_existing_populated_stores`), sealing `StoreMigrationReceiptOutput` (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`).
//!   Dependency: `InstallOperationKind::preserves_existing_user_state` from [`install_stage_port::declaration`].
//!   Outcome: returns `Ok(StoreMigrationReceiptOutput)`.
//!
//! Branches (`manage_service_and_firewall`):
//! - `BRANCH-SERVICE-ACTION-LIMIT-EXCEEDED`: Condition: `payload.lifecycle_steps.len() > MAX_SERVICE_ACTIONS_PER_RUN` (`16`).
//!   Decision: refuses unbounded daemon service lifecycle action lists ahead of executing any OS supervisor call (`SI-06`, `IC-03`).
//!   Dependency: `MAX_SERVICE_ACTIONS_PER_RUN` from [`install_stage_port::port`] and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::CheckpointSequenceViolation { expected_checkpoint: InstallCheckpointKind::ServiceRegistered, observed_checkpoint: None }`, `checkpoint: Some(InstallCheckpointKind::ServiceRegistered)`).
//! - `BRANCH-UNINSTALL-REMOVAL-UNCONFIRMED`: Condition: `payload.lifecycle_steps.len() <= MAX_SERVICE_ACTIONS_PER_RUN`, `params.operation == InstallOperationKind::StatePreservingUninstall`, and `payload.uninstall_request` is `Some(req)` with `req.preservation_policy.requires_explicit_removal_confirmation() && !req.explicit_removal_confirmed` (or `payload.uninstall_request` is `None`).
//!   Decision: refuses destructive removal of identity/recovery material or plaintext CAS without explicit user confirmation (`SI-18`).
//!   Dependency: `UninstallPreservationPolicy::requires_explicit_removal_confirmation` from [`install_stage_port::declaration`] and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::UninstallRemovalUnconfirmed { policy: req.preservation_policy }` when `Some(req)` is unconfirmed or `InstallCoordinatorRefusal::Composition(MissingRequiredInputSlot { operation: params.operation, slot: InstallStageInputSlot::UninstallRequest })` when `payload.uninstall_request` is `None`, `checkpoint: Some(InstallCheckpointKind::ServiceRegistered)`).
//! - `BRANCH-SERVICE-RECONCILE-LAPSED-ERROR`: Condition: prior checks pass and either `payload.reconcile_lapsed_lifecycle` is `Some((p, pl))` with missing `deps.lifecycle_reconcile` or `reconcile_lifecycle` returning `Err(err)`, `payload.reconcile_lapsed_credential_store` is `Some((p, pl))` with missing `deps.credential_store_reconcile` or `reconcile_credential_store` returning `Err(err)`, or `payload.reconcile_lapsed_firewall` is `Some((p, pl))` with missing `deps.firewall_reconcile` or `reconcile_firewall` returning `Err(err)`.
//!   Decision: extracts owned `LifecycleError` (via `LifecycleReconcileError::into_lifecycle_error`) or owned `FirewallError` (by destructuring `FirewallReconcileError::{FirewallQuery, DefinitiveRefusalSettled, PostEffectFailureSettled, UnsettledPortFailure}`) into `InstallCoordinatorInnerError`, and maps `CredentialStoreReconcileError` (whose `FencedCredentialStoreError` keeps inner `CredentialStoreError` private by design; preserving `fenced.error().disposition()` via `disposition_override` on `CredentialStoreReconcileError::CredentialStore(fenced)`), missing reconcile dependencies, or non-port reconciliation conflicts to `InstallCoordinatorRefusal::CheckpointSequenceViolation` (`SI-06`, `IC-03`, `IC-07`).
//!   Dependency: `reconcile_lifecycle` from [`lifecycle_port::reconcile`], `reconcile_credential_store` from [`credential_store_port::reconcile`], `reconcile_firewall` from [`firewall_port::reconcile`], and `InstallCoordinatorError::{from_inner_error, from_refusal}` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`checkpoint: Some(InstallCheckpointKind::ServiceRegistered)`).
//! - `BRANCH-SERVICE-LIFECYCLE-CALL-ERROR`: Condition: prior checks pass and executing `call_lifecycle(deps.lifecycle, step.params, step.payload).await` for any step in `payload.lifecycle_steps` (omitted on `StatePreservingUninstall` when `!uninstall_request.remove_owned_services`) returns `Err(err)`.
//!   Decision: confines `LifecycleError` unchanged inside `InstallCoordinatorInnerError::Lifecycle` (`SI-06`, `SI-16`, `SI-17`, `SI-18`, `IC-03`).
//!   Dependency: `call_lifecycle` from [`lifecycle_port::call`] and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining `LifecycleError` (`checkpoint: Some(InstallCheckpointKind::ServiceRegistered)`).
//! - `BRANCH-UNINSTALL-TEARDOWN-AND-PRESERVATION`: Condition: `params.operation == InstallOperationKind::StatePreservingUninstall`, confirmation and any service-removal steps succeed, and optional explicit teardown dispatches run (`call_credential_store` solely when `!policy.preserves_identity_and_recovery()` and `payload.uninstall_credential_store_dispatch` is `Some`; `call_cas` solely when `!policy.preserves_plaintext_cas()` and `payload.uninstall_cas_dispatch` is `Some`).
//!   Decision: preserves identity/recovery references and plaintext CAS by default (`PreserveUserStateDefault`), executes explicit teardown only for confirmed categories, and confines any `CredentialStoreError` or `CasError` unchanged (`SI-18`, `IC-07`).
//!   Dependency: `UninstallPreservationPolicy::{preserves_identity_and_recovery, preserves_plaintext_cas}` from [`install_stage_port::declaration`], `call_credential_store` from [`credential_store_port::call`], `call_cas` from [`cas_port::call`], and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` on inner teardown failure, or `Ok(ServiceAndFirewallOutcome { service_actions_applied, firewall_rule_applied: false, identity_and_recovery_preserved: policy.preserves_identity_and_recovery(), plaintext_cas_preserved: policy.preserves_plaintext_cas() })`.
//! - `BRANCH-SERVICE-FIREWALL-CONSENTED-OR-SKIPPED`: Condition: `params.operation != InstallOperationKind::StatePreservingUninstall` and all `call_lifecycle` steps succeed.
//!   Decision: when `params.firewall_consent_accepted` is `true` and `payload.firewall_dispatch` is `Some((fw_params, fw_payload))`, invokes `invoke_firewall(deps.firewall, fw_params, fw_payload).await` and confines any `FirewallError` unchanged inside `InstallCoordinatorInnerError::Firewall`; otherwise performs zero firewall mutations (`SI-06`, `SI-16`, `SI-17`, `IC-03`).
//!   Dependency: `invoke_firewall` from [`firewall_port::call`] and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining `FirewallError` on firewall failure, or `Ok(ServiceAndFirewallOutcome { service_actions_applied, firewall_rule_applied, identity_and_recovery_preserved: true, plaintext_cas_preserved: true })`.
//!
//! Branches (`apply_or_restore_redirect`):
//! - `BRANCH-REDIRECT-UNINSTALL-SKIP-RESTORE`: Condition: `params.operation == InstallOperationKind::StatePreservingUninstall` and `!payload.restore_package_manager_config`.
//!   Decision: leaves package-manager configuration untouched when uninstall does not request restoration (`SI-18`, `IC-06`).
//!   Dependency: none.
//!   Outcome: returns `Ok(None)`.
//! - `BRANCH-REDIRECT-DECLINED-OR-ABSENT`: Condition: `params.operation != InstallOperationKind::StatePreservingUninstall` and `payload.redirect_config` is `None` or `Some(cfg)` with `cfg.form == RedirectFormDescriptor::DeclinedNoMutation`.
//!   Decision: performs zero package-manager configuration mutations when redirect is absent or explicitly declined (`SI-07`, `IC-06`).
//!   Dependency: none.
//!   Outcome: returns `Ok(None)`.
//! - `BRANCH-REDIRECT-BACKUP-MISSING`: Condition: either (`params.operation == InstallOperationKind::StatePreservingUninstall` and `payload.restore_package_manager_config`) or (`params.operation != InstallOperationKind::StatePreservingUninstall` and `payload.redirect_config` is `Some(cfg)` with `cfg.form == RedirectFormDescriptor::AcceptedWithBackup { scope, .. }`), and `payload.prior_backup_snapshot_root` is `None`.
//!   Decision: refuses mutating or restoring npm package-manager configuration without an authenticated pre-change backup snapshot `MerkleRoot` (`SI-07`, `SI-08`, `SI-18`, `IC-06`).
//!   Dependency: `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::RedirectBackupMissing { scope }`, `checkpoint: Some(InstallCheckpointKind::RedirectApplied)`).
//! - `BRANCH-REDIRECT-RECONCILE-LAPSED-ERROR`: Condition: backup snapshot root is `Some(snapshot_root)`, `payload.reconcile_lapsed_redirect` is `Some((rec_params, rec_payload))`, and either `deps.redirect_reconcile` is `None` or `reconcile_redirect(rec_deps, rec_params, rec_payload).await` returns `Err(err)`.
//!   Decision: extracts owned `RedirectError` by destructuring `RedirectReconcileError::RedirectPort(red_err)` or `RedirectReconcileError::RefusalSettlement(failure)` for `failure.redirect_error` into `InstallCoordinatorInnerError::Redirect`, or maps missing reconcile deps / non-port conflict to `InstallCoordinatorRefusal::CheckpointSequenceViolation` (`SI-08`, `IC-06`, `IC-07`).
//!   Dependency: `reconcile_redirect` from [`redirect_port::reconcile`] and `InstallCoordinatorError::{from_inner_error, from_refusal}` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`checkpoint: Some(InstallCheckpointKind::RedirectApplied)`).
//! - `BRANCH-REDIRECT-DISPATCH-MISSING-OR-PORT-ERROR`: Condition: backup snapshot root is `Some(snapshot_root)`, any lapsed redirect reconciliation succeeds, and either `payload.redirect_dispatch` is `None` or `call_redirect(deps.redirect, red_params, red_payload).await` returns `Err(err)`.
//!   Decision: refuses missing dispatch with `InstallCoordinatorRefusal::RedirectBackupMissing { scope }` or confines `RedirectError` unchanged inside `InstallCoordinatorInnerError::Redirect` (`SI-07`, `SI-08`, `SI-18`, `IC-06`).
//!   Dependency: `call_redirect` from [`redirect_port::call`] and `InstallCoordinatorError::{from_refusal, from_inner_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`checkpoint: Some(InstallCheckpointKind::RedirectApplied)`).
//! - `BRANCH-REDIRECT-APPLIED-OR-RESTORED-SUCCESS`: Condition: backup snapshot root is `Some(snapshot_root)`, any lapsed redirect reconciliation succeeds, and `call_redirect` returns `Ok(_redirect_output)`.
//!   Decision: emits `RedirectBackupReceiptOutput` with `redirect_form: None` and `restored_prior_configuration: true` on `StatePreservingUninstall`, or `redirect_form: Some(cfg.form)` and `restored_prior_configuration: false` on accepted forward redirect (`SI-07`, `SI-08`, `SI-18`, `IC-06`).
//!   Dependency: `call_redirect` from [`redirect_port::call`].
//!   Outcome: returns `Ok(Some(RedirectBackupReceiptOutput))` with `backup_snapshot_required: true` and `backup_snapshot_root: snapshot_root`.
//!
//! Branches (`probe_active_end_to_end_health`):
//! - `BRANCH-HEALTH-PROBE-TIMEOUT-DEGRADED`: Condition: `payload.probe_elapsed_millis > params.settings.active_probe_timeout_millis()`.
//!   Decision: classifies exceeded active-probe deadlines as `InstallHealthState::Degraded` under `HealthProbeBasis::ActiveEndToEndProbe`; refuses with `InstallCoordinatorRefusal::HealthNotReady` (`PreEffectFailure`) when `params.require_ready` is `true`, or returns `Ok(HealthReportOutput)` carrying `Degraded` and `params.control_surface` when `params.require_ready` is `false` (`SI-13`, `IC-08`).
//!   Dependency: `Settings::active_probe_timeout_millis` from [`crate::settings`] and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`PreEffectFailure`, `HealthNotReady { observed_state: Degraded, control_surface }`) or `Ok(HealthReportOutput)` (`Degraded`).
//! - `BRANCH-HEALTH-IPC-PROBE-FAILURE`: Condition: probe elapsed time is within `active_probe_timeout_millis`, and `call_ipc(deps.ipc, ipc_params, ipc_payload).await` returns `Err(err)`.
//!   Decision: records `InstallStageInnerFamilyKind::Ipc` in `probed_families`, classifies `IpcDisposition::ValueRefusal` as `InstallHealthState::Incompatible` and other IPC failures as `InstallHealthState::Installed`; when `params.require_ready` is `true`, confines `IpcError` unchanged inside `InstallCoordinatorInnerError::Ipc`, and when `params.require_ready` is `false`, returns `Ok(HealthReportOutput)` carrying that classified state across `params.control_surface` (`SI-13`, `IC-08`).
//!   Dependency: `call_ipc` from [`ipc_port::call`], `IpcError::disposition` from [`ipc_port::error`], and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining `IpcError` or `Ok(HealthReportOutput)` (`Installed` or `Incompatible`).
//! - `BRANCH-HEALTH-LIFECYCLE-CAS-PACKAGE-HOST-PROBE-FAILURE`: Condition: active IPC probe succeeds, and `call_lifecycle` (`Lifecycle`), `call_cas` (`Cas`), or `call_package_host` (`PackageHost`) returns `Err(err)` in deterministic order (recording each probed `InstallStageInnerFamilyKind` in `probed_families`).
//!   Decision: classifies `ValueRefusal` on any probe as `InstallHealthState::Incompatible`, `Lifecycle` non-`ValueRefusal` as `InstallHealthState::Configured`, and `Cas` or `PackageHost` non-`ValueRefusal` as `InstallHealthState::Degraded`; when `params.require_ready` is `true`, confines the failing inner error unchanged (`Lifecycle`, `Cas`, or `PackageHost`), and when `params.require_ready` is `false`, returns `Ok(HealthReportOutput)` carrying the classified state (`SI-13`, `IC-08`).
//!   Dependency: `call_lifecycle` from [`lifecycle_port::call`], `call_cas` from [`cas_port::call`], `call_package_host` from [`package_host_port::call`], inner error `disposition()` methods, and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining the failing inner error or `Ok(HealthReportOutput)` (`Configured`, `Degraded`, or `Incompatible`).
//! - `BRANCH-HEALTH-INGEST-PROBE-NETWORKED-FAILURE`: Condition: IPC, lifecycle, CAS, and package-host probes all succeed, `params.operating_mode == InstallOperatingMode::FullNetworked`, `payload.ingest_probe` is `Some((ing_params, ing_payload))`, and `call_ingest(deps.ingest, ing_params, ing_payload).await` returns `Err(err)`.
//!   Decision: records `InstallStageInnerFamilyKind::Ingest` in `probed_families` (never invoking `call_ingest` under `InstallOperatingMode::CacheOnly`), classifies `IngestDisposition::ValueRefusal` as `InstallHealthState::Incompatible` and other failures as `InstallHealthState::Degraded`, and either confines `IngestError` unchanged (`params.require_ready == true`) or returns `Ok(HealthReportOutput)` (`params.require_ready == false`) (`SI-13`, `IC-08`).
//!   Dependency: `call_ingest` from [`ingest_port::call`], `IngestError::disposition` from [`ingest_port::error`], and `InstallCoordinatorError::from_inner_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` confining `IngestError` or `Ok(HealthReportOutput)` (`Degraded` or `Incompatible`).
//! - `BRANCH-HEALTH-ACTIVE-READY-SUCCESS`: Condition: probe elapsed time is within `active_probe_timeout_millis`, and active IPC, lifecycle, CAS, package-host, and (when `FullNetworked` with `Some(ingest_probe)`) ingest probes all succeed.
//!   Decision: constructs `HealthReportOutput` with `InstallHealthState::Ready`, `HealthProbeBasis::ActiveEndToEndProbe`, `params.control_surface`, `payload.probed_at_unix_millis`, `payload.probe_elapsed_millis`, and canonical `probed_families` (`SI-13`, `IC-08`).
//!   Dependency: `call_ipc`, `call_lifecycle`, `call_cas`, `call_package_host`, and optional `call_ingest`.
//!   Outcome: returns `Ok(HealthReportOutput)` whose `form.health_state.admits_protected_operations() == true`.

mod health_probe;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod platform_artifact;
mod redirect;
mod service_firewall;
mod store_roots;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_artifact_verify;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_ports;
#[cfg(test)]
mod test_harness_ports_net;
#[cfg(test)]
mod test_health_probe;
#[cfg(test)]
mod test_redirect;
#[cfg(test)]
mod test_service_firewall;
#[cfg(test)]
mod test_store_roots;

pub(crate) use self::health_probe::probe_active_end_to_end_health;
pub(crate) use self::interface::{
    ActiveHealthProbeParams, ActiveHealthProbePayload, ArtifactVerifierDispatchRequest,
    FilesystemRootOperationRequest, HostProvisioningDeps, HostProvisioningFuture,
    HostProvisioningResult, PlatformArtifactVerificationOutcome,
    PlatformArtifactVerificationParams, PlatformArtifactVerificationPayload,
    RedirectProvisioningParams, RedirectProvisioningPayload, ServiceAndFirewallOutcome,
    ServiceAndFirewallParams, ServiceAndFirewallPayload, ServiceLifecycleDispatchStep,
    StoreRootProvisioningParams, StoreRootProvisioningPayload,
};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use self::mock::{
    ActiveHealthProbeParamsOverrides, PlatformArtifactVerificationOutcomeOverrides,
    PlatformArtifactVerificationParamsOverrides, RedirectProvisioningParamsOverrides,
    ServiceAndFirewallOutcomeOverrides, ServiceAndFirewallParamsOverrides,
    StoreRootProvisioningParamsOverrides, build_active_health_probe_params,
    build_platform_artifact_verification_outcome, build_platform_artifact_verification_params,
    build_redirect_provisioning_params, build_service_and_firewall_outcome,
    build_service_and_firewall_params, build_store_root_provisioning_params,
};
pub(crate) use self::platform_artifact::{
    unprivileged_service_facility_for_os, verify_platform_and_artifact,
};
pub(crate) use self::redirect::apply_or_restore_redirect;
pub(crate) use self::service_firewall::manage_service_and_firewall;
pub(crate) use self::store_roots::provision_or_migrate_store_roots;
