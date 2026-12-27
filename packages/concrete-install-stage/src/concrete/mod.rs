//! `Send`-future `IInstallStagePort::invoke` (`Fresh` and `ResumeByKey`) concrete for `InstallStageIdentifier::Coordinator` across all `7` `InstallOperationKind`s converging `VsCodeExtension` and `postinstall`-free `NpmBootstrap`, enforcing pre-decode acceptance, lease-fenced 9-checkpoint `idempotency-store-port`/`at-rest-cipher-port` custody, `SI-20` `CacheOnly` isolation vs. `FullNetworked` onboarding, and passing `install-stage-port/call` producer/consumer contract runners.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::host_provisioning`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`], [`install_stage_port::error`], [`install_stage_port::port`], [`install_stage_port::acceptance`], [`install_stage_port::call`], [`install_stage_port::reconcile`]
//! - Process & custody inner ports: [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], [`filesystem_port::call`], [`filesystem_port::reconcile`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`], [`at_rest_cipher_port::port`], [`at_rest_cipher_port::acceptance`], [`at_rest_cipher_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], [`kdf_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_forms_port::call`], [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], [`envelope_port::call`]
//! - Ledger & storage inner ports: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], [`storage_port::call`]
//! - Swarm inner ports: [`transport_port::declaration`], [`transport_port::error`], [`transport_port::port`], [`transport_port::acceptance`], [`transport_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], [`discovery_port::aggregate`], [`discovery_port::call`], [`seed_host_port::declaration`], [`seed_host_port::error`], [`seed_host_port::port`], [`seed_host_port::acceptance`], [`seed_host_port::call`], [`seed_host_port::reconcile`]
//! - Platform boundary inner ports: [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`platform_paths_port::port`], [`platform_paths_port::acceptance`], [`platform_paths_port::call`], [`ipc_port::declaration`], [`ipc_port::error`], [`ipc_port::port`], [`ipc_port::acceptance`], [`ipc_port::call`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`], [`artifact_verifier_port::port`], [`artifact_verifier_port::acceptance`], [`artifact_verifier_port::call`]
//! - Host service & redirect inner ports: [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`lifecycle_port::port`], [`lifecycle_port::acceptance`], [`lifecycle_port::call`], [`lifecycle_port::reconcile`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`credential_store_port::port`], [`credential_store_port::acceptance`], [`credential_store_port::call`], [`credential_store_port::reconcile`], [`firewall_port::declaration`], [`firewall_port::error`], [`firewall_port::port`], [`firewall_port::acceptance`], [`firewall_port::call`], [`firewall_port::reconcile`], [`redirect_port::declaration`], [`redirect_port::error`], [`redirect_port::port`], [`redirect_port::acceptance`], [`redirect_port::call`], [`redirect_port::reconcile`]
//! - CAS, package-host & ingest inner ports: [`cas_port::declaration`], [`cas_port::error`], [`cas_port::port`], [`cas_port::acceptance`], [`cas_port::call`], [`cas_port::reconcile`], [`package_host_port::declaration`], [`package_host_port::error`], [`package_host_port::port`], [`package_host_port::acceptance`], [`package_host_port::call`], [`ingest_port::declaration`], [`ingest_port::error`], [`ingest_port::port`], [`ingest_port::acceptance`], [`ingest_port::call`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`pairing_stage_port::port`], [`pairing_stage_port::acceptance`], [`pairing_stage_port::call`], [`wallet_port::declaration`], [`wallet_port::error`], [`wallet_port::port`], [`wallet_port::acceptance`], [`wallet_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//! - Settlement & claim inner ports: [`payment_port::declaration`], [`payment_port::error`], [`payment_port::port`], [`payment_port::acceptance`], [`payment_port::call`], [`payment_port::reconcile`], [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], [`submission_port::call`], [`submission_port::reconcile`], [`publisher_proof_port::declaration`], [`publisher_proof_port::error`], [`publisher_proof_port::port`], [`publisher_proof_port::acceptance`], [`publisher_proof_port::call`], [`claim_verifier_port::declaration`], [`claim_verifier_port::error`], [`claim_verifier_port::port`], [`claim_verifier_port::acceptance`], [`claim_verifier_port::call`]
//!
//! This terminal entry folder of `concrete-install-stage` carries zero sibling-concrete or peer-stage production dependencies, zero telemetry dependencies, zero `Arc` or `Rc` handles on errors or single-use payloads, zero raw secret bytes in diagnostics, zero lock guards or borrowed cells held across `.await`, zero production `Default` implementations, and zero additional fuzz targets (untrusted JSON intake fuzzing belongs solely to [`crate::settings`] via `fuzz/fuzz_targets/settings.rs` in `packages/concrete-install-stage/fuzz/Cargo.toml`).
//! It owns `InstallStageCoordinator`, the `'static` `Send + Sync` concrete implementing `IInstallStagePort` from [`install_stage_port::port`] for `InstallStageIdentifier::Coordinator` across all `7` `InstallOperationKind`s (`CleanInstall`, `IdempotentReinstall`, `ResumeInterrupted`, `StoreRootMigration`, `Repair`, `SignedAtomicUpdate`, `StatePreservingUninstall`), converging `OnboardingEntrySurface::VsCodeExtension` (`SI-01`) and `postinstall`-free `OnboardingEntrySurface::NpmBootstrap` (`SI-02`, `IC-01`) through a single coordinator.
//! It consumes the complete `pub(crate)` surface of [`crate::host_provisioning`] (`HostProvisioningDeps`, `verify_platform_and_artifact`, `unprivileged_service_facility_for_os`, `provision_or_migrate_store_roots`, `manage_service_and_firewall`, `apply_or_restore_redirect`, and `probe_active_end_to_end_health`), coordinates durable 9-checkpoint lease-fenced custody via `call_idempotency_store` ([`idempotency_store_port::call`]) and `call_at_rest_cipher` ([`at_rest_cipher_port::call`]), enforces `SI-20` `CacheOnly` zero-identity/zero-network isolation versus `FullNetworked` onboarding across the remaining inner family ports, confines every inner family error unchanged inside `InstallCoordinatorError` from [`crate::error`], and proves full producer and consumer conformance against `run_install_stage_producer_contract` and `run_install_stage_consumer_contract` from [`install_stage_port::call`].
//!
//! Requirements:
//! - `SI-01@v3`
//! - `SI-02@v3`
//! - `SI-03@v3`
//! - `SI-04@v3`
//! - `SI-05@v3`
//! - `SI-06@v3`
//! - `SI-07@v3`
//! - `SI-08@v3`
//! - `SI-09@v3`
//! - `SI-10@v3`
//! - `SI-11@v3`
//! - `SI-12@v3`
//! - `SI-13@v3`
//! - `SI-14@v3`
//! - `SI-15@v4`
//! - `SI-16@v3`
//! - `SI-17@v3`
//! - `SI-18@v3`
//! - `SI-19@v3`
//! - `SI-20@v3`
//! - `IC-01@v3`
//! - `IC-02@v3`
//! - `IC-03@v3`
//! - `IC-04@v3`
//! - `IC-05@v3`
//! - `IC-06@v3`
//! - `IC-07@v4`
//! - `IC-08@v3`
//! - `XA-03@v4`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Owned `'static` collaborator bindings for borrowed-handle inner ports (`Clone`, secret-free `Debug`, `Send + Sync + 'static`):
//!   - `OwnedFilesystemMemberBinding` (`{ pub declaration: FilesystemDeclaration, pub port: Arc<dyn IFilesystemPort> }` over [`filesystem_port::declaration`] and [`filesystem_port::port`]), letting `InstallStageCoordinator` remain `'static` for `Arc<dyn IInstallStagePort>` (`install-stage-port/reconcile` and composition roots) while materializing borrowed `CallFilesystemDeps<'_>` (`FilesystemMemberBinding<'_>` from [`filesystem_port::call`]) on the stack per invocation for [`crate::host_provisioning`].
//!   - `OwnedSubmissionMemberMap` (`BTreeMap<SubmissionIdentifier, SharedSubmissionPort>` over [`submission_port::declaration`] and `SharedSubmissionPort` from [`submission_port::reconcile`]), materializing borrowed `SubmissionCallDeps<'_>` ([`submission_port::call`]) per invocation when `FullNetworked` submission dispatch is active.
//! - Post-fold collaborator bundle `InstallCoordinatorDeps` (move-only `!Clone`, `!Copy`, secret-free metadata-only `Debug` formatting only registered presence/identifier metadata without requiring `Debug` on inner trait objects, `Send + Sync + 'static`):
//!   - Process & custody inner call tables (`4`): `entropy: EntropyCallDeps` ([`entropy_port::call`]), `filesystem_members: BTreeMap<FilesystemIdentifier, OwnedFilesystemMemberBinding>`, `idempotency_store: IdempotencyStoreCallDeps` ([`idempotency_store_port::call`]), `at_rest_cipher: AtRestCipherCallDeps` ([`at_rest_cipher_port::call`]), plus optional `filesystem_reconcile: Option<ReconcileFilesystemStageDeps>` ([`filesystem_port::reconcile`]).
//!   - Cryptographic inner call tables (`5`): `hashing: HashingCallDeps` ([`hashing_port::call`]), `kdf: KdfCallDeps` ([`kdf_port::call`]), `signature: SignatureCallDeps` ([`signature_port::call`]), `chain_forms: ChainFormsCallDeps` ([`chain_forms_port::call`]), and `envelope: EnvelopeCallDeps` ([`envelope_port::call`]).
//!   - Ledger, storage & swarm inner call tables (`5`): `chain: Option<ChainCallDeps>` ([`chain_port::call`], optional because `ChainCallDeps::try_new` requires non-empty endpoints and `CacheOnly` installs wire zero remote chain endpoints), `storage: StorageCallDeps` ([`storage_port::call`]), `transport: TransportCallDeps` ([`transport_port::call`]), `discovery: DiscoveryCallDeps` ([`discovery_port::call`]), `seed_host: SeedHostCallDeps` ([`seed_host_port::call`]), plus optional `seed_host_reconcile: Option<SeedHostReconcileDeps>` ([`seed_host_port::reconcile`]).
//!   - Platform boundary inner call tables (`3`): `platform_paths: PlatformPathsCallDeps` ([`platform_paths_port::call`]), `ipc: IpcCallDeps` ([`ipc_port::call`]), and `artifact_verifier: ArtifactVerifierCallDeps` ([`artifact_verifier_port::call`]).
//!   - Host-service & redirect inner call tables (`4`): `lifecycle: LifecycleCallDeps` ([`lifecycle_port::call`]), `credential_store: CredentialStoreCallDeps` ([`credential_store_port::call`]), `firewall: FirewallCallDeps` ([`firewall_port::call`]), `redirect: RedirectCallDeps` ([`redirect_port::call`]), plus optional reconcilers `lifecycle_reconcile: Option<LifecycleReconcileDeps>` ([`lifecycle_port::reconcile`]), `credential_store_reconcile: Option<CredentialStoreReconcileDeps>` ([`credential_store_port::reconcile`]), `firewall_reconcile: Option<ReconcileFirewallDeps>` ([`firewall_port::reconcile`]), and `redirect_reconcile: Option<RedirectReconcileDeps>` ([`redirect_port::reconcile`]).
//!   - CAS, package-host & ingest inner call tables (`3`): `cas: CasCallDeps` ([`cas_port::call`]), `package_host: PackageHostCallDeps` ([`package_host_port::call`]), `ingest: IngestCallDeps` ([`ingest_port::call`]), plus optional `cas_reconcile: Option<CasReconcileDeps>` ([`cas_port::reconcile`]).
//!   - Custody & identity inner call tables (`4`): `custody: CustodyCallDeps` ([`custody_port::call`]), `pairing_stage: PairingStageCallDeps` ([`pairing_stage_port::call`]), `wallet: WalletCallDeps` ([`wallet_port::call`]), `identity: IdentityCallDeps` ([`identity_port::call`]), plus optional `custody_reconcile: Option<CustodyReconcileDeps>` ([`custody_port::reconcile`]).
//!   - Settlement & claim inner call tables (`4`): `payment: PaymentCallDeps` ([`payment_port::call`]), `submission_members: OwnedSubmissionMemberMap`, `publisher_proof: PublisherProofCallDeps` ([`publisher_proof_port::call`]), `claim_verifier: ClaimVerifierCallDeps` ([`claim_verifier_port::call`]), plus optional `payment_reconcile: Option<PaymentReconcileDeps>` ([`payment_port::reconcile`]) and `submission_reconcile: Option<SubmissionReconcileDeps>` ([`submission_port::reconcile`]).
//! - Post-fold runtime execution configuration `InstallCoordinatorRuntimeConfig` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!   - Holds holder-scoped `idempotency_store_params: IdempotencyStoreCallParams` ([`idempotency_store_port::call`], whose `timing_policy().lease_duration_millis()` must equal `settings.checkpoint_lease_ttl_millis()` and whose `admitted_tables()`/`admitted_operations()` must include `StageLeasesAndOutcomes` plus `AcquireStageLease`, `ResumeStageByKey`, and `SettleStageOutcome`), `run_key: StageIdempotencyKey` (`IdempotencyScopeKind::SagaRun` from [`boundary_wrappers::idempotency_primitives`]), `call_started_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), `probe_elapsed_millis: u64`, `config_schema_version: u32` (`>= MIN_CONFIG_SCHEMA_VERSION`), optional `prior_redirect_backup_root: Option<MerkleRoot>` ([`protocol_products::merkle_commitment`]), and `allow_install_time_scripts: bool` (must be `false` under `OnboardingEntrySurface::NpmBootstrap` per `SI-02`).
//!   - Carries optional post-fold inner-port plan parameters for `at_rest_cipher: Option<AtRestCipherCallParams>`, `platform_paths: Option<PlatformPathsCallParams>`, `storage: Option<StorageCallParams>`, `cas: Option<CasCallParams>`, `artifact_verifier: Option<ArtifactVerifierCallParams>`, `lifecycle: Option<LifecycleCallParams>`, `firewall: Option<FirewallCallParams>`, `redirect: Option<RedirectCallParams>`, `ipc: Option<IpcCallParams>`, `package_host: Option<PackageHostCallParams>`, `ingest: Option<IngestCallParams>`, `credential_store: Option<CredentialStoreCallParams>`, `custody: Option<CustodyCallParams>`, `identity: Option<IdentityCallParams>`, and `installed_release_sequence_floor: Option<u64>`.
//!   - Rationale: `IInstallStagePort::invoke` receives only `(InstallStagePortParams, InstallStagePortPayload)` so post-fold holder plan parameters for inner ports belong in `InstallCoordinatorRuntimeConfig` injected once at construction time by the composition root rather than leaking inner-port types across `install-stage-port`.
//! - Constructor parameters, return alias, and concrete stage coordinator:
//!   - `InstallCoordinatorConstructorParams` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub settings: Settings, pub runtime_config: InstallCoordinatorRuntimeConfig, pub deps: InstallCoordinatorDeps }` over [`crate::settings`].
//!   - `InstallCoordinatorConstructReturn = Result<InstallStageCoordinator, InstallCoordinatorError>` over [`crate::error`].
//!   - `InstallStageCoordinator` (`Debug`, `Send + Sync + 'static`, private validated `settings: Settings`, `declaration: InstallStageMemberDeclaration`, `runtime_config: InstallCoordinatorRuntimeConfig`, `deps: InstallCoordinatorDeps`):
//!     - Constructed via `InstallStageCoordinator::try_new(params: InstallCoordinatorConstructorParams) -> InstallCoordinatorConstructReturn`, validating `coordinator_member_declaration()` from [`crate::declaration`], `runtime_config.config_schema_version >= MIN_CONFIG_SCHEMA_VERSION`, `runtime_config.call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `runtime_config.idempotency_store_params` lease TTL parity (`timing_policy().lease_duration_millis() == settings.checkpoint_lease_ttl_millis()`) and required table/operation authority (`StageLeasesAndOutcomes`, `AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`), and non-empty `deps.idempotency_store.members` for `runtime_config.idempotency_store_params.identifier`.
//!     - Exposes read-only accessors `pub const fn settings(&self) -> &Settings`, `pub const fn declaration(&self) -> &InstallStageMemberDeclaration`, and `pub const fn runtime_config(&self) -> &InstallCoordinatorRuntimeConfig`.
//!     - Implements `IInstallStagePort` from [`install_stage_port::port`] (`fn invoke<'a>(&'a self, params: InstallStagePortParams, payload: InstallStagePortPayload) -> InstallStageCallFuture<'a>`) with zero lock guards held across `.await`, zero raw secret bytes in errors or outputs, and deterministic cancel-safe execution.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders in `mock.rs` for `OwnedFilesystemMemberBinding` (taking handed `port: Arc<dyn IFilesystemPort>`), `InstallCoordinatorDeps`, `InstallCoordinatorRuntimeConfig`, and `InstallCoordinatorConstructorParams`, plus `build_install_stage_coordinator`, composing `crate::settings::build_settings`, `crate::declaration::coordinator_member_declaration`, and `crate::host_provisioning` `test-support` builders with zero `Default` bounds on generic parameters and zero mock variants on `InstallStageIdentifier`.
//!
//! Branches (`InstallStageCoordinator::try_new`):
//! - `BRANCH-NEW-INVALID-RUNTIME-CONFIG`: Condition: `params.runtime_config.config_schema_version < MIN_CONFIG_SCHEMA_VERSION`, `params.runtime_config.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, or `params.runtime_config.run_key.scope_kind() != IdempotencyScopeKind::SagaRun`.
//!   Decision: refuses zero-initialized schema version, zero call timestamp, or non-`SagaRun` run-key attribution at construction time (`IC-04`, `XA-03@v4`).
//!   Dependency: `MIN_CONFIG_SCHEMA_VERSION` from [`install_stage_port::declaration`], `MIN_ISSUED_AT_UNIX_MILLIS` and `StageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::CheckpointSequenceViolation { expected_checkpoint: InstallCheckpointKind::PlatformDetected, observed_checkpoint: None }`).
//! - `BRANCH-NEW-STORE-AUTHORITY-OR-TTL-MISMATCH`: Condition: prior checks pass and either `params.runtime_config.idempotency_store_params.plan_params.timing_policy().lease_duration_millis() != params.settings.checkpoint_lease_ttl_millis()`, `admitted_tables()` omits `IdempotencyRecordTableKind::StageLeasesAndOutcomes`, `admitted_operations()` omits `AcquireStageLease`, `ResumeStageByKey`, or `SettleStageOutcome`, or `params.deps.idempotency_store.members` omits `params.runtime_config.idempotency_store_params.identifier`.
//!   Decision: refuses misconfigured or under-authorized idempotency-store custody ahead of serving any stage invocation (`SI-15@v4`, `IC-07@v4`, `XA-03@v4`).
//!   Dependency: `Settings::checkpoint_lease_ttl_millis` from [`crate::settings`], `IdempotencyStorePlanParams::{timing_policy, admitted_tables, admitted_operations}` from [`idempotency_store_port::declaration`], `BTreeMap::contains_key`, and `InstallCoordinatorError::from_refusal` from [`crate::error`].
//!   Outcome: returns `Err(InstallCoordinatorError)` (`ValueRefusal`, `InstallCoordinatorRefusal::CheckpointSequenceViolation { expected_checkpoint: InstallCheckpointKind::PlatformDetected, observed_checkpoint: None }`).
//! - `BRANCH-NEW-VALID`: Condition: `coordinator_member_declaration()` succeeds and all runtime configuration, lease TTL, store capability, and store member checks pass.
//!   Decision: seals `settings`, `declaration`, `runtime_config`, and `deps` inside `InstallStageCoordinator` (`SI-01@v3`–`SI-20@v3`, `IC-01@v3`–`IC-08@v3`).
//!   Dependency: `coordinator_member_declaration` from [`crate::declaration`].
//!   Outcome: returns `Ok(InstallStageCoordinator)`.
//!
//! Branches (`InstallStageCoordinator::invoke` — `Fresh` pre-decode acceptance, runtime bounds, and `SI-02`/`SI-20` gating):
//! - `BRANCH-INVOKE-FRESH-ONBOARDING-SECRET-WRAPPER-MISMATCH`: Condition: `payload.envelope` is `InstallStageInvocationEnvelope::Fresh(ref input)`, `input.onboarding_secret` is `Some(ref secret)`, and `secret.secret_form_descriptor() != secret.form.single_use_form()`.
//!   Decision: refuses mismatched `SingleUseWrapper` form descriptors ahead of acceptance or decoding without reading raw secret bytes, returning all unconsumed single-use inputs intact by move (`SI-11@v3`, `IC-04@v3`, `IC-05@v3`).
//!   Dependency: `OnboardingSecretInput::secret_form_descriptor`, `InstallStagePortPayload::into_unconsumed_inputs` from [`install_stage_port::port`], `OnboardingSecretFormDescriptor::single_use_form` from [`install_stage_port::declaration`], and `InstallStageError::receipt_form_refusal` from [`install_stage_port::error`].
//!   Outcome: returns `Err(InstallStageError)` (`ValueRefusal`, `InstallStageRefusalDetail::ReceiptFormRefusal { expected_slot: InstallStageInputSlot::OnboardingSecret }`, unconsumed `OnboardingSecret` wrapper recovered by move).
//! - `BRANCH-INVOKE-FRESH-ACCEPTANCE-OR-ADMISSION-REFUSED`: Condition: wrapper-form parity passes, and either `admit_install_stage_composition(&self.declaration, acceptance_plan_params, projected_input_forms)` returns `Err(refusal)` or `validate_coordinator_admission(&self.settings, &params.plan_params, &admission_context)` returns `Err(decl_err)`.
//!   Decision: enforces pre-decode family acceptance and settings-to-form admission ahead of any product `decode_receipt` or inner-port call, recovering all unconsumed single-use inputs intact by move (`SI-01@v3`–`SI-20@v3`, `IC-01@v3`–`IC-08@v3`, `XA-04`).
//!   Dependency: `admit_install_stage_composition` from [`install_stage_port::acceptance`], `validate_coordinator_admission` from [`crate::declaration`], `InstallStagePortPayload::into_unconsumed_inputs` from [`install_stage_port::port`], and `InstallCoordinatorError::{from_refusal, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` (`ValueRefusal`, confining `InstallCoordinatorRefusal::Composition` or `InstallCoordinatorRefusal::Declaration` as opaque member source, with intact `UnconsumedInstallStageInputs` recovered by move).
//! - `BRANCH-INVOKE-FRESH-NPM-INSTALL-SCRIPT-FORBIDDEN`: Condition: pre-decode acceptance passes, `params.plan_params.entry_surface().forbids_install_time_scripts()` is `true` (`OnboardingEntrySurface::NpmBootstrap`), and `self.runtime_config.allow_install_time_scripts` is `true`.
//!   Decision: refuses install-time script execution on `postinstall`-free `NpmBootstrap` ahead of touching host or custody ports (`SI-02@v3`, `IC-01@v3`, `XA-04`).
//!   Dependency: `OnboardingEntrySurface::forbids_install_time_scripts` from [`install_stage_port::declaration`], `InstallStagePortPayload::into_unconsumed_inputs` from [`install_stage_port::port`], and `InstallCoordinatorError::{from_refusal, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` (`ValueRefusal`, `InstallCoordinatorRefusal::InstallTimeScriptForbidden { entry_surface: OnboardingEntrySurface::NpmBootstrap }`, intact `UnconsumedInstallStageInputs`).
//! - `BRANCH-INVOKE-FRESH-RUNTIME-BOUNDS-OR-PRODUCT-DECODE-REFUSED`: Condition: pre-decode acceptance and script policy pass, and runtime payload validation fails before lease custody:
//!   `ConsentRecordInput::interaction_trace.len() > MAX_CONSENT_INTERACTION_TRACE_LEN` (`32`);
//!   `ArtifactBundleInput` fails `self.settings.admits_artifact_byte_length(artifact.artifact_byte_length)` (`ArtifactCeilingExceeded`) or `artifact.release_sequence < MIN_RELEASE_SEQUENCE`;
//!   `UpdateManifestInput` has `previous_release_sequence < MIN_RELEASE_SEQUENCE`, `target_release_sequence < MIN_RELEASE_SEQUENCE`, or sequence direction contradicting `UpdateSchemaTransitionKind` (`target <= previous` on `ForwardAdditiveMigration`, `target >= previous` on `RollbackPreviousVersion`, or `target < previous` on `NoSchemaChange`);
//!   or `CompositionPlanInput` omits a `ConfigurableEndpointRole::ALL` role from `default_endpoints_configured` or fails `CompatibilityStatementProduct::decode_receipt` or `ReleaseCompatibilitySetProduct::decode_receipt`.
//!   Decision: fails closed ahead of durable lease acquisition or host mutation, returning all unconsumed single-use onboarding inputs intact by move (`SI-04@v3`, `SI-10@v3`, `SI-12@v3`, `SI-17@v3`, `SI-19@v3`, `IC-02@v3`, `IC-05@v3`, `XA-04`).
//!   Dependency: `Settings::admits_artifact_byte_length` from [`crate::settings`], `MAX_CONSENT_INTERACTION_TRACE_LEN` and `MIN_RELEASE_SEQUENCE` from [`install_stage_port::port`], `CompatibilityStatementProduct::decode_receipt` and `ReleaseCompatibilitySetProduct::decode_receipt` from [`protocol_products::compatibility_suite`], `InstallStagePortPayload::into_unconsumed_inputs`, and `InstallCoordinatorError::{from_refusal, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` (`ValueRefusal`, opaque `InstallCoordinatorError` source, intact `UnconsumedInstallStageInputs`).
//!
//! Branches (`InstallStageCoordinator::invoke` — `Fresh` lease acquisition, at-rest custody sealing, and settled replay):
//! - `BRANCH-INVOKE-FRESH-AT-REST-CIPHER-SEAL-ERROR`: Condition: all pre-custody checks pass, `params.plan_params.operating_mode() == InstallOperatingMode::FullNetworked`, `input.onboarding_secret` is `Some(secret)`, `self.runtime_config.at_rest_cipher` is `Some(cipher_params)`, and `call_at_rest_cipher(&self.deps.at_rest_cipher, cipher_params, seal_payload).await` returns `Err(cipher_err)`.
//!   Decision: recovers any unconsumed `SingleUseWrapper` from `cipher_err.split_unconsumed_input()` on `ValueRefusal`/`PreEffectFailure` while confining `AtRestCipherError` unchanged inside `InstallCoordinatorInnerError::AtRestCipher` (`SI-11@v3`, `IC-04@v3`, `XA-03@v4`, `XA-04`).
//!   Dependency: `call_at_rest_cipher` from [`at_rest_cipher_port::call`], `AtRestCipherError::{disposition, split_unconsumed_input}` from [`at_rest_cipher_port::error`], and `InstallCoordinatorError::{from_inner_error, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` confining `AtRestCipherError` unchanged (`checkpoint: Some(InstallCheckpointKind::IdentityAndCustodyInitialized)`).
//! - `BRANCH-INVOKE-FRESH-LEASE-ACQUIRE-REFUSED-OR-REPLAYED`: Condition: pre-custody checks pass and `call_idempotency_store(&self.deps.idempotency_store, self.runtime_config.idempotency_store_params.clone(), acquire_payload).await` (`AcquireStageLease` on `StageLeasesAndOutcomes` carrying `SingleUseCustodySlot` for `OnboardingSecret` when present) returns `Err(store_err)` or returns `StageLeaseDecision::SettledReplay(settled)`.
//!   Decision: maps `KeyPayloadMismatch` to `InstallStageError::key_payload_mismatch`, `LiveLeaseConflict` to `InstallStageError::live_lease_conflict_pre_effect`, `ReplayedFailure(observed)` (or `SettledReplay` classifying as `ObservedSettlement(observed)`) to `InstallStageError::replayed_failure` (zero unconsumed inputs), and any other `IdempotencyStoreError` into `InstallCoordinatorInnerError::IdempotencyStore` (recovering unconsumed `SingleUseWrapper`s from `store_err.split_unconsumed_single_use_inputs()` on `ValueRefusal`/`PreEffectFailure`); when `SettledReplay` classifies as `OutputProducts(outcome_record)`, returns the idempotent settled `InstallStageOutput` without duplicating host mutations (`SI-14@v3`, `SI-15@v4`, `IC-07@v4`, `XA-03@v4`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `ObservedSettlementOutcomeRecord::classify` from [`idempotency_store_port::declaration`], `IdempotencyStoreError::{refusal_detail, split_unconsumed_single_use_inputs}` from [`idempotency_store_port::error`], `InstallStageError::{key_payload_mismatch, live_lease_conflict_pre_effect, replayed_failure}` from [`install_stage_port::error`], and `InstallCoordinatorError::{from_inner_error, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Ok(InstallStageOutput)` on settled `OutputProducts` replay, or `Err(InstallStageError)` preserving exact refusal detail, opaque source, and single-use recovery discipline.
//!
//! Branches (`InstallStageCoordinator::invoke` — 9-checkpoint execution across `host_provisioning`, `SI-20` isolation, inner families, and fenced settlement):
//! - `BRANCH-INVOKE-CHECKPOINT-HOST-PROVISIONING-ERROR`: Condition: stage lease is held under `active_fencing_token` and any host-provisioning helper fails:
//!   `verify_platform_and_artifact` (`PlatformDetected`/`ArtifactsAuthenticated`, `SI-03@v3`, `SI-04@v3`, `SI-06@v3`, `SI-17@v3`, `IC-02@v3`, `IC-03@v3`);
//!   `provision_or_migrate_store_roots` (`StoresProvisioned`, `SI-05@v3`, `SI-14@v3`, `SI-16@v3`, `SI-17@v3`, `IC-07@v4`);
//!   `manage_service_and_firewall` (`ServiceRegistered`, `SI-06@v3`, `SI-16@v3`, `SI-17@v3`, `SI-18@v3`, `IC-03@v3`);
//!   `apply_or_restore_redirect` (`RedirectApplied`, `SI-07@v3`, `SI-08@v3`, `SI-18@v3`, `IC-06@v3`);
//!   or `probe_active_end_to_end_health` (`HealthVerified`, `require_ready: true`, `SI-13@v3`, `IC-08@v3`).
//!   Decision: projects the returned `InstallCoordinatorError` directly via `into_install_stage_error` (preserving the exact confined inner family error and failing `InstallCheckpointKind`; dropping and zeroizing unconsumed inputs whenever an irreversible checkpoint has already taken custody) (`XA-04`).
//!   Dependency: `HostProvisioningDeps`, `verify_platform_and_artifact`, `unprivileged_service_facility_for_os`, `provision_or_migrate_store_roots`, `manage_service_and_firewall`, `apply_or_restore_redirect`, and `probe_active_end_to_end_health` from [`crate::host_provisioning`], and `InstallCoordinatorError::into_install_stage_error` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` carrying the opaque `InstallCoordinatorError` source, operation, and failing checkpoint.
//! - `BRANCH-INVOKE-CACHE-ONLY-ISOLATION-ENFORCED`: Condition: `params.plan_params.operating_mode() == InstallOperatingMode::CacheOnly` during `CompositionAdmitted`, `IdentityAndCustodyInitialized`, and `HealthVerified`.
//!   Decision: performs zero calls to `custody_port`, `identity_port`, `pairing_stage_port`, `wallet_port`, `payment_port`, `submission_port`, `publisher_proof_port`, `claim_verifier_port`, `chain_port`, `transport_port`, `discovery_port`, `seed_host_port`, and `ingest_port`, emits `identity_anchor_commitment: None` and `did_document_anchor: None` on `InstallReceiptOutput`, and refuses any accidental attempt to invoke a networked or identity family with `InstallCoordinatorRefusal::CacheOnlyIsolationBreach { attempted_family }` (`SI-19@v3`, `SI-20@v3`).
//!   Dependency: `InstallStagePlanParams::operating_mode` from [`install_stage_port::declaration`] and `InstallCoordinatorError::{from_refusal, into_install_stage_error}` from [`crate::error`].
//!   Outcome: completes `CacheOnly` provisioning with zero network/identity traffic and `None` anchors, or returns `Err(InstallStageError)` (`ValueRefusal`, `CacheOnlyIsolationBreach`) on breach.
//! - `BRANCH-INVOKE-FULL-NETWORKED-COMPOSITION-AND-IDENTITY`: Condition: `params.plan_params.operating_mode() == InstallOperatingMode::FullNetworked` during `CompositionAdmitted` and `IdentityAndCustodyInitialized`.
//!   Decision: records `CompositionStatementReceiptOutput` (`SI-09@v3`, `SI-10@v3`, `SI-12@v3`, `IC-05@v3`), dispatches configured custody/identity onboarding through `call_custody` ([`custody_port::call`]) and `call_identity` ([`identity_port::call`]) when `OnboardingSecret` is present (confining any `CustodyError` or `IdentityError` unchanged inside `InstallCoordinatorError` with `checkpoint: Some(InstallCheckpointKind::IdentityAndCustodyInitialized)`), and preserves only public `identity_anchor_commitment` and `did_document_anchor` on `InstallReceiptOutput` with zero raw secrets (`SI-11@v3`, `IC-04@v3`, `XA-04`).
//!   Dependency: `call_custody` from [`custody_port::call`], `call_identity` from [`identity_port::call`], and `InstallCoordinatorError::{from_inner_error, into_install_stage_error}` from [`crate::error`].
//!   Outcome: advances `CompositionAdmitted` and `IdentityAndCustodyInitialized` checkpoints or returns `Err(InstallStageError)` confining the failing inner family error unchanged.
//! - `BRANCH-INVOKE-SETTLE-STAGE-OUTCOME-ERROR`: Condition: all required checkpoints succeed and `call_idempotency_store` (`SettleStageOutcome` under `active_fencing_token` with `OutputProducts` `MultiUseOutputCustodyMode::PublicCanonical` slot declarations and empty `single_use_output_custody`) returns `Err(store_err)` (excluding `RecordAlreadySettled(ctx)` where `ctx.settled_fencing_token() == active_fencing_token`).
//!   Decision: confines `IdempotencyStoreError` unchanged inside `InstallCoordinatorInnerError::IdempotencyStore` with `disposition_override: Some(InstallStageDisposition::AmbiguousInFlightFailure)` when `SupersededFencingToken` or transient failure leaves durable settlement indeterminate, dropping any in-memory wrappers so zero duplicate single-use copies escape (`SI-15@v4`, `IC-07@v4`, `XA-03@v4`, `XA-04`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreError::refusal_detail` from [`idempotency_store_port::error`], and `InstallCoordinatorError::{from_inner_error, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` confining `IdempotencyStoreError` with zero unconsumed inputs.
//! - `BRANCH-INVOKE-FRESH-SUCCESS`: Condition: all required checkpoints for `(operation, operating_mode, input)` complete in canonical ascending `InstallCheckpointKind` order (`completed_checkpoints.len() <= MAX_COMPLETED_CHECKPOINTS_PER_RUN`, zero duplicates, every required checkpoint from `admit_install_stage_composition` present) and `SettleStageOutcome` succeeds (or observes `RecordAlreadySettled` under the exact `active_fencing_token`).
//!   Decision: seals `InstallStageOutput` matching every computed slot in `InstallStageOutputForms` (`InstallReceiptOutput`, `CheckpointLedgerReceiptOutput` carrying `authoritative_fencing_token` and `SettlementOutcomeEnvelope` with `settled_at_unix_millis >= payload.idempotency_key.issued_at_unix_millis()`, plus optional `StoreMigrationReceiptOutput`, `RedirectBackupReceiptOutput`, `CompositionStatementReceiptOutput`, and `HealthReportOutput` where `admits_protected_operations() == true` on non-uninstall operations) (`SI-01@v3`–`SI-20@v3`, `SI-15@v4`, `IC-01@v3`–`IC-08@v3`, `IC-07@v4`, `XA-03@v4`).
//!   Dependency: `SettlementOutcomeEnvelope::try_new` from [`boundary_wrappers::idempotency_primitives`] and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: returns `Ok(InstallStageOutput)` directly inside `InstallStageCallFuture`.
//!
//! Branches (`InstallStageCoordinator::invoke` — `ResumeByKey` lapsed-lease continuation and inner-port reconciliation):
//! - `BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-REPLAYED`: Condition: `payload.envelope` is `InstallStageInvocationEnvelope::ResumeByKey` and `call_idempotency_store` (`ResumeStageByKey` for `payload.idempotency_key.into_stage_idempotency_key()`) returns `Err(store_err)` or `StageResumeDecision::SettledReplay(settled)`.
//!   Decision: maps `LiveLeaseConflict` to `InstallStageError::live_lease_conflict_in_flight`, `ReplayedFailure(observed)` (or `SettledReplay` classifying as `ObservedSettlement(observed)`) to `InstallStageError::replayed_failure`, `KeyPayloadMismatch` to `InstallStageError::key_payload_mismatch` (empty unconsumed inputs), and any other `IdempotencyStoreError` into `InstallCoordinatorInnerError::IdempotencyStore`; on `SettledReplay` classifying as `OutputProducts(_)`, emits the idempotent resumed `InstallStageOutput` without re-running completed host mutations (`SI-14@v3`, `SI-15@v4`, `IC-07@v4`, `XA-03@v4`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `ObservedSettlementOutcomeRecord::classify` from [`idempotency_store_port::declaration`], `InstallStageError::{live_lease_conflict_in_flight, replayed_failure, key_payload_mismatch}` from [`install_stage_port::error`], and `InstallCoordinatorError::{from_inner_error, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Ok(InstallStageOutput)` on settled replay or `Err(InstallStageError)` with zero unconsumed inputs.
//! - `BRANCH-INVOKE-RESUME-FENCING-TOKEN-MISMATCH`: Condition: `ResumeStageByKey` returns `StageResumeDecision::ReclaimedInFlight(reclaimed)` and either `reclaimed.active_fencing_token <= reclaimed.previous_lapsed_token` or `payload.reclaimed_fencing_token` is `Some(expected)` with `reclaimed.active_fencing_token != expected`.
//!   Decision: drops transient `reclaimed.in_flight_custody_slots` while leaving durable store custody intact and refuses non-monotonic or mismatched fencing tokens fail-closed (`SI-15@v4`, `IC-07@v4`, `XA-03@v4`, `XA-04`).
//!   Dependency: `FencingToken::cmp` from [`boundary_wrappers::idempotency_primitives`] and `InstallCoordinatorError::{from_refusal, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` (`PreEffectFailure`, `InstallCoordinatorRefusal::CheckpointSequenceViolation`, zero unconsumed inputs).
//! - `BRANCH-INVOKE-RESUME-INNER-RECONCILE-ERROR`: Condition: `ReclaimedInFlight(reclaimed)` passes fencing checks and any configured lapsed inner-port reconciler fails:
//!   `reconcile_custody` ([`custody_port::reconcile`]: moving `CustodyError` from `CustodyLiveLeaseConflict`, `DefinitiveNoEffectSettled` via `into_parts().custody_error`, `SettledPostEffectObserved`, or `UnresolvableInFlight` `PortAmbiguous`, or `IdempotencyStoreError` from `IdempotencyStore` / `SettlementStoreAfterCustodyFailure`);
//!   `reconcile_payment_lease` ([`payment_port::reconcile`]: moving `PaymentError` from `PaymentPort` or `IdempotencyStoreError` from `IdempotencyStore`);
//!   `reconcile_submission_lapsed_lease` ([`submission_port::reconcile`]: moving `SubmissionError` from `Submission` or `IdempotencyStoreError` from `IdempotencyStore`);
//!   or `reconcile_seed_host` ([`seed_host_port::reconcile`]: moving `SeedHostError` from `SeedHostPort` or `IdempotencyStoreError` from `IdempotencyStore`), mapping non-port reconciliation conflicts to `InstallCoordinatorRefusal::CheckpointSequenceViolation`.
//!   Decision: confines every extracted inner port error unchanged inside `InstallCoordinatorInnerError` without dropping opaque member sources (`SI-15@v4`, `IC-07@v4`, `XA-03@v4`, `XA-04`).
//!   Dependency: `reconcile_custody`, `reconcile_payment_lease`, `reconcile_submission_lapsed_lease`, `reconcile_seed_host`, and `InstallCoordinatorError::{from_inner_error, from_refusal, into_install_stage_error}` from [`crate::error`].
//!   Outcome: returns `Err(InstallStageError)` carrying the opaque `InstallCoordinatorError` source and zero unconsumed inputs.
//! - `BRANCH-INVOKE-RESUME-COMPLETED-SUCCESS`: Condition: `ReclaimedInFlight(reclaimed)` passes fencing checks and any inner reconciliation, remaining checkpoints finish cleanly, and `SettleStageOutcome` commits `OutputProducts` under `reclaimed.active_fencing_token`.
//!   Decision: emits the conformant `InstallStageOutput` carrying `authoritative_fencing_token: reclaimed.active_fencing_token` and the settled `SettlementOutcomeEnvelope` aligned with `reconcile_install_stage` in [`install_stage_port::reconcile`] (`SI-15@v4`, `IC-07@v4`, `XA-03@v4`).
//!   Dependency: `SettlementOutcomeEnvelope::try_new` from [`boundary_wrappers::idempotency_primitives`] and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: returns `Ok(InstallStageOutput)` directly inside `InstallStageCallFuture`.
//!
//! Branches (`InstallStageCoordinator::fmt` and `InstallCoordinatorDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-COORDINATOR-DEBUG-SECRET-FREE`: Condition: `InstallStageCoordinator`, `InstallCoordinatorDeps`, or `OwnedFilesystemMemberBinding` is formatted via `std::fmt::Debug`.
//!   Decision: renders validated `Settings`, static `InstallStageMemberDeclaration`, `InstallCoordinatorRuntimeConfig`, and registered inner-family identifier sets alone without requiring `Debug` on trait objects or emitting raw secret bytes (`SI-11@v3`, `IC-04@v3`, `XA-04`).
//!   Dependency: `Settings::fmt`, `InstallStageMemberDeclaration::fmt`, `InstallCoordinatorRuntimeConfig::fmt`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.

mod coordinator;
mod custody_and_store;
mod custody_seal;
mod fresh_validation;
mod host_dispatch;
mod host_payloads;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_store;
mod output_assembly;
mod reconcile_inner;
mod reconcile_inner_dispatch;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_custody_and_checkpoints;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_helpers;
#[cfg(test)]
mod test_harness_store_ops;
#[cfg(test)]
mod test_resume_and_contracts;

pub use self::interface::{
    InstallCoordinatorConstructReturn, InstallCoordinatorConstructorParams, InstallCoordinatorDeps,
    InstallCoordinatorRuntimeConfig, InstallStageCoordinator, OwnedFilesystemMemberBinding,
    OwnedSubmissionMemberMap,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    InstallCoordinatorConstructorParamsOverrides, InstallCoordinatorDepsOverrides,
    InstallCoordinatorRuntimeConfigOverrides, OwnedFilesystemMemberBindingOverrides,
    build_install_coordinator_constructor_params, build_install_coordinator_deps,
    build_install_coordinator_runtime_config, build_install_stage_coordinator,
    build_owned_filesystem_member_binding,
};
