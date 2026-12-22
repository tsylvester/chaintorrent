//! Dynamically dispatchable `Send`-future `IInstallStagePort` trait, port parameter and move-only invocation-payload boundary types, and public multi-use receipt output types executing clean-machine install, idempotent reinstall, interrupted-install resume, six-store-root migration, repair, signed atomic update, reversible redirect, and state-preserving uninstall without leaking concrete or adapter types.
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port interface folder of `install-stage-port` carries zero concrete or adapter dependencies, zero process-boundary dependencies, zero `port_substitute` surface, and zero mock variants on `InstallStageIdentifier`.
//! It defines the single cohesive, `dyn`-compatible `IInstallStagePort` capability trait (`Send + Sync`, fixed three-argument `(&self, params, payload)` signature returning `InstallStageCallFuture<'a>` directly with zero per-function return wrapper), pairing validated stage plan parameters from [`crate::declaration`] with narrowed non-`SagaRun` execution idempotency keys, optional reclaimed fencing tokens, and `Fresh` or key-only `ResumeByKey` invocation envelopes over [`boundary_wrappers::idempotency_primitives`].
//! Single-use custody onboarding inputs cross the port strictly inside move-only `SingleUseWrapper` values from [`boundary_wrappers::single_use_wrapper`] (preserving zeroize-on-drop custody from [`boundary_wrappers::secret_wrapper`]), render only closed form descriptors in diagnostics, and recover intact by move into `UnconsumedInstallStageInputs` from [`crate::error`] on any pre-effect or value refusal, while all six emitted output receipts remain secret-free public multi-use records.
//!
//! Requirements:
//! - `SI-01`
//! - `SI-02`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-09`
//! - `SI-10`
//! - `SI-11`
//! - `SI-12`
//! - `SI-13`
//! - `SI-14`
//! - `SI-15`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `IC-01`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-05`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero production `Default` implementations, zero `Arc` or `Rc` shared ownership on move-only single-use payloads, and zero concrete, adapter, OS-handle, or vendor types):
//! - Bound constants:
//!   - `MIN_RELEASE_SEQUENCE` (`1_u64`, refusing `0` so zero-initialized sequence slots never pass as authenticated native release numbers for anti-downgrade verification under `SI-04`, `SI-17`, and `IC-02`).
//!   - `MAX_INSTALL_ARTIFACT_BYTES` (`536_870_912_u64`, `512 MiB` ceiling bounding declared native installer and daemon bundle sizes while refusing zero-byte artifacts under `SI-04` and `IC-02`).
//!   - `MAX_CONSENT_INTERACTION_TRACE_LEN` (`32_usize`, bounding recorded chronological onboarding prompt sequences so permitted retries remain representable while rejecting unbounded interaction traces under `SI-19`).
//!   - `MAX_SERVICE_ACTIONS_PER_RUN` (`16_usize`, bounding chronological `ServiceLifecycleAction` records emitted within a single stage invocation under `SI-06` and `IC-03`).
//!   - `MAX_COMPLETED_CHECKPOINTS_PER_RUN` (`9_usize`, matching `InstallCheckpointKind::ALL.len()` so non-repeating checkpoint ledgers remain strictly bounded across all nine durable recovery checkpoints under `SI-08`, `SI-15`, and `IC-07`).
//! - Closed invocation-envelope discriminant `InstallStageInvocationKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Variants: `Fresh` and `ResumeByKey`, declaring `pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];` in strictly ascending derived `Ord` order and total lowercase snake-case `pub const fn name(self) -> &'static str` (`"fresh"`, `"resume_by_key"`).
//!   - Omits wire codes because invocation-envelope kind is an in-process family boundary classification rather than a persisted wire record.
//! - Dynamically dispatchable family port trait and named signature aliases (returning `Result<InstallStageOutput, InstallStageError>` directly inside the family-named `Send` future with zero per-function return wrapper):
//!   - `pub type InstallStagePortResult = Result<InstallStageOutput, InstallStageError>;` (using `InstallStageError` from [`crate::error`]).
//!   - `pub type InstallStageCallFuture<'a> = Pin<Box<dyn Future<Output = InstallStagePortResult> + Send + 'a>>;` (heap-allocated `Send` future because `concrete-install-stage` makes transitive inner calls to future-returning OS, service, keystore, firewall, redirect, CAS, custody, and chain ports).
//!   - `pub trait IInstallStagePort: Send + Sync` declaring the single cohesive, `dyn`-compatible method `fn invoke<'a>(&'a self, params: InstallStagePortParams, payload: InstallStagePortPayload) -> InstallStageCallFuture<'a>;` with no `Sized` bound, no associated constants, no associated types, no generic methods, no `async fn`, and no `impl Trait` return.
//!   - Both onboarding entry surfaces (`OnboardingEntrySurface::VsCodeExtension` per `SI-01` and `postinstall`-free `OnboardingEntrySurface::NpmBootstrap` per `SI-02`) and all four control surfaces (`Cli`, `DesktopTauri`, `VsCodeExtension`, `DaemonIpc` per `SI-16`, `IC-01`, `IC-04`, `IC-08`) execute clean install, idempotent reinstall, interrupted-install resume, six-store-root migration, repair, signed atomic update, reversible redirect, and state-preserving uninstall through this single cohesive trait without splitting unimplemented methods across implementers.
//! - Port call parameters:
//!   - `InstallStagePortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub plan_params: InstallStagePlanParams }` carrying the admitted, validated stage plan parameters from [`crate::declaration`] (omitting `InstallStageIdentifier`, which `install-stage-port/call` uses to select the port member ahead of `IInstallStagePort::invoke`).
//! - Typed slot input records corresponding to the ten `InstallStageInputSlot` slots of [`crate::declaration`] (carrying already-validated form descriptors from [`crate::declaration`], boundary wrappers from [`boundary_wrappers::single_use_wrapper`] and [`boundary_wrappers::idempotency_primitives`], and boundary products from `protocol_products`):
//!   - `PlatformContextInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub form: PlatformTargetFormDescriptor, pub detected_package_managers: BTreeSet<SupportedPackageManager>, pub detected_service_facilities: BTreeSet<ServiceFacilityKind>, pub elevation_available: bool, pub custody_integration_available: bool, pub wallet_integration_available: bool }` (`SI-03`, `SI-06`, `SI-07`, `SI-11`, `IC-02`, `IC-03`).
//!   - `ArtifactBundleInput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub operating_system: TargetOperatingSystem, pub architecture: TargetCpuArchitecture, pub artifact_verifier: ArtifactSignatureScheme, pub artifact_root: MerkleRoot, pub signer_key_commitment: HandshakeKeyCommitment, pub release_sequence: u64, pub artifact_byte_length: u64 }` pairing target OS, architecture, and signature scheme with authenticated `MerkleRoot` from [`protocol_products::merkle_commitment`], `HandshakeKeyCommitment` from [`protocol_products::key_commitment`], monotonic anti-downgrade `release_sequence`, and bounded `artifact_byte_length` (`SI-03`, `SI-04`, `IC-02`).
//!   - `StoreRootLayoutInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub layout: StoreRootLayoutFormDescriptor, pub root_target_assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind>, pub ipc_isolated_from_store_roots: bool, pub repointed_roots: BTreeSet<InstallStoreRootKind>, pub preserve_existing_populated_stores: bool }` carrying validated six-root permissioning, pairwise partition non-coincidence assignments, IPC isolation, migrating roots under `StoreRootMigration`, and populated-store preservation without exposing raw OS path handles (`SI-05`, `SI-14`, `IC-07`).
//!   - `ConsentRecordInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub form: InstallConsentFormDescriptor, pub recorded_at_unix_millis: u64, pub interaction_trace: Vec<InstallConsentItem> }` carrying validated `FullNetworked` or `CacheOnly` consent dispositions, recording timestamp, and chronological `interaction_trace` (ordered by prompt presentation time, where an item may repeat on user re-prompt, bounded by `MAX_CONSENT_INTERACTION_TRACE_LEN`, `SI-19`, `SI-20`).
//!   - `RedirectConfigInput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub form: RedirectFormDescriptor, pub restore_prior_backup_on_rollback: bool, pub prior_custom_registry_present: bool }` carrying explicit reversible redirect consent and pre-existing custom-registry/proxy snapshot context (`SI-07`, `SI-08`, `IC-06`).
//!   - `CompositionPlanInput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub form: InstallCompositionFormDescriptor, pub compatibility_statement: CompatibilityStatementProduct, pub release_compatibility_set: ReleaseCompatibilitySetProduct, pub default_endpoints_configured: BTreeSet<ConfigurableEndpointRole>, pub allow_endpoint_replacement: bool }` binding validated multi-family composition forms, `CompatibilityStatementProduct` and `ReleaseCompatibilitySetProduct` from [`protocol_products::compatibility_suite`], and replaceable default endpoints (`SI-09`, `SI-10`, `SI-12`, `IC-05`).
//!   - `OnboardingSecretInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`): `{ pub form: OnboardingSecretFormDescriptor, pub secret_material: SingleUseWrapper, pub identity_anchor_commitment: Option<PqKeyCommitment>, pub did_document_anchor: Option<DidDocumentAnchor> }` pairing `CustodyProtected` single-use onboarding secret custody from [`boundary_wrappers::single_use_wrapper`] with optional imported `ML-DSA-87` `PqKeyCommitment` and `DidDocumentAnchor` anchors from [`protocol_products::key_commitment`], exposing `secret_form_descriptor(&self) -> SingleUseFormDescriptor` and consuming `into_unconsumed_input_entry(self) -> UnconsumedInstallStageInputEntry` (`SI-11`, `IC-04`).
//!   - `UpdateManifestInput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub form: UpdateFormDescriptor, pub target_release_sequence: u64, pub previous_release_sequence: u64, pub previous_artifact_root: MerkleRoot, pub active_durable_jobs_present: bool }` carrying additive schema-transition bounds, rollback release sequence, authenticated prior `MerkleRoot` from [`protocol_products::merkle_commitment`], and active durable-job survival state (`SI-04`, `SI-17`, `IC-02`, `IC-07`).
//!   - `RepairRequestInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub form: RepairFormDescriptor, pub preserve_user_state: bool, pub verify_active_health_after_repair: bool }` targeting corrupted binaries, services, permissions, configuration, or adapter composition from any control surface without discarding user state (`SI-13`, `SI-16`, `IC-07`, `IC-08`).
//!   - `UninstallRequestInput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub preservation_policy: UninstallPreservationPolicy, pub explicit_removal_confirmed: bool, pub restore_package_manager_config: bool, pub remove_owned_services: bool }` governing package-manager restoration, service teardown, and default preservation vs explicitly confirmed removal of identity/recovery material and plaintext CAS (`SI-18`, `IC-03`, `IC-06`, `IC-07`).
//! - Move-only input bundle, invocation envelope, and port payload (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - `InstallStageInput`: holds required `pub platform_context: PlatformContextInput` (mandatory across every `InstallOperationKind`, making a missing platform context unrepresentable) alongside optional operation-scoped `artifact_bundle`, `store_root_layout`, `consent_record`, `redirect_config`, `composition_plan`, `onboarding_secret`, `update_manifest`, `repair_request`, and `uninstall_request`, exposing `present_slots(&self) -> BTreeSet<InstallStageInputSlot>`, `has_onboarding_secret(&self) -> bool`, `onboarding_secret_form(&self) -> Option<OnboardingSecretFormDescriptor>`, and consuming `into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs`.
//!   - `InstallStageInvocationEnvelope`: closed two-arm sum `Fresh(Box<InstallStageInput>)` and `ResumeByKey` — boxing `InstallStageInput` inside `Fresh` keeps the enum pointer-sized alongside unit `ResumeByKey` without shared ownership while enforcing key-only resumption of in-flight single-use custody — exposing `const fn kind(&self) -> InstallStageInvocationKind`, `has_unconsumed_inputs(&self) -> bool`, and consuming `into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs`.
//!   - `InstallStagePortPayload`: `{ pub idempotency_key: ExecutionStageIdempotencyKey, pub reclaimed_fencing_token: Option<FencingToken>, pub envelope: InstallStageInvocationEnvelope }` binding the narrowed non-`SagaRun` execution key (making `IdempotencyScopeKind::SagaRun` unrepresentable at the port boundary) and optional reclaimed `FencingToken` handed by `install-stage-port/reconcile` to `envelope`, exposing `const fn invocation_kind(&self) -> InstallStageInvocationKind`, `has_unconsumed_inputs(&self) -> bool`, and consuming `into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs`.
//! - Secret-free public multi-use output receipt records corresponding to the six `InstallStageOutputSlot` slots of [`crate::declaration`] (carrying zero raw custody secrets so single-use onboarding secrets remain exclusively in durable custody under `SI-11` and `IC-04`):
//!   - `InstallReceiptOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub member_id: InstallStageIdentifier, pub operation: InstallOperationKind, pub entry_surface: OnboardingEntrySurface, pub control_surface: InstallControlSurface, pub operating_mode: InstallOperatingMode, pub platform: PlatformTargetFormDescriptor, pub preserves_existing_user_state: bool, pub config_schema_version: u32, pub update_schema_transition: Option<UpdateSchemaTransitionKind>, pub uninstall_policy: Option<UninstallPreservationPolicy>, pub service_actions_applied: Vec<ServiceLifecycleAction>, pub authenticated_artifact_root: Option<MerkleRoot>, pub identity_anchor_commitment: Option<PqKeyCommitment>, pub did_document_anchor: Option<DidDocumentAnchor> }`.
//!     `service_actions_applied` records the chronological daemon lifecycle action sequence executed (allowing repeated actions during restart or repair, bounded by `MAX_SERVICE_ACTIONS_PER_RUN`), and `identity_anchor_commitment` and `did_document_anchor` hold only public anchors in `FullNetworked` mode and `None` in `CacheOnly` mode (`SI-01`–`SI-20`, `IC-01`–`IC-08`).
//!   - `StoreMigrationReceiptOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub layout: StoreRootLayoutFormDescriptor, pub ipc_isolated_from_store_roots: bool, pub operation: InstallOperationKind, pub provisioned_or_migrated_roots: BTreeSet<InstallStoreRootKind>, pub existing_user_data_preserved: bool }` (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`).
//!   - `RedirectBackupReceiptOutput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub redirect_form: Option<RedirectFormDescriptor>, pub backup_snapshot_required: bool, pub backup_snapshot_root: MerkleRoot, pub restored_prior_configuration: bool }` carrying `Some(AcceptedWithBackup { .. })` on accepted redirect activation or `None` on `StatePreservingUninstall` restoration alongside the authenticated pre-change snapshot `MerkleRoot` from [`protocol_products::merkle_commitment`] (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).
//!   - `CompositionStatementReceiptOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub form: InstallCompositionFormDescriptor, pub admitted_statement: CompatibilityStatementProduct, pub configured_endpoints: BTreeSet<ConfigurableEndpointRole>, pub swarm_provisioning: SwarmClientProvisioningMode }` recording the admitted compatibility statement from [`protocol_products::compatibility_suite`], configured replaceable endpoints, and default owned or optional delegated swarm provisioning (`SI-09`, `SI-10`, `SI-12`, `IC-05`).
//!   - `HealthReportOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub form: HealthReportFormDescriptor, pub probed_at_unix_millis: u64, pub probe_elapsed_millis: u64, pub probed_families: BTreeSet<InstallStageInnerFamilyKind> }` proving active end-to-end readiness (`HealthProbeBasis::ActiveEndToEndProbe`) uniformly across `Cli`, `DesktopTauri`, `VsCodeExtension`, and `DaemonIpc` control surfaces (`SI-13`, `IC-08`).
//!   - `CheckpointLedgerReceiptOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub operation: InstallOperationKind, pub finality_mode: InstallStageFinalityMode, pub crash_repetition: InstallStageCrashRepetitionBehavior, pub outcome_record_version: SettlementOutcomeRecordVersion, pub idempotency_scope: ExecutionIdempotencyScopeKind, pub completed_checkpoints: Vec<InstallCheckpointKind>, pub authoritative_fencing_token: FencingToken, pub settlement_outcome_envelope: SettlementOutcomeEnvelope }` recording the chronological non-repeating sequence of durable checkpoints committed (bounded by `MAX_COMPLETED_CHECKPOINTS_PER_RUN`), the authoritative `FencingToken`, and the additive-versioned data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] (`SI-08`, `SI-15`, `IC-07`).
//!   - `InstallStageOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): holds mandatory `pub install_receipt: InstallReceiptOutput` and `pub checkpoint_ledger_receipt: CheckpointLedgerReceiptOutput` (emitted on every operation) alongside optional `store_migration_receipt`, `redirect_backup_receipt`, `composition_statement_receipt`, and `health_report`, exposing `present_slots(&self) -> BTreeSet<InstallStageOutputSlot>` and `admits_protected_operations(&self) -> bool`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct exported by `install-stage-port/port` (`InstallStagePortParams`, `PlatformContextInput`, `ArtifactBundleInput`, `StoreRootLayoutInput`, `ConsentRecordInput`, `RedirectConfigInput`, `CompositionPlanInput`, `OnboardingSecretInput`, `UpdateManifestInput`, `RepairRequestInput`, `UninstallRequestInput`, `InstallStageInput`, `InstallStagePortPayload`, `InstallReceiptOutput`, `StoreMigrationReceiptOutput`, `RedirectBackupReceiptOutput`, `CompositionStatementReceiptOutput`, `HealthReportOutput`, `CheckpointLedgerReceiptOutput`, and `InstallStageOutput`), with zero builders on closed enums (`InstallStageInvocationKind`, `InstallStageInvocationEnvelope`), zero `Default` bounds on generic parameters, zero `port_substitute`, and zero configurable mock factories or call-recording bundles.
//!
//! Branches (closed-set `Ord` and `ALL` canonical ordering across `InstallStageInvocationKind` and ordered port parameter/input/output structs):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `InstallStageInvocationKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, and every totally ordered port struct (`InstallStagePortParams`, `PlatformContextInput`, `StoreRootLayoutInput`, `ConsentRecordInput`, `RedirectConfigInput`, `RepairRequestInput`, `UninstallRequestInput`, `StoreMigrationReceiptOutput`, `RedirectBackupReceiptOutput`, `HealthReportOutput`) is compared across single-field differences.
//!   Decision: derived `Ord` ranks `InstallStageInvocationKind::Fresh` ahead of `InstallStageInvocationKind::ResumeByKey` matching `ALL` identically, and orders each totally ordered port struct deterministically by declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and single-field struct comparisons order deterministically.
//!
//! Branches (`InstallStageInvocationKind::name`):
//! - `BRANCH-INVOCATION-KIND-NAME`: Condition: `self` is any `InstallStageInvocationKind` variant (`Fresh` or `ResumeByKey`).
//!   Decision: exhaustive `match` maps `Fresh` to `"fresh"` and `ResumeByKey` to `"resume_by_key"` for direct instrumentation and diagnostics.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical lowercase snake-case `&'static str` spelling.
//!
//! Branches (`OnboardingSecretInput` inspection, by-move recovery, secret-free diagnostics, and test equality):
//! - `BRANCH-ONBOARDING-SECRET-FORM-DESCRIPTOR`: Condition: `secret_form_descriptor(&self)` is called on `OnboardingSecretInput`.
//!   Decision: reads `self.secret_material.form_descriptor()` without borrowing, copying, or exposing raw secret bytes (`SI-11`, `IC-04`).
//!   Dependency: `SingleUseWrapper::form_descriptor`.
//!   Outcome: returns `SingleUseFormDescriptor` by value.
//! - `BRANCH-ONBOARDING-SECRET-INTO-UNCONSUMED`: Condition: `into_unconsumed_input_entry(self)` is called by value on `OnboardingSecretInput` during pre-effect or value-refusal recovery (`SI-11`, `IC-04`).
//!   Decision: moves `self.secret_material` intact without copying or inspecting raw secret bytes into `UnconsumedInstallStageInputEntry` keyed by `InstallStageInputSlot::OnboardingSecret`.
//!   Dependency: none.
//!   Outcome: returns owned `UnconsumedInstallStageInputEntry { slot: InstallStageInputSlot::OnboardingSecret, input: self.secret_material }`.
//! - `BRANCH-ONBOARDING-SECRET-DEBUG-SECRET-FREE`: Condition: `OnboardingSecretInput` is formatted via `std::fmt::Debug`.
//!   Decision: emits `form`, `secret_material.form_descriptor()`, and non-secret `identity_anchor_commitment` and `did_document_anchor` form metadata alone, never reading or formatting raw secret bytes (`SI-11`, `IC-04`).
//!   Dependency: `SingleUseWrapper::form_descriptor` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ONBOARDING-SECRET-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `OnboardingSecretInput` values are compared via `PartialEq::eq`.
//!   Decision: compares `form`, `identity_anchor_commitment`, and `did_document_anchor` alongside constant-time `SingleUseWrapper` equality on `secret_material`.
//!   Dependency: `SingleUseWrapper::eq`.
//!   Outcome: returns `true` iff all metadata fields match and both `SingleUseWrapper` values are constant-time equal.
//!
//! Branches (`InstallStageInput` slot projection, onboarding-secret inspection, by-move recovery, secret-free diagnostics, and test equality):
//! - `BRANCH-INPUT-PRESENT-SLOTS`: Condition: `present_slots(&self)` is called on `InstallStageInput`.
//!   Decision: inserts mandatory `InstallStageInputSlot::PlatformContext` and each optional `InstallStageInputSlot` whose `Option` field is `Some` into a canonical `BTreeSet<InstallStageInputSlot>` without reading raw secret bytes.
//!   Dependency: `BTreeSet::insert`.
//!   Outcome: returns the exact canonical `BTreeSet<InstallStageInputSlot>` of populated input slots.
//! - `BRANCH-INPUT-ONBOARDING-SECRET-PRESENT`: Condition: `self.onboarding_secret` is `Some(secret)` when `has_onboarding_secret(&self)` or `onboarding_secret_form(&self)` is called.
//!   Decision: reports presence without consuming or reading raw secret bytes and projects `secret.form`.
//!   Dependency: none.
//!   Outcome: returns `true` from `has_onboarding_secret` and `Some(secret.form)` from `onboarding_secret_form`.
//! - `BRANCH-INPUT-ONBOARDING-SECRET-ABSENT`: Condition: `self.onboarding_secret` is `None` when `has_onboarding_secret(&self)` or `onboarding_secret_form(&self)` is called (including every `CacheOnly` invocation under `SI-20`).
//!   Decision: reports absence of custody onboarding secret input.
//!   Dependency: none.
//!   Outcome: returns `false` from `has_onboarding_secret` and `None` from `onboarding_secret_form`.
//! - `BRANCH-INPUT-INTO-UNCONSUMED-PRESENT`: Condition: `into_unconsumed_inputs(self)` is called by value when `self.onboarding_secret` is `Some(secret)`.
//!   Decision: delegates to `secret.into_unconsumed_input_entry()` and wraps it via `UnconsumedInstallStageInputs::single` so the move-only `SingleUseWrapper` recovers intact into `InstallStageError` on pre-effect refusal (`SI-11`, `IC-04`).
//!   Dependency: `OnboardingSecretInput::into_unconsumed_input_entry` and `UnconsumedInstallStageInputs::single`.
//!   Outcome: returns `UnconsumedInstallStageInputs` holding the sole recovered `OnboardingSecret` wrapper.
//! - `BRANCH-INPUT-INTO-UNCONSUMED-EMPTY`: Condition: `into_unconsumed_inputs(self)` is called by value when `self.onboarding_secret` is `None`.
//!   Decision: returns an empty single-use recovery container via `UnconsumedInstallStageInputs::empty`.
//!   Dependency: `UnconsumedInstallStageInputs::empty`.
//!   Outcome: returns empty `UnconsumedInstallStageInputs`.
//! - `BRANCH-INPUT-DEBUG-SECRET-FREE`: Condition: `InstallStageInput` is formatted via `std::fmt::Debug`.
//!   Decision: delegates formatting of all ten slots while `OnboardingSecretInput::fmt` renders only form descriptors, never exposing raw secret bytes (`SI-11`, `IC-04`).
//!   Dependency: `OnboardingSecretInput::fmt` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-INPUT-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `InstallStageInput` values are compared via `PartialEq::eq`.
//!   Decision: compares all ten slot fields using constant-time `OnboardingSecretInput::eq` whenever `onboarding_secret` is populated.
//!   Dependency: `OnboardingSecretInput::eq`.
//!   Outcome: returns `true` iff all ten input slots are equal.
//!
//! Branches (`InstallStageInvocationEnvelope` classification, single-use recovery, secret-free diagnostics, and test equality):
//! - `BRANCH-ENVELOPE-FRESH`: Condition: `self` is `InstallStageInvocationEnvelope::Fresh(input)` when `kind(&self)`, `has_unconsumed_inputs(&self)`, or `into_unconsumed_inputs(self)` is called.
//!   Decision: exhaustive `match` classifies `Fresh` as `InstallStageInvocationKind::Fresh` and delegates single-use presence and by-move recovery to `InstallStageInput::has_onboarding_secret` and `InstallStageInput::into_unconsumed_inputs`.
//!   Dependency: `InstallStageInput::has_onboarding_secret` and `InstallStageInput::into_unconsumed_inputs`.
//!   Outcome: returns `InstallStageInvocationKind::Fresh`, `input.has_onboarding_secret()`, or the recovered `UnconsumedInstallStageInputs`.
//! - `BRANCH-ENVELOPE-RESUME-BY-KEY`: Condition: `self` is `InstallStageInvocationEnvelope::ResumeByKey` when `kind(&self)`, `has_unconsumed_inputs(&self)`, or `into_unconsumed_inputs(self)` is called (`SI-15`, `IC-07`).
//!   Decision: exhaustive `match` classifies key-only resumption as `InstallStageInvocationKind::ResumeByKey` with zero caller-supplied single-use inputs because in-flight single-use custody remains in the durable idempotency store.
//!   Dependency: `UnconsumedInstallStageInputs::empty`.
//!   Outcome: returns `InstallStageInvocationKind::ResumeByKey`, `false`, or empty `UnconsumedInstallStageInputs`.
//! - `BRANCH-ENVELOPE-DEBUG-SECRET-FREE`: Condition: `InstallStageInvocationEnvelope` is formatted via `std::fmt::Debug`.
//!   Decision: exhaustive `match` delegates `Fresh(input)` to `InstallStageInput::fmt` (form-descriptor-only for `OnboardingSecretInput`) and formats `ResumeByKey` without secret exposure (`SI-11`, `IC-04`).
//!   Dependency: `InstallStageInput::fmt` and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ENVELOPE-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `InstallStageInvocationEnvelope` values are compared via `PartialEq::eq`.
//!   Decision: exhaustive `match` compares `Fresh` payloads via `InstallStageInput::eq`, equates `ResumeByKey` with `ResumeByKey`, and returns `false` across mismatched arms.
//!   Dependency: `InstallStageInput::eq`.
//!   Outcome: returns `true` iff both envelopes share the same arm and equal payloads.
//!
//! Branches (`InstallStagePortPayload` projections, single-use recovery, secret-free diagnostics, and test equality):
//! - `BRANCH-PAYLOAD-PROJECTIONS-AND-RECOVERY`: Condition: `invocation_kind(&self)`, `has_unconsumed_inputs(&self)`, or `into_unconsumed_inputs(self)` is called on `InstallStagePortPayload`.
//!   Decision: delegates directly to `self.envelope.kind()`, `self.envelope.has_unconsumed_inputs()`, or `self.envelope.into_unconsumed_inputs()` so `install-stage-port/call` and `concrete-install-stage` inspect or recover move-only single-use onboarding inputs without duplicating match logic (`SI-11`, `SI-15`, `IC-07`).
//!   Dependency: `InstallStageInvocationEnvelope::kind`, `InstallStageInvocationEnvelope::has_unconsumed_inputs`, and `InstallStageInvocationEnvelope::into_unconsumed_inputs`.
//!   Outcome: returns `InstallStageInvocationKind`, presence boolean, or recovered `UnconsumedInstallStageInputs`.
//! - `BRANCH-PAYLOAD-DEBUG-SECRET-FREE`: Condition: `InstallStagePortPayload` is formatted via `std::fmt::Debug`.
//!   Decision: emits `idempotency_key`, `reclaimed_fencing_token`, and secret-free `envelope` diagnostics without exposing raw secret bytes (`SI-11`, `IC-04`).
//!   Dependency: `InstallStageInvocationEnvelope::fmt` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-PAYLOAD-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `InstallStagePortPayload` values are compared via `PartialEq::eq`.
//!   Decision: compares `idempotency_key`, `reclaimed_fencing_token`, and `envelope` via `InstallStageInvocationEnvelope::eq`.
//!   Dependency: `InstallStageInvocationEnvelope::eq`.
//!   Outcome: returns `true` iff key, optional reclaimed fencing token, and envelope all match.
//!
//! Branches (`InstallStageOutput` slot projection and active-probe readiness gating):
//! - `BRANCH-OUTPUT-PRESENT-SLOTS`: Condition: `present_slots(&self)` is called on `InstallStageOutput`.
//!   Decision: inserts mandatory `InstallStageOutputSlot::InstallReceipt` and `InstallStageOutputSlot::CheckpointLedgerReceipt` plus each optional `InstallStageOutputSlot` whose `Option` field is `Some` into a canonical `BTreeSet<InstallStageOutputSlot>`.
//!   Dependency: `BTreeSet::insert`.
//!   Outcome: returns the exact canonical `BTreeSet<InstallStageOutputSlot>` of populated output slots.
//! - `BRANCH-OUTPUT-ADMITS-PROTECTED-READY`: Condition: `self.health_report` is `Some(report)` with `report.form.health_state == InstallHealthState::Ready` (`HealthProbeBasis::ActiveEndToEndProbe`) when `admits_protected_operations(&self)` is called (`SI-13`, `IC-08`).
//!   Decision: delegates to `InstallHealthState::admits_protected_operations` on the active-probe health report.
//!   Dependency: `InstallHealthState::admits_protected_operations`.
//!   Outcome: returns `true`.
//! - `BRANCH-OUTPUT-REFUSES-PROTECTED-NON-READY-OR-ABSENT`: Condition: `self.health_report` is `None` (including `StatePreservingUninstall`) or `Some(report)` whose `report.form.health_state` is `Installed`, `Configured`, `Degraded`, or `Incompatible` when `admits_protected_operations(&self)` is called (`SI-13`, `SI-18`, `IC-08`).
//!   Decision: fails closed whenever active end-to-end readiness is absent or non-`Ready`.
//!   Dependency: `InstallHealthState::admits_protected_operations`.
//!   Outcome: returns `false`.

mod inputs;
mod interface;
mod interface_inputs;
mod interface_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_inputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
mod outputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_envelope_and_outputs;
#[cfg(test)]
mod test_inputs;
#[cfg(test)]
mod test_onboarding_secret;

pub use self::interface::{
    ArtifactBundleInput, CheckpointLedgerReceiptOutput, CompositionPlanInput,
    CompositionStatementReceiptOutput, ConsentRecordInput, HealthReportOutput, IInstallStagePort,
    InstallReceiptOutput, InstallStageCallFuture, InstallStageInput,
    InstallStageInvocationEnvelope, InstallStageInvocationKind, InstallStageOutput,
    InstallStagePortParams, InstallStagePortPayload, InstallStagePortResult,
    MAX_COMPLETED_CHECKPOINTS_PER_RUN, MAX_CONSENT_INTERACTION_TRACE_LEN,
    MAX_INSTALL_ARTIFACT_BYTES, MAX_SERVICE_ACTIONS_PER_RUN, MIN_RELEASE_SEQUENCE,
    OnboardingSecretInput, PlatformContextInput, RedirectBackupReceiptOutput, RedirectConfigInput,
    RepairRequestInput, StoreMigrationReceiptOutput, StoreRootLayoutInput, UninstallRequestInput,
    UpdateManifestInput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ArtifactBundleInputOverrides, CheckpointLedgerReceiptOutputOverrides,
    CompositionPlanInputOverrides, CompositionStatementReceiptOutputOverrides,
    ConsentRecordInputOverrides, HealthReportOutputOverrides, InstallReceiptOutputOverrides,
    InstallStageInputOverrides, InstallStageOutputOverrides, InstallStagePortParamsOverrides,
    InstallStagePortPayloadOverrides, OnboardingSecretInputOverrides,
    PlatformContextInputOverrides, RedirectBackupReceiptOutputOverrides,
    RedirectConfigInputOverrides, RepairRequestInputOverrides,
    StoreMigrationReceiptOutputOverrides, StoreRootLayoutInputOverrides,
    UninstallRequestInputOverrides, UpdateManifestInputOverrides, build_artifact_bundle_input,
    build_checkpoint_ledger_receipt_output, build_composition_plan_input,
    build_composition_statement_receipt_output, build_consent_record_input,
    build_health_report_output, build_install_receipt_output, build_install_stage_input,
    build_install_stage_output, build_install_stage_port_params, build_install_stage_port_payload,
    build_onboarding_secret_input, build_platform_context_input,
    build_redirect_backup_receipt_output, build_redirect_config_input, build_repair_request_input,
    build_store_migration_receipt_output, build_store_root_layout_input,
    build_uninstall_request_input, build_update_manifest_input,
};
