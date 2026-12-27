//! Background lapsed-lease reconciliation across stage leases and provisional saga runs driving all irreversible family-port reconciliation entrypoints and escalating unresolvable incidents through operator escalation.
//!
//! Dependencies:
//! - [`crate::error`]
//! - [`crate::saga_runner`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//! - [`clock_port::port`]
//! - [`clock_port::acceptance`]
//! - [`clock_port::call`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`idempotency_store_port::port`]
//! - [`idempotency_store_port::acceptance`]
//! - [`idempotency_store_port::call`]
//! - [`cas_port::declaration`]
//! - [`cas_port::error`]
//! - [`cas_port::port`]
//! - [`cas_port::acceptance`]
//! - [`cas_port::reconcile`]
//! - [`claim_stage_port::declaration`]
//! - [`claim_stage_port::error`]
//! - [`claim_stage_port::port`]
//! - [`claim_stage_port::acceptance`]
//! - [`claim_stage_port::reconcile`]
//! - [`credential_store_port::declaration`]
//! - [`credential_store_port::error`]
//! - [`credential_store_port::port`]
//! - [`credential_store_port::acceptance`]
//! - [`credential_store_port::reconcile`]
//! - [`custody_port::declaration`]
//! - [`custody_port::error`]
//! - [`custody_port::port`]
//! - [`custody_port::acceptance`]
//! - [`custody_port::reconcile`]
//! - [`delivery_stage_port::declaration`]
//! - [`delivery_stage_port::error`]
//! - [`delivery_stage_port::port`]
//! - [`delivery_stage_port::acceptance`]
//! - [`delivery_stage_port::reconcile`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//! - [`filesystem_port::acceptance`]
//! - [`filesystem_port::reconcile`]
//! - [`firewall_port::declaration`]
//! - [`firewall_port::error`]
//! - [`firewall_port::port`]
//! - [`firewall_port::acceptance`]
//! - [`firewall_port::reconcile`]
//! - [`first_finder_stage_port::declaration`]
//! - [`first_finder_stage_port::error`]
//! - [`first_finder_stage_port::port`]
//! - [`first_finder_stage_port::acceptance`]
//! - [`first_finder_stage_port::reconcile`]
//! - [`identity_stage_port::declaration`]
//! - [`identity_stage_port::error`]
//! - [`identity_stage_port::port`]
//! - [`identity_stage_port::acceptance`]
//! - [`identity_stage_port::reconcile`]
//! - [`install_stage_port::declaration`]
//! - [`install_stage_port::error`]
//! - [`install_stage_port::port`]
//! - [`install_stage_port::acceptance`]
//! - [`install_stage_port::reconcile`]
//! - [`lifecycle_port::declaration`]
//! - [`lifecycle_port::error`]
//! - [`lifecycle_port::port`]
//! - [`lifecycle_port::acceptance`]
//! - [`lifecycle_port::reconcile`]
//! - [`operator_escalation_port::declaration`]
//! - [`operator_escalation_port::error`]
//! - [`operator_escalation_port::port`]
//! - [`operator_escalation_port::acceptance`]
//! - [`operator_escalation_port::call`]
//! - [`operator_escalation_port::reconcile`]
//! - [`payment_port::declaration`]
//! - [`payment_port::error`]
//! - [`payment_port::port`]
//! - [`payment_port::acceptance`]
//! - [`payment_port::reconcile`]
//! - [`publish_stage_port::declaration`]
//! - [`publish_stage_port::error`]
//! - [`publish_stage_port::port`]
//! - [`publish_stage_port::acceptance`]
//! - [`publish_stage_port::reconcile`]
//! - [`redirect_port::declaration`]
//! - [`redirect_port::error`]
//! - [`redirect_port::port`]
//! - [`redirect_port::acceptance`]
//! - [`redirect_port::reconcile`]
//! - [`resolution_stage_port::declaration`]
//! - [`resolution_stage_port::error`]
//! - [`resolution_stage_port::port`]
//! - [`resolution_stage_port::acceptance`]
//! - [`resolution_stage_port::reconcile`]
//! - [`seed_host_port::declaration`]
//! - [`seed_host_port::error`]
//! - [`seed_host_port::port`]
//! - [`seed_host_port::acceptance`]
//! - [`seed_host_port::reconcile`]
//! - [`submission_port::declaration`]
//! - [`submission_port::error`]
//! - [`submission_port::port`]
//! - [`submission_port::acceptance`]
//! - [`submission_port::reconcile`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`cas_port::port_substitute`]",
    doc = "- [`clock_port::port_substitute`]",
    doc = "- [`credential_store_port::port_substitute`]",
    doc = "- [`custody_port::port_substitute`]",
    doc = "- [`filesystem_port::port_substitute`]",
    doc = "- [`firewall_port::port_substitute`]",
    doc = "- [`idempotency_store_port::port_substitute`]",
    doc = "- [`lifecycle_port::port_substitute`]",
    doc = "- [`operator_escalation_port::port_substitute`]",
    doc = "- [`payment_port::port_substitute`]",
    doc = "- [`redirect_port::port_substitute`]",
    doc = "- [`seed_host_port::port_substitute`]",
    doc = "- [`submission_port::port_substitute`]"
)]
//!
//! This background-reconciliation orchestrator folder sits above [`crate::error`] and [`crate::saga_runner`] alongside [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`clock_port::call`], [`idempotency_store_port::call`], [`operator_escalation_port::call`], and all `18` irreversible `*-port/reconcile` entrypoints with zero `canonical-codec`, concrete-only algebraic-capability, concrete, or adapter dependencies.
//! It owns the sole background lapsed-lease completion entrypoint (`reconcile_lapsed_leases`), which obtains every wall-clock and monotonic drain-deadline observation exclusively through direct synchronous `read_clock` in [`clock_port::call`] with no deadline (zero direct operating-system clock reads in any branch decision, timestamp, or return value).
//! It scans bounded `ListLapsedRecords` pages across `IdempotencyRecordTableKind::SagaRuns` and `IdempotencyRecordTableKind::StageLeasesAndOutcomes` through `call_idempotency_store` in [`idempotency_store_port::call`], converges lapsed provisional saga runs via `run_saga` (`SagaExecutionMode::ReconcileLapsed`) in [`crate::saga_runner`], drives all `18` irreversible `*-port/reconcile` entrypoints without waiting for caller retries, honors shutdown drain deadlines without renewing unsettled leases, and escalates every unresolvable lapsed lease or compensation-halted failure through `call_operator_escalation` in [`operator_escalation_port::call`] using strictly secret-free typed diagnostics and safe non-bypass recovery actions (`XA-03`, `XA-04`, `RO-05`, `XA-10`).
//! Pass-level preflight, clock, and batch-scan failures return opaque pointer-sized `OrchestratorError` from [`crate::error`] preserving triggering errors unchanged for typed reference downcasting (`downcast_trigger_ref::<E>()`), whereas per-record reconciliation, deferral, and escalation outcomes accumulate inside `CompleterPassReport` so one unresolvable record never starves healthy lapsed leases in the same bounded page, never drops `next_cursor`, and never discards move-only single-use custody released on an earlier reconciled stage.
//!
//! Architectural surface and owned types (with zero production `Default` implementations, checked integer arithmetic on every production count or index calculation, zero `as` casts, `BTreeMap`/`BTreeSet` across all unordered closed-set collections, zero `Arc`/`Rc` handles on errors or single-use wrappers, zero lock guards across `.await`, and zero shared variant prefix or suffix across any multi-variant closed enum):
//! - Declared bounds and child-key labels:
//!   - `MIN_COMPLETER_SCAN_BATCH_RECORDS: u16 = 1` (refusing zero-record no-op passes that cannot make lapsed-lease completion progress).
//!   - `MAX_COMPLETER_SCAN_BATCH_RECORDS: u16 = MAX_SCAN_BATCH_RECORDS` (`1_024_u16` from [`idempotency_store_port::declaration`], bounding every `ListLapsedRecords` page to the store's declared batch ceiling).
//!   - `MAX_COMPLETER_COMPENSATION_STEPS: usize = MAX_COMPENSATION_TRAIL_STEPS` (`32` from [`operator_escalation_port::declaration`], bounding compensation-failure escalation trails constructed from `OrchestratorError::compensation_failures` or `SagaRunProgressRecord::compensable_stages`).
//!   - `COMPLETER_ESCALATION_CHILD_LABEL_PREFIX: &str = "plan_orchestrator.completer.escalation.v1"` (combined with closed capability and fencing-sequence segments within `MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` (`256`) from [`boundary_wrappers::idempotency_primitives`] to derive deterministic `IdempotencyScopeKind::InnerFamilyCall` keys via `StageIdempotencyKey::derive_child` for idempotent operator escalation).
//! - Closed-set identifiers (each deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`, declaring `ALL` in strictly ascending `Ord` order, and declaring total lowercase snake-case `const fn name(self) -> &'static str`):
//!   - `CompleterIrreversibleFamilyIdentifier` (`ALL: [Self; 18]` in strictly ascending alphabetical order): `Cas` (`"cas"`), `ClaimStage` (`"claim_stage"`), `CredentialStore` (`"credential_store"`), `Custody` (`"custody"`), `DeliveryStage` (`"delivery_stage"`), `Filesystem` (`"filesystem"`), `Firewall` (`"firewall"`), `FirstFinderStage` (`"first_finder_stage"`), `IdentityStage` (`"identity_stage"`), `InstallStage` (`"install_stage"`), `Lifecycle` (`"lifecycle"`), `OperatorEscalation` (`"operator_escalation"`), `Payment` (`"payment"`), `PublishStage` (`"publish_stage"`), `Redirect` (`"redirect"`), `ResolutionStage` (`"resolution_stage"`), `SeedHost` (`"seed_host"`), and `Submission` (`"submission"`).
//!     - Exposes total `const fn` projections with zero wildcard arms over [`crate::error`] and [`operator_escalation_port::declaration`]: `orchestrator_family(self) -> OrchestratorFamilyIdentifier` (mapping each variant to its matching [`crate::error`] family identifier) and `escalated_capability(self) -> EscalatedCapabilityKind` (mapping `Cas` -> `ContentAddressedCas`, `ClaimStage` -> `ClaimStage`, `CredentialStore` -> `OsCredentialStore`, `Custody` -> `KeyringCustody`, `DeliveryStage` -> `DeliveryStage`, `Filesystem` -> `FilesystemCommit`, `Firewall` -> `HostFirewall`, `FirstFinderStage` -> `FirstFinderStage`, `IdentityStage` -> `IdentityStage`, `InstallStage` -> `InstallStage`, `Lifecycle` -> `ServiceLifecycle`, `OperatorEscalation` -> `IdempotencyCustody`, `Payment` -> `PaymentLock`, `PublishStage` -> `PublishStage`, `Redirect` -> `PackageManagerRedirect`, `ResolutionStage` -> `ResolutionStage`, `SeedHost` -> `SeedHostHolding`, and `Submission` -> `IntentSubmission`).
//!     - Exposes total `const fn` degraded-dependency projection `default_degraded_dependency(self) -> DegradedDependencyKind` (`LocalFilesystem`, `ClaimVerifierService`, `OsKeyring`, `OsKeyring`, `ChainRpcQuorum`, `LocalFilesystem`, `FirewallSubsystem`, `ChainRpcQuorum`, `ChainRpcQuorum`, `OsServiceManager`, `OsServiceManager`, `LocalIpcChannel`, `ChainRpcQuorum`, `ChainRpcQuorum`, `PackageToolchain`, `ChainRpcQuorum`, `SwarmSeedPeer`, and `SponsoredRelayer`).
//!     - Exposes total `const fn` safe non-bypass recovery projection `default_recovery_action(self) -> OperatorRecoveryAction` (`InspectStoreRootPermissions`, `ReconcilePendingChainSettlement`, `VerifyCustodyRootDevice`, `VerifyCustodyRootDevice`, `ReconcilePendingChainSettlement`, `InspectStoreRootPermissions`, `RunGuidedRepair`, `ReconcilePendingChainSettlement`, `VerifyCustodyRootDevice`, `RunGuidedRepair`, `RunGuidedRepair`, `RunGuidedRepair`, `ReconcilePendingChainSettlement`, `ReconcilePendingChainSettlement`, `RevertPackageRedirectCleanly`, `RestoreQuorumRpcConnectivity`, `RunGuidedRepair`, and `ReconcilePendingChainSettlement`).
//!   - `CompleterPassTargetKind` (`ALL: [Self; 3]`): `SagaRunsBatch` (`"saga_runs_batch"`), `StageLeasesBatch` (`"stage_leases_batch"`), and `DirectStageReconcile` (`"direct_stage_reconcile"`).
//!   - `CompleterRecordOutcomeKind` (`ALL: [Self; 9]`): `SagaConverged` (`"saga_converged"`), `StageReconciled` (`"stage_reconciled"`), `StageBatchWithEscalations` (`"stage_batch_with_escalations"`), `AlreadyEscalatedDispatched` (`"already_escalated_dispatched"`), `DeferredLiveLease` (`"deferred_live_lease"`), `SkippedAbsent` (`"skipped_absent"`), `DeferredDrainDeadline` (`"deferred_drain_deadline"`), `EscalatedToOperator` (`"escalated_to_operator"`), and `EscalationDispatchFailed` (`"escalation_dispatch_failed"`).
//!   - `CompleterInternalFailureKind` (`ALL: [Self; 12]`): `InvalidRunKeyScope` (`"invalid_run_key_scope"`), `ScanBatchLimitOutOfBounds` (`"scan_batch_limit_out_of_bounds"`), `InvalidEscalationConfig` (`"invalid_escalation_config"`), `MissingSagaRunnerDeps` (`"missing_saga_runner_deps"`), `MissingStageReconcilerDeps` (`"missing_stage_reconciler_deps"`), `MissingSagaBinding` (`"missing_saga_binding"`), `MissingStageBinding` (`"missing_stage_binding"`), `ClockTimestampDecode` (`"clock_timestamp_decode"`), `UnexpectedStoreOutput` (`"unexpected_store_output"`), `StoreTableMismatch` (`"store_table_mismatch"`), `StoreBatchLimitExceeded` (`"store_batch_limit_exceeded"`), and `UnexpectedTableEntry` (`"unexpected_table_entry"`).
//!   - `CompleterEscalationFailureStage` (`ALL: [Self; 4]`): `KeyDerivation` (`"key_derivation"`), `AlertConstruction` (`"alert_construction"`), `OperatorEscalationCall` (`"operator_escalation_call"`), and `SagaAlertCheckpoint` (`"saga_alert_checkpoint"`).
//! - Secret-free uniquely owned completer-level error `CompleterInternalError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error` with `source` returning `None`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, omitting `Default`):
//!   - `{ pub kind: CompleterInternalFailureKind, pub target_kind: CompleterPassTargetKind, pub family: Option<CompleterIrreversibleFamilyIdentifier>, pub record_key: Option<StageIdempotencyKey> }`, boxed unchanged into `OrchestratorError::trigger_source` or `CompleterUnresolvableCause::OpaqueError` whenever a refusal originates in completer preflight, clock receipt decode, store scan framing, missing saga/stage bindings, or missing reconciler collaborator handles so callers recover it via `downcast_trigger_ref::<CompleterInternalError>()` without per-family wrapper variants.
//! - Named collection, direct two-arm return, sendable future, and standalone four-slot function-pointer aliases (eliminating inline nested generics in signatures):
//!   - `LapsedSagaBindingMap<'a> = BTreeMap<StageIdempotencyKey, LapsedSagaReconcileBinding<'a>>`, `LapsedStageBindingMap = BTreeMap<StageIdempotencyKey, LapsedStageReconcileBinding>`, `CompleterPassReturn = Result<CompleterPassReport, OrchestratorError>`, `CompleterPassFuture<'a> = Pin<Box<dyn Future<Output = CompleterPassReturn> + Send + 'a>>`, and `ReconcileLapsedLeasesFn = for<'a> fn(&'a CompleterDeps<'a>, CompleterParams, CompleterPayload<'a>) -> CompleterPassFuture<'a>`.
//! - Closed `18`-family irreversible stage-reconciler collaborator registry `IrreversibleFamilyReconcileDeps<'a>` (`Clone`, `Copy`, `Send + Sync`, custom secret-free `std::fmt::Debug` listing only the `CompleterIrreversibleFamilyIdentifier::name` spellings of populated `Some(...)` entries, omitting `Default`):
//!   - Holds `Option<&'a ...>` for `cas` through `identity_stage`: `cas: Option<&'a CasReconcileDeps>`, `claim_stage: Option<&'a ClaimStageReconcileDeps>`, `credential_store: Option<&'a CredentialStoreReconcileDeps>`, `custody: Option<&'a CustodyReconcileDeps>`, `delivery_stage: Option<&'a DeliveryStageReconcileDeps>`, `filesystem: Option<&'a ReconcileFilesystemStageDeps>`, `firewall: Option<&'a ReconcileFirewallDeps>`, `first_finder_stage: Option<&'a FirstFinderStageReconcileDeps>`, and `identity_stage: Option<&'a IdentityStageReconcileDeps>`.
//!   - Holds `Option<&'a ...>` for `install_stage` through `submission`: `install_stage: Option<&'a InstallStageReconcileDeps>`, `lifecycle: Option<&'a LifecycleReconcileDeps>`, `operator_escalation: Option<&'a OperatorEscalationReconcileDeps>`, `payment: Option<&'a PaymentReconcileDeps>`, `publish_stage: Option<&'a PublishStageReconcileDeps>`, `redirect: Option<&'a RedirectReconcileDeps>`, `resolution_stage: Option<&'a ResolutionStageReconcileDeps>`, `seed_host: Option<&'a SeedHostReconcileDeps>`, and `submission: Option<&'a SubmissionReconcileDeps>`.
//!   - Exposes `pub fn empty(params: EmptyIrreversibleFamilyReconcileDepsParams) -> Self` (fieldless `EmptyIrreversibleFamilyReconcileDepsParams {}`) for least-authority wiring so saga-only or single-family completer passes register zero unused reconciler handles.
//! - Closed `18`-family stage reconciliation invocation union `StageReconcileInvocation` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, custom secret-free `std::fmt::Debug` rendering `family().name()` and non-secret metadata without touching raw secret bytes, omitting `Default`, variants declared in strictly ascending `CompleterIrreversibleFamilyIdentifier::ALL` order, boxing composite `(params, payload)` pairs below `clippy::large_enum_variant`):
//!   - `Cas { params: Box<CasReconcileParams>, payload: Box<CasReconcilePayload> }`, `ClaimStage { params: Box<ClaimStageReconcileParams>, payload: Box<ClaimStageReconcilePayload> }`, `CredentialStore { params: Box<CredentialStoreReconcileParams>, payload: Box<CredentialStoreReconcilePayload> }`, `Custody { params: Box<CustodyReconcileParams>, payload: Box<CustodyReconcilePayload> }`, `DeliveryStage { params: Box<DeliveryStageReconcileParams>, payload: Box<DeliveryStageReconcilePayload> }`, `Filesystem { params: Box<ReconcileFilesystemStageParams>, payload: Box<ReconcileFilesystemStagePayload> }`.
//!   - `Firewall { params: Box<ReconcileFirewallParams>, payload: Box<ReconcileFirewallPayload> }`, `FirstFinderStage { params: Box<FirstFinderStageReconcileParams>, payload: Box<FirstFinderStageReconcilePayload> }`, `IdentityStage { params: Box<IdentityStageReconcileParams>, payload: Box<IdentityStageReconcilePayload> }`, `InstallStage { params: Box<InstallStageReconcileParams>, payload: Box<InstallStageReconcilePayload> }`, `Lifecycle { params: Box<LifecycleReconcileParams>, payload: Box<LifecycleReconcilePayload> }`, `OperatorEscalation { params: Box<OperatorEscalationReconcileParams>, payload: Box<OperatorEscalationReconcilePayload> }`.
//!   - `Payment { params: Box<PaymentReconcileParams>, payload: Box<PaymentReconcilePayload> }`, `PublishStage { params: Box<PublishStageReconcileParams>, payload: Box<PublishStageReconcilePayload> }`, `Redirect { params: Box<RedirectReconcileParams>, payload: Box<RedirectReconcilePayload> }`, `ResolutionStage { params: Box<ResolutionStageReconcileParams>, payload: Box<ResolutionStageReconcilePayload> }`, `SeedHost { params: Box<SeedHostReconcileParams>, payload: Box<SeedHostReconcilePayload> }`, and `Submission { params: Box<SubmissionReconcileParams>, payload: Box<SubmissionReconcilePayload> }`.
//!   - Exposes `pub const fn family(&self) -> CompleterIrreversibleFamilyIdentifier` and `pub fn target_stage_key(&self) -> Option<StageIdempotencyKey>` (projecting each single-key variant's `StageIdempotencyKey` — widening `ExecutionStageIdempotencyKey::into_stage_idempotency_key` where carried — and returning `None` on batch-mode targets `IdentityStage`, `FirstFinderStage::ScanBatch`, `InstallStage::LapsedBatch`, `OperatorEscalation::LapsedBatch`, and `ResolutionStage::ScanLapsedBatch`).
//! - Closed `18`-family stage reconciliation output union `StageReconcileOutput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, custom form-descriptor-only `std::fmt::Debug`, omitting `Default`, variants declared in strictly ascending `CompleterIrreversibleFamilyIdentifier::ALL` order, boxing each upstream `Ok` outcome `Box<...>`):
//!   - `Cas(Box<CasReconcileSuccessReturn>)`, `ClaimStage(Box<ClaimStageReconcileOutcome>)`, `CredentialStore(Box<CredentialStoreReconcileOutcome>)`, `Custody(Box<CustodyReconcileSuccessReturn>)`, `DeliveryStage(Box<DeliveryStageReconcileOutcome>)`, `Filesystem(Box<ReconcileFilesystemStageSuccessReturn>)`, `Firewall(Box<ReconcileFirewallSuccessReturn>)`, `FirstFinderStage(Box<FirstFinderStageReconcileReport>)`, `IdentityStage(Box<IdentityStageReconcileReport>)`.
//!   - `InstallStage(Box<InstallStageReconcileOutcome>)`, `Lifecycle(Box<LifecycleReconcileSuccessReturn>)`, `OperatorEscalation(Box<OperatorEscalationReconcileSuccessReturn>)`, `Payment(Box<PaymentReconcileOutcome>)`, `PublishStage(Box<PublishStageReconcileOutcome>)`, `Redirect(Box<RedirectReconcileOutcome>)`, `ResolutionStage(Box<ResolutionStageReconcileReport>)`, `SeedHost(Box<SeedHostReconcileSuccessReturn>)`, and `Submission(Box<SubmissionReconcileOutcome>)`.
//!   - Exposes `pub const fn family(&self) -> CompleterIrreversibleFamilyIdentifier`.
//! - Collaborator container, pass parameters, sweep/direct targets, escalation/outcome records, and pass report (omitting `Default` on every production struct):
//!   - `CompleterDeps<'a>` (`Clone`, `Copy`, `Send + Sync`, custom secret-free `std::fmt::Debug` reporting `clock`, `idempotency_store`, `operator_escalation`, `has_saga_runner`, and registered `stage_reconcilers` family names):
//!     holds `pub clock: &'a CallClockDeps`, `pub idempotency_store: &'a IdempotencyStoreCallDeps`, `pub operator_escalation: &'a OperatorEscalationCallDeps`, `pub saga_runner: Option<&'a SagaRunnerDeps<'a>>`, and `pub stage_reconcilers: IrreversibleFamilyReconcileDeps<'a>`.
//!     Rationale: `clock`, `idempotency_store`, and `operator_escalation` are always required for deterministic timestamps, bounded lapsed-record discovery/escalation checkpointing, and unresolvable-incident escalation, whereas `saga_runner` is `Option` so stage-only completer passes wire zero unused saga-runner collaborators while `SagaRunsBatch` passes require `Some(...)` and refuse `None` fail-closed.
//!   - `CompleterEscalationConfig` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub identifier: OperatorEscalationIdentifier, pub protocol_profile: EscalationProtocolProfile, pub compatibility_status: EscalationCompatibilityStatus, pub attempt_count: u32, pub protocol_anchor: Option<ProtocolEscalationAnchor> }` over [`operator_escalation_port::declaration`]):
//!     requires `attempt_count` within `MIN_ESCALATION_ATTEMPT_COUNT..=MAX_ESCALATION_ATTEMPT_COUNT` (`1..=65_535`), `protocol_anchor.is_none()` on `EscalationProtocolProfile::HostOnly`, and `protocol_anchor.is_some()` on `BaseEvm` and `ChainPq` so escalation alerts construct cleanly without hidden defaults (`XA-04`, `RO-05`).
//!   - `CompleterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub completer_run_key: StageIdempotencyKey, pub clock_config: SagaClockConfig, pub store_identifier: IdempotencyStoreIdentifier, pub store_plan_params: IdempotencyStorePlanParams, pub saga_record_version: SettlementOutcomeRecordVersion, pub escalation_config: CompleterEscalationConfig, pub drain_deadline: Option<SagaDrainDeadline>, pub scan_batch_limit: u16 }`).
//!   - `LapsedSagaReconcileBinding<'a>` (move-only `!Clone`, `!Copy`, `Send + Sync + 'a`, form-descriptor-only `Debug`; `{ pub runner_params: SagaRunnerParams<'a>, pub reconcile_input: ReconcileLapsedSagaInput<'a>, pub degraded_dependency_override: Option<DegradedDependencyKind>, pub recovery_action_override: Option<OperatorRecoveryAction> }`) and `LapsedStageReconcileBinding` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`; `{ pub invocation: StageReconcileInvocation, pub degraded_dependency_override: Option<DegradedDependencyKind>, pub recovery_action_override: Option<OperatorRecoveryAction> }`).
//!   - `SagaRunsSweepInput<'a>` (`{ pub resume_after_key: Option<StageIdempotencyKey>, pub filter: Option<LapsedRecordFilter>, pub saga_bindings: LapsedSagaBindingMap<'a> }`), `StageLeasesSweepInput` (`{ pub resume_after_key: Option<StageIdempotencyKey>, pub filter: Option<LapsedRecordFilter>, pub stage_bindings: LapsedStageBindingMap }`), `DirectStageReconcileInput` (`{ pub invocation: StageReconcileInvocation, pub fallback_stage_key: StageIdempotencyKey, pub fallback_fencing_token: FencingToken, pub fallback_input_fingerprint: InputFingerprint, pub degraded_dependency_override: Option<DegradedDependencyKind>, pub recovery_action_override: Option<OperatorRecoveryAction> }`), `CompleterPassTarget<'a>` (`SagaRunsBatch(Box<SagaRunsSweepInput<'a>>)`, `StageLeasesBatch(Box<StageLeasesSweepInput>)`, `DirectStageReconcile(Box<DirectStageReconcileInput>)`, exposing `pub const fn kind(&self) -> CompleterPassTargetKind`), and `CompleterPayload<'a>` (`{ pub target: CompleterPassTarget<'a> }`).
//!   - Uniquely owned opaque unresolvable cause `CompleterUnresolvableCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug` and `Display`, `std::error::Error`):
//!     `OpaqueError(Box<dyn std::error::Error + Send + Sync + 'static>)` (carrying any triggering `OrchestratorError`, `CompleterInternalError`, `IdempotencyStoreError`, or any of the `18` irreversible family reconcile errors unchanged for typed reference downcasting without per-family wrapper loss) and `StageOutcome(Box<StageReconcileOutput>)` (carrying an `Ok(...)` stage reconcile outcome that flagged operator escalation intact with any released single-use custody preserved), exposing `downcast_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` and `stage_output(&self) -> Option<&StageReconcileOutput>`.
//!   - `CompleterEscalationRecord` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`; `{ pub incident_kind: OperatorEscalationIncidentKind, pub failed_capability: EscalatedCapabilityKind, pub degraded_dependency: DegradedDependencyKind, pub compatibility_status: EscalationCompatibilityStatus, pub durable_job_state: EscalatedDurableJobState, pub recovery_action: OperatorRecoveryAction, pub escalation_key: StageIdempotencyKey, pub escalation_receipt: OperatorEscalationOutput, pub saga_alert_checkpointed: bool, pub unresolvable_cause: CompleterUnresolvableCause }`).
//!   - `CompleterEscalationFailureRecord` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`; `{ pub failure_stage: CompleterEscalationFailureStage, pub incident_kind: OperatorEscalationIncidentKind, pub failed_capability: EscalatedCapabilityKind, pub degraded_dependency: DegradedDependencyKind, pub durable_job_state: EscalatedDurableJobState, pub recovery_action: OperatorRecoveryAction, pub escalation_receipt: Option<OperatorEscalationOutput>, pub dispatch_error: Box<dyn std::error::Error + Send + Sync + 'static>, pub unresolvable_cause: CompleterUnresolvableCause }`), exposing `downcast_dispatch_error_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` and `downcast_unresolvable_cause_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` so neither the underlying incident nor the escalation failure is lost.
//!   - `StageBatchEscalationDispatch` (`Dispatched(Box<CompleterEscalationRecord>)`, `DispatchFailed(Box<CompleterEscalationFailureRecord>)`) and `StageBatchEscalationRecord` (`{ pub stage_output: StageReconcileOutput, pub escalations: Vec<StageBatchEscalationDispatch> }`), preserving intact batch reports from `FirstFinderStage`, `IdentityStage`, `InstallStage`, and `ResolutionStage` alongside every per-entry operator escalation dispatch outcome.
//!   - `CompleterRecordOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, boxing multi-field variants below `clippy::large_enum_variant`; `SagaConverged(Box<SagaRunOutput>)`, `StageReconciled(Box<StageReconcileOutput>)`, `StageBatchWithEscalations(Box<StageBatchEscalationRecord>)`, `AlreadyEscalatedDispatched`, `DeferredLiveLease`, `SkippedAbsent`, `DeferredDrainDeadline`, `EscalatedToOperator(Box<CompleterEscalationRecord>)`, `EscalationDispatchFailed(Box<CompleterEscalationFailureRecord>)`, exposing `pub const fn kind(&self) -> CompleterRecordOutcomeKind`).
//!   - `CompleterRecordEntry` (`{ pub record_key: StageIdempotencyKey, pub table_kind: IdempotencyRecordTableKind, pub family: Option<CompleterIrreversibleFamilyIdentifier>, pub lapsed_fencing_token: Option<FencingToken>, pub outcome: CompleterRecordOutcome }`) and `CompleterPassReport` (`{ pub target_kind: CompleterPassTargetKind, pub table_kind: IdempotencyRecordTableKind, pub completer_run_key: StageIdempotencyKey, pub started_at_unix_millis: u64, pub completed_at_unix_millis: u64, pub store_observed_at_unix_millis: Option<u64>, pub next_cursor: Option<StageIdempotencyKey>, pub drain_deadline_reached: bool, pub entries: Vec<CompleterRecordEntry> }`, exposing checked count accessors `reconciled_count`, `deferred_count`, `escalated_count`, and `escalation_failure_count`).
//! - Primary standalone four-slot entrypoint `reconcile_lapsed_leases<'a>(deps: &'a CompleterDeps<'a>, params: CompleterParams, payload: CompleterPayload<'a>) -> CompleterPassFuture<'a>` (`ReconcileLapsedLeasesFn`):
//!   - Reports zero telemetry (zero `tracing` or `telemetry-capture` dependencies; adapters alone report telemetry) and holds zero lock guard across `.await`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned production struct (`EmptyIrreversibleFamilyReconcileDepsParams`, `CompleterInternalError`, `IrreversibleFamilyReconcileDeps<'a>`, `CompleterDeps<'a>` taking handed `&'a CallClockDeps`, `&'a IdempotencyStoreCallDeps`, and `&'a OperatorEscalationCallDeps` ahead of `overrides`, `CompleterEscalationConfig`, `CompleterParams`, `LapsedSagaReconcileBinding<'a>` taking handed `SagaRunnerParams<'a>` ahead of `overrides`, `LapsedStageReconcileBinding` taking handed `StageReconcileInvocation` ahead of `overrides`, `SagaRunsSweepInput<'a>`, `StageLeasesSweepInput`, `DirectStageReconcileInput` taking handed `StageReconcileInvocation` ahead of `overrides`, `CompleterPayload<'a>`, `CompleterEscalationRecord`, `CompleterEscalationFailureRecord`, `StageBatchEscalationRecord`, `CompleterRecordEntry`, and `CompleterPassReport`), with zero enum builders on closed enums.
//!   - Standalone function mock `mock_reconcile_lapsed_leases` implementing `ReconcileLapsedLeasesFn` with identical signature and zero extra parameters or hidden call-recording state, resolving immediately to `Ok(build_completer_pass_report(Default::default()))`.
//!   - Stateful in-folder integration tests execute over the `13` upstream `port_substitute`s (`cas_port`, `clock_port`, `credential_store_port`, `custody_port`, `filesystem_port`, `firewall_port`, `idempotency_store_port`, `lifecycle_port`, `operator_escalation_port`, `payment_port`, `redirect_port`, `seed_host_port`, and `submission_port`) alongside local in-test stage-port stubs for the `7` in-process stage ports (`claim_stage_port`, `delivery_stage_port`, `first_finder_stage_port`, `identity_stage_port`, `install_stage_port`, `publish_stage_port`, and `resolution_stage_port`) using virtual clock advancement with zero wall-clock sleeps and zero mock variants added to any production identifier.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `XA-04@v4`
//! - `RO-05@v2`
//! - `XA-10@v3`
//!
//! Branches (`CompleterIrreversibleFamilyIdentifier`, `CompleterPassTargetKind`, `CompleterRecordOutcomeKind`, `CompleterInternalFailureKind`, and `CompleterEscalationFailureStage` canonical `Ord`, `ALL`, `name`, and capability/dependency/recovery projections):
//! - `BRANCH-CLOSED-SET-ORDER-AND-PROJECTIONS`:
//!   Condition: `ALL` across `CompleterIrreversibleFamilyIdentifier`, `CompleterPassTargetKind`, `CompleterRecordOutcomeKind`, `CompleterInternalFailureKind`, and `CompleterEscalationFailureStage` is inspected across adjacent pairs, `BTreeSet` insertion, and `name(self)`, and every `CompleterIrreversibleFamilyIdentifier` variant is projected through `orchestrator_family`, `escalated_capability`, `default_degraded_dependency`, and `default_recovery_action`.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` order, exhaustive `match` on `name(self)` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, and exhaustive `match` on `CompleterIrreversibleFamilyIdentifier` maps all `18` irreversible families to their owning `OrchestratorFamilyIdentifier`, `EscalatedCapabilityKind`, `DegradedDependencyKind`, and safe non-bypass `OperatorRecoveryAction`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and every projection returns its exact closed target identifier.
//!
//! Branches (`CompleterInternalError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-INTERNAL-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any `CompleterInternalError` value is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: formats `self.kind.name()`, `self.target_kind.name()`, optional `CompleterIrreversibleFamilyIdentifier::name`, and optional `StageIdempotencyKey` scope/timestamp metadata without emitting raw secret bytes or bypass guidance, and reports zero inner cause.
//!   Dependency: `CompleterInternalFailureKind::name`, `CompleterPassTargetKind::name`, `CompleterIrreversibleFamilyIdentifier::name`, `IdempotencyScopeKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free attribution diagnostics returning `std::fmt::Result` and returns `None` from `Error::source`.
//!
//! Branches (`CompleterPassTarget::kind`, `StageReconcileInvocation::family`, `StageReconcileInvocation::target_stage_key`, `StageReconcileOutput::family`, `CompleterRecordOutcome::kind`, and `CompleterPassReport` count accessors):
//! - `BRANCH-TARGET-INVOCATION-AND-REPORT-PROJECTIONS`:
//!   Condition: `CompleterPassTarget::kind` is queried across all `3` target arms, `StageReconcileInvocation::{family, target_stage_key}` and `StageReconcileOutput::family` are queried across all `18` closed irreversible family variants, `CompleterRecordOutcome::kind` is queried across all `9` outcome arms, or `CompleterPassReport::{reconciled_count, deferred_count, escalated_count, escalation_failure_count}` is queried over a pass report.
//!   Decision: exhaustive `match` maps each target, invocation, output, and record-outcome arm to its owning closed identifier, extracts `Option<StageIdempotencyKey>` (widening `ExecutionStageIdempotencyKey::into_stage_idempotency_key` on narrowed single-key families and returning `None` on batch-mode targets), and counts entries with `usize::saturating_add`.
//!   Specifically, `reconciled_count` counts `SagaConverged` and `StageReconciled`; `deferred_count` counts `DeferredLiveLease` and `DeferredDrainDeadline`; `escalated_count` counts `EscalatedToOperator` plus every `StageBatchEscalationDispatch::Dispatched` inside `StageBatchWithEscalations`; `escalation_failure_count` counts `EscalationDispatchFailed` plus every `StageBatchEscalationDispatch::DispatchFailed` inside `StageBatchWithEscalations`; and `AlreadyEscalatedDispatched` and `SkippedAbsent` contribute zero to all four counts.
//!   Dependency: `ExecutionStageIdempotencyKey::into_stage_idempotency_key` in [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns the exact closed identifier, optional target `StageIdempotencyKey`, or deterministic per-category entry count.
//!
//! Branches (`IrreversibleFamilyReconcileDeps::empty`, secret-free `Debug` formatting, and `CompleterUnresolvableCause` / `CompleterEscalationFailureRecord` downcasting):
//! - `BRANCH-DEPS-DIAGNOSTICS-AND-DOWNCASTING`:
//!   Condition: `IrreversibleFamilyReconcileDeps::empty` constructs an all-`None` registry, `IrreversibleFamilyReconcileDeps`, `CompleterDeps`, `StageReconcileInvocation`, `StageReconcileOutput`, `LapsedSagaReconcileBinding`, `LapsedStageReconcileBinding`, `CompleterEscalationRecord`, `CompleterEscalationFailureRecord`, or `CompleterPassReport` is formatted via `std::fmt::Debug`, or `CompleterUnresolvableCause::{downcast_ref, stage_output}` / `CompleterEscalationFailureRecord::{downcast_dispatch_error_ref, downcast_unresolvable_cause_ref}` is queried.
//!   Decision: `empty` initializes all `18` `Option` collaborator slots to `None` with zero runtime checks; `Debug` renders only registered family `.name()` spellings and form-descriptor summaries without exposing raw secret bytes or requiring `Debug` on trait objects; downcasting delegates to `std::error::Error::downcast_ref::<E>()` over the uniquely owned opaque `Box<dyn Error + Send + Sync + 'static>` source.
//!   Dependency: `CompleterIrreversibleFamilyIdentifier::name`, `std::error::Error::downcast_ref`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns an empty collaborator registry, writes secret-free `Debug` output returning `std::fmt::Result`, or recovers the exact typed error reference or `StageReconcileOutput` borrow.
//!
//! Branches (`reconcile_lapsed_leases`):
//! - `BRANCH-COMPLETER-PREFLIGHT-REFUSED`:
//!   Condition: `params.completer_run_key.scope_kind() != IdempotencyScopeKind::SagaRun`, OR `params.scan_batch_limit < MIN_COMPLETER_SCAN_BATCH_RECORDS || params.scan_batch_limit > MAX_COMPLETER_SCAN_BATCH_RECORDS` (`1..=1_024`), OR `params.escalation_config` fails preflight validation (`attempt_count` outside `MIN_ESCALATION_ATTEMPT_COUNT..=MAX_ESCALATION_ATTEMPT_COUNT`, `HostOnly` paired with `protocol_anchor.is_some()`, or `BaseEvm`/`ChainPq` paired with `protocol_anchor.is_none()`), OR `payload.target` is `CompleterPassTarget::SagaRunsBatch(_)` with `deps.saga_runner.is_none()`.
//!   Decision: fails closed ahead of any clock, store, saga-runner, stage-reconciler, or operator-escalation call, boxing the matching `CompleterInternalError` (`InvalidRunKeyScope`, `ScanBatchLimitOutOfBounds`, `InvalidEscalationConfig`, or `MissingSagaRunnerDeps`) into `OrchestratorError::trigger_source` under `OrchestratorFailureDisposition::PreEffectFailure` (`run_idempotency_key: None` when `InvalidRunKeyScope`, `Some(params.completer_run_key)` otherwise).
//!   Dependency: `StageIdempotencyKey::scope_kind` and `OrchestratorError::try_new` in [`crate::error`].
//!   Outcome: returns `Err(OrchestratorError)` (`PreEffectFailure`, `downcast_trigger_ref::<CompleterInternalError>()` matching the violated invariant).
//! - `BRANCH-COMPLETER-CLOCK-FAILURE-OR-DECODE-REFUSED`:
//!   Condition: preflight passes, and a direct synchronous `read_clock` invocation (`ClockRequestForm::WallClockSample` at pass start/completion or `ClockRequestForm::MonotonicSample` when `params.drain_deadline` is `Some(_)`, with no deadline) returns `Err(clock_err)` or a `ClockTimestampProduct` failing `ClockTimestampProduct::decode_receipt`.
//!   Decision: preserves `clock_err` unchanged (or `CompleterInternalError { kind: ClockTimestampDecode, .. }` on receipt decode failure) in `OrchestratorError::trigger_source`, returning `PreEffectFailure` ahead of any store or reconciler call and `AmbiguousInFlightFailure` if a later mid-pass or completion clock read fails after records were processed (without renewing any unsettled lease).
//!   Dependency: `read_clock` in [`clock_port::call`], `ClockTimestampProduct::decode_receipt` in [`clock_port::declaration`], and `OrchestratorError::try_new` in [`crate::error`].
//!   Outcome: returns `Err(OrchestratorError)` preserving `ClockError` or `CompleterInternalError` for typed reference downcasting.
//! - `BRANCH-COMPLETER-STORE-SCAN-FAILED-OR-MALFORMED`:
//!   Condition: `payload.target` is `CompleterPassTarget::SagaRunsBatch(_)` or `CompleterPassTarget::StageLeasesBatch(_)`, and `call_idempotency_store` (`ListLapsedRecords` with `batch_limit: params.scan_batch_limit`) returns `Err(store_err)`, returns an `IdempotencyStoreOutput` arm other than `LapsedRecordsListed`, returns `listed.table_kind` disagreeing with the requested table (`SagaRuns` vs `StageLeasesAndOutcomes`), or returns `listed.entries.len() > usize::from(params.scan_batch_limit)`.
//!   Decision: preserves `store_err` unchanged (mapped by `IdempotencyStoreError::disposition` and extracting `ObservedSettlementOutcome` on `ReplayedFailure`) or boxes `CompleterInternalError` (`UnexpectedStoreOutput`, `StoreTableMismatch`, or `StoreBatchLimitExceeded`) inside `OrchestratorError::trigger_source` without dispatching any saga or stage reconciler.
//!   Dependency: `call_idempotency_store` in [`idempotency_store_port::call`], `IdempotencyStoreError` accessors in [`idempotency_store_port::error`], and `OrchestratorError::try_new` in [`crate::error`].
//!   Outcome: returns `Err(OrchestratorError)` preserving `IdempotencyStoreError` or `CompleterInternalError` for typed reference downcasting.
//! - `BRANCH-COMPLETER-DRAIN-DEADLINE-ABANDONED`:
//!   Condition: `params.drain_deadline` is `Some(deadline)`, and `read_clock` (`ClockRequestForm::MonotonicSample`) observes `monotonic_millis >= deadline.deadline_monotonic_millis` ahead of scanning or ahead of processing a discovered lapsed saga or stage entry (or `run_saga` returns `OrchestratorError` carrying `SagaRunnerInternalError { kind: DrainDeadlineElapsed, .. }`).
//!   Decision: stops dispatching further reconciliations immediately without renewing any saga or stage lease (`RenewStageLease` is never called) so remaining unsettled leases stay discoverable on the next pass, sets `drain_deadline_reached = true`, and records `CompleterRecordOutcome::DeferredDrainDeadline` for every remaining unvisited entry in the current page.
//!   Dependency: `read_clock` in [`clock_port::call`] and `SagaRunnerInternalError` in [`crate::saga_runner`].
//!   Outcome: returns `Ok(CompleterPassReport)` with `drain_deadline_reached == true`, all already-reconciled earlier entries preserved intact, `DeferredDrainDeadline` on abandoned entries, and `next_cursor` preserved.
//! - `BRANCH-COMPLETER-SAGA-RUN-CONVERGED-OR-ALREADY-DISPATCHED`:
//!   Condition: `payload.target` is `CompleterPassTarget::SagaRunsBatch(sweep)`, a scanned `LapsedRecordEntry::SagaRun(summary)` either is already in `SagaRunLifecycleState::EscalatedUnresolvable` with `SagaEscalationState::AlertDispatched`, OR has a registered `LapsedSagaReconcileBinding` whose `run_saga(deps.saga_runner, binding.runner_params, SagaRunnerPayload { mode: SagaExecutionMode::ReconcileLapsed(Box::new(binding.reconcile_input)) })` returns `Ok(saga_output)` (`ConvergedCompleted` or `ConvergedCompensated`) or returns `Err(orch_err)` whose `downcast_trigger_ref::<IdempotencyStoreError>()` carries `LiveLeaseConflict` or `RecordNotFound`.
//!   Decision: records `CompleterRecordOutcome::AlreadyEscalatedDispatched` without duplicating operator alerts on `AlertDispatched`, records `CompleterRecordOutcome::SagaConverged(Box::new(saga_output))` on `Ok(saga_output)`, records `CompleterRecordOutcome::DeferredLiveLease` on `LiveLeaseConflict`, and records `CompleterRecordOutcome::SkippedAbsent` on `RecordNotFound`.
//!   Dependency: `run_saga` in [`crate::saga_runner`], `IdempotencyStoreError::refusal_detail` in [`idempotency_store_port::error`], and `SagaRunProgressRecord` accessors in [`idempotency_store_port::declaration`].
//!   Outcome: appends the per-record outcome to `CompleterPassReport::entries` and continues advancing through the bounded page.
//! - `BRANCH-COMPLETER-SAGA-RUN-ESCALATED-TO-OPERATOR`:
//!   Condition: `payload.target` is `CompleterPassTarget::SagaRunsBatch(sweep)` and a scanned entry is unresolvable: a `LapsedRecordEntry::SagaRun(summary)` already in `EscalatedUnresolvable` with `PendingOperatorAlert`, an unsettled `SagaRun` (`ExecutingForward`, `CompensatingReverse`, or `Finalizing`) with no matching binding in `sweep.saga_bindings` (`MissingSagaBinding`), a `run_saga` invocation returning `Err(orch_err)` with non-empty `compensation_failures`, `AlreadyEscalatedUnresolvable`, `SettledPostEffectFailure` on a finalizer, or any non-contention unresolvable failure, OR an unexpected `LapsedRecordEntry::StageLease(_)` inside a `SagaRuns` scan (`UnexpectedTableEntry`).
//!   Decision: classifies `OperatorEscalationIncidentKind::CompensationFailure` with `EscalatedDurableJobState::CompensationHalted` and bounded `CompensationStepSummary` trail (`1..=MAX_COMPLETER_COMPENSATION_STEPS`) whenever failed `SagaCompensation` steps exist or an unexpected `StageLease` key carries `IdempotencyScopeKind::SagaCompensation`, or `OperatorEscalationIncidentKind::UnresolvableLease` with `EscalatedDurableJobState::FinalizerBlocked` (on `Finalizing`) or `LapsedInFlightUnresolvable` otherwise; derives `InputFingerprint` from `run_key.stage_identity_digest()` (`KeyedDigest`, or uses `stage_summary.input_fingerprint` on an unexpected `StageLease`), constructs `OperatorEscalationAlertProduct` with zero raw secrets and safe non-bypass `OperatorRecoveryAction`, and invokes `call_operator_escalation` under a deterministic `StageIdempotencyKey::derive_child` key (`COMPLETER_ESCALATION_CHILD_LABEL_PREFIX`).
//!   On `LapsedRecordEntry::SagaRun`, checkpoints `SagaRunProgressRecord::from_fenced_escalation(..., SagaOperatorAlertState::AlertDispatched)` via `call_idempotency_store` (`CheckpointSagaRun`): attempts `SagaCheckpointTransition::ReclaimLapsed` first and follows with `FencedUpdate` under the reclaimed token; when `run_saga` ran on this entry and `ReclaimLapsed` returns `LiveLeaseConflict` whose `active_fencing_token` equals `summary.lapsed_fencing_token.advance()`, issues `FencedUpdate` directly under that active token (routing any other `LiveLeaseConflict` where `run_saga` did not run or a higher token superseded the lease to `BRANCH-COMPLETER-ESCALATION-DISPATCH-FAILED`).
//!   Dependency: `run_saga` in [`crate::saga_runner`], `StageIdempotencyKey::derive_child` and `InputFingerprint::try_new` in [`boundary_wrappers::idempotency_primitives`], `OperatorEscalationAlertProduct::try_new` in [`operator_escalation_port::declaration`], `call_operator_escalation` in [`operator_escalation_port::call`], and `call_idempotency_store` in [`idempotency_store_port::call`].
//!   Outcome: records `CompleterRecordOutcome::EscalatedToOperator` carrying the acknowledged `OperatorEscalationOutput`, `saga_alert_checkpointed`, and unchanged `CompleterUnresolvableCause` for typed downcasting, and continues processing remaining page entries.
//! - `BRANCH-COMPLETER-STAGE-LEASE-DISPATCHED-AND-SETTLED-OR-DEFERRED`:
//!   Condition: `payload.target` is `CompleterPassTarget::StageLeasesBatch(sweep)` (for a `LapsedRecordEntry::StageLease(summary)` whose `stage_key` matches a binding in `sweep.stage_bindings`) or `CompleterPassTarget::DirectStageReconcile(direct)`, and the owning collaborator in `deps.stage_reconcilers` is `Some(...)`.
//!   Dispatching the owning irreversible family reconcile entrypoint across all `18` upstream ports (`reconcile_cas`, `reconcile_claim_stage`, `reconcile_credential_store`, `reconcile_custody`, `reconcile_delivery_stage`, `reconcile_filesystem_stage`, `reconcile_firewall`, `reconcile_first_finder_stage`, `reconcile_lapsed_identity_stage_leases`, `reconcile_install_stage`, `reconcile_lifecycle`, `reconcile_operator_escalation`, `reconcile_payment_lease`, `reconcile_publish_stage`, `reconcile_redirect`, `reconcile_resolution_stage`, `reconcile_seed_host`, or `reconcile_submission_lapsed_lease`) returns a non-escalating result.
//!   Specifically, the dispatched entrypoint returns a settled `Ok(output)` with zero unresolvable escalations, a live-lease/pending/retryable deferral (`LiveLeaseHeld`, `StillPending`, `StillPendingOnChain`, `RetryPending`, `LiveLeaseConflict`, `CustodyLiveLeaseConflict`, `RetryableFailure`, `DeferredForRetry`, or non-escalating `RetryAfterLapse`), or an absent-record result (`RecordAbsentInStore`, `RecordAbsent`, `SkippedRecordAbsent`, or `RecordNotFound`).
//!   Decision: wraps settled outputs unchanged inside `CompleterRecordOutcome::StageReconciled(Box::new(StageReconcileOutput::<Family>(...)))` (preserving any `NoEffectObserved`-released move-only single-use custody intact), maps live-lease/pending/transient deferrals to `CompleterRecordOutcome::DeferredLiveLease` without false operator escalation, and maps absent records to `CompleterRecordOutcome::SkippedAbsent` with zero telemetry reporting.
//!   Dependency: all `18` irreversible upstream `*-port/reconcile` entrypoints and `read_clock` in [`clock_port::call`].
//!   Outcome: appends the per-record settled, deferred, or skipped outcome to `CompleterPassReport::entries` and returns `Ok(CompleterPassReport)` carrying `completed_at_unix_millis` and `next_cursor`.
//! - `BRANCH-COMPLETER-STAGE-LEASE-UNRESOLVABLE-ESCALATED`:
//!   Condition: `payload.target` is `CompleterPassTarget::StageLeasesBatch(sweep)` or `CompleterPassTarget::DirectStageReconcile(direct)` and an entry is unresolvable: a `LapsedRecordEntry::StageLease(summary)` has no binding in `sweep.stage_bindings` (`MissingStageBinding`), the bound family's collaborator in `deps.stage_reconcilers` is `None` (`MissingStageReconcilerDeps`), or a `StageLeasesAndOutcomes` scan yields an unexpected `LapsedRecordEntry::SagaRun(_)` (`UnexpectedTableEntry`).
//!   Also applies when a dispatched stage reconciler returns an `Ok(...)` outcome flagging escalation (`DeliveryStageReconcileOutcome::EscalationRequired`, `LifecycleReconcileSuccessReturn::EscalationRequired`, `PaymentReconcileOutcome::EscalationRequired`, `PublishStageReconcileOutcome::RequiresOperatorEscalation`, or batch reports carrying unresolvable entries from `FirstFinderStage`, `IdentityStage`, `InstallStage`, or `ResolutionStage`), or returns an unresolvable `Err(reconcile_err)` across any of the `18` irreversible families (`requires_operator_escalation() == true`, `EscalateToOperator`, `UnresolvableInFlight`, `SettledPostEffectFailure`, `KeyPayloadMismatch`, or protocol/conformance corruption).
//!   Decision: maps the family to its closed `EscalatedCapabilityKind`, `DegradedDependencyKind` (honoring any binding override), and safe non-bypass `OperatorRecoveryAction` (honoring any binding override); classifies `OperatorEscalationIncidentKind::CompensationFailure` with `EscalatedDurableJobState::CompensationHalted` and a `CompensationStepSummary` whenever the incident's key carries `IdempotencyScopeKind::SagaCompensation`, or `OperatorEscalationIncidentKind::UnresolvableLease` with `FinalizerBlocked` (`SagaFinalizer`), `SupersededTokenObserved`, `CustodyFingerprintDiverged`, or `LapsedInFlightUnresolvable` otherwise; projects secret-free `CustodiedMaterialSummary` (excluding `SecretCustodyClass::MemoryOnly`); builds `OperatorEscalationAlertProduct` and invokes `call_operator_escalation` in [`operator_escalation_port::call`] under a deterministic child `StageIdempotencyKey` (`COMPLETER_ESCALATION_CHILD_LABEL_PREFIX`).
//!   Dependency: all `18` irreversible upstream `*-port/reconcile` entrypoints, `StageIdempotencyKey::derive_child` in [`boundary_wrappers::idempotency_primitives`], `SingleUseFormDescriptor::custody_class` in [`boundary_wrappers::single_use_wrapper`], `OperatorEscalationAlertProduct::try_new` in [`operator_escalation_port::declaration`], and `call_operator_escalation` in [`operator_escalation_port::call`].
//!   Outcome: records `CompleterRecordOutcome::EscalatedToOperator` (or `CompleterRecordOutcome::StageBatchWithEscalations` preserving the intact batch report alongside every escalation receipt on `FirstFinderStage`, `IdentityStage`, `InstallStage`, and `ResolutionStage`), preserving the unchanged `CompleterUnresolvableCause` for typed reference downcasting, and continues advancing through the bounded page.
//! - `BRANCH-COMPLETER-ESCALATION-DISPATCH-FAILED`:
//!   Condition: an unresolvable `SagaRunsBatch`, `StageLeasesBatch`, or `DirectStageReconcile` incident requires operator escalation, and `StageIdempotencyKey::derive_child` (`KeyDerivation`), `OperatorEscalationAlertProduct::try_new` (`AlertConstruction`), `call_operator_escalation` (`OperatorEscalationCall`), or post-dispatch `CheckpointSagaRun` `AlertDispatched` (`SagaAlertCheckpoint`) returns `Err(dispatch_err)`.
//!   Decision: preserves BOTH the original `CompleterUnresolvableCause` unchanged and the uniquely owned `dispatch_err` unchanged (alongside any already-acknowledged `Option<OperatorEscalationOutput>` when `SagaAlertCheckpoint` failed after alert delivery) inside `CompleterEscalationFailureRecord` without masking either error and without falsely marking the saga or stage settled, so the record remains discoverable on subsequent completer passes.
//!   Dependency: `StageIdempotencyKey::derive_child` in [`boundary_wrappers::idempotency_primitives`], `OperatorEscalationAlertProduct::try_new` in [`operator_escalation_port::declaration`], `call_operator_escalation` in [`operator_escalation_port::call`], and `call_idempotency_store` in [`idempotency_store_port::call`].
//!   Outcome: records `CompleterRecordOutcome::EscalationDispatchFailed` (or `StageBatchEscalationDispatch::DispatchFailed` inside `StageBatchWithEscalations`), and continues processing remaining entries in the bounded page so earlier settled entries and `next_cursor` are preserved.

mod escalation;
mod interface;
mod interface_deps;
mod interface_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_deps;
mod pass;
mod pass_helpers;
mod pass_sweeps;
mod projections;
mod projections_io;
mod stage_dispatch;
mod stage_dispatch_tail;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_reconcile;

pub use self::interface::{
    COMPLETER_ESCALATION_CHILD_LABEL_PREFIX, CompleterDeps, CompleterEscalationConfig,
    CompleterEscalationFailureRecord, CompleterEscalationFailureStage, CompleterEscalationRecord,
    CompleterInternalError, CompleterInternalFailureKind, CompleterIrreversibleFamilyIdentifier,
    CompleterParams, CompleterPassFuture, CompleterPassReport, CompleterPassReturn,
    CompleterPassTarget, CompleterPassTargetKind, CompleterPayload, CompleterRecordEntry,
    CompleterRecordOutcome, CompleterRecordOutcomeKind, CompleterUnresolvableCause,
    DirectStageReconcileInput, EmptyIrreversibleFamilyReconcileDepsParams,
    IrreversibleFamilyReconcileDeps, LapsedSagaBindingMap, LapsedSagaReconcileBinding,
    LapsedStageBindingMap, LapsedStageReconcileBinding, MAX_COMPLETER_COMPENSATION_STEPS,
    MAX_COMPLETER_SCAN_BATCH_RECORDS, MIN_COMPLETER_SCAN_BATCH_RECORDS, ReconcileLapsedLeasesFn,
    SagaRunsSweepInput, StageBatchEscalationDispatch, StageBatchEscalationRecord,
    StageLeasesSweepInput, StageReconcileInvocation, StageReconcileOutput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CompleterDepsOverrides, CompleterEscalationConfigOverrides,
    CompleterEscalationFailureRecordOverrides, CompleterEscalationRecordOverrides,
    CompleterInternalErrorOverrides, CompleterParamsOverrides, CompleterPassReportOverrides,
    CompleterPayloadOverrides, CompleterRecordEntryOverrides, DirectStageReconcileInputOverrides,
    EmptyIrreversibleFamilyReconcileDepsParamsOverrides, IrreversibleFamilyReconcileDepsOverrides,
    LapsedSagaReconcileBindingOverrides, LapsedStageReconcileBindingOverrides,
    SagaRunsSweepInputOverrides, StageBatchEscalationRecordOverrides,
    StageLeasesSweepInputOverrides, build_completer_deps, build_completer_escalation_config,
    build_completer_escalation_failure_record, build_completer_escalation_record,
    build_completer_internal_error, build_completer_params, build_completer_pass_report,
    build_completer_payload, build_completer_record_entry, build_direct_stage_reconcile_input,
    build_empty_irreversible_family_reconcile_deps_params,
    build_irreversible_family_reconcile_deps, build_lapsed_saga_reconcile_binding,
    build_lapsed_stage_reconcile_binding, build_saga_runs_sweep_input,
    build_stage_batch_escalation_record, build_stage_leases_sweep_input,
    mock_reconcile_lapsed_leases,
};
pub use self::pass::reconcile_lapsed_leases;
