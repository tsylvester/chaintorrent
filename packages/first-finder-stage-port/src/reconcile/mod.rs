//! Lapsed-lease First Finder bootstrap and escrow reconciliation entrypoint over `idempotency-store-port` and `IFirstFinderStagePort` (`XA-03`, `FF-03` to `FF-07`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//! Also cross-references [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//!
//! This family-reconciliation folder sits at the top of `first-finder-stage-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and `idempotency-store-port` (with zero `port_substitute`, zero concrete or vendor dependencies, and zero direct operating-system clock, entropy, or filesystem reads other than the `std::time::Instant` telemetry duration), consumed by `plan-orchestrator` completers and background recovery loops.
//! It exposes `reconcile_first_finder_stage` as the sole lapsed-lease reconciliation entrypoint for `first-finder-stage-port` across both bounded `ListLapsedRecords` batch scans (`ScanBatch`) and targeted single-key recovery (`TargetKey`), reconciling exclusively the five asynchronous durable bootstrap phases (`FF-03` to `FF-07`) while refusing synchronous foreground `ForegroundCasServe` (`FF-02`).
//! Every pass verifies `FirstFinderStageIdentifier` selection and pre-reconciliation composition admission (`admit_first_finder_stage_composition`), reclaims lapsed `FencingToken` leases exclusively through `call_idempotency_store` (`ResumeStageByKey`), invokes `IFirstFinderStagePort::invoke` solely with key-only `FirstFinderStageInvocationEnvelope::ResumeByKey` payloads so custodied move-only single-use inputs remain under durable store custody until settlement, treats already-settled outputs and data-only observed failures as terminal replays without re-running effects or reconstructing stored errors, skips live-lease conflicts and absent records without escalation, and reports unresolvable records with secret-free summaries and preserved opaque error causes for operator escalation by the completer (`XA-03`).
//!
//! Coupled: `crate::call`
//!
//! Requirements:
//! - `XA-03@v2`
//! - `FF-03`
//! - `FF-04`
//! - `FF-05`
//! - `FF-06`
//! - `FF-07`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Named collaborator, map, direct two-arm return, `Send` future, and standalone four-slot function-pointer aliases (eliminating inline `Arc<dyn ...>`, `BTreeMap<...>`, `Pin<Box<dyn Future<...>>>`, and composed `Result<...>` signatures):
//!   - `SharedFirstFinderStagePort = Arc<dyn IFirstFinderStagePort>` over `IFirstFinderStagePort` from [`crate::port`], `FirstFinderStageReconcileMemberMap = BTreeMap<FirstFinderStageIdentifier, FirstFinderStageReconcileMember>` over `FirstFinderStageIdentifier` from [`crate::declaration`] (using deterministic `BTreeMap` iteration rather than `HashMap`), and `FirstFinderStageReconcileReturn = Result<FirstFinderStageReconcileReport, FirstFinderStageError>` returning the typed reconciliation report or concrete-independent `FirstFinderStageError` from [`crate::error`] directly with zero per-function return wrapper.
//!   - `FirstFinderStageReconcileFuture<'a> = Pin<Box<dyn Future<Output = FirstFinderStageReconcileReturn> + Send + 'a>>` and `ReconcileFirstFinderStageFn = for<'a> fn(&'a FirstFinderStageReconcileDeps, FirstFinderStageReconcileParams, FirstFinderStageReconcilePayload) -> FirstFinderStageReconcileFuture<'a>`.
//!   - Boundary constructor return aliases (`Result<T, FirstFinderStageReconcileValidationError>`): `FirstFinderStageReconcileDomainAdmissionReturn`, `FirstFinderDurableBootstrapPhaseAdmissionReturn`, `FirstFinderDurableCompensablePhaseAdmissionReturn`, `FirstFinderReconcileTargetKindAdmissionReturn`, `FirstFinderReconcileOutcomeKindAdmissionReturn`, `FirstFinderReconcileEscalationReasonAdmissionReturn`, `FirstFinderDurablePhaseActionReturn`, `FirstFinderStageReconcileParamsReturn`, `FirstFinderReconcileTargetKeyReturn`, and `FirstFinderStageReconcilePayloadReturn`.
//! - Closed reconciliation domain, durable-phase, target-kind, outcome-kind, and escalation-reason identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized or scrubbed memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`):
//!   - `FirstFinderStageReconcileDomain` (`Domain`, `DurablePhase`, `CompensablePhase`, `TargetKind`, `OutcomeKind`, `EscalationReason`, spellings `"domain"`, `"durable_phase"`, `"compensable_phase"`, `"target_kind"`, `"outcome_kind"`, `"escalation_reason"`, wire codes `1_u8..=6_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set names as raw text.
//!   - `FirstFinderDurableBootstrapPhase` (`RegistryDeploymentAllocation`, `KemSetupAndEncryption`, `EscrowRaceRegistration`, `PersistentSeedAndSelfGrant`, `EscrowCustodyHandover`, spellings `"registry_deployment_allocation"`, `"kem_setup_and_encryption"`, `"escrow_race_registration"`, `"persistent_seed_and_self_grant"`, `"escrow_custody_handover"`, wire codes `1_u8..=5_u8`), narrowing `FirstFinderBootstrapPhase` from [`crate::declaration`] to the five asynchronous durable phases requiring a durable idempotency key (`FF-03` to `FF-07`):
//!     - Exposes `const fn into_phase(self) -> FirstFinderBootstrapPhase`, `const fn finality_mode(self) -> FirstFinderStageFinalityMode`, `const fn default_checkpoint_kind(self) -> FirstFinderCheckpointKind` (mapping `RegistryDeploymentAllocation` -> `DeploymentIdAllocated`, `KemSetupAndEncryption` -> `ArtifactsEncryptedAndWrapped`, `EscrowRaceRegistration` -> `CanonicalDeploymentRegistered`, `PersistentSeedAndSelfGrant` -> `SeedAndSelfGrantSettled`, and `EscrowCustodyHandover` -> `EscrowHandoverErased`), `const fn into_compensable_phase(self) -> Option<FirstFinderDurableCompensablePhase>`, and boundary narrowing `try_from_bootstrap_phase(phase: FirstFinderBootstrapPhase) -> FirstFinderDurableBootstrapPhaseAdmissionReturn` refusing `FirstFinderBootstrapPhase::ForegroundCasServe` with `ForegroundPhaseNotDurable`.
//!   - `FirstFinderDurableCompensablePhase` (`RegistryDeploymentAllocation`, `KemSetupAndEncryption`, spellings `"registry_deployment_allocation"`, `"kem_setup_and_encryption"`, wire codes `1_u8`, `2_u8`), narrowing durable phases to the `Compensable` pre-registration phases (`FF-04`) that admit provisional finalization and race-loser or abort compensation (`FF-05`), exposing `const fn into_durable_phase(self) -> FirstFinderDurableBootstrapPhase`, `const fn into_port_compensable_phase(self) -> FirstFinderCompensableBootstrapPhase` (from [`crate::port`]), and `const fn into_phase(self) -> FirstFinderBootstrapPhase`.
//!   - `FirstFinderReconcileTargetKind` (`ScanBatch`, `TargetKey`, spellings `"scan_batch"`, `"target_key"`, wire codes `1_u8`, `2_u8`), `FirstFinderReconcileOutcomeKind` (`Reconciled`, `AlreadySettledOutputs`, `AlreadySettledObservedFailure`, `SkippedLiveLeaseConflict`, `SkippedRecordAbsent`, `SkippedScopeMismatch`, `UnresolvableForEscalation`, spellings `"reconciled"` through `"unresolvable_for_escalation"`, wire codes `1_u8..=7_u8`), and `FirstFinderReconcileEscalationReason` (`StagePortFailure`, `StoreResumeFailure`, `KeyPayloadMismatch`, `SupersededFencingToken`, `AlreadyClaimedSingleUseOutput`, `UnexpectedStoreOutputArm`, `UnexpectedSagaRunKey`, `PostInvokeOutputConformance`, spellings `"stage_port_failure"` through `"post_invoke_output_conformance"`, wire codes `1_u8..=8_u8`).
//! - Validated durable phase-action sum `FirstFinderDurablePhaseAction` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Execute { target_phase: FirstFinderDurableBootstrapPhase }`, `FinalizeProvisional { target_phase: FirstFinderDurableCompensablePhase }`, `CompensateProvisional { target_phase: FirstFinderDurableCompensablePhase }`):
//!   - Makes reconciling foreground `ForegroundCasServe` and executing `FinalizeProvisional` or `CompensateProvisional` on `Terminal` (`EscrowRaceRegistration`) or `Resumable` (`PersistentSeedAndSelfGrant`, `EscrowCustodyHandover`) phases unrepresentable by construction.
//!   - Exposes boundary constructor `FirstFinderDurablePhaseAction::try_new(params: FirstFinderDurablePhaseActionConstructorParams) -> FirstFinderDurablePhaseActionReturn` (`FirstFinderDurablePhaseActionConstructorParams { pub target_phase: FirstFinderBootstrapPhase, pub lifecycle_action: FirstFinderStageLifecycleAction }`), `const fn target_phase(self) -> FirstFinderDurableBootstrapPhase`, `const fn finality_mode(self) -> FirstFinderStageFinalityMode`, `const fn lifecycle_action(self) -> FirstFinderStageLifecycleAction`, and total infallible conversion `const fn into_port_phase_action(self) -> FirstFinderValidatedPhaseAction` over [`crate::port`].
//! - Reconciliation collaborator `deps`, static `params`, and per-run `payload` structs:
//!   - `FirstFinderStageReconcileMember` (`Clone`, `Send + Sync + 'static`, custom metadata-only `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn IFirstFinderStagePort` or exposing private concrete state; `pub declaration: FirstFinderStageMemberDeclaration`, `pub port: SharedFirstFinderStagePort`).
//!   - `FirstFinderStageReconcileDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub stage_members: FirstFinderStageReconcileMemberMap`, `pub idempotency_store: IdempotencyStoreCallDeps` from [`idempotency_store_port::call`]), holding strictly the two injected collaborator handles called by `reconcile_first_finder_stage` with zero unused handles and zero concrete or adapter types.
//!   - `FirstFinderStageReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, private validated fields, `FirstFinderStageReconcileParamsConstructorParams`, `FirstFinderStageReconcileParamsReturn`), constructed exclusively via `FirstFinderStageReconcileParams::try_new`:
//!     - Binds `stage_member: FirstFinderStageIdentifier`, `stage_plan_parameters: FirstFinderStagePlanParameters` from [`crate::declaration`], `phase_action: FirstFinderDurablePhaseAction`, `input_forms: FirstFinderStageInputFormBundle`, `collaborators: FirstFinderStageCollaboratorSet`, and `finality_wiring: FirstFinderStageFinalityWiring` from [`crate::acceptance`], `store_call_params: IdempotencyStoreCallParams` from [`idempotency_store_port::call`], `expected_outcome_form: IdempotencyOutcomeRecordForm` from [`idempotency_store_port::declaration`], and `max_records_per_pass: u16`.
//!     - Enforces `store_call_params.plan_params.admitted_tables().contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)`, `store_call_params.plan_params.admitted_operations().contains(&IdempotencyStoreOperationKind::ResumeStageByKey)` (leaving `ListLapsedRecords` optional so least-authority `TargetKey` callers need not hold scan permission), and `1..=MAX_SCAN_BATCH_RECORDS` (`1_024_u16`) on `max_records_per_pass`; exposes read-only accessors for every field.
//!   - Target descriptors and `FirstFinderStageReconcilePayload`:
//!     - `FirstFinderReconcileScanBatchTarget` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub resume_after_key: Option<ExecutionStageIdempotencyKey>` over [`boundary_wrappers::idempotency_primitives`] making `SagaRun` pagination cursors unrepresentable, `pub filter: Option<LapsedRecordFilter>` over [`idempotency_store_port::port`] scoping queries by closed form descriptors across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`], and `pub last_observed_checkpoint: Option<FirstFinderCheckpointKind>`).
//!     - `FirstFinderReconcileTargetKey` (`Clone`, `Debug`, `PartialEq`, `Eq`, private validated fields, `FirstFinderReconcileTargetKeyConstructorParams`, `FirstFinderReconcileTargetKeyReturn`), constructed via `FirstFinderReconcileTargetKey::try_new` binding narrowed `stage_key: ExecutionStageIdempotencyKey`, `expected_input_fingerprint: Option<InputFingerprint>`, and `last_observed_checkpoint: Option<FirstFinderCheckpointKind>`.
//!       Also binds `custodied_input_slots: Vec<SingleUseCustodySlotForm>` (an ordered `0..slot_count` positional custody-slot sequence aligned with `IdempotencyStoreOperationSlotForms::ResumeStageByKey` where identical `SingleUseCustodySlotForm` descriptors may repeat across distinct positional slots, bounded to `0..=MAX_SINGLE_USE_CUSTODY_SLOTS` from [`idempotency_store_port::declaration`] with every slot validated via `SingleUseCustodySlotForm::validate_custody_eligibility` to refuse `SecretCustodyClass::MemoryOnly` and out-of-bounds descriptors ahead of store dispatch), exposing read-only accessors.
//!     - Closed target sum `FirstFinderReconcileTarget` (`Clone`, `Debug`, `PartialEq`, `Eq`; `ScanBatch(Box<FirstFinderReconcileScanBatchTarget>)`, `TargetKey(Box<FirstFinderReconcileTargetKey>)`, boxing both arms via uniquely owned `Box` with zero `Arc`/`Rc`, exposing `const fn kind(&self) -> FirstFinderReconcileTargetKind`).
//!     - `FirstFinderStageReconcilePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, private validated fields, `FirstFinderStageReconcilePayloadConstructorParams { pub run_key: StageIdempotencyKey, pub call_started_at_unix_millis: u64, pub target: FirstFinderReconcileTarget }`, `FirstFinderStageReconcileNonZeroPayloadParams { pub run_key: StageIdempotencyKey, pub call_started_at_unix_millis: std::num::NonZeroU64, pub target: FirstFinderReconcileTarget }`, `FirstFinderStageReconcilePayloadReturn`), constructed via boundary `try_new` (refusing `call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` with `ZeroCallStartTimestamp`) or infallible `from_nonzero_start` (zero runtime checks), carrying caller `clock-port`-issued `call_started_at_unix_millis` for the store call execution context, and exposing `run_key`, `call_started_at_unix_millis`, `target`, and `target_kind`.
//! - Typed reconciliation record outcomes, escalation cause and summary, and `FirstFinderStageReconcileReport`:
//!   - `FirstFinderReconciledRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub previous_lapsed_token: FencingToken`, `pub reclaimed_fencing_token: FencingToken`, `pub granted_at_unix_millis: u64`, `pub lease_expires_at_unix_millis: u64`, `pub stage_output: FirstFinderStageOutput` carrying conformant `BootstrapCompleted` over [`protocol_products::piece_geometry`], [`protocol_products::swarm_locators`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`] or `BootstrapCheckpointRecorded`, never `ForegroundCasServed`).
//!   - `FirstFinderSettledOutputsSummary` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub settled_fencing_token: FencingToken`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, `pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>` from [`idempotency_store_port::port`], ordered by strictly ascending `declaration.slot_index` with zero repeated `SettledOutputSlotClaimEntry` entries).
//!   - `FirstFinderSettledFailureSummary` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub observed_outcome: ObservedSettlementOutcome` strictly data-only from [`boundary_wrappers::idempotency_primitives`] carrying zero stored errors or error codes).
//!   - Closed uniquely owned escalation cause `FirstFinderReconcileEscalationCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free form-descriptor-only `Debug` and `Display`, `PartialEq`, `Eq`; `StageError(Box<FirstFinderStageError>)`, `StoreError(Box<IdempotencyStoreError>)`, `ProtocolInvariant(FirstFinderReconcileEscalationReason)`), preserving triggering family and store errors unchanged for typed downcasting.
//!   - Copyable escalation descriptor `FirstFinderUnresolvableSummary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub stage_key: StageIdempotencyKey`, `pub previous_lapsed_token: Option<FencingToken>`, `pub reclaimed_fencing_token: Option<FencingToken>`, `pub escalation_reason: FirstFinderReconcileEscalationReason`, `pub observed_stage_disposition: Option<FirstFinderStageDisposition>`, `pub observed_failed_capability: Option<FirstFinderFailedCapability>`, `pub recommended_recovery_action: FirstFinderRecoveryAction`, `pub observed_store_disposition: Option<IdempotencyStoreDisposition>`, `pub observed_store_refusal_kind: Option<IdempotencyStoreRefusalKind>`), giving completers and telemetry a secret-free summary.
//!   - `FirstFinderUnresolvableRecord` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `PartialEq`, `Eq`; `pub summary: FirstFinderUnresolvableSummary`, `pub cause: FirstFinderReconcileEscalationCause`), exposing `summary(&self) -> FirstFinderUnresolvableSummary`, `execution_stage_key(&self) -> Option<ExecutionStageIdempotencyKey>`, `stage_error(&self) -> Option<&FirstFinderStageError>`, `store_error(&self) -> Option<&IdempotencyStoreError>`, and consuming `into_cause(self) -> FirstFinderReconcileEscalationCause`.
//!   - Closed per-record outcome sum `FirstFinderReconcileRecordOutcome` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `PartialEq`, `Eq`; `Reconciled(Box<FirstFinderReconciledRecord>)`, `AlreadySettledOutputs(Box<FirstFinderSettledOutputsSummary>)`, `AlreadySettledObservedFailure(Box<FirstFinderSettledFailureSummary>)`, `SkippedLiveLeaseConflict { stage_key: ExecutionStageIdempotencyKey, active_fencing_token: FencingToken }`, `SkippedRecordAbsent { stage_key: ExecutionStageIdempotencyKey }`, `SkippedScopeMismatch { stage_key: ExecutionStageIdempotencyKey, scope_kind: ExecutionIdempotencyScopeKind, lifecycle_action: FirstFinderStageLifecycleAction }`, `UnresolvableForEscalation(Box<FirstFinderUnresolvableRecord>)`), exposing `const fn kind(&self) -> FirstFinderReconcileOutcomeKind` and `const fn stage_key(&self) -> StageIdempotencyKey`.
//!   - `FirstFinderStageReconcileReport` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `PartialEq`, `Eq`; `pub member_identifier: FirstFinderStageIdentifier`, `pub target_phase: FirstFinderDurableBootstrapPhase`, `pub lifecycle_action: FirstFinderStageLifecycleAction`, `pub target_kind: FirstFinderReconcileTargetKind`, `pub observed_at_unix_millis: Option<u64>`, `pub records: Vec<FirstFinderReconcileRecordOutcome>`, `pub next_cursor: Option<StageIdempotencyKey>`), exposing `reconciled_count(&self) -> usize`, `already_settled_count(&self) -> usize`, `skipped_count(&self) -> usize`, `escalation_required_count(&self) -> usize`, `has_unresolvable_records(&self) -> bool`, and `unresolvable_summaries(&self) -> Vec<FirstFinderUnresolvableSummary>`.
//! - Uniquely owned secret-free validation and local source errors (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `FirstFinderStageReconcileValidationError` (`UnknownIdentifierName { domain, unrecognized_name }`, `UnknownWireCode { domain, wire_code }`, `ForegroundPhaseNotDurable`, `LifecycleActionDisallowedForPhase { phase, finality_mode, lifecycle_action }`, `MissingStageTableAdmission`, `MissingResumeOperationAdmission`, `ScanBatchLimitOutOfBounds { actual_records, max_records }`, `ZeroCallStartTimestamp`, `CustodiedInputSlotsExceedMaximum { actual_count, max_count }`, `IneligibleCustodiedInputSlot { slot_index, slot_form, source: Box<IdempotencyStoreDeclarationError> }` delegating `std::error::Error::source` solely on `IneligibleCustodiedInputSlot`).
//!   - `FirstFinderStageReconcileSourceError` (boxed as opaque `FirstFinderStageMemberSource` inside `FirstFinderStageError` on pre-reconciliation local scope or store-scan framing violations, with `std::error::Error::source` returning `None`; `TargetKeyScopeDisallowed { stage_key, scope_kind, lifecycle_action }`, `UnexpectedStoreScanOutput { expected_operation, actual_operation }`, `UnexpectedStoreScanTable { actual_table }`).
//! - Primary production reconciliation entrypoint `pub fn reconcile_first_finder_stage<'a>(deps: &'a FirstFinderStageReconcileDeps, params: FirstFinderStageReconcileParams, payload: FirstFinderStageReconcilePayload) -> FirstFinderStageReconcileFuture<'a>`:
//!   - Executes inside a direct workspace `"first_finder_stage_reconcile"` `tracing::info_span!` attached across `.await` via `tracing::Instrument::instrument` (holding zero non-`Send` span guard across `.await`) carrying `correlation_id` (lowercase hex of `payload.run_key().correlation_id()`), `stage_identity_digest` (lowercase hex of the target stage key's `stage_identity_digest()` on `TargetKey` and of the run key's on `ScanBatch`), `run_key_scope`, `run_key_issued_at_unix_millis`, `stage_member`, `target_phase`, `lifecycle_action`, `target_kind`, and `store_namespace`.
//!   - Every record (each listed `ScanBatch` entry, and the `TargetKey` key) reconciles, including its `ResumeStageByKey` store call, its `IFirstFinderStagePort::invoke` port call, and the irreversible effect behind it, inside its own child `"first_finder_stage_reconcile_record"` span carrying `correlation_id` (the run key's), `stage_identity_digest` and `stage_key_scope` (the record stage key's), and `stage_member`.
//!     That span holds the record's lapsed-lease events and one `INFO` (`"first_finder_stage_reconcile_record completed"`) or, for `UnresolvableForEscalation`, `WARN` (`"first_finder_stage_reconcile_record failed"`) outcome event carrying `outcome`, `outcome_kind` (`FirstFinderReconcileOutcomeKind::name`), and `duration_millis`.
//!     The `WARN` event also carries `escalation_reason`, `disposition`, `refusal_detail_kind`, `failed_capability`, and `recovery_action` as closed identifier spellings, with `cause_kind` on a `StageError` or `StoreError` cause; a member-source cause has `cause_kind` `"member_source"` and `refusal_detail_kind` `"none"`, and a `ProtocolInvariant` cause has `refusal_detail_kind` `"none"`.
//!   - Emits setting-named `tracing` events `"timing_policy.lease_duration_millis"` whenever a lapsed lease is listed (including a `SagaRun` entry) or reclaimed and `"reconcile.max_records_per_pass"` whenever a `ScanBatch` pass reaches `params.max_records_per_pass()` or returns `next_cursor.is_some()`, plus a structured secret-free outcome event on every exit carrying `duration_millis` alongside closed identifier counts or error disposition and refusal/capability summaries.
//!     Each `duration_millis` is the elapsed time of the invocation (or of the record, in its record span) by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`.
//!     A member-source error has `cause_kind` `"member_source"` and `refusal_detail_kind` `"none"`, and the source's own `Display` text is never emitted.
//!   - The one bound a pass governs itself is `params.max_records_per_pass()`, reported by `"reconcile.max_records_per_pass"`, and a bound or lapsed lease that `call_idempotency_store` refuses is reported by that call's own setting-named event; `ScanBatchLimitOutOfBounds` (`MAX_SCAN_BATCH_RECORDS`) and `CustodiedInputSlotsExceedMaximum` (`MAX_SINGLE_USE_CUSTODY_SLOTS`) are boundary-constructor refusals returned before a run exists and emit no event.
//!   - `#[cfg(test)]` verification of `"first_finder_stage_reconcile"` and `"first_finder_stage_reconcile_record"` spans, setting-named events (`"timing_policy.lease_duration_millis"`, `"reconcile.max_records_per_pass"`), and `INFO`/`WARN` outcome events runs exclusively through `telemetry_capture::capture::arm` (target `"first_finder_stage_port::reconcile"`, bounded `max_records`), with zero local subscriber or harness.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`, zero mock variants added to `FirstFinderStageIdentifier` and zero `port_substitute`):
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for collaborator and input types: `FirstFinderStageReconcileMember` (taking handed `port: SharedFirstFinderStagePort` ahead of `overrides`), `FirstFinderStageReconcileDeps`, `FirstFinderDurablePhaseActionConstructorParams`, `FirstFinderStageReconcileParamsConstructorParams`, `FirstFinderStageReconcileParams`, `FirstFinderReconcileScanBatchTarget`, `FirstFinderReconcileTargetKeyConstructorParams`, `FirstFinderReconcileTargetKey`, `FirstFinderStageReconcilePayloadConstructorParams`, `FirstFinderStageReconcilePayload`, and `FirstFinderStageReconcileNonZeroPayloadParams`.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for outcome and report types: `FirstFinderReconciledRecord`, `FirstFinderSettledOutputsSummary`, `FirstFinderSettledFailureSummary`, `FirstFinderUnresolvableSummary`, `FirstFinderUnresolvableRecord`, and `FirstFinderStageReconcileReport`, with zero enum builders on closed sums (`FirstFinderDurablePhaseAction`, `FirstFinderReconcileTarget`, `FirstFinderReconcileRecordOutcome`, `FirstFinderReconcileEscalationCause`).
//!   - Production-typed function mock `mock_reconcile_first_finder_stage` implementing `ReconcileFirstFinderStageFn` with identical signature, zero extra parameters, and zero call-recording state, returning a boxed ready `Send` future yielding `Ok(FirstFinderStageReconcileReport)` aligned with `(params.stage_member(), params.phase_action().target_phase(), params.phase_action().lifecycle_action(), payload.target_kind())`.
//!   - Stateful in-memory reconciliation tests wire `idempotency-store-port`'s `port_substitute` behind `call_idempotency_store` to prove virtual-clock lease lapse, monotonic `FencingToken` reclamation, key-only `IFirstFinderStagePort` resumption, concurrent settlement replay, live-lease conflict skip, and unresolvable-record escalation without wall-clock sleeps.
//!
//! Branches (canonical `Ord` and `ALL` ordering across owned closed-set identifiers and ordered reconciliation value objects):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `FirstFinderStageReconcileDomain`, `FirstFinderDurableBootstrapPhase`, `FirstFinderDurableCompensablePhase`, `FirstFinderReconcileTargetKind`, `FirstFinderReconcileOutcomeKind`, and `FirstFinderReconcileEscalationReason`, plus `FirstFinderDurablePhaseAction` and `FirstFinderUnresolvableSummary`, are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`) and orders `FirstFinderDurablePhaseAction` and `FirstFinderUnresolvableSummary` deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp` and each closed identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending `wire_code` values and deterministic record ordering.
//!
//! Branches (`name`, `try_from_name`, `TryFrom<&str>`, `wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned reconciliation identifier enum is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned reconciliation identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved against zero-initialized memory).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check fails closed on unrecognized `u8` codes.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`FirstFinderDurableBootstrapPhase` and `FirstFinderDurableCompensablePhase` projections and `try_from_bootstrap_phase`):
//! - `BRANCH-DURABLE-PHASE-COMPENSABLE-PROJECTION`: Condition: `FirstFinderDurableBootstrapPhase` is `RegistryDeploymentAllocation` or `KemSetupAndEncryption` (or `FirstFinderDurableCompensablePhase` widens via `into_durable_phase`, `into_port_compensable_phase`, or `into_phase`).
//!   Decision: exhaustive `match` maps pre-registration durable phases to `FirstFinderStageFinalityMode::Compensable`, checkpoints `DeploymentIdAllocated` and `ArtifactsEncryptedAndWrapped`, and `Some(FirstFinderDurableCompensablePhase)` (`FF-03`, `FF-04`).
//!   Dependency: `FirstFinderBootstrapPhase::finality_mode` from [`crate::declaration`].
//!   Outcome: returns `Compensable` finality, matching checkpoint kind, and `Some(compensable_phase)`.
//! - `BRANCH-DURABLE-PHASE-TERMINAL-PROJECTION`: Condition: `FirstFinderDurableBootstrapPhase` is `EscrowRaceRegistration`.
//!   Decision: exhaustive `match` maps the canonical state-locked race commit point to `FirstFinderStageFinalityMode::Terminal`, checkpoint `CanonicalDeploymentRegistered`, and `None` compensable narrowing (`FF-05`).
//!   Dependency: `FirstFinderBootstrapPhase::finality_mode` from [`crate::declaration`].
//!   Outcome: returns `Terminal` finality, `CanonicalDeploymentRegistered`, and `None`.
//! - `BRANCH-DURABLE-PHASE-RESUMABLE-PROJECTION`: Condition: `FirstFinderDurableBootstrapPhase` is `PersistentSeedAndSelfGrant` or `EscrowCustodyHandover`.
//!   Decision: exhaustive `match` maps post-registration durable completion phases to `FirstFinderStageFinalityMode::Resumable`, checkpoints `SeedAndSelfGrantSettled` and `EscrowHandoverErased`, and `None` compensable narrowing (`FF-06`, `FF-07`).
//!   Dependency: `FirstFinderBootstrapPhase::finality_mode` from [`crate::declaration`].
//!   Outcome: returns `Resumable` finality, matching checkpoint kind, and `None`.
//! - `BRANCH-DURABLE-PHASE-REFUSE-FOREGROUND`: Condition: `FirstFinderDurableBootstrapPhase::try_from_bootstrap_phase` receives `FirstFinderBootstrapPhase::ForegroundCasServe`.
//!   Decision: refuses synchronous foreground CAS serve because `ForegroundCasServe.requires_durable_idempotency_key()` is `false` and carries no durable lease to reconcile (`FF-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable)`.
//!
//! Branches (`FirstFinderDurablePhaseAction::try_new`, `target_phase`, `finality_mode`, `lifecycle_action`, and `into_port_phase_action`):
//! - `BRANCH-PHASE-ACTION-REFUSE-FOREGROUND`: Condition: `params.target_phase == FirstFinderBootstrapPhase::ForegroundCasServe`.
//!   Decision: refuses reconciliation action targeting non-durable foreground CAS serve ahead of lifecycle check (`FF-03`).
//!   Dependency: `FirstFinderDurableBootstrapPhase::try_from_bootstrap_phase`.
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable)`.
//! - `BRANCH-PHASE-ACTION-REFUSE-DISALLOWED-LIFECYCLE`: Condition: `params.target_phase` narrows to `EscrowRaceRegistration` (`Terminal`), `PersistentSeedAndSelfGrant` (`Resumable`), or `EscrowCustodyHandover` (`Resumable`), and `params.lifecycle_action` is `FinalizeProvisional` or `CompensateProvisional`.
//!   Decision: refuses provisional finalization or compensation on `Terminal` and `Resumable` phases (`FF-05`, `FF-06`, `FF-07`).
//!   Dependency: `FirstFinderDurableBootstrapPhase::into_compensable_phase` and `FirstFinderDurableBootstrapPhase::finality_mode`.
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::LifecycleActionDisallowedForPhase { phase, finality_mode, lifecycle_action })`.
//! - `BRANCH-PHASE-ACTION-ADMITTED`: Condition: `params.lifecycle_action == FirstFinderStageLifecycleAction::Execute` on any of the five durable phases, or `FinalizeProvisional` / `CompensateProvisional` on `RegistryDeploymentAllocation` or `KemSetupAndEncryption`.
//!   Decision: constructs `FirstFinderDurablePhaseAction`, exposing consistent `target_phase()`, `finality_mode()`, `lifecycle_action()`, and total infallible `into_port_phase_action()` mapping to `FirstFinderValidatedPhaseAction` from [`crate::port`].
//!   Dependency: `FirstFinderDurableBootstrapPhase::into_phase` and `FirstFinderDurableCompensablePhase::into_port_compensable_phase`.
//!   Outcome: returns `Ok(FirstFinderDurablePhaseAction)`.
//!
//! Branches (`FirstFinderStageReconcileParams::try_new`):
//! - `BRANCH-PARAMS-MISSING-STAGE-TABLE`: Condition: `!params.store_call_params.plan_params.admitted_tables().contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)`.
//!   Decision: refuses store plan parameters lacking `StageLeasesAndOutcomes` table authority required for stage lease reclamation (`XA-03`).
//!   Dependency: `IdempotencyStorePlanParams::admitted_tables` from [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::MissingStageTableAdmission)`.
//! - `BRANCH-PARAMS-MISSING-RESUME-OPERATION`: Condition: `StageLeasesAndOutcomes` is admitted, and `!params.store_call_params.plan_params.admitted_operations().contains(&IdempotencyStoreOperationKind::ResumeStageByKey)`.
//!   Decision: refuses store plan parameters lacking `ResumeStageByKey` operation authority required to reclaim lapsed stage leases (`XA-03`).
//!   Dependency: `IdempotencyStorePlanParams::admitted_operations` from [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::MissingResumeOperationAdmission)`.
//! - `BRANCH-PARAMS-SCAN-LIMIT-OUT-OF-BOUNDS`: Condition: table and resume authority hold, and `params.max_records_per_pass == 0 || params.max_records_per_pass > MAX_SCAN_BATCH_RECORDS`.
//!   Decision: refuses zero-width no-op scans and unbounded scan batches exceeding `MAX_SCAN_BATCH_RECORDS` (`1_024_u16`, `XA-03`).
//!   Dependency: `MAX_SCAN_BATCH_RECORDS` from [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::ScanBatchLimitOutOfBounds { actual_records: params.max_records_per_pass, max_records: MAX_SCAN_BATCH_RECORDS })`.
//! - `BRANCH-PARAMS-VALID`: Condition: `StageLeasesAndOutcomes` and `ResumeStageByKey` are admitted and `1 <= params.max_records_per_pass <= MAX_SCAN_BATCH_RECORDS`.
//!   Decision: admits static reconciliation parameters with zero runtime side effects.
//!   Dependency: none.
//!   Outcome: returns `Ok(FirstFinderStageReconcileParams)`.
//!
//! Branches (`FirstFinderReconcileTargetKey::try_new`):
//! - `BRANCH-TARGET-KEY-SLOTS-EXCEED-MAXIMUM`: Condition: `params.custodied_input_slots.len() > MAX_SINGLE_USE_CUSTODY_SLOTS`.
//!   Decision: refuses targeted custody slot lists exceeding `MAX_SINGLE_USE_CUSTODY_SLOTS` (`16`, `XA-03`, `FF-04`).
//!   Dependency: `MAX_SINGLE_USE_CUSTODY_SLOTS` from [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::CustodiedInputSlotsExceedMaximum { actual_count, max_count: MAX_SINGLE_USE_CUSTODY_SLOTS })`.
//! - `BRANCH-TARGET-KEY-INELIGIBLE-CUSTODY-SLOT`: Condition: slot count lies within `0..=MAX_SINGLE_USE_CUSTODY_SLOTS`, and at least one `slot_form` fails `SingleUseCustodySlotForm::validate_custody_eligibility()` (including `SecretCustodyClass::MemoryOnly` secrets or out-of-bounds single-use descriptors).
//!   Decision: refuses custody-ineligible descriptors ahead of store dispatch while preserving the upstream `IdempotencyStoreDeclarationError` intact (`XA-03`, `FF-04`, `FF-06`).
//!   Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility` from [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::IneligibleCustodiedInputSlot { slot_index, slot_form, source })`.
//! - `BRANCH-TARGET-KEY-VALID`: Condition: `params.custodied_input_slots.len() <= MAX_SINGLE_USE_CUSTODY_SLOTS` and every slot passes `validate_custody_eligibility()`.
//!   Decision: admits the targeted lapsed stage key and custody slot descriptors.
//!   Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Ok(FirstFinderReconcileTargetKey)`.
//!
//! Branches (`FirstFinderStageReconcilePayload::try_new` and `from_nonzero_start`):
//! - `BRANCH-PAYLOAD-ZERO-START-TIMESTAMP`: Condition: `params.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`) in `try_new`.
//!   Decision: refuses uninitialized zero caller clock timestamp ahead of reconciliation (`XA-03`).
//!   Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(FirstFinderStageReconcileValidationError::ZeroCallStartTimestamp)`.
//! - `BRANCH-PAYLOAD-VALID`: Condition: `params.call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` in `try_new` (or `from_nonzero_start` with `std::num::NonZeroU64`).
//!   Decision: admits the execution context timestamp and target (`ScanBatch` or `TargetKey`) without reading operating-system clocks.
//!   Dependency: `std::num::NonZeroU64::new` / `std::num::NonZeroU64::get`.
//!   Outcome: returns `Ok(FirstFinderStageReconcilePayload)` or `FirstFinderStageReconcilePayload`.
//!
//! Branches (secret-free `Debug`, `Display`, `std::error::Error::source`, and report summary projections):
//! - `BRANCH-DEBUG-DISPLAY-AND-SOURCE-SECRET-FREE`: Condition: `FirstFinderStageReconcileMember`, `FirstFinderStageReconcileDeps`, `FirstFinderReconcileEscalationCause`, `FirstFinderUnresolvableRecord`, `FirstFinderStageReconcileReport`, `FirstFinderStageReconcileValidationError`, or `FirstFinderStageReconcileSourceError` is formatted via `Debug` or `Display`, or `std::error::Error::source` is queried on the error types.
//!   Decision: formats closed identifier spellings (`name()`), `FirstFinderStageMemberDeclaration`, form descriptors, fencing tokens, and counts alone with zero raw secret bytes and zero private concrete internals; delegates `source()` to `Some(source.as_ref())` solely on `FirstFinderStageReconcileValidationError::IneligibleCustodiedInputSlot` and returns `None` on all other variants.
//!   Dependency: closed identifier `name()` methods and `std::fmt::Formatter::debug_struct` / `write_fmt`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result` or `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-REPORT-SUMMARY-PROJECTION`: Condition: `FirstFinderReconcileTarget::kind`, `FirstFinderReconcileRecordOutcome::{kind, stage_key}`, `FirstFinderUnresolvableRecord::{summary, execution_stage_key, stage_error, store_error, into_cause}`, or `FirstFinderStageReconcileReport::{reconciled_count, already_settled_count, skipped_count, escalation_required_count, has_unresolvable_records, unresolvable_summaries}` is queried.
//!   Decision: classifies record outcomes exhaustively via `match`, counts categories using `usize::saturating_add`, narrows `StageIdempotencyKey::into_narrowing` for `execution_stage_key`, and collects copyable `FirstFinderUnresolvableSummary` entries in encounter order.
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`] and `usize::saturating_add`.
//!   Outcome: returns exact outcome counts, borrowed error references, or copyable escalation summaries.
//!
//! Branches (`reconcile_first_finder_stage`; every branch's spans, setting-named events, and outcome events are verified under `#[cfg(test)]` exclusively through `telemetry_capture::capture::arm`, every branch that records a per-record outcome emits that record's outcome event in its record span, and every exit emits the invocation outcome event):
//! - `BRANCH-RECONCILE-UNSELECTED-STAGE-MEMBER@v2`: Condition: `deps.stage_members.get(&params.stage_member())` returns `None`, or returns `Some(member)` with `member.declaration.member() != params.stage_member()`.
//!   Decision: refuses reconciliation ahead of acceptance, store access, or port invocation, builds `FirstFinderStageError::from_validated` with `FirstFinderValueRefusalDetail::UnselectedIdentifier { identifier: params.stage_member() }` (`StageAdmission`, `CorrectPlanOrFormDeclaration`, zero unconsumed inputs), and emits the error outcome `tracing` event inside `"first_finder_stage_reconcile"`.
//!   Dependency: `BTreeMap::get`, `FirstFinderStageMemberDeclaration::member`, and `FirstFinderStageError::from_validated` from [`crate::error`].
//!   Outcome: returns `Err(FirstFinderStageError)` (`ValueRefusal`, `UnselectedIdentifier`, zero unconsumed inputs).
//! - `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`: Condition: stage member resolves with matching identifier, and `admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams { declaration: &member.declaration, plan_parameters: params.stage_plan_parameters(), input_forms: params.input_forms(), collaborators: params.collaborators().clone(), finality_wiring: params.finality_wiring() })` returns `Err(composition_refusal)`.
//!   Decision: refuses non-conformant plan, slot-form, compatibility-suite, or finality wiring ahead of store access or port invocation, boxes `composition_refusal` unchanged as `FirstFinderStageMemberSource` inside `FirstFinderStageError::from_validated` (`PreEffectMemberSource` with `FirstFinderPreEffectDisposition::ValueRefusal`, `StageAdmission`, `CorrectPlanOrFormDeclaration`, zero unconsumed inputs), and emits the error outcome `tracing` event.
//!   Dependency: `admit_first_finder_stage_composition` from [`crate::acceptance`] and `FirstFinderStageError::from_validated` from [`crate::error`].
//!   Outcome: returns `Err(FirstFinderStageError)` (`ValueRefusal`, opaque `MemberSource` downcastable to `FirstFinderStageCompositionRefusal`, zero unconsumed inputs).
//! - `BRANCH-RECONCILE-TARGET-KEY-SCOPE-DISALLOWED@v2`: Condition: stage member and acceptance succeed, `payload.target()` is `FirstFinderReconcileTarget::TargetKey(target)`, and `!params.phase_action().lifecycle_action().admits_idempotency_scope(target.stage_key().execution_scope_kind())`.
//!   Decision: enforces lifecycle-action scope isolation (`Execute` -> `StageExecution | InnerFamilyCall`, `FinalizeProvisional` -> `SagaFinalizer`, `CompensateProvisional` -> `SagaCompensation`) ahead of store dispatch, boxes `FirstFinderStageReconcileSourceError::TargetKeyScopeDisallowed` inside `FirstFinderStageError::from_validated` (`ValueRefusal`, `StageAdmission`, `CorrectPlanOrFormDeclaration`, zero unconsumed inputs), and emits the error outcome `tracing` event.
//!   Dependency: `FirstFinderStageLifecycleAction::admits_idempotency_scope` from [`crate::port`] and `FirstFinderStageError::from_validated` from [`crate::error`].
//!   Outcome: returns `Err(FirstFinderStageError)` (`ValueRefusal`, opaque `MemberSource` downcastable to `FirstFinderStageReconcileSourceError`, zero unconsumed inputs).
//! - `BRANCH-RECONCILE-SCAN-STORE-FAILURE@v2`: Condition: stage member and acceptance succeed, `payload.target()` is `FirstFinderReconcileTarget::ScanBatch(scan)`, and `call_idempotency_store` (`ListLapsedRecords` on `StageLeasesAndOutcomes` with `batch_limit: params.max_records_per_pass()`) returns `Err(store_error)`.
//!   Decision: maps `store_error.disposition()` exhaustively onto `FirstFinderPreEffectDisposition` or `FirstFinderPostEffectDisposition`, preserves `store_error` unchanged as `FirstFinderStageMemberSource` (`Box::new(store_error)`) inside `FirstFinderStageError::from_validated` (`DurableJobCustody`, `ReconcileUnderExistingKey`, zero unconsumed inputs), and emits the error outcome `tracing` event.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`], and `FirstFinderStageError::from_validated` from [`crate::error`].
//!   Outcome: returns `Err(FirstFinderStageError)` preserving `IdempotencyStoreError` unchanged for reference downcasting.
//! - `BRANCH-RECONCILE-SCAN-UNEXPECTED-OUTPUT@v2`: Condition: `ListLapsedRecords` returns `Ok(output)` whose closed arm is not `IdempotencyStoreOutput::LapsedRecordsListed`, or whose `LapsedRecordsListedResponse::table_kind != IdempotencyRecordTableKind::StageLeasesAndOutcomes`.
//!   Decision: fails closed before processing entries, boxes `FirstFinderStageReconcileSourceError::UnexpectedStoreScanOutput` or `UnexpectedStoreScanTable` inside `FirstFinderStageError::from_validated` (`PreEffectFailure`, `DurableJobCustody`, `ReconcileUnderExistingKey`, zero unconsumed inputs), and emits the error outcome `tracing` event.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `FirstFinderStageError::from_validated` from [`crate::error`].
//!   Outcome: returns `Err(FirstFinderStageError)` (`PreEffectFailure`, opaque `MemberSource` downcastable to `FirstFinderStageReconcileSourceError`, zero unconsumed inputs).
//! - `BRANCH-RECONCILE-SCAN-EMPTY-BATCH@v2`: Condition: `ListLapsedRecords` returns `Ok(IdempotencyStoreOutput::LapsedRecordsListed(listed))` on `StageLeasesAndOutcomes` with `listed.entries.is_empty()`.
//!   Decision: invokes neither `ResumeStageByKey` nor `IFirstFinderStagePort::invoke`, emits `"reconcile.max_records_per_pass"` when `listed.next_cursor.is_some()`, emits the success outcome `tracing` event, and returns the empty batch report preserving `observed_at_unix_millis` and `next_cursor`.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: returns `Ok(FirstFinderStageReconcileReport)` with `records: Vec::new()`, `observed_at_unix_millis: Some(listed.observed_at_unix_millis)`, and `next_cursor: listed.next_cursor`.
//! - `BRANCH-RECONCILE-SCAN-SKIP-SCOPE-MISMATCH@v2`: Condition: during `ScanBatch`, a `LapsedRecordEntry::StageLease(summary)` narrows via `summary.stage_key.into_narrowing()` to `StageIdempotencyKeyNarrowing::Execution(exec_key)` whose `exec_key.execution_scope_kind()` is not admitted by `params.phase_action().lifecycle_action()`.
//!   Decision: skips `ResumeStageByKey` and `IFirstFinderStagePort::invoke` so keys belonging to other lifecycle scopes (for example `SagaCompensation` or `SagaFinalizer`) remain intact for their matching reconciliation pass, recording `SkippedScopeMismatch`.
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`] and `FirstFinderStageLifecycleAction::admits_idempotency_scope` from [`crate::port`].
//!   Outcome: appends `FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { stage_key: exec_key, scope_kind, lifecycle_action }` and continues the batch.
//! - `BRANCH-RECONCILE-SCAN-UNEXPECTED-SAGA-KEY@v2`: Condition: during `ScanBatch`, `listed.entries` contains `LapsedRecordEntry::SagaRun(saga_summary)` or a `LapsedRecordEntry::StageLease(summary)` whose `summary.stage_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::SagaRun(run_key)`.
//!   Decision: isolates the corrupt `SagaRun` key in the stage table without aborting healthy entries, recording `UnresolvableForEscalation` with `FirstFinderReconcileEscalationReason::UnexpectedSagaRunKey` and `FirstFinderReconcileEscalationCause::ProtocolInvariant(UnexpectedSagaRunKey)` with `recommended_recovery_action` `FirstFinderRecoveryAction::WaitForActiveLeaseOrInspectStore`, emits `"timing_policy.lease_duration_millis"` for the entry's lapsed lease, and records `disposition` `"ambiguous_in_flight_failure"` on the record outcome event.
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: appends `FirstFinderReconcileRecordOutcome::UnresolvableForEscalation` for completer escalation and continues the batch.
//! - `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-OUTPUTS@v2`: Condition: for a scope-admitted execution key (`ScanBatch` or `TargetKey`), `call_idempotency_store` (`ResumeStageByKey`) returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))` with `StageResumeDecision::SettledReplay(settled)`.
//!   Decision: observes that the stage already settled its output products without re-invoking `IFirstFinderStagePort::invoke` (`XA-03`, `FF-03`, `FF-07`), projecting `settled_fencing_token`, `settled_at_unix_millis`, `retention_expires_at_unix_millis`, and `output_slot_statuses`.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `IdempotencyOutcomeRecord::{fencing_token, settled_at_unix_millis}` from [`idempotency_store_port::declaration`].
//!   Outcome: records `FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(Box<FirstFinderSettledOutputsSummary>)`.
//! - `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-FAILURE@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_error)` whose `refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record))`.
//!   Decision: narrows `observed_record.record().envelope().clone().into_narrowing()` to `SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome)` (guaranteed by `ObservedSettlementOutcomeRecord` from [`idempotency_store_port::declaration`], with the exhaustive `OutputProducts` arm failing closed to `UnresolvableForEscalation` without panicking) and treats the settled outside-service failure as terminal without invoking `IFirstFinderStagePort::invoke` and without reconstructing any stored error (`XA-03`, `FF-05`, `FF-07`), carrying strictly data-only `ObservedSettlementOutcome`.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `ObservedSettlementOutcomeRecord::record` from [`idempotency_store_port::declaration`], and `SettlementOutcomeEnvelope::into_narrowing` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: records `FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(Box<FirstFinderSettledFailureSummary>)`.
//! - `BRANCH-RECONCILE-RESUME-SKIP-LIVE-LEASE-OR-ABSENT@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_error)` whose `refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx))` or `Some(IdempotencyStoreRefusalDetail::RecordNotFound(_))`.
//!   Decision: does not invoke `IFirstFinderStagePort::invoke` and does not escalate because either an active holder holds a live `FencingToken` lease or the record is absent/purged (`XA-03`, `FF-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `LiveLeaseConflictContext::active_fencing_token` from [`idempotency_store_port::error`].
//!   Outcome: records `SkippedLiveLeaseConflict { stage_key, active_fencing_token }` or `SkippedRecordAbsent { stage_key }`.
//! - `BRANCH-RECONCILE-RESUME-STORE-UNRESOLVABLE@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns any other `Err(store_error)` (`KeyPayloadMismatch`, `SupersededFencingToken`, `AlreadyClaimedSingleUseOutput`, `ReceiptFormRefusal`, `UnselectedIdentifier`, `LeaseLapsed`, `RecordNotSettled`, `RecordAlreadySettled`, or opaque `MemberSource`), or returns an `IdempotencyStoreOutput` arm other than `StageResumedOrReplay`.
//!   Decision: does not invoke `IFirstFinderStagePort::invoke`, maps the store refusal kind onto `FirstFinderReconcileEscalationReason` (`KeyPayloadMismatch`, `SupersededFencingToken`, `AlreadyClaimedSingleUseOutput`, `StoreResumeFailure`, or `UnexpectedStoreOutputArm`) and safe `FirstFinderRecoveryAction`, and preserves `store_error` intact inside `FirstFinderReconcileEscalationCause::StoreError` (or `ProtocolInvariant(UnexpectedStoreOutputArm)`); the record outcome event's `disposition` is `store_error.disposition()` for a `StoreError` cause and `"ambiguous_in_flight_failure"` for `UnexpectedStoreOutputArm`.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `IdempotencyStoreError::{disposition, refusal_kind, refusal_detail}` from [`idempotency_store_port::error`].
//!   Outcome: records `FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box<FirstFinderUnresolvableRecord>)`.
//! - `BRANCH-RECONCILE-STAGE-CONCURRENT-LIVE-LEASE-OR-REPLAYED-FAILURE@v2`: Condition: `ResumeStageByKey` returns `StageResumeDecision::ReclaimedInFlight(resumed)` (emitting the `"timing_policy.lease_duration_millis"` event and dropping reconstructed `in_flight_custody_slots` so secret buffers zeroize while durable custody remains in the store), `IFirstFinderStagePort::invoke` is called with `FirstFinderStagePortParams::from_validated` and key-only `FirstFinderStageInvocationEnvelope::ResumeByKey` carrying `fencing_token: Some(resumed.active_fencing_token)`, `expected_input_fingerprint: Some(resumed.recorded_fingerprint.composite_fingerprint())`, and `last_observed_checkpoint`, and `invoke` returns `Err(stage_error)` with `FirstFinderStageRefusalDetail::LiveLeaseConflict { active_fencing_token, .. }` or `FirstFinderStageRefusalDetail::ReplayedFailure { outcome }`.
//!   Decision: classifies the concurrent lease takeover as `SkippedLiveLeaseConflict` or the settled outside-service failure as data-only `AlreadySettledObservedFailure` without raising an operator escalation (`XA-03`, `FF-03`, `FF-05`, `FF-07`).
//!   Dependency: `IFirstFinderStagePort::invoke` from [`crate::port`] and `FirstFinderStageError::refusal_detail` from [`crate::error`].
//!   Outcome: records `SkippedLiveLeaseConflict { stage_key, active_fencing_token }` or `AlreadySettledObservedFailure(Box<FirstFinderSettledFailureSummary>)`.
//! - `BRANCH-RECONCILE-STAGE-PORT-UNRESOLVABLE@v2`: Condition: `ResumeStageByKey` returns `ReclaimedInFlight(resumed)` and `IFirstFinderStagePort::invoke` returns any other `Err(stage_error)` (`AmbiguousInFlightFailure`, `SettledPostEffectFailure`, `PreEffectFailure`, `ValueRefusal`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `ReceiptFormRefusal`, or opaque `MemberSource`).
//!   Decision: maps `stage_error.refusal_detail()` onto `FirstFinderReconcileEscalationReason` (`KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, or `StagePortFailure`), preserves `stage_error` unchanged inside `FirstFinderReconcileEscalationCause::StageError` alongside its `disposition()`, `failed_capability()`, and `recovery_action()`, and records the unresolvable entry for completer escalation (`XA-03`, `FF-03` to `FF-07`).
//!   Dependency: `IFirstFinderStagePort::invoke` from [`crate::port`] and `FirstFinderStageError::{disposition, failed_capability, recovery_action, refusal_detail}` from [`crate::error`].
//!   Outcome: records `FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box<FirstFinderUnresolvableRecord>)`.
//! - `BRANCH-RECONCILE-STAGE-OUTPUT-CONFORMANCE-VIOLATION@v2`: Condition: `IFirstFinderStagePort::invoke` returns `Ok(stage_output)` where `stage_output` is `FirstFinderStageOutput::ForegroundCasServed(_)`, `stage_output.output_form()` disagrees with `accepted_output_forms.bootstrap_completed()` (for `BootstrapCompleted`) or `accepted_output_forms.bootstrap_checkpoint_recorded()` (for `BootstrapCheckpointRecorded`), or `BootstrapCheckpointRecorded` carries an `idempotency_key()` or `fencing_token()` disagreeing with `(exec_key, resumed.active_fencing_token)`.
//!   Decision: refuses non-conformant post-invoke stage output fail-closed and flags the record for operator escalation rather than reporting reconciliation as succeeded (`XA-03`, `FF-03` to `FF-07`), with `disposition` `"ambiguous_in_flight_failure"` on the record outcome event.
//!   Dependency: `FirstFinderStageOutput::output_form` and `BootstrapCheckpointRecordedOutput::{idempotency_key, fencing_token}` from [`crate::port`], and `FirstFinderStageAcceptedOutputForms::{bootstrap_completed, bootstrap_checkpoint_recorded}` from [`crate::acceptance`].
//!   Outcome: records `FirstFinderReconcileRecordOutcome::UnresolvableForEscalation` with `FirstFinderReconcileEscalationReason::PostInvokeOutputConformance` and `FirstFinderReconcileEscalationCause::ProtocolInvariant(PostInvokeOutputConformance)`.
//! - `BRANCH-RECONCILE-STAGE-COMPLETED-OR-CHECKPOINTED@v2`: Condition: `ResumeStageByKey` returns `ReclaimedInFlight(resumed)` and `IFirstFinderStagePort::invoke` returns conformant `Ok(FirstFinderStageOutput::BootstrapCompleted(_))` (matching `accepted_output_forms.bootstrap_completed()` across `FF-04`–`FF-07` deployment, escrow race disposition, custody handover state, persistent seeding, and self-grant) or `Ok(FirstFinderStageOutput::BootstrapCheckpointRecorded(_))` (matching `accepted_output_forms.bootstrap_checkpoint_recorded()`, `exec_key`, and `resumed.active_fencing_token` across `FF-03` and `FF-07`).
//!   Decision: records `FirstFinderReconcileRecordOutcome::Reconciled(Box<FirstFinderReconciledRecord>)`, emits `"reconcile.max_records_per_pass"` when a `ScanBatch` pass reaches `params.max_records_per_pass()` or returns `next_cursor.is_some()`, emits the success outcome `tracing` event, and returns the completed report (`XA-03`, `FF-03` to `FF-07`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IFirstFinderStagePort::invoke` from [`crate::port`], `FirstFinderStageAcceptedOutputForms` from [`crate::acceptance`].
//!   Outcome: resolves to `Ok(FirstFinderStageReconcileReport)`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod dispatch;
mod dispatch_classify;
mod identifiers;
mod identifiers_outcomes;
mod inputs;
mod instrumentation;
mod interface;
mod interface_errors;
mod interface_identifiers;
mod interface_inputs;
mod interface_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
mod outcomes_and_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_identifiers_and_params;
#[cfg(test)]
mod test_params_and_diagnostics;
#[cfg(test)]
mod test_reconcile_prechecks_and_scan;
#[cfg(test)]
mod test_reconcile_resume_and_stage;
#[cfg(test)]
mod test_reconcile_scan;
#[cfg(test)]
mod test_reconcile_stage;
#[cfg(test)]
mod test_reconcile_stage_output;
#[cfg(test)]
mod test_stateful_substitute_and_tracing;

pub use self::interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::*;

use tracing::Instrument;

/// Sole lapsed-lease reconciliation entrypoint for `first-finder-stage-port` across bounded `ListLapsedRecords` batch scans (`ScanBatch`) and targeted single-key recovery (`TargetKey`) over the five asynchronous durable bootstrap phases (`XA-03`, `FF-03` to `FF-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-RECONCILE-UNSELECTED-STAGE-MEMBER
/// // Contract: reconcile_first_finder_stage matches ReconcileFirstFinderStageFn, runs inside a Send future, and refuses unselected stage members with ValueRefusal + UnselectedIdentifier ahead of store or port dispatch.
/// // Arrange: empty FirstFinderStageReconcileDeps, validated FirstFinderStageReconcileParams targeting Bootstrap, and a ScanBatch FirstFinderStageReconcilePayload.
/// // Act: call reconcile_first_finder_stage through ReconcileFirstFinderStageFn and poll the ready Send future once.
/// // Assert: resolves to whole expected Err(FirstFinderStageError) with ValueRefusal, RegistryDeploymentAllocation, StageAdmission, CorrectPlanOrFormDeclaration, and UnselectedIdentifier(Bootstrap).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::num::NonZeroU64;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use first_finder_stage_port::acceptance::{
///     FirstFinderStageCollaboratorSet, FirstFinderStageFinalityWiring,
///     FirstFinderStageInputFormBundle,
/// };
/// use first_finder_stage_port::declaration::{
///     FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderStageIdentifier,
///     FirstFinderStageMemberDeclaration, FirstFinderStagePlanParameters,
///     FirstFinderStagePlanParametersConstructorParams, MAX_FIRST_FINDER_TARBALL_BYTES,
/// };
/// use first_finder_stage_port::error::{
///     FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageError,
///     FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
///     FirstFinderValueRefusalDetail,
/// };
/// use first_finder_stage_port::port::FirstFinderStageLifecycleAction;
/// use first_finder_stage_port::reconcile::{
///     FirstFinderDurablePhaseAction, FirstFinderDurablePhaseActionConstructorParams,
///     FirstFinderReconcileScanBatchTarget, FirstFinderReconcileTarget,
///     FirstFinderStageReconcileDeps, FirstFinderStageReconcileNonZeroPayloadParams,
///     FirstFinderStageReconcileParams, FirstFinderStageReconcileParamsConstructorParams,
///     FirstFinderStageReconcilePayload, ReconcileFirstFinderStageFn,
///     reconcile_first_finder_stage,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     ObservedSettlementOutcomeFormParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let fn_ptr: ReconcileFirstFinderStageFn = reconcile_first_finder_stage;
/// let deps = FirstFinderStageReconcileDeps {
///     stage_members: BTreeMap::new(),
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let decl = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
/// let input_forms = FirstFinderStageInputFormBundle {
///     foreground_ingest: *decl
///         .accepted_foreground_ingest_forms()
///         .first()
///         .ok_or("missing foreground ingest form")?,
///     deployment_bootstrap: *decl
///         .accepted_deployment_bootstrap_forms()
///         .first()
///         .ok_or("missing deployment bootstrap form")?,
///     escrow_kem_and_delivery: *decl
///         .accepted_escrow_kem_and_delivery_forms()
///         .first()
///         .ok_or("missing escrow kem form")?,
///     registration_and_seeding: *decl
///         .accepted_registration_and_seeding_forms()
///         .first()
///         .ok_or("missing registration form")?,
/// };
/// let stage_plan_parameters = FirstFinderStagePlanParameters::try_new(
///     FirstFinderStagePlanParametersConstructorParams {
///         origin: FirstFinderBootstrapOrigin::DirectOnMiss,
///         compatibility_statement_form:
///             CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         min_settlement_tier: SettlementTierIdentifier::Hard,
///         require_self_grant_on_completion: true,
///         require_persistent_seeding_on_completion: true,
///         max_tarball_bytes: MAX_FIRST_FINDER_TARBALL_BYTES,
///     },
/// )?;
/// let store_call_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "stage.first_finder.reconcile".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///         additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::ListLapsedRecords]),
///     }),
/// };
/// let phase_action = FirstFinderDurablePhaseAction::try_new(
///     FirstFinderDurablePhaseActionConstructorParams {
///         target_phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
///         lifecycle_action: FirstFinderStageLifecycleAction::Execute,
///     },
/// )?;
/// let params = FirstFinderStageReconcileParams::try_new(
///     FirstFinderStageReconcileParamsConstructorParams {
///         stage_member: FirstFinderStageIdentifier::Bootstrap,
///         stage_plan_parameters,
///         phase_action,
///         input_forms,
///         collaborators: FirstFinderStageCollaboratorSet::canonical_bootstrap(),
///         finality_wiring: FirstFinderStageFinalityWiring {
///             compensable_finalizer_wired: true,
///             compensable_compensation_wired: true,
///             lease_fenced_reconciliation_wired: true,
///             upstream_non_compensable_irreversible_stage_present: false,
///             downstream_refusal_capable_stage_after_terminal: false,
///         },
///         store_call_params,
///         expected_outcome_form: IdempotencyOutcomeRecordForm::from_observed_settlement_form(
///             ObservedSettlementOutcomeFormParams {
///                 minimum_record_version: SettlementOutcomeRecordVersion::V1,
///                 allowed_fact_kind: None,
///             },
///         ),
///         max_records_per_pass: 16,
///     },
/// )?;
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = FirstFinderStageReconcilePayload::from_nonzero_start(
///     FirstFinderStageReconcileNonZeroPayloadParams {
///         run_key,
///         call_started_at_unix_millis: NonZeroU64::MIN,
///         target: FirstFinderReconcileTarget::ScanBatch(Box::new(
///             FirstFinderReconcileScanBatchTarget {
///                 resume_after_key: None,
///                 filter: None,
///                 last_observed_checkpoint: None,
///             },
///         )),
///     },
/// );
///
/// // Act
/// let mut fut = fn_ptr(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("ready refusal future unexpectedly pending".into()),
/// };
///
/// // Assert
/// let err = match outcome {
///     Err(err) => err,
///     Ok(_) => return Err("expected UnselectedIdentifier refusal".into()),
/// };
/// let expected = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
///     phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
///     failed_capability: FirstFinderFailedCapability::StageAdmission,
///     recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
///     payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
///         detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
///             identifier: FirstFinderStageIdentifier::Bootstrap,
///         },
///         unconsumed_inputs: None,
///     },
/// });
/// assert_eq!(err, expected);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn reconcile_first_finder_stage<'a>(
    deps: &'a FirstFinderStageReconcileDeps,
    params: FirstFinderStageReconcileParams,
    payload: FirstFinderStageReconcilePayload,
) -> FirstFinderStageReconcileFuture<'a> {
    let span = instrumentation::build_reconcile_span(&params, &payload);
    Box::pin(dispatch::execute_first_finder_stage_reconcile(deps, params, payload).instrument(span))
}
