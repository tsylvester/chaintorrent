//! `Send`-future `ILifecyclePort` adapter over private Windows Task Scheduler management, [`filesystem_port::call`], and [`idempotency_store_port::call`] with single-instance lock custody, lease-fenced reconciliation, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Cross-references internal folders [`crate::settings`], [`crate::declaration`], and [`crate::error`], shared products [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`], and port modules [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`lifecycle_port::port`], [`lifecycle_port::acceptance`], [`lifecycle_port::call`], and [`lifecycle_port::reconcile`].
//!
//! This plan-only adapter folder implements `ILifecyclePort` from [`lifecycle_port::port`] for `LifecycleIdentifier::ScheduledTask` (`LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::UserPersistent`, `LifecycleLockScope::UserPrincipalSingleInstance`, `Compensable` and `Resumable` finality modes) with zero `Default`, `Arc`, `Rc`, or `unsafe` obligations on its owned surface and zero `bench.rs`.
//! All Windows Task Scheduler COM, Win32, XML task-definition, and user-session supervisor handles remain strictly private to this folder; every external call crosses `ILifecyclePort::invoke` exclusively through [`lifecycle_port::declaration`] boundary products and [`lifecycle_port::error`] (`LifecycleError`), delegating lock-file persistence to [`filesystem_port::call`] under `FilesystemHolderScope::ServiceLifecycleStore` and lease-fenced custody to [`idempotency_store_port::call`].
//! Verified in `#[cfg(test)]` / `test-support` against `run_lifecycle_producer_contract` and `run_lifecycle_consumer_contract` from [`lifecycle_port::call`], `run_lifecycle_port_contract` from `lifecycle_port::port_substitute`, `filesystem_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture` with zero production dependency on `telemetry-capture` and zero local `tracing::Subscriber`.
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//! - `XA-03@v2`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Canonical instrumentation target, deduplication-label, and lock-file framing constants:
//!   - `SCHEDULED_TASK_TRACING_TARGET: &str = "adapter_lifecycle_scheduled_task::adapter"` (sole `tracing` span and event target asserted through `telemetry_capture::capture` in `#[cfg(test)]`).
//!   - `SCHEDULED_TASK_DEDUP_PREFIX: &str = "chaintorrent.adapter-lifecycle-scheduled-task.v1"` (framing `ServiceDeduplicationIdentity::HostResource` labels `"<prefix>:<host_platform>:<privilege_scope>:<lock_scope>:<target_kind>:<unit_name>"` strictly within `1..=MAX_LOCAL_DEDUPLICATION_LABEL_BYTES` (`512`) from [`idempotency_store_port::declaration`]).
//!   - `SCHEDULED_TASK_LOCK_FILE_SUFFIX: &str = ".lock"` (forming single-segment `ScopedRelativePath` lock filenames `<unit_name>.lock` under `FilesystemHolderScope::ServiceLifecycleStore` within `MAX_PATH_SEGMENT_BYTE_LENGTH` from [`filesystem_port::declaration`], anchored beneath `ScheduledTaskLifecycleSettings::lock_root()` from [`crate::settings`]).
//! - Distinct pre-run adapter construction refusal `ScheduledTaskAdapterSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, separate from `ScheduledTaskSettingsError`, `ScheduledTaskLifecycleError`, and `LifecycleError`):
//!   - `FilesystemScopeMismatch { actual_scope: FilesystemHolderScope }` (refusing any `FilesystemDeclaration` from [`filesystem_port::declaration`] whose `holder_scope()` differs from `FilesystemHolderScope::ServiceLifecycleStore`).
//!   - `FilesystemComposition(FilesystemCompositionRefusal)` (preserving `FilesystemCompositionRefusal` from [`filesystem_port::acceptance`] unchanged via `Error::source` when the bound filesystem member omits required `ServiceLifecycleStore` operations, `NamedRelativeEntry`/`RootDirectory` path forms, `FileReadWrite`/`DirectoryExclusive` permissions, or `Compensable`/`Resumable` finality).
//!   - `UnregisteredIdempotencyStoreMember { identifier: IdempotencyStoreIdentifier }` (refusing missing or miskeyed `store_call_params.identifier` inside `IdempotencyStoreCallDeps::members` from [`idempotency_store_port::call`]).
//!   - `IdempotencyStoreComposition(IdempotencyStoreCompositionRefusal)` (preserving `IdempotencyStoreCompositionRefusal` from [`idempotency_store_port::acceptance`] unchanged via `Error::source` when the bound store member rejects required `AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`, or `ListLapsedRecords` operations on `IdempotencyRecordTableKind::StageLeasesAndOutcomes`).
//!   - `InvalidFingerprintDigestKeyLength { actual_byte_length: usize, max_byte_length: usize }` (refusing empty or `> MAX_DIGEST_KEY_BYTE_LENGTH` (`1_024`) `fingerprint_digest_key` wrappers from [`boundary_wrappers::secret_wrapper`]).
//!   - `FingerprintContextExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }` (refusing `fingerprint_context` slices exceeding `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES` (`32_768`) from [`lifecycle_port::declaration`]).
//! - Constructor parameter record, return alias, and adapter class `ScheduledTaskLifecycleAdapter` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Default`, zero `Arc`/`Rc` self-wrapping, metadata-only `Debug` rendering admitted `settings`, static `declaration`, `filesystem_declaration`, `store_call_params`, and `SecretWrapper` form descriptors alone without exposing private supervisor handles or raw secret bytes):
//!   - `ScheduledTaskLifecycleAdapterConstructorParams { pub settings: ScheduledTaskLifecycleSettings, pub filesystem_declaration: FilesystemDeclaration, pub filesystem_port: BoxedFilesystemPort, pub idempotency_store: IdempotencyStoreCallDeps, pub store_call_params: IdempotencyStoreCallParams, pub fingerprint_secret: SecretWrapper, pub fingerprint_digest_key: SecretWrapper, pub fingerprint_context: Vec<u8> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, descriptor-only `Debug`, zero `Default`, holding strictly the collaborators called by the adapter).
//!   - `ScheduledTaskLifecycleAdapterTryNewReturn = Result<ScheduledTaskLifecycleAdapter, ScheduledTaskAdapterSetupError>`.
//!   - `ScheduledTaskLifecycleAdapter::try_new(params: ScheduledTaskLifecycleAdapterConstructorParams) -> ScheduledTaskLifecycleAdapterTryNewReturn`:
//!     Validates `FilesystemHolderScope::ServiceLifecycleStore` confinement and required filesystem operations via `accept_filesystem_stage` from [`filesystem_port::acceptance`], validates `store_call_params` registration and required stage-lease operations via `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`], validates `fingerprint_digest_key` and `fingerprint_context` bounds, derives the static `LifecycleMemberDeclaration` once via `declare_scheduled_task_lifecycle` from [`crate::declaration`], and binds the private Windows Task Scheduler supervisor driver scoped strictly to `(settings.task_folder_prefix(), settings.task_name(), settings.lock_root())`.
//!   - Non-consuming read-only accessors: `settings(&self) -> &ScheduledTaskLifecycleSettings`, `declaration(&self) -> &LifecycleMemberDeclaration`, `filesystem_declaration(&self) -> &FilesystemDeclaration`, and `store_call_params(&self) -> &IdempotencyStoreCallParams`.
//!   - Cohesive `ILifecyclePort` implementation (`impl ILifecyclePort for ScheduledTaskLifecycleAdapter`):
//!     - Implements `fn invoke<'a>(&'a self, params: LifecyclePortParams, payload: LifecyclePayload) -> LifecycleCallFuture<'a>` returning a heap-allocated `Send` future borrowing `&'a self` across `.await` points with zero lock guards or borrowed cells held across `.await`, zero blocking OS calls on async executor threads, and cancel safety across pre-custody and post-custody await boundaries.
//!     - Rationale: owning `filesystem_declaration` and `BoxedFilesystemPort` directly lets each invocation assemble a stack-local `CallFilesystemDeps<'_>` for [`filesystem_port::call`] without `Arc` sharing, while deriving `LifecycleMemberDeclaration` once at construction guarantees every pre-decode `accept_lifecycle` check enforces the exact static Windows `UserPersistent` / `UserPrincipalSingleInstance` declaration from [`crate::declaration`].
//! - Direct secret-free adapter instrumentation (`RO-04`, `RO-05@v2`, `XA-04`):
//!   - Every `ILifecyclePort::invoke` call runs inside a `tracing::info_span!` (target `SCHEDULED_TASK_TRACING_TARGET`) carrying closed identifiers alone: `member` (`"scheduled_task"`), `host_platform` (`"windows"`), `privilege_scope` (`"user_persistent"`), `lock_scope` (`"user_principal_single_instance"`), `operation`, `execution_scope`, and `envelope_kind` (`"fresh"` or `"resume_by_key"`).
//!   - Every inner call into [`filesystem_port::call`] (`call_filesystem`) and [`idempotency_store_port::call`] (`call_idempotency_store`) executes inside a child `tracing::info_span!` naming the inner port family (`"filesystem"` or `"idempotency_store"`), inner member identifier, and inner operation kind.
//!   - Every outcome emits a structured `tracing` event inside that span carrying `outcome = "ok"` with closed `LifecycleOutcomeFormDescriptor` identifiers on success, or `outcome = "err"`, `disposition`, `cause_kind`, `refusal_detail` or `source_kind`, and `recovery_action` rendered strictly as canonical `.name()` identifiers and form descriptors on error (zero raw single-use nonces, zero secret bytes).
//!   - Every elapsed supervisor deadline (`supervisor_deadline_millis`), bounded transient retry (`max_retry_attempts`, `initial_retry_backoff_millis`, `max_retry_backoff_millis`), reached retry ceiling, and lapsed lease emits a structured `tracing` event naming the governing `ScheduledTaskSettingsField::name()` setting from [`crate::settings`].
//!   - Zero duration measurement, storage, or reporting: the adapter invokes no `Instant::now()`, `.elapsed()`, `duration_millis`, or `duration_micros`; the collector timestamps span starts and events, and durations are calculated by readers.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for `ScheduledTaskLifecycleAdapterConstructorParams` and `ScheduledTaskLifecycleAdapter` (composing `build_scheduled_task_lifecycle_settings` from [`crate::settings`], `filesystem_port::port_substitute`, and `idempotency_store_port::port_substitute`, with zero mock variants added to `LifecycleIdentifier`).
//!   - Deterministic in-process Windows Task Scheduler fixture subject factory implementing `ILifecyclePortContractSubjectFactory`, `ILifecyclePortContractClock`, and `ILifecyclePortContractFaultInjector` from `lifecycle_port::port_substitute` across all eight `LifecyclePortContractFaultMode` postures so `src/adapter/test.rs` executes `run_lifecycle_producer_contract` ([`lifecycle_port::call`]), `run_lifecycle_consumer_contract` ([`lifecycle_port::call`]), `run_lifecycle_port_contract` (`lifecycle_port::port_substitute`), and `telemetry_capture::capture::arm` instrumentation proofs without live Windows Task Scheduler privileges.
//!
//! Branches (`ScheduledTaskLifecycleAdapter::try_new`, accessors, `Debug`, and `ScheduledTaskAdapterSetupError`):
//! - `BRANCH-ADAPTER-SETUP-FILESYSTEM-REFUSAL`:
//!   Condition: `params.filesystem_declaration.holder_scope() != FilesystemHolderScope::ServiceLifecycleStore`, or `accept_filesystem_stage` from [`filesystem_port::acceptance`] rejects any required `ServiceLifecycleStore` lock-file operation (`EnsureScopedDirectory`, `ReadCommittedEntry`, `AtomicTempThenRenameWrite`, `RemoveScopedEntry`) against `params.filesystem_declaration`.
//!   Decision: enforces holder-scoped least authority confining lock persistence strictly to `ServiceLifecycleStore` ahead of constructing the adapter.
//!   Dependency: `FilesystemDeclaration::holder_scope` from [`filesystem_port::declaration`] and `accept_filesystem_stage` from [`filesystem_port::acceptance`].
//!   Outcome: returns `Err(ScheduledTaskAdapterSetupError::FilesystemScopeMismatch { actual_scope })` or `Err(ScheduledTaskAdapterSetupError::FilesystemComposition(refusal))`.
//! - `BRANCH-ADAPTER-SETUP-IDEMPOTENCY-STORE-REFUSAL`:
//!   Condition: filesystem validation passes, and either `params.idempotency_store.members.get(&params.store_call_params.identifier)` is `None` or miskeyed against `declaration.identifier()`, or `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`] rejects required stage-lease operations (`AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`, `ListLapsedRecords` on `IdempotencyRecordTableKind::StageLeasesAndOutcomes`) against `(store_declaration, params.store_call_params.plan_params)`.
//!   Decision: verifies backing `idempotency-store-port` member registration and stage-lease admission ahead of constructing the adapter.
//!   Dependency: `BTreeMap::get`, `IdempotencyStoreDeclaration::identifier` from [`idempotency_store_port::declaration`], and `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Err(ScheduledTaskAdapterSetupError::UnregisteredIdempotencyStoreMember { identifier })` or `Err(ScheduledTaskAdapterSetupError::IdempotencyStoreComposition(refusal))`.
//! - `BRANCH-ADAPTER-SETUP-FINGERPRINT-BOUNDS-REFUSAL`:
//!   Condition: filesystem and idempotency-store validations pass, and either `params.fingerprint_digest_key.expose_secret_bytes().len()` is `0` or exceeds `MAX_DIGEST_KEY_BYTE_LENGTH` (`1_024`) from [`boundary_wrappers::secret_wrapper`], or `params.fingerprint_context.len() > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES` (`32_768`) from [`lifecycle_port::declaration`].
//!   Decision: rejects empty or oversized `KMAC256` fingerprint key or context material ahead of sealing the adapter.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(ScheduledTaskAdapterSetupError::InvalidFingerprintDigestKeyLength { actual_byte_length, max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH })` or `Err(ScheduledTaskAdapterSetupError::FingerprintContextExceedsMaximum { actual_byte_length, max_byte_length: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-ADAPTER-SETUP-VALID-AND-PROJECTIONS`:
//!   Condition: filesystem scope and operations, idempotency-store member and stage-lease operations, and fingerprint key/context bounds all validate.
//!   Decision: derives the static `LifecycleMemberDeclaration` via `declare_scheduled_task_lifecycle` from [`crate::declaration`], binds the private Windows Task Scheduler driver to `params.settings`, seals `ScheduledTaskLifecycleAdapter`, and exposes non-consuming `settings`, `declaration`, `filesystem_declaration`, and `store_call_params` borrows.
//!   Dependency: `declare_scheduled_task_lifecycle` from [`crate::declaration`], `accept_filesystem_stage`, and `accept_idempotency_store_forms`.
//!   Outcome: returns `Ok(ScheduledTaskLifecycleAdapter)` with exact metadata accessors.
//! - `BRANCH-ADAPTER-DEBUG-AND-SETUP-ERROR-DIAGNOSTICS`:
//!   Condition: `ScheduledTaskLifecycleAdapter`, `ScheduledTaskLifecycleAdapterConstructorParams`, or `ScheduledTaskAdapterSetupError` is formatted via `Debug` or `Display`, or `ScheduledTaskAdapterSetupError::source` is queried.
//!   Decision: `Debug` renders closed identifiers, `ScheduledTaskLifecycleSettings`, `LifecycleMemberDeclaration`, `SecretWrapper::form_descriptor`, and `fingerprint_context.len()` without reading raw secret bytes or private OS handles; `Display` writes secret-free canonical messages; `Error::source` delegates to `Some(refusal)` on `FilesystemComposition` and `IdempotencyStoreComposition` and returns `None` on local variants.
//!   Dependency: `SecretWrapper::form_descriptor`, `FilesystemHolderScope::name`, `IdempotencyStoreIdentifier::name`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: emits secret-free metadata-only diagnostics and accurate `Error::source` delegation.
//!
//! Branches (`ILifecyclePort::invoke` — pre-custody acceptance, execution-scope, and receipt decoding with single-use move recovery):
//! - `BRANCH-INVOKE-PRE-CUSTODY-ACCEPTANCE-REFUSAL`:
//!   Condition: inside the `SCHEDULED_TASK_TRACING_TARGET` span, `accept_lifecycle` from [`lifecycle_port::acceptance`] over `(&self.declaration, params.plan_params)` and the envelope's form descriptors (`input.input_forms()` and `input.authorization.as_ref().map(SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor)` on `Fresh`, or `params.plan_params.expected_input_forms()` and the planned single-use descriptor on `ResumeByKey`) returns `Err(composition_refusal)`.
//!   Decision: refuses cross-platform, non-`UserPersistent`, non-`UserPrincipalSingleInstance`, unaccepted command/authorization slot, or `SecretCustodyClass::MemoryOnly` single-use forms ahead of receipt decoding without consuming move-only `SingleUseLifecycleAuthorizationProduct`, mapping `composition_refusal.refused_input_slot()` onto `LifecycleReceiptSlot`, emitting a structured `outcome = "err"` event, and returning `LifecycleError::new` (`PreCustodyRefusal`, `ValueRefusal`, `ReceiptFormRefusal { expected_slot }`).
//!   Dependency: `accept_lifecycle` and `LifecycleCompositionRefusal::refused_input_slot` from [`lifecycle_port::acceptance`], `LifecycleReceiptSlot::from_input_slot` and `LifecycleError::new` from [`lifecycle_port::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`ValueRefusal`, `ReceiptFormRefusal`, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct` by move).
//! - `BRANCH-INVOKE-EXECUTION-SCOPE-OR-INSPECTION-RESUME-REFUSAL`:
//!   Condition: `accept_lifecycle` returns `Ok(accepted_forms)`, and either `!accepted_forms.admitted_execution_scopes.contains(&payload.idempotency_key.execution_scope_kind())` or (`!params.plan_params.is_irreversible_effect()` and `payload.envelope` is `LifecycleInvocationEnvelope::ResumeByKey`).
//!   Decision: refuses mismatched `ExecutionIdempotencyScopeKind` (requiring `SagaFinalizer` on `FinalizeService`, `SagaCompensation` on `CompensateService`, and `StageExecution`/`InnerFamilyCall` on inspections and primary mutations) or `ResumeByKey` on read-only `InspectLock`/`InspectService` ahead of decoding or store calls, emitting a structured `outcome = "err"` event and preserving any `SingleUseLifecycleAuthorizationProduct` unconsumed by move.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `LifecycleStagePlanParams::is_irreversible_effect` from [`lifecycle_port::declaration`], `ScheduledTaskLifecycleError::new` and `into_lifecycle_error` from [`crate::error`], and `tracing` event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`ValueRefusal`, carrying `ScheduledTaskLifecycleError` as opaque `MemberSource` and any unconsumed `SingleUseLifecycleAuthorizationProduct` by move).
//! - `BRANCH-INVOKE-RECEIPT-DECODE-OR-SLOT-RELATION-REFUSAL`:
//!   Condition: acceptance and execution-scope checks pass on `LifecycleInvocationEnvelope::Fresh(input)`, and either `input.command.decode_receipt` under `accepted_forms.accepted_command_form` fails, or `input.authorization` is `Some(ref auth)` and `auth.decode_receipt` under `LifecycleAuthorizationReceiptParams` (enforcing `LifecycleExpectedCommandRelation` when `accepted_forms.enforced_slot_relation` is `Some(MatchingPrincipalUnitAndFencingFloor)`) fails.
//!   Decision: validates canonical `V1` wire framing, unit-name syntax, bounded lease TTL and deadline, `PrincipalId`/`CompatibilitySuiteId`/`MerkleRootProduct` wrappers, and cross-slot `(principal, unit_name, minimum_fencing_token)` relation without consuming `SingleUseLifecycleAuthorizationProduct`, emitting a structured `outcome = "err"` event and returning `ScheduledTaskLifecycleError` (`PreCustodySupervisor`, `ValueRefusal`, `TaskDefinitionRejected`, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct` by move) converted via `into_lifecycle_error`.
//!   Dependency: `LifecycleCommandProduct::decode_receipt` and `SingleUseLifecycleAuthorizationProduct::decode_receipt` from [`lifecycle_port::declaration`], `ScheduledTaskLifecycleError::new` and `into_lifecycle_error` from [`crate::error`], and `tracing` event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`ValueRefusal`, opaque `ScheduledTaskLifecycleError`, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct` by move).
//!
//! Branches (`ILifecyclePort::invoke` — read-only inspections `InspectLock` and `InspectService`):
//! - `BRANCH-INVOKE-INSPECT-LOCK-SUCCESS`:
//!   Condition: pre-custody acceptance, execution-scope, and `Fresh` receipt decoding succeed for `LifecycleOperationKind::InspectLock`.
//!   Decision: computes `effective_deadline_millis = self.settings.supervisor_deadline_millis().min(command.operation_deadline_millis)` and probes `<unit_name>.lock` under `FilesystemHolderScope::ServiceLifecycleStore` via `call_filesystem` (`ReadCommittedEntry`, `ReportAbsent`) inside a child `"filesystem"` span, classifies `LifecycleLockStatus` (`HeldByCaller`, `Unlocked`, or `HeldByOtherInstance` accounting for TTL expiry), encodes `LifecycleOutcomeProduct::try_new` under `accepted_forms.computed_outcome_form`, and emits a structured `outcome = "ok"` event with zero measured duration.
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `LifecycleOutcomeProduct::try_new` from [`lifecycle_port::declaration`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })`.
//! - `BRANCH-INVOKE-INSPECT-SERVICE-SUCCESS`:
//!   Condition: pre-custody acceptance, execution-scope, and `Fresh` receipt decoding succeed for `LifecycleOperationKind::InspectService`.
//!   Decision: queries the private Windows Task Scheduler task under `(settings.task_folder_prefix(), command.service_unit_id)` within `effective_deadline_millis = self.settings.supervisor_deadline_millis().min(command.operation_deadline_millis)` using `tokio::time::timeout`, retrying transient supervisor faults up to `settings.max_retry_attempts()` with bounded exponential backoff in `settings.initial_retry_backoff_millis()..=settings.max_retry_backoff_millis()` via `tokio::time::sleep` (emitting a structured retry event naming `"max_retry_attempts"` and `"initial_retry_backoff_millis"` / `"max_retry_backoff_millis"` on each retry), encodes `LifecycleOutcomeProduct::try_new` under `accepted_forms.computed_outcome_form` (binding `MerkleRootForm::PlaintextPublic` `CtMerkle512Root` on installed tasks and `None` on `NotInstalled`), and emits a structured `outcome = "ok"` event.
//!   Dependency: private Windows Task Scheduler supervisor backend, `tokio::time::{timeout, sleep}`, `LifecycleOutcomeProduct::try_new` from [`lifecycle_port::declaration`], and `tracing` event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })`.
//! - `BRANCH-INVOKE-INSPECT-FAILURE-OR-DEADLINE-ELAPSED`:
//!   Condition: `InspectLock` fails in `call_filesystem`, or `InspectService` exhausts `max_retry_attempts` on a transient supervisor fault, hits `effective_deadline_millis` expiry, or encounters a non-retryable Task Scheduler fault (`SupervisorUnavailable`, `PrivilegeScopeDenied`, `SupervisorProtocolFault`).
//!   Decision: emits a structured deadline or retry-exhaustion event naming `"supervisor_deadline_millis"` or `"max_retry_attempts"`, preserves any inner `FilesystemError` unchanged in `ScheduledTaskErrorSpec::PreCustodyFilesystem` or classifies local supervisor faults in `ScheduledTaskErrorSpec::PreCustodySupervisor`, emits the structured `outcome = "err"` event, and converts via `into_lifecycle_error`.
//!   Dependency: `call_filesystem`, `ScheduledTaskLifecycleError::new` and `into_lifecycle_error` from [`crate::error`], and `tracing` event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`PreEffectFailure` or `ValueRefusal`, opaque `ScheduledTaskLifecycleError` preserving any inner `FilesystemError` in `Error::source`, `unconsumed_authorization: None`).
//!
//! Branches (`ILifecyclePort::invoke` — durable pre-effect custody acquisition, replay, and key-resume):
//! - `BRANCH-INVOKE-MUTATION-SETTLED-REPLAY`:
//!   Condition: on any irreversible `PrimaryMutation` or `SagaCompletion` (`Fresh` or `ResumeByKey`), `call_idempotency_store` (`AcquireStageLease` on `Fresh` or `ResumeStageByKey` on `ResumeByKey`, inside a child `"idempotency_store"` span) returns `StageLeaseAcquisitionDecision::SettledReplay` / `StageResumeDecision::SettledReplay` with `OutputProducts`, or returns `Err(store_error)` carrying `IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record)`.
//!   Decision: on `OutputProducts`, restores `LifecycleOutcomeProduct` via `LifecycleOutcomeProduct::decode_from_outcome_slot` under `accepted_forms.computed_outcome_form`, emits `outcome = "ok"`, and returns `Ok(LifecycleFamilyOutput { outcome })` without invoking Task Scheduler or filesystem mutations; on `ReplayedFailure`, narrows `observed_record` to `ObservedSettlementOutcome`, emits `outcome = "err"`, and returns `Err(LifecycleError::new)` (`LifecycleErrorSpec::ReplayedFailure`, `unconsumed_authorization: None`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `LifecycleOutcomeProduct::decode_from_outcome_slot` from [`lifecycle_port::declaration`], `LifecycleError::new` from [`lifecycle_port::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })` or `Err(LifecycleError)` (`ReplayedFailure`, `unconsumed_authorization: None`).
//! - `BRANCH-INVOKE-MUTATION-STORE-PRE-CUSTODY-CONFLICT-OR-FAILURE`:
//!   Condition: pre-effect `call_idempotency_store` (`AcquireStageLease` or `ResumeStageByKey`) returns `Err(store_error)` with `LiveLeaseConflict`, `KeyPayloadMismatch`, `LeaseLapsed`, `RecordNotFound`, or any other pre-custody `IdempotencyStoreError`, or `ResumeByKey` lacks a staged command for key-only resumption.
//!   Decision: extracts any unconsumed `SingleUseLifecycleAuthorizationProduct` from `store_error` (or from `Fresh` input when custody was not taken), emits a structured lapsed-lease or conflict event where applicable plus `outcome = "err"`, maps `LiveLeaseConflict` and `KeyPayloadMismatch` to `LifecycleErrorSpec::PreCustodyRefusal` (`LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict` / `KeyPayloadMismatch`) and other store failures into `ScheduledTaskErrorSpec::PreCustodyIdempotencyStore` preserving `IdempotencyStoreError` unchanged in `Error::source`, and returns `LifecycleError`.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `ScheduledTaskLifecycleError::new` and `into_lifecycle_error` from [`crate::error`], `LifecycleError::new` from [`lifecycle_port::error`], and `tracing` event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`ValueRefusal` or `PreEffectFailure`, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct` intact by move).
//! - `BRANCH-INVOKE-MUTATION-SINGLE-USE-CUSTODY-COMMIT`:
//!   Condition: pre-custody checks and receipt decoding succeed on an irreversible `Fresh` mutation (or `ResumeByKey` reclaims a lapsed in-flight lease with `StageResumeDecision::ReclaimedInFlight`).
//!   Decision: computes `InputFingerprint` via `LifecycleCommandProduct::input_fingerprint` (combined with `SingleUseLifecycleAuthorizationProduct::input_fingerprint` when required) and `ServiceDeduplicationIdentity::HostResource` under `SCHEDULED_TASK_DEDUP_PREFIX`, commits any `SingleUseLifecycleAuthorizationProduct` into `AcquireStageLeaseRequest::single_use_custody_inputs` under `SingleUseCommitMode::DurableStoreCustody` from [`boundary_wrappers::single_use_wrapper`], and obtains the active monotonic `FencingToken` lease grant ahead of any lock-file or Windows Task Scheduler mutation.
//!   Dependency: `LifecycleCommandProduct::input_fingerprint`, `SingleUseLifecycleAuthorizationProduct::{input_fingerprint, commit}`, `ServiceDeduplicationIdentity::try_new` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: transitions into active lease-fenced execution holding `active_fencing_token` with single-use custody durably recorded.
//!
//! Branches (`ILifecyclePort::invoke` — irreversible lock and Windows Task Scheduler mutations, finality, and fenced settlement):
//! - `BRANCH-INVOKE-LOCK-MUTATION-SETTLED`:
//!   Condition: active `FencingToken` lease is held for `AcquireLock` or `ReleaseLock` under `LifecycleLockScope::UserPrincipalSingleInstance`.
//!   Decision: performs atomic temp-then-rename lock-file commit or removal under `FilesystemHolderScope::ServiceLifecycleStore` (`<unit_name>.lock`) via `call_filesystem` inside a child `"filesystem"` span (verifying TTL expiry, owner principal, and monotonic `FencingToken` ordering), encodes `LifecycleOutcomeProduct` (`LockOutcome`, `provisional = accepted_forms.computed_outcome_form.is_provisional()`), commits `OutputProducts` via `call_idempotency_store` (`SettleStageOutcome` under `active_fencing_token`, erasing in-flight single-use custody), and emits `outcome = "ok"`.
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `LifecycleOutcomeProduct::{try_new, to_settled_output_slot}` from [`lifecycle_port::declaration`], `call_idempotency_store` from [`idempotency_store_port::call`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })`.
//! - `BRANCH-INVOKE-SERVICE-MUTATION-COMPENSABLE-AND-RESUMABLE-SETTLED`:
//!   Condition: active `FencingToken` lease is held for a daemon service mutation (`InstallService`, `StartService`, `StopService`, `RestartService`, `EnableService`, `RemoveService`, `FinalizeService`, or `CompensateService`).
//!   Decision: executes the elevation-free `UserPersistent` Windows Task Scheduler task operation under `(settings.task_folder_prefix(), service_unit_id)` within `effective_deadline_millis` via `tokio::time::timeout` — staging `ProvisionalPendingFinalize` (`provisional == true`) on `Compensable` `InstallService`, promoting to `InstalledEnabled`/`InstalledDisabled` on `FinalizeService`, rolling back to `NotInstalled` on `CompensateService`, and applying idempotent transitions on `Resumable` operations — encodes `LifecycleOutcomeProduct` (`ServiceOutcome` matching `accepted_forms.computed_outcome_form`), commits `OutputProducts` via `call_idempotency_store` (`SettleStageOutcome` under `active_fencing_token`), and emits `outcome = "ok"`.
//!   Dependency: private Windows Task Scheduler supervisor backend, `tokio::time::timeout`, `LifecycleOutcomeProduct::{try_new, to_settled_output_slot}` from [`lifecycle_port::declaration`], `call_idempotency_store` from [`idempotency_store_port::call`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })`.
//! - `BRANCH-INVOKE-MUTATION-OBSERVED-CONFLICT-SETTLED`:
//!   Condition: after lease acquisition, pre-mutation host inspection observes a definitive non-effect conflict (`HeldByOtherInstance` lock contention, superseded `FencingToken`, `NotInstalled` task on `StartService`/`StopService`/`RestartService`/`EnableService`/`FinalizeService`, or existing non-provisional task on `Compensable` `InstallService`).
//!   Decision: builds the data-only `ObservedServiceSettlement` (`CounterpartyStateOccupied`, `NoEffectObserved`, or `RevertedOnServiceState`, carrying zero stored errors or error codes) and commits it via `call_idempotency_store` (`SettleStageOutcome` under `active_fencing_token`), recovers any `NoEffectObserved`-released `SingleUseLifecycleAuthorizationProduct` from `StageOutcomeSettledResponse::released_unconsumed_inputs`, emits `outcome = "err"`, and returns `ScheduledTaskLifecycleError` (`PreCustodySupervisor` with `LifecyclePreCustodyDisposition::ValueRefusal`, carrying recovered authorization on `NoEffectObserved` and `unconsumed_authorization: None` on `CounterpartyStateOccupied`/`RevertedOnServiceState`) converted via `into_lifecycle_error`.
//!   Dependency: `ObservedServiceSettlement::try_new` from [`boundary_wrappers::idempotency_primitives`], `call_idempotency_store` from [`idempotency_store_port::call`], `ScheduledTaskLifecycleError::new` and `into_lifecycle_error` from [`crate::error`], and `tracing` event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`ValueRefusal`, carrying recovered authorization on `NoEffectObserved` and `unconsumed_authorization: None` on `CounterpartyStateOccupied`/`RevertedOnServiceState`).
//! - `BRANCH-INVOKE-MUTATION-POST-CUSTODY-AMBIGUOUS-OR-SETTLED-FAILURE`:
//!   Condition: after durable custody acquisition (`AcquireStageLease` / `ResumeStageByKey`), `effective_deadline_millis` elapses or the Windows Task Scheduler backend, `call_filesystem`, or `SettleStageOutcome` fails mid-flight or after host mutation.
//!   Decision: leaves any unsettled lease to lapse without renewal so [`lifecycle_port::reconcile`] (`reconcile_lifecycle`) can reclaim and converge it, emits a structured deadline event naming `"supervisor_deadline_millis"` when expired plus `outcome = "err"`, classifies the failure under `PostCustodySupervisor`, `PostCustodyFilesystem`, or `PostCustodyIdempotencyStore` (`AmbiguousInFlightFailure` when unsettled, `SettledPostEffectFailure` when observed after settlement, `unconsumed_authorization: None`), preserving any inner `FilesystemError` or `IdempotencyStoreError` unchanged in `Error::source`, and converts via `into_lifecycle_error`.
//!   Dependency: `ScheduledTaskLifecycleError::new` and `into_lifecycle_error` from [`crate::error`], and `tracing` event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`AmbiguousInFlightFailure` or `SettledPostEffectFailure`, opaque `ScheduledTaskLifecycleError`, `unconsumed_authorization: None`).
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` builders, fixture contract harness, and telemetry proofs):
//! - `BRANCH-TEST-SUPPORT-BUILDERS-AND-CONTRACT-HARNESS`:
//!   Condition: tests or downstream `test-support` callers construct `ScheduledTaskLifecycleAdapter` fixtures via `build_scheduled_task_lifecycle_adapter_constructor_params` / `build_scheduled_task_lifecycle_adapter`, drive `run_lifecycle_producer_contract` ([`lifecycle_port::call`]), `run_lifecycle_consumer_contract` ([`lifecycle_port::call`]), or `run_lifecycle_port_contract` (`lifecycle_port::port_substitute`) through the deterministic in-process Task Scheduler subject factory (`ILifecyclePortContractSubjectFactory`, `ILifecyclePortContractClock`, `ILifecyclePortContractFaultInjector`), or arm `telemetry_capture::capture::arm` in `#[cfg(test)]`.
//!   Decision: wires `ScheduledTaskLifecycleAdapter` over `filesystem_port::port_substitute` and `idempotency_store_port::port_substitute` with deterministic virtual-clock lockstep and all eight `LifecyclePortContractFaultMode` postures without live Windows Task Scheduler privileges, proving producer, consumer, port, reconciliation, single-use recovery, and secret-free zero-duration `tracing` span/event conformance.
//!   Dependency: `build_scheduled_task_lifecycle_settings` from [`crate::settings`], `run_lifecycle_producer_contract` and `run_lifecycle_consumer_contract` from [`lifecycle_port::call`], `run_lifecycle_port_contract` from `lifecycle_port::port_substitute`, `filesystem_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture::arm`.
//!   Outcome: returns valid fixtures and passes all producer, consumer, port, reconciliation, and telemetry-capture checks with zero panics and zero leaked secrets or durations.

mod interface;
mod invoke;
mod invoke_inspect;
mod invoke_lease;
mod lock_file;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_harness;
mod setup;
mod store;
mod store_codec;
mod supervisor;
mod supervisor_mutate;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_refusals;

pub use self::interface::{
    SCHEDULED_TASK_DEDUP_PREFIX, SCHEDULED_TASK_LOCK_FILE_SUFFIX, SCHEDULED_TASK_TRACING_TARGET,
    ScheduledTaskAdapterSetupError, ScheduledTaskLifecycleAdapter,
    ScheduledTaskLifecycleAdapterConstructorParams, ScheduledTaskLifecycleAdapterTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DEFAULT_LOCK_FILE_MAX_IO_BYTES, DEFAULT_SCHEDULED_TASK_STORE_NAMESPACE,
    ScheduledTaskLifecycleAdapterConstructorParamsOverrides,
    build_scheduled_task_lifecycle_adapter,
    build_scheduled_task_lifecycle_adapter_constructor_params,
    build_scheduled_task_store_plan_params, build_service_lifecycle_filesystem_declaration,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_harness::{
    ScheduledTaskAdapterSubjectFactory, build_scheduled_task_adapter_subject_factory,
};
