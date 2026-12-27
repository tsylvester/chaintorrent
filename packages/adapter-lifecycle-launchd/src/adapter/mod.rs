//! macOS `launchd` `ILifecyclePort` process-boundary adapter over private `launchd` property-list serialization, `launchctl` supervisor management, `filesystem-port/call`, and `idempotency-store-port/call` with single-instance lock custody, lease-fenced reconciliation, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Depends on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`],
//! together with [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], [`filesystem_port::call`], [`filesystem_port::reconcile`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`lifecycle_port::port`], [`lifecycle_port::acceptance`], [`lifecycle_port::call`], and [`lifecycle_port::reconcile`] (verified in `#[cfg(test)]` against `lifecycle_port::port_substitute`, `filesystem_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture`).
//!
//! This adapter folder implements `ILifecyclePort` from [`lifecycle_port::port`] for `LifecycleIdentifier::Launchd` (`LifecycleHostPlatform::MacOs`, elevated `LaunchDaemon` `SystemElevated` and elevation-free `LaunchAgent` `UserPersistent` persistence, `Compensable` and `Resumable` finality) and is imported in production code strictly by composition roots.
//! All macOS `launchd` XML property-list builders, `launchctl` child-process handles, and OS error values remain strictly private inside this folder so zero vendor or OS supervisor types cross the package boundary.
//! Every production type omits `Default`, every constructor with invariants is fallible (`try_new`), every returned `LifecycleCallFuture` is `Send`, non-blocking, and cancel-safe with zero lock guards or borrowed cells held across `.await`, and zero `unsafe` code appears anywhere in the folder.
//! Every port operation and inner collaborator call runs inside a direct secret-free `tracing` span with structured outcome events and zero measured durations or timers (zero `Instant::now()`, `.elapsed()`, `duration_micros`, `duration_millis`, or telemetry-only `MonotonicSample`; the collector timestamps span starts and events, and readers compute durations).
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
//! - Canonical instrumentation target, deduplication prefix, and filename suffix constants:
//!   - `LAUNCHD_ADAPTER_TRACING_TARGET: &str = "adapter_lifecycle_launchd::adapter"` (canonical `tracing` target for adapter spans, structured outcome events, and deadline/retry/lease setting events).
//!   - `LAUNCHD_DEDUP_LABEL_PREFIX: &str = "chaintorrent.adapter-lifecycle-launchd.unit.v1"` (canonical prefix framing `ServiceDeduplicationIdentity::HostResource` labels `"<prefix>:<privilege_scope>:<lock_scope>:<target_kind>:<label_namespace>.<unit_name>"` strictly within `1..=MAX_LOCAL_DEDUPLICATION_LABEL_BYTES` from [`idempotency_store_port::declaration`]).
//!   - `LAUNCHD_PLIST_FILE_SUFFIX: &str = ".plist"` and `LAUNCHD_LOCK_FILE_SUFFIX: &str = ".lock"` (deterministic suffixes appended to composed `<label_namespace>.<unit_name>` entries beneath validated `plist_root` and `lock_root` from [`crate::settings`]).
//! - Collaborator and constructor parameter types (all omitting production `Default` and keeping raw secret bytes redacted from `Debug` and `Display`):
//!   - `LaunchdAdapterFingerprintConfig { pub secret: SecretWrapper, pub digest_key: SecretWrapper, pub context: Vec<u8> }` (`Clone`, `Send + Sync + 'static`, form-descriptor-only `Debug` formatting `SecretWrapper` descriptors plus `context_byte_length` with zero raw key or secret bytes, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), validated in `try_new` against `MAX_DIGEST_KEY_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] and `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES` from [`lifecycle_port::declaration`].
//!   - `LaunchdFilesystemCollaborator { pub identifier: FilesystemIdentifier, pub declaration: FilesystemDeclaration, pub port: Box<dyn IFilesystemPort>, pub holder_scope: FilesystemHolderScope, pub max_io_bytes: u64, pub call_deadline_millis: u64 }` (move-only `!Clone`, `!Copy`, metadata-only `Debug`, `Send + Sync + 'static`), carrying the holder-scoped `Box<dyn IFilesystemPort>` handle from [`filesystem_port::port`] paired with its `FilesystemDeclaration` and stage bounds from [`filesystem_port::declaration`] for `call_filesystem` ([`filesystem_port::call`]) and lapsed-lease recovery via [`filesystem_port::reconcile`].
//!   - `LaunchdIdempotencyStoreCollaborator { pub deps: IdempotencyStoreCallDeps, pub call_params: IdempotencyStoreCallParams }` (`Clone`, `Debug`, `Send + Sync + 'static`), carrying the holder-scoped `idempotency-store-port` collaborator handle and plan parameters for `call_idempotency_store` ([`idempotency_store_port::call`]).
//!   - `LaunchdLifecycleAdapterConstructorParams { pub settings: LaunchdLifecycleSettings, pub filesystem: LaunchdFilesystemCollaborator, pub idempotency_store: LaunchdIdempotencyStoreCollaborator, pub fingerprint_config: LaunchdAdapterFingerprintConfig, pub run_key: StageIdempotencyKey }` (move-only `!Clone`, `!Copy`, descriptor-only `Debug`, `Send + Sync + 'static`), binding validated `LaunchdLifecycleSettings` from [`crate::settings`], holder-scoped collaborators, `KMAC256` fingerprint configuration, and the enclosing `IdempotencyScopeKind::SagaRun` `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`].
//! - Secret-free uniquely owned thread-safe construction refusal `LaunchdAdapterSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes):
//!   - Enumerates `RunKeyScopeNotSagaRun { actual_scope: IdempotencyScopeKind }`, `FingerprintDigestKeyExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `DigestContextExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `UnregisteredIdempotencyStoreMember { identifier: IdempotencyStoreIdentifier }`, `StoreComposition(IdempotencyStoreCompositionRefusal)`, `FilesystemIdentifierMismatch { expected: FilesystemIdentifier, actual: FilesystemIdentifier }`, and `FilesystemComposition(FilesystemCompositionRefusal)`.
//!   - Delegates `std::error::Error::source` to `IdempotencyStoreCompositionRefusal` on `StoreComposition` and `FilesystemCompositionRefusal` on `FilesystemComposition`, and returns `None` on all local variants.
//! - Uniquely owned macOS `launchd` adapter `LaunchdLifecycleAdapter` (move-only `!Clone`, `!Copy`, metadata-only `Debug`, `Send + Sync + 'static`, zero production `Default` impl):
//!   - Constructed exclusively via fallible `LaunchdLifecycleAdapter::try_new(params: LaunchdLifecycleAdapterConstructorParams) -> LaunchdLifecycleAdapterTryNewReturn` (`Result<LaunchdLifecycleAdapter, LaunchdAdapterSetupError>`), deriving `LaunchdLifecycleDeclaration::from_validated(&params.settings)` from [`crate::declaration`] and wiring the private macOS `launchctl` supervisor and XML plist serializer after all setup checks pass.
//!   - Exposes non-consuming projections `settings(&self) -> &LaunchdLifecycleSettings`, `declaration(&self) -> &LaunchdLifecycleDeclaration`, and `member_declaration(&self) -> &LifecycleMemberDeclaration`.
//!   - Implements `ILifecyclePort` from [`lifecycle_port::port`] (`fn invoke<'a>(&'a self, params: LifecyclePortParams, payload: LifecyclePayload) -> LifecycleCallFuture<'a>`), returning `LifecycleFamilyOutput` or concrete-independent `LifecycleError` (boxing `LaunchdLifecycleError` from [`crate::error`] on member failures while preserving inner `FilesystemError` from [`filesystem_port::error`] and `IdempotencyStoreError` from [`idempotency_store_port::error`] unchanged and hoisting unconsumed `SingleUseLifecycleAuthorizationProduct` by move on pre-custody refusals).
//! - Strict four-slot composition-root factory function (`ConstructLaunchdAdapterDeps {}`, `ConstructLaunchdAdapterParams {}`, `ConstructLaunchdAdapterFn`, and `pub fn construct_launchd_adapter(deps: &ConstructLaunchdAdapterDeps, params: ConstructLaunchdAdapterParams, payload: LaunchdLifecycleAdapterConstructorParams) -> LaunchdLifecycleAdapterTryNewReturn`) delegating directly to `LaunchdLifecycleAdapter::try_new`.
//! - Direct `tracing` instrumentation posture (`RO-04`, `RO-05@v2`, zero measured durations):
//!   - Every `ILifecyclePort::invoke` call runs inside a `tracing::info_span!` on target `LAUNCHD_ADAPTER_TRACING_TARGET` carrying `member = "launchd"`, `operation`, `privilege_scope`, `lock_scope`, `idempotency_scope`, and `envelope_kind` (`"fresh"` or `"resume_by_key"`), with child spans around inner `call_filesystem`, `call_idempotency_store`, and private `launchctl` calls naming their operation and `LaunchdSupervisorPhase`.
//!   - Every outcome emits a structured `tracing` event inside its span (`outcome = "ok"` with `member`, `operation`, and `provisional`; or `outcome = "err"` with `capability = "lifecycle"`, `member = "launchd"`, `disposition`, `cause_kind`, `refusal_kind` or `failure_kind`, and `recovery_action`, rendering secret and single-use wrappers strictly by closed form descriptors).
//!   - Every elapsed supervisor deadline, bounded retry attempt, reached bound, and lapsed lock or store lease emits a structured `tracing::warn!` event naming the governing `LaunchdSettingField::name()` (`supervisor_deadline_millis`, `retry_max_attempts`, `lock_lease_ttl_millis`).
//!   - Rationale: keeping Unix-epoch timestamps strictly for `IdempotencyCallExecutionContext::call_started_at_unix_millis` and lease-expiry comparison — and never subtracting timestamps or reading `Instant::now()` — ensures every adapter duration is derived uniformly by telemetry readers from collector-assigned span and event timestamps.
//! - Verification and `#[cfg(any(test, feature = "test-support"))]` / `#[cfg(test)]` surface:
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` structs and `build_*` builders (`LaunchdAdapterFingerprintConfigOverrides`, `build_launchd_adapter_fingerprint_config`, `LaunchdFilesystemCollaboratorOverrides`, `build_launchd_filesystem_collaborator`, `LaunchdIdempotencyStoreCollaboratorOverrides`, `build_launchd_idempotency_store_collaborator`, `LaunchdLifecycleAdapterConstructorParamsOverrides`, `build_launchd_lifecycle_adapter_constructor_params`, `ConstructLaunchdAdapterDepsOverrides`, `build_construct_launchd_adapter_deps`, `ConstructLaunchdAdapterParamsOverrides`, `build_construct_launchd_adapter_params`, and `mock_construct_launchd_adapter` implementing `ConstructLaunchdAdapterFn`).
//!   - Behind `#[cfg(test)]`: deterministic in-memory private `launchd` supervisor fixture implementing `ILifecyclePortContractSubjectFactory` over `filesystem_port::port_substitute` and `idempotency_store_port::port_substitute` across all eight `LifecyclePortContractFaultMode` postures without live macOS `launchd` privileges or wall-clock sleeps, proving `run_lifecycle_producer_contract` ([`lifecycle_port::call`]), `run_lifecycle_consumer_contract` ([`lifecycle_port::call`]), `run_lifecycle_port_contract` (`lifecycle_port::port_substitute`), and `reconcile_lifecycle` ([`lifecycle_port::reconcile`]).
//!   - Behind `#[cfg(test)]`: instrumentation tests arming `telemetry_capture::capture::arm` (declared strictly in `[dev-dependencies]` with `features = ["test-support"]`, zero production dependency, zero local `tracing::Subscriber` or `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls) on `LAUNCHD_ADAPTER_TRACING_TARGET` to verify spans, structured outcome events, deadline/retry/lease-setting events, zero raw secret or single-use nonce leakage, and zero duration/timer fields.
//!
//! Branches (`LaunchdLifecycleAdapter::try_new` and `construct_launchd_adapter`):
//! - `BRANCH-ADAPTER-SETUP-RUN-KEY-SCOPE-REFUSED`:
//!   Condition: `params.run_key.scope_kind() != IdempotencyScopeKind::SagaRun`.
//!   Decision: refuses non-`SagaRun` enclosing run keys ahead of collaborator checks so durable store records always link to a valid enclosing run key.
//!   Dependency: `StageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(LaunchdAdapterSetupError::RunKeyScopeNotSagaRun { actual_scope })`.
//! - `BRANCH-ADAPTER-SETUP-FINGERPRINT-BOUNDS-REFUSED`:
//!   Condition: `params.run_key` is `SagaRun`, and either `params.fingerprint_config.digest_key.expose_secret_bytes().len() > MAX_DIGEST_KEY_BYTE_LENGTH` or `params.fingerprint_config.context.len() > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
//!   Decision: validates `KMAC256` fingerprint key and context ceilings from [`boundary_wrappers::secret_wrapper`] and [`lifecycle_port::declaration`] ahead of runtime calls.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(LaunchdAdapterSetupError::FingerprintDigestKeyExceedsMaximum { actual_byte_length, max_byte_length })` or `Err(LaunchdAdapterSetupError::DigestContextExceedsMaximum { actual_byte_length, max_byte_length })`.
//! - `BRANCH-ADAPTER-SETUP-STORE-REFUSED`:
//!   Condition: run key and fingerprint bounds hold, and either `params.idempotency_store.deps.members.get(&params.idempotency_store.call_params.identifier)` is `None` or miskeyed against `declaration.identifier()`, or `accept_idempotency_store_forms` rejects `(store_declaration, store_plan_params)` for required `StageLeasesAndOutcomes` operations (`AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`, `ListLapsedRecords`).
//!   Decision: verifies holder-scoped `idempotency-store-port` registration and pre-fold capability admission ahead of adapter construction.
//!   Dependency: `BTreeMap::get`, `IdempotencyStoreDeclaration::identifier` from [`idempotency_store_port::declaration`], and `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Err(LaunchdAdapterSetupError::UnregisteredIdempotencyStoreMember { identifier })` or `Err(LaunchdAdapterSetupError::StoreComposition(refusal))`.
//! - `BRANCH-ADAPTER-SETUP-FILESYSTEM-REFUSED`:
//!   Condition: run key, fingerprint bounds, and idempotency store checks hold, and either `params.filesystem.declaration.identifier() != params.filesystem.identifier` or `accept_filesystem_stage` rejects required plist and lock-file operations (`ReadCommittedEntry`, `AtomicTempThenRenameWrite`, `FinalizeProvisionalWrite`, `CompensateProvisionalWrite`, `RemoveScopedEntry`) under `params.filesystem.holder_scope`, `max_io_bytes`, and `call_deadline_millis`.
//!   Decision: enforces holder-scoped `filesystem-port` identity and least-authority capability admission ahead of any plist or lock file operation.
//!   Dependency: `FilesystemDeclaration::identifier` from [`filesystem_port::declaration`] and `accept_filesystem_stage` from [`filesystem_port::acceptance`].
//!   Outcome: returns `Err(LaunchdAdapterSetupError::FilesystemIdentifierMismatch { expected, actual })` or `Err(LaunchdAdapterSetupError::FilesystemComposition(refusal))`.
//! - `BRANCH-ADAPTER-SETUP-VALID`:
//!   Condition: `params.run_key`, `params.fingerprint_config`, `params.idempotency_store`, and `params.filesystem` all pass validation (via `LaunchdLifecycleAdapter::try_new` or four-slot `construct_launchd_adapter`).
//!   Decision: derives `LaunchdLifecycleDeclaration::from_validated(&params.settings)` from [`crate::declaration`], wires the private macOS `launchctl` supervisor and XML plist serializer, and seals the immutable holder-scoped adapter handle.
//!   Dependency: `LaunchdLifecycleDeclaration::from_validated` from [`crate::declaration`], `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`], and `accept_filesystem_stage` from [`filesystem_port::acceptance`].
//!   Outcome: returns `Ok(LaunchdLifecycleAdapter)` exposing exact `settings`, `declaration`, and `member_declaration` projections.
//!
//! Branches (`LaunchdLifecycleAdapter` and `LaunchdAdapterSetupError` diagnostics and `Error::source`):
//! - `BRANCH-ADAPTER-DIAGNOSTICS-AND-ERROR-SOURCE`:
//!   Condition: `LaunchdLifecycleAdapter`, `LaunchdAdapterFingerprintConfig`, `LaunchdFilesystemCollaborator`, `LaunchdLifecycleAdapterConstructorParams`, or `LaunchdAdapterSetupError` is formatted via `Debug` or `Display`, or `LaunchdAdapterSetupError` is queried via `std::error::Error::source`.
//!   Decision: `Debug` renders closed identifiers, `LaunchdLifecycleDeclaration`, `FilesystemDeclaration`, `SecretWrapper` form descriptors, and `context_byte_length` with zero raw secret bytes or private OS handles; `Display` writes secret-free identifier diagnostics; and `Error::source` returns `Some(refusal)` on `StoreComposition` and `FilesystemComposition` and `None` on local setup variants.
//!   Dependency: `SecretWrapper::fmt`, `IdempotencyStoreCompositionRefusal::fmt`, `FilesystemCompositionRefusal::fmt`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free metadata-only diagnostics and delegates `Error::source` accurately.
//!
//! Branches (`ILifecyclePort::invoke` — pre-custody acceptance, scope validation, and receipt decoding):
//! - `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED`:
//!   Condition: `accept_lifecycle` over `(self.member_declaration().clone(), params.plan_params)` and the received envelope's form descriptors (`input.input_forms()` and `single_use_form_descriptor` on `Fresh`, or `expected_input_forms()` on `ResumeByKey`) returns `Err(composition_refusal)`.
//!   Decision: refuses unaccepted platform, privilege-scope, lock-scope, principal-width, binary-root-codec, operation, finality, crash-repetition, slot-form, or `MemoryOnly` single-use custody descriptors ahead of receipt decoding without consuming move-only `SingleUseLifecycleAuthorizationProduct`, mapping `composition_refusal.refused_input_slot()` onto `LifecycleReceiptSlot` and emitting a structured `outcome = "err"` event inside the call span.
//!   Dependency: `accept_lifecycle` and `LifecycleCompositionRefusal::refused_input_slot` from [`lifecycle_port::acceptance`], `LifecycleReceiptSlot::from_input_slot` and `LifecycleError::new` from [`lifecycle_port::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`LifecycleDisposition::ValueRefusal`, `LifecycleRefusalDetail::ReceiptFormRefusal { expected_slot }`, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct` by move).
//! - `BRANCH-INVOKE-EXECUTION-SCOPE-OR-INSPECTION-RESUME-REFUSED`:
//!   Condition: `accept_lifecycle` succeeds (`Ok(accepted_forms)`), and either `!accepted_forms.admitted_execution_scopes.contains(&payload.idempotency_key.execution_scope_kind())` or `!params.plan_params.is_irreversible_effect()` with `payload.envelope` equal to `LifecycleInvocationEnvelope::ResumeByKey`.
//!   Decision: rejects out-of-scope `ExecutionStageIdempotencyKey` scopes (`SagaFinalizer`/`SagaCompensation` vs `StageExecution`/`InnerFamilyCall`) and rejects `ResumeByKey` on read-only inspections ahead of receipt decoding or external calls, boxing `LaunchdLifecycleError` (`PreCustody`, `ValueRefusal`, `LaunchdSupervisorPhase::PreFlight`) into `LifecycleError` and emitting a structured `outcome = "err"` event.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `LaunchdLifecycleError::new` and `LaunchdLifecycleError::into_lifecycle_error` from [`crate::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`LifecycleDisposition::ValueRefusal`, downcastable `LaunchdLifecycleError` member source, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct` by move).
//! - `BRANCH-INVOKE-RECEIPT-DECODE-OR-RELATION-REFUSED`:
//!   Condition: `accept_lifecycle` and execution-scope checks succeed on `Fresh(input)`, and either `input.command.decode_receipt` fails under `accepted_forms.accepted_command_form` or a required `input.authorization` fails `SingleUseLifecycleAuthorizationProduct::decode_receipt` (including `LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor` against the decoded command's principal, unit name, and fencing token).
//!   Decision: refuses malformed product wire frames or cross-slot authorization mismatches ahead of durable store custody or OS calls, boxing `LaunchdLifecycleError` (`PreCustody`, `ValueRefusal`) into `LifecycleError` with the unconsumed `SingleUseLifecycleAuthorizationProduct` preserved by move and emitting a structured `outcome = "err"` event.
//!   Dependency: `LifecycleCommandProduct::decode_receipt` and `SingleUseLifecycleAuthorizationProduct::decode_receipt` from [`lifecycle_port::declaration`], `LaunchdLifecycleError::new` and `LaunchdLifecycleError::into_lifecycle_error` from [`crate::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`LifecycleDisposition::ValueRefusal`, downcastable `LaunchdLifecycleError` member source, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct` by move).
//!
//! Branches (`ILifecyclePort::invoke` — read-only host inspections `InspectLock` and `InspectService`):
//! - `BRANCH-INVOKE-INSPECT-LOCK`:
//!   Condition: `params.plan_params.operation() == LifecycleOperationKind::InspectLock`, pre-decode acceptance, scope, and `LifecycleCommandProduct::decode_receipt` succeed.
//!   Decision: reads the holder-scoped lock record under `settings.lock_root()` via `call_filesystem` (`ReadCommittedEntry`) inside a child span, evaluates lock lease expiry without calling `launchctl`, encodes `LifecycleOutcomeProduct` (`LockOutcome`, `provisional: false`) via `LifecycleOutcomeProduct::try_new`, and emits a structured `outcome = "ok"` event (or lifts any `FilesystemError` unchanged via `LaunchdLifecycleError::try_from_filesystem_error` and `into_lifecycle_error` with an `outcome = "err"` event).
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `LifecycleOutcomeProduct::try_new` from [`lifecycle_port::declaration`], `LaunchdLifecycleError::try_from_filesystem_error` and `into_lifecycle_error` from [`crate::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })` or `Err(LifecycleError)` preserving inner `FilesystemError` unchanged.
//! - `BRANCH-INVOKE-INSPECT-SERVICE`:
//!   Condition: `params.plan_params.operation() == LifecycleOperationKind::InspectService`, pre-decode acceptance, scope, and `LifecycleCommandProduct::decode_receipt` succeed.
//!   Decision: reads the holder-scoped plist under `settings.plist_root()` via `call_filesystem` (`ReadCommittedEntry`) and queries private macOS `launchctl print` under effective deadline `min(settings.supervisor_deadline_millis(), command.operation_deadline_millis())` with bounded exponential retry on transient failures per `settings.retry_backoff_mode()` and `settings.retry_max_attempts()` (emitting structured `tracing::warn!` events naming `retry_max_attempts` on each retry and `supervisor_deadline_millis` on timeout, with zero lock guards across `.await` and zero measured durations), encodes `LifecycleOutcomeProduct` (`ServiceOutcome`, `provisional: false`), and emits a structured `outcome = "ok"` event (or returns `LifecycleError` preserving inner `FilesystemError` or confined `LaunchdLocalFailureDetail` with an `outcome = "err"` event).
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], private `launchctl` supervisor query, `LifecycleOutcomeProduct::try_new` from [`lifecycle_port::declaration`], `LaunchdLifecycleError` from [`crate::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })` or `Err(LifecycleError)` with downcastable `LaunchdLifecycleError`.
//!
//! Branches (`ILifecyclePort::invoke` — durable pre-effect custody, idempotent replay, single-instance lock mutations, daemon service mutations, and post-custody failures):
//! - `BRANCH-INVOKE-STORE-REPLAY-OR-PRE-CUSTODY-REFUSAL`:
//!   Condition: `params.plan_params.is_irreversible_effect()` is `true`, and pre-effect `AcquireStageLease` (on `Fresh`, carrying `KMAC256` `InputFingerprint`, `ServiceDeduplicationIdentity::HostResource`, and any required `SingleUseLifecycleAuthorizationProduct` committed under `SingleUseCommitMode::DurableStoreCustody`) or `ResumeStageByKey` (on `ResumeByKey`) via `call_idempotency_store` returns a settled `OutputProducts` replay, a settled `ObservedServiceSettlement` replay (`ReplayedFailure`), `LiveLeaseConflict`, `KeyPayloadMismatch`, or a pre-custody `IdempotencyStoreError`.
//!   Decision: on settled `OutputProducts` replay, restores `LifecycleOutcomeProduct` via `LifecycleOutcomeProduct::decode_from_outcome_slot` under `accepted_forms.computed_outcome_form` and emits `outcome = "ok"` without re-running OS mutations; on `ReplayedFailure`, `LiveLeaseConflict`, or `KeyPayloadMismatch`, maps directly onto the matching `LifecycleRefusalDetail` (with `unconsumed_authorization: None` on `ReplayedFailure`); on pre-custody store failure, lifts `IdempotencyStoreError` unchanged via `LaunchdLifecycleError::try_from_idempotency_store_error` returning any unconsumed `SingleUseLifecycleAuthorizationProduct` by move and emitting `outcome = "err"`.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `LifecycleCommandProduct::input_fingerprint`, `SingleUseLifecycleAuthorizationProduct::commit`, and `LifecycleOutcomeProduct::decode_from_outcome_slot` from [`lifecycle_port::declaration`], `LaunchdLifecycleError` from [`crate::error`], `LifecycleError::new` from [`lifecycle_port::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })` on settled replay, or `Err(LifecycleError)` preserving store refusal details, downcastable `IdempotencyStoreError`, and pre-custody single-use authorization move recovery.
//! - `BRANCH-INVOKE-LOCK-MUTATION-COMMIT`:
//!   Condition: `params.plan_params.operation()` is `AcquireLock` or `ReleaseLock`, durable store custody lease (`active_fencing_token`) is granted, and lock-file inspection under `settings.lock_root()` via `call_filesystem` confirms no live competing instance holds the lock (refusing live peer contention with `LaunchdLocalFailureKind::LockContention` and emitting a `lock_lease_ttl_millis` event when reclaiming a lapsed lock).
//!   Decision: atomically writes the lease-fenced lock record (`AcquireLock`, bounding lease TTL to `min(command.lease_ttl_millis(), settings.lock_lease_ttl_millis())`) or removes it (`ReleaseLock`) via `call_filesystem`, encodes `LifecycleOutcomeProduct` (`LockOutcome`, `provisional = accepted_forms.computed_outcome_form.is_provisional()`), commits `OutputProducts` via `call_idempotency_store` (`SettleStageOutcome`) under `active_fencing_token`, and emits a structured `outcome = "ok"` event.
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], `LifecycleOutcomeProduct::try_new` and `to_settled_output_slot` from [`lifecycle_port::declaration`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })`.
//! - `BRANCH-INVOKE-INSTALL-FINALIZE-AND-COMPENSATE-SERVICE`:
//!   Condition: `params.plan_params.operation()` is `InstallService`, `FinalizeService`, or `CompensateService`, and durable store custody lease (`active_fencing_token`) is granted.
//!   Decision: on `InstallService`, serializes private macOS `launchd` XML plist binding `<label_namespace>.<unit_name>`, domain (`system` vs `gui/<uid>`), `LifecycleRestartPolicy`, and verified `CtMerkle512Root` binary commitment from [`protocol_products::merkle_commitment`], and writes atomically under `settings.plist_root()` via `call_filesystem` (staging provisionally under `ProvisionalPendingFinalize` when `Compensable`, or registering via private `launchctl bootstrap` when `Resumable`).
//!   On `FinalizeService`, finalizes provisional plist via `call_filesystem` (`FinalizeProvisionalWrite`) and bootstraps/enables the `launchd` unit (`InstalledEnabled`); on `CompensateService`, boots out any provisional `launchd` unit and rolls back/removes the provisional plist via `call_filesystem` (`CompensateProvisionalWrite` / `RemoveScopedEntry`, yielding `NotInstalled` and `Stopped`).
//!   In all three operations, commits `OutputProducts` via `call_idempotency_store` (`SettleStageOutcome`) under `active_fencing_token` and emits a structured `outcome = "ok"` event.
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], private `launchd` XML serializer and `launchctl` domain control, `LifecycleOutcomeProduct::try_new` and `to_settled_output_slot` from [`lifecycle_port::declaration`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })`.
//! - `BRANCH-INVOKE-SERVICE-CONTROL-COMMIT`:
//!   Condition: `params.plan_params.operation()` is `StartService`, `StopService`, `RestartService`, `EnableService`, or `RemoveService`, and durable store custody lease (`active_fencing_token`) is granted.
//!   Decision: executes the corresponding private macOS `launchctl` operation (`bootstrap`/`kickstart`, `kill`/`bootout`, `kickstart -k`, `enable`, or `bootout` plus plist removal via `call_filesystem`) under effective supervisor deadline `min(settings.supervisor_deadline_millis(), command.operation_deadline_millis())` with zero lock guards held across `.await`, encodes `LifecycleOutcomeProduct` (`ServiceOutcome`, `provisional = accepted_forms.computed_outcome_form.is_provisional()`), commits `OutputProducts` via `call_idempotency_store` (`SettleStageOutcome`) under `active_fencing_token`, and emits `outcome = "ok"`.
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], private `launchctl` domain control, `LifecycleOutcomeProduct::try_new` and `to_settled_output_slot` from [`lifecycle_port::declaration`], and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(LifecycleFamilyOutput { outcome })`.
//! - `BRANCH-INVOKE-POST-CUSTODY-SUPERVISOR-OR-STORE-FAILURE`:
//!   Condition: after durable store custody lease (`active_fencing_token`) is granted, a supervisor deadline elapses (emitting a structured `tracing::warn!` naming `supervisor_deadline_millis`), `launchctl` exits non-zero or disconnects ambiguously, plist serialization or `call_filesystem` fails, or `SettleStageOutcome` via `call_idempotency_store` fails.
//!   Decision: classifies unsettled or interrupted in-flight mutations as `LifecyclePostCustodyDisposition::AmbiguousInFlight` (leaving the lease to lapse without renewal for `reconcile_lifecycle` in [`lifecycle_port::reconcile`]) and observed post-effect failures as `LifecyclePostCustodyDisposition::SettledPostEffect`, wraps confined `LaunchdLocalFailureDetail` or intact inner `FilesystemError` / `IdempotencyStoreError` inside `LaunchdLifecycleError` (`unconsumed_authorization: None`), converts via `into_lifecycle_error`, and emits a structured `outcome = "err"` event inside the call span.
//!   Dependency: `LaunchdLifecycleError::{new, try_from_filesystem_error, try_from_idempotency_store_error, into_lifecycle_error}` from [`crate::error`], and `tracing` span/event macros.
//!   Outcome: resolves to `Err(LifecycleError)` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`, downcastable `LaunchdLifecycleError` member source, `has_unconsumed_authorization() == false`).

mod fs_ops;
mod instrumentation;
mod interface;
mod invoke;
mod invoke_lease;
mod invoke_ops;
mod invoke_service;
mod invoke_service_inspect;
mod plist_and_lock;
mod setup;
mod store_dispatch;
mod store_ops;
mod supervisor;

pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract_and_telemetry;
#[cfg(test)]
mod test_fixture;

/// Strict four-slot composition-root factory constructing a validated [`LaunchdLifecycleAdapter`].
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, BRANCH-ADAPTER-SETUP-RUN-KEY-SCOPE-REFUSED, BRANCH-ADAPTER-DIAGNOSTICS-AND-ERROR-SOURCE
/// // Contract: construct_launchd_adapter enforces SagaRun enclosing run keys ahead of collaborator calls and renders secret-free Debug/Display diagnostics with Error::source() == None on local refusals.
/// // Arrange: validated LaunchdLifecycleSettings, stub IFilesystemPort collaborator, empty store deps, secret-wrapped fingerprint config, and a StageExecution run key.
/// // Act: invoke construct_launchd_adapter through ConstructLaunchdAdapterFn and inspect the returned LaunchdAdapterSetupError.
/// // Assert: returns Err(LaunchdAdapterSetupError::RunKeyScopeNotSagaRun { actual_scope: StageExecution }) with source() == None and secret-free Debug/Display output.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::error::Error;
///
/// use adapter_lifecycle_launchd::adapter::{
///     ConstructLaunchdAdapterDeps, ConstructLaunchdAdapterFn, ConstructLaunchdAdapterParams,
///     LaunchdAdapterFingerprintConfig, LaunchdAdapterSetupError, LaunchdFilesystemCollaborator,
///     LaunchdIdempotencyStoreCollaborator, LaunchdLifecycleAdapterConstructorParams,
///     construct_launchd_adapter,
/// };
/// use adapter_lifecycle_launchd::settings::{
///     AdmitLaunchdSettingsBytesDeps, AdmitLaunchdSettingsBytesParams, admit_launchd_settings_bytes,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     FilesystemDeclaration, FilesystemDeclarationParams, FilesystemHolderScope,
///     FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
///     PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::port::{
///     FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload,
///     IFilesystemPort,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
///
/// struct StubFsPort;
/// impl IFilesystemPort for StubFsPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: FilesystemPortCallParams,
///         _payload: FilesystemPortCallPayload,
///     ) -> FilesystemPortCallFuture<'a> {
///         Box::pin(async { unreachable!() })
///     }
/// }
///
/// // Arrange
/// let settings = admit_launchd_settings_bytes(
///     &AdmitLaunchdSettingsBytesDeps {},
///     AdmitLaunchdSettingsBytesParams {},
///     b"{}",
/// )?;
/// let fs_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
///     admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::NamedRelativeEntry {
///         holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
///         max_relative_depth: 2,
///     }]),
///     admitted_permission_forms: BTreeSet::from([PrincipalPermissionFormDescriptor::FileReadWrite]),
///     admitted_atomic_write_forms: BTreeSet::new(),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::new(),
///     max_supported_io_bytes: 65_536,
///     max_supported_deadline_millis: 5_000,
/// })?;
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"DOCTEST_SECRET_MARKER_0123456789".to_vec(),
/// })?;
/// let digest_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"DOCTEST_DIGKEY_MARKER_0123456789".to_vec(),
/// })?;
/// let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "chaintorrent.launchd.doctest".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 5_000,
///         retention_duration_millis: 60_000,
///     })?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
///     additional_operations: BTreeSet::new(),
/// });
/// let non_saga_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
/// })?;
/// let payload = LaunchdLifecycleAdapterConstructorParams {
///     settings,
///     filesystem: LaunchdFilesystemCollaborator {
///         identifier: FilesystemIdentifier::Os,
///         declaration: fs_decl,
///         port: Box::new(StubFsPort),
///         holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
///         max_io_bytes: 65_536,
///         call_deadline_millis: 5_000,
///     },
///     idempotency_store: LaunchdIdempotencyStoreCollaborator {
///         deps: IdempotencyStoreCallDeps {
///             members: BTreeMap::new(),
///         },
///         call_params: IdempotencyStoreCallParams {
///             identifier: IdempotencyStoreIdentifier::Redb,
///             plan_params: store_plan,
///         },
///     },
///     fingerprint_config: LaunchdAdapterFingerprintConfig {
///         secret,
///         digest_key,
///         context: b"doctest-ctx".to_vec(),
///     },
///     run_key: non_saga_key,
/// };
/// let params_debug = format!("{payload:?}");
/// let factory: ConstructLaunchdAdapterFn = construct_launchd_adapter;
///
/// // Act
/// let err = factory(
///     &ConstructLaunchdAdapterDeps {},
///     ConstructLaunchdAdapterParams {},
///     payload,
/// )
/// .expect_err("StageExecution run_key must be refused");
///
/// // Assert
/// assert_eq!(
///     err,
///     LaunchdAdapterSetupError::RunKeyScopeNotSagaRun {
///         actual_scope: IdempotencyScopeKind::StageExecution,
///     }
/// );
/// assert!(err.source().is_none());
/// assert!(!params_debug.contains("DOCTEST_SECRET_MARKER"));
/// assert!(!params_debug.contains("DOCTEST_DIGKEY_MARKER"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn construct_launchd_adapter(
    _deps: &ConstructLaunchdAdapterDeps,
    _params: ConstructLaunchdAdapterParams,
    payload: LaunchdLifecycleAdapterConstructorParams,
) -> LaunchdLifecycleAdapterTryNewReturn {
    LaunchdLifecycleAdapter::try_new(payload)
}
