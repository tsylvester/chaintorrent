//! `Send`-future `IStoragePort` adapter implementation over private `redb` tables and `filesystem-port/call` across all six `ST-02` store roots with separate `PlaintextCas` vs. `CiphertextStore` budgets, `Obligated` vs. `Voluntary` holding retention, additive schema versioning with zero persisted errors, and secret-free direct `tracing` spans and events with zero measured durations.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::call`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], and [`storage_port::call`].
//!
//! This top adapter folder sits above [`crate::settings`], [`crate::declaration`], and [`crate::error`] inside `adapter-storage-redb` with zero sibling concrete or adapter dependencies, zero direct OS filesystem (`std::fs`) or wall-clock I/O, and zero `redb` vendor types or runtime handles exposed on its public surface.
//! It implements `IStoragePort` from [`storage_port::port`] for `StorageIdentifier::Redb`, running ACID `redb` (`4.3.0`) read and write transactions over a private `redb::StorageBackend` whose durable snapshots persist exclusively through injected `filesystem-port/call` handles confined to each admitted `ST-02` store root, encoding table records deterministically through [`canonical_codec::field_frame`] with additive `StorageSchemaVersion::V1` retention and zero persisted error objects or error codes (`XA-03@v2`), lifting every member failure into concrete-independent `StorageError` via `lift_redb_storage_error` from [`crate::error`] while preserving inner `FilesystemError` causes unchanged and recovering unconsumed `StorageUnconsumedInputs` by move (`XA-04@v4`), and reporting secret-free direct `tracing` spans and structured events with zero measured durations (`RO-04`, `RO-05@v2`).
//!
//! Requirements:
//! - `XA-03@v2`
//! - `XA-04@v4`
//! - `SW-05@v2`
//! - `ST-02`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (with zero `redb` vendor types on the public surface, zero production `Default` implementations, zero `HashMap`/`HashSet`, and zero lock guards or `!Send` handles held across `.await`):
//! - Canonical instrumentation target constant and named signature aliases (`interface.rs`):
//!   - `REDB_STORAGE_TRACING_TARGET` (`"adapter_storage_redb::adapter"`, canonical `tracing` target emitted on every adapter span and structured event so tests asserting required instrumentation via `telemetry-capture/capture` filter this exact target).
//!   - `SharedFilesystemPort` (`std::sync::Arc<dyn IFilesystemPort>` over [`filesystem_port::port`], used strictly for injected port collaborator handles and never for errors, `SecretWrapper`, or `SingleUseWrapper`).
//!   - `RedbStorageAdapterTryNewReturn` (`Result<RedbStorageAdapter, RedbStorageError>` over [`crate::error`]).
//! - Injected filesystem-backing binding and constructor parameters (`interface.rs`):
//!   - `RedbFilesystemBackingBinding` (`Clone`, custom secret-free `std::fmt::Debug` printing `filesystem_identifier`, `declaration`, and opaque `"<dyn IFilesystemPort>"`, `Send + Sync + 'static`): holds `pub filesystem_identifier: FilesystemIdentifier`, `pub declaration: FilesystemDeclaration` (from [`filesystem_port::declaration`]), and `pub port: SharedFilesystemPort` (from [`filesystem_port::port`]).
//!     - Rationale: pairing each injected `IFilesystemPort` handle with its pre-fold `FilesystemDeclaration` and `FilesystemIdentifier` lets the adapter construct deterministic `CallFilesystemDeps` and invoke `call_filesystem` from [`filesystem_port::call`] without adding a runtime declaration getter to `IFilesystemPort`.
//!   - `RedbStorageAdapterConstructorParams` (`Clone`, custom secret-free `std::fmt::Debug`, `Send + Sync + 'static`): holds `pub declaration: RedbStorageDeclaration` (from [`crate::declaration`], required to carry `RedbStorageDeclarationScopeKind::HolderScoped` with admitted `ST-02` store roots, `database_path`, `cache_size_bytes`, and `call_deadline_millis`) and `pub filesystem_bindings: BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding>` (keyed deterministically by `StorageRootIdentifier` from [`storage_port::declaration`]).
//!   - Pure total store-root scope mapping `map_store_root_to_filesystem_scope(store_root: StorageRootIdentifier) -> FilesystemHolderScope` (`const fn`): maps `Configuration` to `ConfigurationStore`, `PlaintextCas` to `PlaintextCasStore`, `OwnedCiphertext` to `CiphertextStore`, `JobStore` to `JobAndIdempotencyStore`, `LogsAndMetrics` to `LogsAndMetricsStore`, and `Temporary` to `TemporaryDirectory` (`ST-02`).
//! - Single-class boundary adapter `RedbStorageAdapter` (`storage_adapter.rs`, hosting zero standalone exported functions beside the struct; `Send + Sync + 'static`, custom secret-free `std::fmt::Debug` formatting `declaration`, bound store-root keys, and table/checkpoint counts without emitting database paths, vendor types, or custodied bytes):
//!   - Constructed via `RedbStorageAdapter::try_new(params: RedbStorageAdapterConstructorParams) -> RedbStorageAdapterTryNewReturn` and exposes read-only `declaration(&self) -> &RedbStorageDeclaration`.
//!   - Implements `IStoragePort` from [`storage_port::port`] (`fn invoke<'a>(&'a self, params: StoragePortParams, payload: StoragePayload) -> StorageCallFuture<'a>`).
//!   - Keeps private `declaration: RedbStorageDeclaration`, `filesystem_bindings: BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding>`, and `engine: std::sync::Mutex<...>` owning a private `redb::Database` (initialized with `set_cache_size` from `declaration.cache_size_bytes()` over a private `redb::StorageBackend` with zero direct OS `std::fs` calls) and private `redb::TableDefinition<&[u8], &[u8]>` tables partitioned by `StorageTableSchemaForm`.
//!   - Also maintains active `StorageRootIdentifier` schema versions (`StorageSchemaVersion::V1`), committed checkpoints, prepared migrations, settled and in-flight idempotency records (storing strictly additive-versioned data-only `SettlementOutcomeEnvelope` and response products with zero persisted error objects or error codes under `XA-03@v2`), monotonic `Option<FencingToken>` high-water mark, separate `StorageBudgetDomain` byte accounting (`TransactionalMetadata`, `PlaintextCas`, `CiphertextStore` under `SW-05@v2`), and monotonic commit timestamp counter (`>= MIN_STORAGE_UNIX_MILLIS`).
//!   - Rationale for synchronous `Mutex`-scoped `redb` transactions dropped ahead of `.await`: `redb` `ReadTransaction` and `WriteTransaction` handles are synchronous and `!Send`; running every `redb` read/write transaction strictly inside a lexical `Mutex` lock scope (recovering poisoned guards via `std::sync::PoisonError::into_inner` without `unwrap`/`expect`/`panic!`) and dropping both the transaction handle and `MutexGuard` before awaiting `call_filesystem` guarantees zero lock guards or `!Send` state cross `.await` while preserving `SnapshotSerializable` isolation and cancel safety.
//!   - Rationale for encoding persisted table rows via `FieldFrameCodec` from [`canonical_codec::field_frame`]: deterministic self-tagged canonical byte frames with checked bounds keep `redb` byte values schema-validated, big-endian ordered by `StorageTableKeyView::canonical_sort_bytes`, and free of vendor serialization dependencies or raw secret/error persistence (`XA-03@v2`).
//! - Primary standalone four-slot factory function and signature aliases (`interface.rs` and `mod.rs`):
//!   - `ConstructRedbStorageAdapterDeps { pub filesystem_bindings: BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding> }` (`Clone`, custom secret-free `Debug`, `Send + Sync + 'static`).
//!   - `ConstructRedbStorageAdapterParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, fieldless because operational bounds live inside the admitted `HolderScoped` `RedbStorageDeclaration`).
//!   - `ConstructRedbStorageAdapterPayload { pub declaration: RedbStorageDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `ConstructRedbStorageAdapterSuccessReturn { pub adapter: RedbStorageAdapter }` (custom secret-free `Debug`, `Send + Sync + 'static`).
//!   - `ConstructRedbStorageAdapterReturn` (`Result<ConstructRedbStorageAdapterSuccessReturn, RedbStorageError>`).
//!   - `ConstructRedbStorageAdapterFn` (`fn(&ConstructRedbStorageAdapterDeps, ConstructRedbStorageAdapterParams, ConstructRedbStorageAdapterPayload) -> ConstructRedbStorageAdapterReturn`).
//!   - `construct_redb_storage_adapter(deps: &ConstructRedbStorageAdapterDeps, params: ConstructRedbStorageAdapterParams, payload: ConstructRedbStorageAdapterPayload) -> ConstructRedbStorageAdapterReturn`: delegates directly to `RedbStorageAdapter::try_new`.
//! - Required adapter instrumentation (`RO-04`, `RO-05@v2`):
//!   - Every `IStoragePort::invoke` call executes inside a `tracing::info_span!` named `"redb_storage_invoke"` on `REDB_STORAGE_TRACING_TARGET` carrying closed identifier fields `member_id` (`StorageIdentifier::Redb.name()`), `operation_domain` (`"transaction"` or `"checkpoint"`), `store_root` (`StorageRootIdentifier::name()`), `operation_form` (`StorageTransactionForm::name()` or `StorageCheckpointForm::name()`), `idempotency_scope` (`IdempotencyScopeKind::name()`), and `envelope_kind` (`"fresh"` or `"resume_by_key"`).
//!   - Every inner `call_filesystem` invocation executes inside a child `tracing::info_span!` named `"redb_storage_filesystem_call"` on `REDB_STORAGE_TRACING_TARGET` carrying `member_id`, `filesystem_identifier` (`FilesystemIdentifier::name()`), `holder_scope` (`FilesystemHolderScope::name()`), and `filesystem_operation` (`FilesystemOperationKind::name()`), followed by a structured outcome event.
//!   - Every invocation emits a structured outcome event inside `"redb_storage_invoke"` (`outcome = "ok"` with `result_form` on success; `outcome = "err"` with `disposition` and closed `refusal_kind` or `member_error_kind` on failure), and emits a structured event naming the governing setting (`RedbStorageSettingKey::name()`) whenever a bound, deadline, or lease conflict is reached (`"call_deadline_millis"`, `"cache_size_bytes"`, `"scoped_store_roots"`).
//!   - Zero measured durations, zero `std::time::Instant`, zero `.elapsed()`, zero `duration_millis`/`duration_micros` fields, zero raw secret bytes, and zero database paths appear in any span or event; the collector timestamps span starts and events using its own time.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `RedbFilesystemBackingBinding` (taking handed `port: SharedFilesystemPort` ahead of overrides), `RedbStorageAdapterConstructorParams`, `RedbStorageAdapter` (wiring `FilesystemPortSubstitute` from `filesystem_port::port_substitute` across admitted `ST-02` store roots), `ConstructRedbStorageAdapterDeps`, `ConstructRedbStorageAdapterParams`, `ConstructRedbStorageAdapterPayload`, and `ConstructRedbStorageAdapterSuccessReturn`, plus `mock_construct_redb_storage_adapter` matching `ConstructRedbStorageAdapterFn` and `build_redb_storage_call_deps` registering a constructed `RedbStorageAdapter` into `StorageCallDeps` from [`storage_port::call`].
//! - Obligation proof surface (`#[cfg(test)]`):
//!   - Proves `XA-03@v2`, `XA-04@v4`, `SW-05@v2`, `ST-02`, `RO-04`, `RO-05@v2`, and every branch tag below through `///` executable documentation examples and `#[cfg(test)]` unit and contract tests executing `run_storage_producer_contract` and `run_storage_consumer_contract` from [`storage_port::call`] and `run_storage_port_contract` from `storage_port::port_substitute` over `RedbStorageAdapter` backed by `FilesystemPortSubstitute` from `filesystem_port::port_substitute`.
//!   - Verifies required instrumentation exclusively via `telemetry_capture::capture` (`arm` and `CaptureGuard` on `REDB_STORAGE_TRACING_TARGET`) asserting span names, parent-child links, fields, outcome events, setting-named bound/lease/deadline events, zero secret leakage, and zero duration fields with zero local `tracing::Subscriber`.
//!
//! Branches (`map_store_root_to_filesystem_scope`):
//! - `BRANCH-MAP-STORE-ROOT-TO-FILESYSTEM-SCOPE`: Condition: any closed variant in `StorageRootIdentifier::ALL` (`Configuration`, `PlaintextCas`, `OwnedCiphertext`, `JobStore`, `LogsAndMetrics`, `Temporary`) is mapped to its backing `FilesystemHolderScope`.
//!   Decision: exhaustive `match` with zero wildcard arms projects each `ST-02` store root onto its exact least-authority `FilesystemHolderScope` (`ConfigurationStore`, `PlaintextCasStore`, `CiphertextStore`, `JobAndIdempotencyStore`, `LogsAndMetricsStore`, `TemporaryDirectory`). Dependency: none.
//!   Outcome: returns the matching `FilesystemHolderScope`.
//!
//! Branches (`RedbStorageAdapter::try_new` and `construct_redb_storage_adapter`):
//! - `BRANCH-ADAPTER-NEW-STATIC-SCOPE-REFUSED`: Condition: `declaration.scope_kind() != RedbStorageDeclarationScopeKind::HolderScoped` or `declaration.database_path().is_none()`.
//!   Decision: refuses constructing a live adapter from an unnarrowed `StaticFullCapability` declaration because holder-scoped `ST-02` store roots and `database_path` are required before construction. Dependency: `RedbStorageDeclaration::{scope_kind, database_path}` from [`crate::declaration`].
//!   Outcome: returns `Err(RedbStorageError::Declaration(Box::new(RedbStorageDeclarationError::ScopeSettingsMismatch { scope_kind })))`.
//! - `BRANCH-ADAPTER-NEW-MISSING-OR-MISMATCHED-FILESYSTEM-BINDING`: Condition: any `store_root` in `declaration.member_declaration().scoped_store_roots()` is absent from `filesystem_bindings`, or its `RedbFilesystemBackingBinding` has `binding.declaration.identifier() != binding.filesystem_identifier` or `binding.declaration.holder_scope() != map_store_root_to_filesystem_scope(store_root)`.
//!   Decision: enforces holder-scoped least-authority binding completeness and exact `StorageRootIdentifier`-to-`FilesystemHolderScope` alignment ahead of opening private `redb` tables (`ST-02`). Dependency: `StorageDeclaration::scoped_store_roots` from [`storage_port::declaration`], `FilesystemDeclaration::{identifier, holder_scope}` from [`filesystem_port::declaration`], `map_store_root_to_filesystem_scope`.
//!   Outcome: returns `Err(RedbStorageError::StoreRootOutOfScope { store_root })`.
//! - `BRANCH-ADAPTER-NEW-ENGINE-OPEN-FAILURE`: Condition: initializing the private `redb::Database` with `cache_size_bytes` over its private `redb::StorageBackend` returns a vendor database-open error.
//!   Decision: confines the `redb` vendor error locally into closed `RedbEngineFailureStage::DatabaseOpen`, `RedbEngineFailureKind`, and `RedbCommitPhase::PreDurableWrite` identifiers with zero vendor type or path leakage (`XA-03@v2`, `XA-04@v4`). Dependency: private `redb::Database::builder`.
//!   Outcome: returns `Err(RedbStorageError::Engine { store_root, stage: RedbEngineFailureStage::DatabaseOpen, kind, phase: RedbCommitPhase::PreDurableWrite })`.
//! - `BRANCH-ADAPTER-NEW-VALID`: Condition: `declaration` is `HolderScoped`, every admitted `ST-02` store root has a matching `RedbFilesystemBackingBinding`, and the private `redb::Database` initializes with `cache_size_bytes` and zero direct OS `std::fs` calls.
//!   Decision: constructs `RedbStorageAdapter` ready for `dyn IStoragePort` dispatch (wrapped in `ConstructRedbStorageAdapterSuccessReturn` by `construct_redb_storage_adapter`). Dependency: private `redb::Database::builder`.
//!   Outcome: returns `Ok(RedbStorageAdapter)` (or `Ok(ConstructRedbStorageAdapterSuccessReturn { adapter })`).
//!
//! Branches (`<RedbStorageAdapter as IStoragePort>::invoke`):
//! - `BRANCH-INVOKE-FRESH-RECEIPT-ACCEPTANCE-REFUSED`: Condition: `payload.envelope` is `StorageInvocationEnvelope::Fresh(input)` and `accept_storage_forms` from [`storage_port::acceptance`] against `self.declaration.member_declaration()` returns `Err(refusal)` over the received slot form descriptors and `idempotency_scope: Some(payload.idempotency_key.scope_kind())`.
//!   Decision: refuses the received descriptors ahead of canonical byte decoding, `redb` access, or single-use consumption; emits a secret-free error outcome event inside `"redb_storage_invoke"` (plus a `"scoped_store_roots"` event when `StoreRootOutOfScope`), extracts bounded `StorageUnconsumedInputs` by move via `StorageInput::into_unconsumed_inputs`, builds `StorageFailureContext::from_scope`, and returns `StorageError::from_pre_custody_refusal` (`ValueRefusal`, `ReceiptFormRefusal { expected_slot }`). Dependency: `accept_storage_forms` from [`storage_port::acceptance`], `StorageInput::into_unconsumed_inputs` from [`storage_port::port`], `StorageFailureContext::from_scope` and `StorageError::from_pre_custody_refusal` from [`storage_port::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`ValueRefusal`, `ReceiptFormRefusal { expected_slot }`, `Some(context)`) preserving all unconsumed `StorageSingleUseInput` items by move.
//! - `BRANCH-INVOKE-RESUME-BY-KEY-ACCEPTANCE-REFUSED`: Condition: `payload.envelope` is `StorageInvocationEnvelope::ResumeByKey` and `params.plan_params.operation_plan()` is non-mutating (`ReadOnlySnapshot` or `VerifyCheckpointIntegrity`) or `accept_storage_forms` over the plan-derived mutating `StorageInputForms` returns `Err(refusal)`.
//!   Decision: refuses key-only resumption on read-only or unaccepted stage plans ahead of `redb` inspection; emits a secret-free error outcome event inside `"redb_storage_invoke"`, builds empty `StorageUnconsumedInputs::from_empty`, `StorageFailureContext::from_scope`, and `StorageError::from_pre_custody_refusal` (`ValueRefusal`, `ReceiptFormRefusal { expected_slot }`). Dependency: `accept_storage_forms` from [`storage_port::acceptance`], `StorageUnconsumedInputs::from_empty`, `StorageFailureContext::from_scope`, and `StorageError::from_pre_custody_refusal` from [`storage_port::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`ValueRefusal`, `ReceiptFormRefusal { expected_slot }`, `Some(context)`, empty `StorageUnconsumedInputs`).
//! - `BRANCH-INVOKE-DECODE-OR-PRE-CUSTODY-VALIDATION-REFUSED`: Condition: on `Fresh(input)` after `accept_storage_forms` passes, `StorageTransactionRequestProduct::decode_receipt` or `StorageCheckpointInvocationInputs::validate_for_form` fails (`StorageDeclarationError`), outer `StoragePayload` `(idempotency_key, fencing_token, input_fingerprint)` disagrees with decoded inner `StorageTransactionFencingView` or `StorageCheckpointRequestView`, `operations.len()` exceeds stage-plan `max_batch_operations` or `max_operations_per_transaction()`, `ReadSnapshot` carries non-empty `attached_unconsumed_inputs`, or checkpoint `table_schemas` names a schema outside `accepted_table_schemas()` or `checkpoint_form.store_root()`.
//!   Also selects this branch when any attached `StorageSingleUseInput` carries `secret_form().is_some()` (`ZeroRawSecretAndZeroErrorPersistence`), or any non-secret attached `StorageSingleUseInput` fails borrow-only receipt validation (`SingleUseStorageCheckpointTicket::decode_receipt`, `SingleUseDeploymentId::decode_receipt`, or `SingleUseWrapper::inspect_for_receipt`).
//!   Decision: rejects the malformed frame, metadata mismatch, over-limit batch, unexpected read-only attachment, secret-bearing attachment, or out-of-scope checkpoint schema ahead of `redb` mutation and ahead of committing any single-use wrapper; emits a secret-free error outcome event inside `"redb_storage_invoke"`, extracts `StorageUnconsumedInputs` by move via `StorageInput::into_unconsumed_inputs`, and lifts `RedbStorageFailure` (`RedbStorageError::StorageDeclaration`, `TableInvariant`, or `CheckpointPrecondition`) via `lift_redb_storage_error` from [`crate::error`]. Dependency: `StorageTransactionRequestProduct::decode_receipt` and `StorageCheckpointInvocationInputs::validate_for_form` from [`storage_port::declaration`], `SingleUseDeploymentId::decode_receipt` from [`protocol_products::deployment_identity`], `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], `lift_redb_storage_error` from [`crate::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`ValueRefusal`, `MemberSource` recoverable as `RedbStorageError`, `Some(context)`) preserving all unconsumed `StorageSingleUseInput` items by move.
//! - `BRANCH-INVOKE-READ-SNAPSHOT-ISOLATED-SUCCESS`: Condition: validated `Fresh(Transaction)` carries `StorageTransactionForm::ReadSnapshot { table_schema }` with zero attached single-use inputs and aligned `StorageTransactionFencingView::ReadOnly`.
//!   Decision: acquires `self.engine` strictly inside a synchronous lexical scope, opens a `redb` `ReadTransaction`, evaluates each `GetByKey` and bounded `RangeScan` (`start_key_inclusive..=end_key_inclusive` capped per scan at `max_records` and overall at `MAX_SNAPSHOT_RETURNED_RECORDS`) against `table_schema`'s committed `redb` table decoding canonical rows via `FieldFrameCodec` from [`canonical_codec::field_frame`], collects matched records in strictly ascending `StorageTableKeyView::canonical_sort_bytes` order, drops the `ReadTransaction` and `MutexGuard` before future completion, encodes `StorageTransactionResponseProduct::try_new` (`SnapshotRecords { table_schema }`), and emits an `"ok"` outcome event inside `"redb_storage_invoke"`. Dependency: `FieldFrameCodec::decode_frame` from [`canonical_codec::field_frame`], `StorageTableKeyView::canonical_sort_bytes` and `StorageTransactionResponseProduct::try_new` from [`storage_port::declaration`].
//!   Outcome: returns `StorageCallFuture` resolving to `Ok(StorageOutput::Transaction(response))` passing `StorageTransactionResponseProduct::decode_receipt`.
//! - `BRANCH-INVOKE-VERIFY-CHECKPOINT`: Condition: validated `Fresh(Checkpoint)` carries `StorageCheckpointForm::VerifyCheckpoint { store_root, schema_version }` with zero migration ticket.
//!   Decision: reads `(store_root, request_view.checkpoint_id_bytes64)` from the committed `redb` checkpoint table inside a synchronous `ReadTransaction` lock scope and drops the guard before future completion; if absent or stored schema version disagrees with `schema_version`, emits an error outcome event and lifts `RedbStorageError::CheckpointPrecondition { store_root, operation_kind: VerifyCheckpointIntegrity }` (`ValueRefusal`) via `lift_redb_storage_error`; if present and version-aligned, encodes `StorageCheckpointResponseProduct::try_new` (`CheckpointVerifiedReceipt`) with stored `state_digest_bytes64`, `verified_table_count`, `authoritative_fencing_token`, and monotonic `completed_at_unix_millis`, and emits an `"ok"` outcome event inside `"redb_storage_invoke"`. Dependency: `StorageCheckpointResponseProduct::try_new` from [`storage_port::declaration`], `lift_redb_storage_error` from [`crate::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Ok(StorageOutput::Checkpoint(response))` or `Err(StorageError)` (`ValueRefusal`, `MemberSource` carrying `RedbStorageError::CheckpointPrecondition`).
//! - `BRANCH-INVOKE-IDEMPOTENCY-KEY-PAYLOAD-MISMATCH`: Condition: on a mutating transaction (`AtomicWrite` or `LeaseFencedAtomicWrite`) or mutating checkpoint (`CreateCheckpoint`, `PrepareMigration`, `CommitMigration`, or `RollbackCheckpoint`), `payload.idempotency_key` exists in the committed `redb` idempotency table with a differing `StorageFailedOperationForm` or with `payload.input_fingerprint == Some(presented_fp)` failing `recorded_input_fingerprint.verify_matches(&presented_fp)`.
//!   Decision: refuses divergent key reuse with zero `redb` mutation and zero single-use consumption; drops `MutexGuard`, emits a secret-free error outcome event inside `"redb_storage_invoke"`, extracts any newly supplied `Fresh` `StorageUnconsumedInputs` via `StorageInvocationEnvelope::into_unconsumed_inputs`, and returns `StorageError::from_pre_custody_refusal` (`ValueRefusal`, `KeyPayloadMismatch`). Dependency: `InputFingerprint::verify_matches` from [`boundary_wrappers::idempotency_primitives`], `StorageInvocationEnvelope::into_unconsumed_inputs` from [`storage_port::port`], `StorageError::from_pre_custody_refusal` from [`storage_port::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`ValueRefusal`, `KeyPayloadMismatch`, `Some(context)`) preserving any newly supplied `Fresh` `StorageSingleUseInput` items by move.
//! - `BRANCH-INVOKE-SETTLED-REPLAY-OUTPUT-OR-FAILURE`: Condition: on a mutating transaction or mutating checkpoint, `payload.idempotency_key` matches a settled record in the `redb` idempotency table with matching `StorageFailedOperationForm` and matching `input_fingerprint` (or `ResumeByKey` with `input_fingerprint: None`).
//!   Decision: drops `MutexGuard` without re-applying mutations; for a settled output record, emits an `"ok"` outcome event and returns the recorded `StorageOutput`; for a settled data-only observed-failure record (`SettlementOutcomeEnvelope`, carrying zero persisted error objects or error codes under `XA-03@v2`), emits an error outcome event and returns `StorageError::from_zero_recovery_refusal` (`ValueRefusal`, `ReplayedFailure { outcome }`); for an already-claimed single-use output record, emits an error outcome event and returns `StorageError::from_zero_recovery_refusal` (`ValueRefusal`, `AlreadyClaimedSingleUseOutput`). Dependency: `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`], `StorageError::from_zero_recovery_refusal` from [`storage_port::error`].
//!   Outcome: returns `StorageCallFuture` resolving to the identical recorded `Ok(StorageOutput)` or `Err(StorageError)` (`ValueRefusal`, `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`, empty `StorageUnconsumedInputs`).
//! - `BRANCH-INVOKE-LIVE-LEASE-FENCING-OR-UNKNOWN-RESUME-REFUSED`: Condition: on a mutating transaction or checkpoint, `payload.idempotency_key` holds an active unsettled lease whose `active_lease_token` is not superseded by `payload.fencing_token` (`LiveLeaseConflict`), `payload.envelope` is `ResumeByKey` with zero custodied in-flight mutation for `payload.idempotency_key`, or `payload.fencing_token` is `Some(presented_token)` with `presented_token <= highest_fencing_token`.
//!   Decision: refuses concurrent non-superseding retries, uncustodied key-only resumptions, and stale `FencingToken` writes ahead of `redb` mutation or single-use consumption; drops `MutexGuard`, emits a structured lease-conflict event and error outcome event inside `"redb_storage_invoke"`, extracts any `Fresh` `StorageUnconsumedInputs` by move, and returns `StorageError::from_pre_custody_refusal` (`LiveLeaseConflict`) or lifts `RedbStorageFailure` (`TableInvariant` or `CheckpointPrecondition`) via `lift_redb_storage_error`. Dependency: `FencingToken::compare_to_grant` from [`boundary_wrappers::idempotency_primitives`], `StorageError::from_pre_custody_refusal` from [`storage_port::error`], `lift_redb_storage_error` from [`crate::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`ValueRefusal`, `LiveLeaseConflict` or `MemberSource` carrying `RedbStorageError`, `Some(context)`) preserving any `Fresh` `StorageSingleUseInput` items by move.
//! - `BRANCH-INVOKE-MUTATING-CONFLICT-ACID-ROLLBACK`: Condition: staging all operations of an `AtomicWrite` or `LeaseFencedAtomicWrite` inside a `redb` `WriteTransaction` hits a `CompareAndSwapRecord` mismatch (`current != expected_existing.as_ref()`), or staging a mutating checkpoint hits a duplicate `(store_root, checkpoint_id_bytes64)` on `CreateCheckpoint`/`PrepareMigration`, a missing or version-mismatched checkpoint on `RollbackCheckpoint`, or a missing, already-committed, commitment-mismatched, or `presence_nonce`-replayed migration precondition on `CommitMigration`.
//!   Decision: aborts the `redb` `WriteTransaction` with zero durable table mutation (ACID rollback), drops `MutexGuard`, emits a secret-free error outcome event inside `"redb_storage_invoke"`, extracts `StorageUnconsumedInputs` by move, and lifts `RedbStorageFailure` (`TableInvariant { table_id, violation: CompareAndSwapConflict }` or `CheckpointPrecondition { store_root, operation_kind }`) via `lift_redb_storage_error` from [`crate::error`]. Dependency: `lift_redb_storage_error` from [`crate::error`], `StorageInvocationEnvelope::into_unconsumed_inputs` from [`storage_port::port`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`ValueRefusal`, `MemberSource` carrying `RedbStorageError`, `Some(context)`) preserving all unconsumed `StorageSingleUseInput` items by move with zero committed state change.
//! - `BRANCH-INVOKE-FILESYSTEM-PERSISTENCE-FAILURE`: Condition: after staging and committing or preparing durable persistence through injected `call_filesystem` from [`filesystem_port::call`] inside child span `"redb_storage_filesystem_call"` (with zero `MutexGuard` held across `.await`), `call_filesystem` returns `Err(fs_error)`.
//!   Decision: wraps `fs_error` unchanged inside `RedbStorageError::Filesystem(Box::new(fs_error))` (projecting `FilesystemDisposition` 1-to-1 onto `StorageDisposition`), emits a secret-free error outcome event inside `"redb_storage_filesystem_call"` and `"redb_storage_invoke"` (plus a `"call_deadline_millis"` event when deadline-bound), and lifts via `lift_redb_storage_error` preserving `StorageUnconsumedInputs` by move on pre-custody dispositions (`ValueRefusal`, `PreEffectFailure`) and empty inputs on post-custody dispositions (`AmbiguousInFlightFailure`, `SettledPostEffectFailure`). Dependency: `call_filesystem` from [`filesystem_port::call`], `lift_redb_storage_error` from [`crate::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`MemberSource` recoverable as `RedbStorageError::Filesystem` preserving `FilesystemError` intact via `std::error::Error::source` and `RedbStorageError::filesystem_error()`).
//! - `BRANCH-INVOKE-REDB-ENGINE-FAILURE`: Condition: any private `redb` `begin_read`, `begin_write`, `open_table`, table read/write, or `commit` operation returns a vendor error.
//!   Decision: aborts any uncommitted `WriteTransaction`, confines the `redb` vendor error locally into `RedbStorageError::Engine { store_root, stage, kind, phase }` with zero vendor types or paths exposed, drops `MutexGuard`, emits a secret-free error outcome event inside `"redb_storage_invoke"`, and lifts via `lift_redb_storage_error` with by-move `StorageUnconsumedInputs` recovery when `phase == RedbCommitPhase::PreDurableWrite` and empty inputs on post-custody phases (`XA-03@v2`, `XA-04@v4`). Dependency: `lift_redb_storage_error` from [`crate::error`].
//!   Outcome: returns `StorageCallFuture` resolving to `Err(StorageError)` (`MemberSource` recoverable as `RedbStorageError::Engine`, zero vendor handle leakage).
//! - `BRANCH-INVOKE-MUTATING-COMMIT-SUCCESS`: Condition: all operations of a mutating transaction (`AtomicWrite` or `LeaseFencedAtomicWrite`) or mutating checkpoint (`CreateCheckpoint`, `PrepareMigration`, `CommitMigration`, or `RollbackCheckpoint`, committing any required `SingleUseStorageCheckpointTicket` via `SingleUseStorageCheckpointTicket::commit`) pass validation and stage cleanly into `redb` `WriteTransaction` with `StorageHoldingKind::merge_retention` enforced on `CiphertextIndex` and separate `StorageBudgetDomain` accounting maintained (`SW-05@v2`).
//!   Decision: commits the `redb` `WriteTransaction` atomically (persisting encoded `FieldFrame` rows, updated active schema versions and checkpoints, data-only settled idempotency response without persisted errors, and advanced `highest_fencing_token`), drops `MutexGuard`, persists the durable backing image through `call_filesystem` from [`filesystem_port::call`] inside child span `"redb_storage_filesystem_call"` with zero lock guard held across `.await`, emits `"ok"` outcome events inside `"redb_storage_filesystem_call"` and `"redb_storage_invoke"`, and returns `StorageOutput::Transaction(response)` or `StorageOutput::Checkpoint(response)` directly (`XA-03@v2`, `SW-05@v2`, `ST-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `FieldFrameCodec::encode_frame` from [`canonical_codec::field_frame`], `StorageHoldingKind::merge_retention`, `SingleUseStorageCheckpointTicket::commit`, `StorageTransactionResponseProduct::try_new`, and `StorageCheckpointResponseProduct::try_new` from [`storage_port::declaration`], `call_filesystem` from [`filesystem_port::call`].
//!   Outcome: returns `StorageCallFuture` resolving to `Ok(StorageOutput::Transaction(response))` or `Ok(StorageOutput::Checkpoint(response))` passing `decode_receipt`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references [`filesystem_port::port_substitute`] and [`storage_port::port_substitute`] behind `test-support` for deterministic port-contract verification."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod engine_backend;
mod fs_persist;
mod interface;
mod invoke_events;
mod invoke_exec;
mod invoke_read;
mod invoke_stage;
mod invoke_validate;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod row_codec;
mod row_decode;
mod storage_adapter;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_errors_and_branches;
#[cfg(test)]
mod test_telemetry;

pub use self::interface::{
    ConstructRedbStorageAdapterDeps, ConstructRedbStorageAdapterFn,
    ConstructRedbStorageAdapterParams, ConstructRedbStorageAdapterPayload,
    ConstructRedbStorageAdapterReturn, ConstructRedbStorageAdapterSuccessReturn,
    REDB_STORAGE_TRACING_TARGET, RedbFilesystemBackingBinding, RedbStorageAdapterConstructorParams,
    RedbStorageAdapterTryNewReturn, SharedFilesystemPort, map_store_root_to_filesystem_scope,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ConstructRedbStorageAdapterDepsOverrides, ConstructRedbStorageAdapterParamsOverrides,
    ConstructRedbStorageAdapterPayloadOverrides, ConstructRedbStorageAdapterSuccessReturnOverrides,
    RedbFilesystemBackingBindingOverrides, RedbStorageAdapterConstructorParamsOverrides,
    build_construct_redb_storage_adapter_deps, build_construct_redb_storage_adapter_params,
    build_construct_redb_storage_adapter_payload,
    build_construct_redb_storage_adapter_success_return, build_redb_filesystem_backing_binding,
    build_redb_storage_adapter, build_redb_storage_adapter_constructor_params,
    build_redb_storage_call_deps, mock_construct_redb_storage_adapter,
};
pub use self::storage_adapter::RedbStorageAdapter;

/// Four-slot standalone factory constructing a holder-scoped [`RedbStorageAdapter`] over injected
/// `filesystem-port` bindings by delegating directly to [`RedbStorageAdapter::try_new`] (`ST-02`, `XA-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: ST-02, XA-03@v2, BRANCH-ADAPTER-NEW-VALID, BRANCH-ADAPTER-NEW-STATIC-SCOPE-REFUSED
/// // Contract: construct_redb_storage_adapter constructs a live RedbStorageAdapter for HolderScoped declarations and refuses unnarrowed StaticFullCapability declarations with ScopeSettingsMismatch.
/// // Arrange: default ConstructRedbStorageAdapterDeps, params, a HolderScoped payload, and a StaticFullCapability payload.
/// // Act: invoke construct_redb_storage_adapter on both payloads.
/// // Assert: HolderScoped succeeds with StorageIdentifier::Redb while StaticFullCapability fails with ScopeSettingsMismatch(StaticFullCapability).
/// use adapter_storage_redb::adapter::{
///     ConstructRedbStorageAdapterDepsOverrides, ConstructRedbStorageAdapterParams,
///     ConstructRedbStorageAdapterPayload, ConstructRedbStorageAdapterPayloadOverrides,
///     build_construct_redb_storage_adapter_deps, build_construct_redb_storage_adapter_payload,
///     construct_redb_storage_adapter,
/// };
/// use adapter_storage_redb::declaration::{
///     DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload,
///     RedbStorageDeclarationError, RedbStorageDeclarationScopeKind, declare_redb_storage,
/// };
/// use adapter_storage_redb::error::RedbStorageError;
/// use storage_port::declaration::StorageIdentifier;
///
/// // Arrange
/// let deps = build_construct_redb_storage_adapter_deps(
///     ConstructRedbStorageAdapterDepsOverrides::default(),
/// );
/// let holder_payload = build_construct_redb_storage_adapter_payload(
///     ConstructRedbStorageAdapterPayloadOverrides::default(),
/// );
/// let static_decl = declare_redb_storage(
///     &DeclareRedbStorageDeps {},
///     DeclareRedbStorageParams {},
///     DeclareRedbStoragePayload::StaticFullCapability,
/// )
/// .expect("static declaration succeeds")
/// .declaration;
///
/// // Act
/// let constructed =
///     construct_redb_storage_adapter(&deps, ConstructRedbStorageAdapterParams {}, holder_payload)?;
/// let refused = construct_redb_storage_adapter(
///     &deps,
///     ConstructRedbStorageAdapterParams {},
///     ConstructRedbStorageAdapterPayload {
///         declaration: static_decl,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     constructed.adapter.declaration().member_id(),
///     StorageIdentifier::Redb
/// );
/// assert_eq!(
///     refused.expect_err("static scope refused"),
///     RedbStorageError::Declaration(Box::new(
///         RedbStorageDeclarationError::ScopeSettingsMismatch {
///             scope_kind: RedbStorageDeclarationScopeKind::StaticFullCapability,
///         }
///     ))
/// );
/// # Ok::<(), RedbStorageError>(())
/// ```
pub fn construct_redb_storage_adapter(
    deps: &ConstructRedbStorageAdapterDeps,
    params: ConstructRedbStorageAdapterParams,
    payload: ConstructRedbStorageAdapterPayload,
) -> ConstructRedbStorageAdapterReturn {
    let ConstructRedbStorageAdapterParams {} = params;
    let adapter = RedbStorageAdapter::try_new(RedbStorageAdapterConstructorParams {
        declaration: payload.declaration,
        filesystem_bindings: deps.filesystem_bindings.clone(),
    })?;
    Ok(ConstructRedbStorageAdapterSuccessReturn { adapter })
}
