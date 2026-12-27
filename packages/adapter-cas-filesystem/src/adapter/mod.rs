//! `Send`-future `ICasPort` adapter implementing atomic temp-then-rename `CT-MERKLE-512-4K-V1` commit, zero symlinks, and zero-network hit serving over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`filesystem_port::call`], [`idempotency_store_port::call`], [`hashing_port::call`], [`storage_port::call`], and [`cas_port::port`].
//!
//! This process-boundary adapter folder sits at the top of `adapter-cas-filesystem` above [`crate::settings`], [`crate::declaration`], and [`crate::error`] and is imported in production code exclusively by composition roots.
//! It implements the cohesive dynamically dispatchable `ICasPort` trait (`FilesystemCasAdapter`) over injected `filesystem-port/call`, `idempotency-store-port/call`, `hashing-port/call`, and `storage-port/call` collaborators with zero direct OS handles, zero concrete or sibling adapter imports in production, zero lock guards held across `.await`, and bounded operational deadlines from [`crate::settings`].
//! Every mutating invocation enforces universal Option C1 unkeyed `64`-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `PlaintextPublic` commitment verification, atomic same-volume temp-then-rename visibility, zero symlinks, and zero secret ingress (`PR-04`), maintains holder-scoped plaintext quota, live-project pinning, LRU unpinned eviction, non-re-authorizable eviction warnings, basis-point hit rate, and cross-project reuse strictly isolated from `seed-host-port` ciphertext obligations (`PR-05`), and serves retained local CAS hits with zero swarm access, zero chain access, zero entitlement acquisition, and zero decryption authorization (`PR-06`).
//! Stage-key lease acquisition, monotonic `FencingToken` authority, data-only outcome settlement, and lapsed-lease reconciliation execute through `idempotency-store-port/call` and `cas-port/reconcile` (`XA-03@v3`); every inner family error (`FilesystemError`, `IdempotencyStoreError`, `HashingError`, `StorageError`) is preserved unchanged inside `FilesystemCasError` for standard error-trait downcasting with secret-free `XA-04` diagnostics and by-move `SingleUseWrapper` recovery on pre-effect refusals; and every port invocation, inner family call, deadline expiry, and reached bound reports direct secret-free `tracing` spans and structured outcome events with zero measured durations, verified in `#[cfg(test)]` through `telemetry-capture/capture` and the `cas-port` producer, consumer, and port contract runners (`RO-04`, `RO-05@v2`).
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//! - [`filesystem_port::acceptance`]
//! - [`filesystem_port::call`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`idempotency_store_port::port`]
//! - [`idempotency_store_port::acceptance`]
//! - [`idempotency_store_port::call`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`hashing_port::port`]
//! - [`hashing_port::acceptance`]
//! - [`hashing_port::call`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`storage_port::port`]
//! - [`storage_port::acceptance`]
//! - [`storage_port::call`]
//! - [`cas_port::declaration`]
//! - [`cas_port::error`]
//! - [`cas_port::port`]
//! - [`cas_port::acceptance`]
//! - [`cas_port::call`]
//! - [`cas_port::reconcile`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`cas_port::port_substitute`]",
    doc = "- [`filesystem_port::port_substitute`]",
    doc = "- [`idempotency_store_port::port_substitute`]",
    doc = "- [`storage_port::port_substitute`]"
)]
#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]
//!
//! Requirements:
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//! - `XA-03@v3`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Direct `tracing` target, span, fingerprinting, and custody-default constants:
//!   - `FILESYSTEM_CAS_TRACING_TARGET` (`"adapter_cas_filesystem::adapter"`), `FILESYSTEM_CAS_SPAN_INVOKE` (`"cas.filesystem.invoke"`), and `FILESYSTEM_CAS_SPAN_INNER_CALL` (`"cas.filesystem.inner_call"`): canonical direct `tracing` target and span names recording `member_id` (`"filesystem"`), `operation` (`CasOperationKind::name`), `envelope_kind` (`CasInvocationEnvelopeKind::name`), `idempotency_scope` (`IdempotencyScopeKind::name`), optional `fencing_sequence`, and inner-call `inner_family` and `inner_operation` identifiers with zero raw secret or payload bytes and zero duration measurements (`RO-04`, `RO-05@v2`; the collector timestamps span starts and events, and readers compute durations from timestamps).
//!   - `FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES` (`32_usize`) and `FILESYSTEM_CAS_FINGERPRINT_CONTEXT` (`b"chaintorrent.adapter-cas-filesystem.stage-fingerprint.v1"`, `56` bytes within `MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES` (`32_768`) from [`cas_port::port`]): fixed `256`-bit `SecretFormDescriptor::DerivedKeyMaterial` key width and domain-separation context for `CasInput::input_fingerprint` (`XA-03@v3`).
//!   - `FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE` (`"adapter.cas.filesystem"`), `FILESYSTEM_CAS_DEFAULT_LEASE_DURATION_MILLIS` (`30_000_u64`), and `FILESYSTEM_CAS_DEFAULT_RETENTION_DURATION_MILLIS` (`86_400_000_u64`): canonical holder-scoped `IdempotencyNamespace` and `RetentionAndLeasePolicy` bounds within [`idempotency_store_port::declaration`] limits (`XA-03@v3`).
//! - Named return alias, collaborator bundle, constructor parameters, and `ICasPort` adapter (`interface.rs` and `mod.rs`):
//!   - `FilesystemCasAdapterTryNewReturn = Result<FilesystemCasAdapter, FilesystemCasError>` (over `FilesystemCasError` from [`crate::error`]).
//!   - `FilesystemCasAdapterDeps` (`Send + Sync + 'static`, metadata-only `std::fmt::Debug`, omitting production `Default`) holding the four injected inner family-port collaborators invoked exclusively through their family `call` entrypoints:
//!     - `pub filesystem_identifier: FilesystemIdentifier`, `pub filesystem_declaration: FilesystemDeclaration`, and `pub filesystem_port: std::sync::Arc<dyn IFilesystemPort>` (from [`filesystem_port::declaration`] and [`filesystem_port::port`], bound per-call into `CallFilesystemDeps<'_>` for `call_filesystem` from [`filesystem_port::call`] under `FilesystemHolderScope::PlaintextCasStore` and `ContentShardingLayout::TwoPrefixLevels`);
//!     - `pub idempotency_store_deps: IdempotencyStoreCallDeps`, `pub idempotency_store_identifier: IdempotencyStoreIdentifier`, and `pub idempotency_store_plan_params: IdempotencyStorePlanParams` (from [`idempotency_store_port::call`] and [`idempotency_store_port::declaration`], invoked via `call_idempotency_store`);
//!     - `pub hashing_deps: HashingCallDeps` and `pub hashing_identifier: HashingIdentifier` (from [`hashing_port::call`] and [`hashing_port::declaration`], selecting `HashingIdentifier::CtMerkle` and invoked via `call_hashing` for `CT-MERKLE-512-4K-V1` `PlaintextPublic` commitment and verified-slice proof validation);
//!     - `pub storage_deps: StorageCallDeps` and `pub storage_identifier: StorageIdentifier` (from [`storage_port::call`] and [`storage_port::declaration`], invoked via `call_storage` over `StorageTableId::CasIndex` in `StorageBudgetDomain::PlaintextCas` and `StorageRootIdentifier::PlaintextCas`, never touching `StorageTableId::CiphertextIndex` or `StorageBudgetDomain::CiphertextStore`).
//!   - `FilesystemCasAdapterConstructorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `std::fmt::Debug`; `{ pub settings: FilesystemCasSettings, pub fingerprint_key: SecretWrapper, pub deps: FilesystemCasAdapterDeps }` over [`crate::settings`] and [`boundary_wrappers::secret_wrapper`]).
//!   - `FilesystemCasAdapter` (`Send + Sync + 'static`, metadata-only `std::fmt::Debug`, zero OS handles, zero `Instant` or duration timers) holding private validated `settings: FilesystemCasSettings`, settings-bound `declaration: CasMemberDeclaration` (derived via `filesystem_cas_member_declaration_for_settings` from [`crate::declaration`]), validated `32`-byte `DerivedKeyMaterial` `fingerprint_key: SecretWrapper`, `deps: FilesystemCasAdapterDeps`, a bounded `tokio::sync::Semaphore` initialized to `usize::from(settings.concurrency_limit().get())` for concurrent staging admission (`PR-04`), and an internal `std::sync::Mutex` for strictly synchronous ephemeral accounting updates whose guard is always dropped before any `.await` point:
//!     - Constructed via `FilesystemCasAdapter::try_new(params: FilesystemCasAdapterConstructorParams) -> FilesystemCasAdapterTryNewReturn`, validating `fingerprint_key` form and non-zero key bytes via constant-time accumulation (`subtle`), `filesystem_declaration.holder_scope() == FilesystemHolderScope::PlaintextCasStore`, and member registration across `hashing_deps`, `idempotency_store_deps`, and `storage_deps`.
//!     - Exposes non-consuming inspectors `settings(&self) -> &FilesystemCasSettings`, `declaration(&self) -> &CasMemberDeclaration`, `const fn member_identifier(&self) -> CasIdentifier` (`FILESYSTEM_CAS_IDENTIFIER`), and `fingerprint_key_form(&self) -> SecretFormDescriptor`.
//!     - Implements `ICasPort` from [`cas_port::port`] (`fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a>`):
//!       - Wraps every invocation inside `FILESYSTEM_CAS_SPAN_INVOKE` and every inner family call inside `FILESYSTEM_CAS_SPAN_INNER_CALL` via direct `tracing`, emitting structured outcome events carrying `disposition`, `refusal_detail` or `cause_kind`, `recovery_action`, and governing setting names (`call_deadline_millis`, `max_concurrent_commits`, `max_pinned_projects_per_root`, `max_retained_bytes`, `max_tarball_bytes`) on deadlines, reached bounds, and refusals with zero raw secret bytes and zero measured durations (`RO-04`, `RO-05@v2`).
//!       - Enforces `self.settings.call_deadline().as_duration()` via `tokio::time::timeout` around every asynchronous inner process-boundary call (`call_filesystem`, `call_idempotency_store`, `call_storage`) so no caller waits without a deadline while keeping futures cancel-safe and free of lock guards across `.await`.
//!       - Executes pre-decode execution-context (`CasCallPayload::validate_execution_context`), receipt (`CasInput::verify_pre_decode_receipt`), and `accept_cas_forms` ([`cas_port::acceptance`]) checks alongside borrow-only product receipt decoding (`SingleUseWrapper`, `MerkleRootProduct`, `MerkleOutboardProduct`, `MerkleVerifiedSliceProduct`, `DeploymentId`) and `CasInput::input_fingerprint` ahead of single-use consumption or disk mutation, recovering unconsumed `SingleUseWrapper` tickets by move on every pre-effect refusal (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
//!       - On `ServeHit`, reads `StorageTableId::CasIndex` via `call_storage` and committed tarball and outboard files via `call_filesystem` (`ReadCommittedEntry`, `FilesystemMissingEntryPolicy::ReportAbsent`), refusing absent or `ProvisionalAwaitingFinalizer` artifacts with `CasRefusalDetail::ArtifactNotFound` and re-encoding across admitted `FieldFrame` / `EvmAbi` codecs as needed with zero swarm, zero chain, zero entitlement, and zero decryption-authorization calls (`PR-04`, `PR-06`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `FilesystemCasAdapterDeps` (taking handed collaborator ports ahead of overrides), `FilesystemCasAdapterConstructorParams`, and `FilesystemCasAdapter`.
//!   - `FilesystemCasPortContractSubjectFactory` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`) implementing `ICasPortContractSubjectFactory` and `ICasPortContractClock` from `cas_port::port_substitute`, wiring `FilesystemCasAdapter` over `FilesystemPortSubstitute` (`filesystem_port::port_substitute`), `IdempotencyStorePortSubstitute` (`idempotency_store_port::port_substitute`), `InMemoryStoragePort` (`storage_port::port_substitute`), and an injected `SharedHashingPort` (`concrete-hashing-ct-merkle` in `#[cfg(test)]`) across both `CasPortContractSubjectScenario::Healthy` and `CasPortContractSubjectScenario::SymlinkContaminatedStaging` so `run_cas_producer_contract` and `run_cas_consumer_contract` ([`cas_port::call`]), `run_cas_port_contract` (`cas_port::port_substitute`), and `reconcile_cas` ([`cas_port::reconcile`]) verify `FilesystemCasAdapter` deterministically alongside `telemetry_capture::capture::arm` in `#[cfg(test)]`.
//!
//! Branches (`FilesystemCasAdapter::try_new`, inspectors, and metadata-only `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-TRY-NEW-REJECT-FINGERPRINT-KEY`: Condition: `params.fingerprint_key.form_descriptor()` differs from `SecretFormDescriptor::DerivedKeyMaterial { declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES }`, or `params.fingerprint_key.expose_secret_bytes()` is all `0_u8` under constant-time byte accumulation (`subtle`).
//!   Decision: refuses invalid key classification, wrong byte width, or degenerate all-zero fingerprint key material ahead of adapter construction without logging or exposing raw secret bytes (`PR-04`, `XA-04`).
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], and `FilesystemCasError::from_pre_effect` from [`crate::error`].
//!   Outcome: returns `Err(FilesystemCasError)` (`CasDisposition::ValueRefusal`, `FilesystemCasErrorCause::SecretMaterialForbidden { secret_form: params.fingerprint_key.form_descriptor() }`).
//! - `BRANCH-ADAPTER-TRY-NEW-REJECT-UNWIRED-COLLABORATOR`: Condition: `params.fingerprint_key` is valid, and either `params.deps.filesystem_declaration.holder_scope() != FilesystemHolderScope::PlaintextCasStore`, `params.deps.filesystem_declaration.identifier() != params.deps.filesystem_identifier`, `!params.deps.hashing_deps.members.contains_key(&params.deps.hashing_identifier)`, `!params.deps.idempotency_store_deps.members.contains_key(&params.deps.idempotency_store_identifier)`, or `params.deps.storage_deps.member(params.deps.storage_identifier).is_none()`.
//!   Decision: refuses mis-scoped holder authority or unregistered inner family collaborators fail-closed at construction (`PR-04`, `PR-05`, `XA-04`).
//!   Dependency: `FilesystemDeclaration::{holder_scope, identifier}` from [`filesystem_port::declaration`], `StorageCallDeps::member` from [`storage_port::call`], and `FilesystemCasError::from_pre_effect` from [`crate::error`].
//!   Outcome: returns `Err(FilesystemCasError)` (`CasDisposition::ValueRefusal`, `FilesystemCasErrorCause::PortValidation` or `FilesystemCasErrorCause::BoundaryFailure`).
//! - `BRANCH-ADAPTER-TRY-NEW-VALID-AND-INSPECT`: Condition: `params.fingerprint_key` is a non-zero `32`-byte `DerivedKeyMaterial` secret and all four inner family collaborators are registered and holder-scoped to `PlaintextCasStore`.
//!   Decision: derives settings-bound `CasMemberDeclaration` via `filesystem_cas_member_declaration_for_settings`, initializes the bounded staging semaphore from `params.settings.concurrency_limit().get()`, stores private adapter fields, and exposes `settings`, `declaration`, `member_identifier`, `fingerprint_key_form`, and metadata-only `Debug` (`PR-04`, `PR-05`, `PR-06`).
//!   Dependency: `filesystem_cas_member_declaration_for_settings` from [`crate::declaration`], `FilesystemCasSettings::concurrency_limit` from [`crate::settings`], and `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(FilesystemCasAdapter)`.
//!
//! Branches (`ICasPort::invoke` pre-effect validation, lease fencing, deadline expiry, and error lifting):
//! - `BRANCH-INVOKE-PRE-DECODE-CONTEXT-OR-ACCEPTANCE-REFUSAL`: Condition: `payload.validate_execution_context` against `self.declaration.operation_declaration(params.plan_params.operation)` fails, `CasInvocationEnvelope::Fresh(input)` fails `input.verify_pre_decode_receipt`, or `accept_cas_forms` over `(self.declaration.clone(), params.plan_params)` and projected `Fresh` or baseline `ResumeByKey` `CasInputSlotForms` with `Some(execution_key.scope_kind())` returns `Err(composition_refusal)`.
//!   Decision: maps `CasPreEffectContextRefusal`, pre-decode refusal, or all `31` `CasCompositionRefusal` variants via exhaustive `match` (zero wildcard arms) onto `CasError::from_read_only_resume_refusal` or `CasError::from_pre_effect_refusal` (`CasPreEffectDisposition::ValueRefusal`), recovers `payload.into_unconsumed_single_use_ticket()` by move ahead of consuming any wrapper or calling any inner port, and emits a secret-free structured refusal event inside `FILESYSTEM_CAS_SPAN_INVOKE` carrying `disposition`, `recovery_action`, and form descriptors alone (`PR-04`, `PR-05`, `PR-06`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CasMemberDeclaration::operation_declaration` from [`cas_port::declaration`], `CasCallPayload::{validate_execution_context, into_unconsumed_single_use_ticket}` and `CasInput::verify_pre_decode_receipt` from [`cas_port::port`], `accept_cas_forms` from [`cas_port::acceptance`], and `CasError::{from_pre_effect_refusal, from_read_only_resume_refusal}` from [`cas_port::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`, carrying any unconsumed `SingleUseWrapper` by move).
//! - `BRANCH-INVOKE-PRODUCT-DECODE-OR-FINGERPRINT-REFUSAL`: Condition: execution-context, pre-decode, and `accept_cas_forms` checks succeed on `CasInvocationEnvelope::Fresh(input)`, and borrow-only product validation fails (`SingleUseWrapper::inspect_for_receipt` or `expose_for_custody`, `CasRootFormDescriptor::try_from_merkle_root_form`, `MerkleRootProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `DeploymentId::decode_receipt`, or `CasInput::input_fingerprint` under `self.fingerprint_key` and `FILESYSTEM_CAS_FINGERPRINT_CONTEXT`).
//!   Decision: refuses malformed canonical encodings ahead of single-use consumption or inner-port mutation, emits a secret-free structured refusal event inside `FILESYSTEM_CAS_SPAN_INVOKE`, and recovers `payload.into_unconsumed_single_use_ticket()` by move (`PR-04`, `PR-05`, `PR-06`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SingleUseWrapper::{inspect_for_receipt, expose_for_custody}` from [`boundary_wrappers::single_use_wrapper`], `DeploymentId::decode_receipt` from [`protocol_products::deployment_identity`], `MerkleRootProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, and `MerkleVerifiedSliceProduct::decode_receipt` from [`protocol_products::merkle_commitment`], `CasInput::input_fingerprint` and `CasCallPayload::into_unconsumed_single_use_ticket` from [`cas_port::port`], and `CasError::from_pre_effect_refusal` from [`cas_port::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`, carrying any unconsumed `SingleUseWrapper` by move).
//! - `BRANCH-INVOKE-STAGE-KEY-LEASE-FENCING-AND-REPLAY`: Condition: a mutating `CasOperationKind` (`performs_irreversible_effect() == true`) invokes `call_idempotency_store` inside `FILESYSTEM_CAS_SPAN_INNER_CALL` (`AcquireStageLease` on `Fresh` or `ResumeStageByKey` on `ResumeByKey`) and encounters an unseen resume key (`RecordNotFound` -> `CasRefusalDetail::UnknownResumeKey`), a superseded recovery token (`SupersededFencingToken`), a divergent `InputFingerprint` or ticket re-submission (`KeyPayloadMismatch`), an active unexpired lease (`LiveLeaseConflict`), or an already-settled record (`SettledReplay` returning decoded `CasOutput` via `CasOutcomeSlotFrame` from [`cas_port::reconcile`], or `ReplayedFailure` carrying data-only `ObservedSettlementOutcome`).
//!   Decision: enforces monotonic `FencingToken` authority, key-payload immutability, live-lease exclusion, and data-only idempotent replay without re-executing disk or index mutations, emitting a structured outcome event inside `FILESYSTEM_CAS_SPAN_INVOKE` (`XA-03@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `CasOutcomeSlotFrame::try_new` from [`cas_port::reconcile`], `FilesystemCasError::into_cas_error` from [`crate::error`], and `CasError::{from_pre_effect_refusal, from_live_lease_refusal, from_ticketless_irreversible_refusal}` from [`cas_port::error`].
//!   Outcome: resolves `CasCallFuture` to `Ok(replayed_cas_output)` or `Err(CasError)` preserving pre-effect `SingleUseWrapper` recovery on `KeyPayloadMismatch`/`LiveLeaseConflict` and zero residual ticket on settled `ReplayedFailure` or `UnknownResumeKey`.
//! - `BRANCH-INVOKE-CALL-DEADLINE-EXPIRED`: Condition: `tokio::time::timeout(self.settings.call_deadline().as_duration(), ...)` elapses while awaiting `call_filesystem`, `call_idempotency_store`, or `call_storage`.
//!   Decision: emits a structured deadline-elapsed event inside `FILESYSTEM_CAS_SPAN_INVOKE` naming `setting = "call_deadline_millis"` with zero measured duration (`RO-04`, `RO-05@v2`), classifies pre-custody timeout as `CasPreEffectDisposition::PreEffectFailure` (recovering any unconsumed `SingleUseWrapper` by move) and post-custody timeout on mutating operations as `CasPostCustodyDisposition::AmbiguousInFlightFailure` (leaving the unsettled lease to lapse to `reconcile_cas`), and lifts `FilesystemCasError` (`FilesystemCasBoundaryFailureKind::CallDeadlineExpired`) via `into_cas_error` (`XA-03@v3`, `XA-04`).
//!   Dependency: `FilesystemCasSettings::call_deadline` from [`crate::settings`], `FilesystemCasError::{from_pre_effect, from_post_custody, into_cas_error}` from [`crate::error`], and `tokio::time::timeout`.
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` downcastable to `FilesystemCasError` (`BoundaryFailure { kind: CallDeadlineExpired }`).
//! - `BRANCH-INVOKE-INNER-PORT-ERROR-PRESERVED-AND-LIFTED`: Condition: any inner call to `call_filesystem`, `call_idempotency_store`, `call_hashing`, or `call_storage` returns `Err(inner_error)` outside protocol-handled refusal branches.
//!   Decision: maps the inner disposition via `map_filesystem_disposition`, `map_idempotency_store_disposition`, `map_hashing_disposition`, or `map_storage_disposition`, wraps the exact inner error unchanged in `FilesystemCasErrorCause::{Filesystem, IdempotencyStore, Hashing, Storage}`, lifts `FilesystemCasError` into `CasError` via `into_cas_error` (preserving `CasError::downcast_member_source::<FilesystemCasError>()` and inner-error downcasting alongside pre-effect `SingleUseWrapper` recovery), and emits a secret-free structured error event inside `FILESYSTEM_CAS_SPAN_INVOKE` carrying `disposition`, `cause_kind`, and `recovery_action` (`XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `map_filesystem_disposition`, `map_idempotency_store_disposition`, `map_hashing_disposition`, `map_storage_disposition`, and `FilesystemCasError::{from_pre_effect, from_post_custody, into_cas_error}` from [`crate::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` preserving the exact inner family error and safe `CasRecoveryAction`.
//!
//! Branches (`ICasPort::invoke` per-operation execution across all eight `CasOperationKind` variants):
//! - `BRANCH-INVOKE-COMMIT-ARTIFACT-REFUSE-SYMLINK-STREAM-CEILING-OR-MERKLE-MISMATCH`: Condition: `CommitArtifact` encounters a tarball exceeding the effective tarball ceiling (`min(self.settings.max_tarball_byte_limit(), declared_tarball_byte_ceiling)`), a non-contiguous, truncated, or mismatched slice/outboard stream, a symlink refusal from `call_filesystem`, or a `CT-MERKLE-512-4K-V1` `PlaintextPublic` verification failure from `call_hashing` (`VerifySliceProof` / `CommitMerkle` root disagreement with `target_root`).
//!   Decision: refuses the artifact ahead of atomic rename onto the content-addressed target path so incomplete, corrupted, oversized, or symlink-tainted data never becomes serveable (`PR-04`), emits a structured refusal event naming `max_tarball_bytes` when ceiling-bound (`RO-04`, `RO-05@v2`), recovers any unconsumed pre-custody `SingleUseWrapper` by move, and surfaces `CasRefusalDetail::{TarballByteLengthExceedsLimit, IncompleteArtifactStream, SymlinkEntryRejected, MerkleRootMismatch}` (`PR-04`, `XA-04`).
//!   Dependency: `call_hashing` from [`hashing_port::call`], `call_filesystem` from [`filesystem_port::call`], and `CasError::from_pre_effect_refusal` from [`cas_port::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`) with zero committed CAS entry created.
//! - `BRANCH-INVOKE-COMMIT-ARTIFACT-QUOTA-AND-EVICTION-PRESSURE`: Condition: `CommitArtifact` verifies the tarball and checks `StorageTableId::CasIndex` (`StorageBudgetDomain::PlaintextCas`) via `call_storage` under `CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes }`, and adding the new non-deduplicated tarball exceeds `max_retained_bytes`.
//!   Decision: evaluates `params.plan_params.eviction_form` strictly over unpinned finalized plaintext CAS entries (never touching `StorageTableId::CiphertextIndex` or `StorageBudgetDomain::CiphertextStore`, `PR-05`): refuses with `CasRefusalDetail::QuotaExceeded` under `RefuseOnQuotaExceeded` or when pinned plaintext bytes alone prevent fitting the new tarball (emitting a bound-reached event naming `max_retained_bytes`); refuses with `CasRefusalDetail::NonReauthorizableEvictionRefused` under `EvictReauthorizableUnpinnedOnly` when only non-re-authorizable unpinned entries exist; or evicts unpinned LRU finalized entries via `call_filesystem` (`RemoveScopedEntry`) and `call_storage` (`CasIndex`), appending bounded `CasEvictionWarningRecord`s (`<= MAX_CAS_EVICTION_WARNING_RECORDS`) for non-re-authorizable evictions under `EvictUnpinnedLeastRecentlyUsedWithWarning` (`PR-05`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_storage` from [`storage_port::call`], `call_filesystem` from [`filesystem_port::call`], and `CasError::from_pre_effect_refusal` from [`cas_port::error`].
//!   Outcome: either frees sufficient unpinned plaintext headroom to proceed with commit or resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`, `QuotaExceeded` or `NonReauthorizableEvictionRefused`).
//! - `BRANCH-INVOKE-COMMIT-ARTIFACT-ATOMIC-TEMP-THEN-RENAME-SUCCESS`: Condition: `CommitArtifact` passes verification and quota checks, acquires a bounded staging permit from the `concurrency_limit` semaphore (emitting a structured bound-reached event naming `max_concurrent_commits` if no permit is immediately available), and commits either as `ProvisionalAwaitingFinalizer` (`Compensable`) or `ServeableFinalized` (`Resumable`).
//!   Decision: stages tarball and companion `MerkleOutboard` files under `{holder_root}/tmp/` and atomically renames onto `{cas_root}/{root_hex[0..2]}/{root_hex[2..4]}/{root_hex}/` via `call_filesystem` (`AtomicTempThenRenameWrite`, `PlaintextCasStore`, `TwoPrefixLevels`, `ImmutableReadOnlyFile`, `ZeroSymlinks`) without holding any mutex guard across `.await`, records artifact metadata, provenance, pin state, and `PR-05` counters in `StorageTableId::CasIndex` via `call_storage`, persists the data-only `CasOutcomeSlotFrame` via `call_idempotency_store` (`SettleStageOutcome`) under the active `FencingToken`, emits a structured success event inside `FILESYSTEM_CAS_SPAN_INVOKE`, and drops the staging permit (`PR-04`, `PR-05`, `XA-03@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `call_storage` from [`storage_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], `CasOutcomeSlotFrame::try_new` from [`cas_port::reconcile`], and `tokio::sync::Semaphore::acquire`.
//!   Outcome: resolves `CasCallFuture` to `Ok(CasOutput::CommitArtifact(CasCommitArtifactOutput))` passing `CasOutput::validate_receipt()`.
//! - `BRANCH-INVOKE-FINALIZE-AND-COMPENSATE-COMMIT`: Condition: `FinalizeCommit` or `CompensateCommit` executes under `{SagaFinalizer}` or `{SagaCompensation}` with an active `FencingToken`.
//!   Decision: `FinalizeCommit` promotes the `ProvisionalAwaitingFinalizer` staging commit to `ServeableFinalized` via `call_filesystem` (`FinalizeProvisionalWrite`) and `call_storage` (`CasIndex`), refusing absent targets as `ArtifactNotFound`; `CompensateCommit` rolls back provisional files via `call_filesystem` (`CompensateProvisionalWrite`) and updates `CasIndex`, classifying rollback as `CasCompensationOutcomeKind::ProvisionalRemoved` or idempotent `CasCompensationOutcomeKind::AlreadyAbsentOrCompensated`; both settle data-only `CasOutcomeSlotFrame` records via `call_idempotency_store` and emit structured outcome events (`PR-04`, `XA-03@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `call_storage` from [`storage_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], and `CasOutcomeSlotFrame::try_new` from [`cas_port::reconcile`].
//!   Outcome: resolves `CasCallFuture` to `Ok(CasOutput::FinalizeCommit(_))` or `Ok(CasOutput::CompensateCommit(_))`, or `Err(CasError)`.
//! - `BRANCH-INVOKE-SERVE-HIT-ZERO-NETWORK-LOCAL-ONLY`: Condition: read-only `ServeHit` targets an admitted `PlaintextPublic` `CT-MERKLE-512-4K-V1` `target_root`.
//!   Decision: queries `StorageTableId::CasIndex` read-only via `call_storage` and reads committed tarball and outboard bytes via `call_filesystem` (`ReadCommittedEntry`, `ReportAbsent`) with zero swarm, zero chain, zero entitlement, and zero decryption-authorization calls (`PR-06`): increments `miss_count` and refuses absent or `ProvisionalAwaitingFinalizer` artifacts with `CasRefusalDetail::ArtifactNotFound` (`ValueRefusal`), or increments `hit_count`, updates LRU recency, re-encodes `MerkleOutboardProduct` and `MerkleVerifiedSliceProduct` into `target_root.form().codec_kind()` (`FieldFrame` or `EvmAbi`), validates `CasServedTarball::validate_receipt()`, and emits a structured hit or miss outcome event inside `FILESYSTEM_CAS_SPAN_INVOKE` (`PR-04`, `PR-06`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_storage` from [`storage_port::call`], `call_filesystem` from [`filesystem_port::call`], `CasServedTarball::validate_receipt` from [`cas_port::port`], and `CasError::from_pre_effect_refusal` from [`cas_port::error`].
//!   Outcome: resolves `CasCallFuture` to `Ok(CasOutput::ServeHit(CasServeHitOutput))` (`LocalRetainedZeroRemoteZeroAuth`, `ZeroSymlinks`) or `Err(CasError)` (`ValueRefusal`, `ArtifactNotFound`).
//! - `BRANCH-INVOKE-PIN-AND-UNPIN-PROJECT`: Condition: `PinProject` (`LiveProjectPinned`) or `UnpinProject` (`LiveProjectUnpin`) executes on `target_root` and `project_pin_id`.
//!   Decision: verifies the target artifact exists as `ServeableFinalized` in `StorageTableId::CasIndex` (refusing absent or provisional entries with `ArtifactNotFound`), enforces `self.settings.pin_cardinality_limit().get()` on new pins (emitting a bound-reached event naming `max_pinned_projects_per_root` and refusing with `CasRefusalDetail::LiveProjectPinConflict` when exceeded), updates `resolving_projects` and cross-project reuse accounting in `CasIndex` via `call_storage`, settles via `call_idempotency_store`, and emits a structured outcome event (`PR-05`, `XA-03@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_storage` from [`storage_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], `FilesystemCasSettings::pin_cardinality_limit` from [`crate::settings`], `CasOutcomeSlotFrame::try_new` from [`cas_port::reconcile`], and `CasError::from_pre_effect_refusal` from [`cas_port::error`].
//!   Outcome: resolves `CasCallFuture` to `Ok(CasOutput::PinProject(_))` or `Ok(CasOutput::UnpinProject(_))`, or `Err(CasError)`.
//! - `BRANCH-INVOKE-ENFORCE-QUOTA-EVICTION-AND-INSPECT-POLICY`: Condition: `EnforceQuotaEviction` (mutating, `Resumable`) or `InspectCachePolicy` (read-only) is invoked.
//!   Decision: `EnforceQuotaEviction` inspects `StorageTableId::CasIndex` via `call_storage`, evicts unpinned finalized plaintext entries in deterministic LRU order via `call_filesystem` (`RemoveScopedEntry`) and `call_storage` until `required_headroom_bytes` is satisfied or refuses under `RefuseOnQuotaExceeded` / `EvictReauthorizableUnpinnedOnly` without ever touching `CiphertextIndex` or pinned artifacts, records bounded `CasEvictionWarningRecord`s (`<= MAX_CAS_EVICTION_WARNING_RECORDS`), and settles via `call_idempotency_store`; `InspectCachePolicy` reads `StorageTableId::CasIndex` read-only via `call_storage` and projects `CasCachePolicyReport` with integer basis-point `hit_rate_basis_points()` (`PR-05`, `XA-03@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_storage` from [`storage_port::call`], `call_filesystem` from [`filesystem_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], `CasCachePolicyReport::validate` from [`cas_port::port`], and `CasOutcomeSlotFrame::try_new` from [`cas_port::reconcile`].
//!   Outcome: resolves `CasCallFuture` to `Ok(CasOutput::EnforceQuotaEviction(_))` or `Ok(CasOutput::InspectCachePolicy(_))`, or `Err(CasError)`.
//!
//! Branches (`FilesystemCasPortContractSubjectFactory`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-SUBJECT-FACTORY-PREPARE-AND-CLOCK`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `prepare_port_contract_subject` is invoked for `CasPortContractSubjectScenario::Healthy` or `CasPortContractSubjectScenario::SymlinkContaminatedStaging`, or `advance_subject_clock` advances virtual time by `params.delta_millis`.
//!   Decision: prepares isolated `FilesystemPortSubstitute` (configured to reject symlinks on `SymlinkContaminatedStaging`), `IdempotencyStorePortSubstitute` (configured to `initial_unix_millis` and `lease_duration_millis`), and `InMemoryStoragePort` handles alongside the injected `SharedHashingPort`, builds a fresh `FilesystemCasAdapter`, wraps it in `PreparedCasPortContractSubject`, and advances substitute virtual clocks via `checked_add` without wall-clock sleeps (`PR-04`, `PR-05`, `PR-06`, `XA-03@v3`).
//!   Dependency: `FilesystemPortSubstitute` from `filesystem_port::port_substitute`, `IdempotencyStorePortSubstitute` from `idempotency_store_port::port_substitute`, `InMemoryStoragePort` from `storage_port::port_substitute`, and `ICasPortContractSubjectFactory` / `ICasPortContractClock` from `cas_port::port_substitute`.
//!   Outcome: returns `Ok(PreparedCasPortContractSubject)` or `Ok(updated_unix_millis)`, or `Err(Box<CasError>)` on invalid timing or clock overflow.

mod inner_calls;
mod inner_fs_storage;
mod inner_idempotency;
mod inner_storage;
mod interface;
mod invoke;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract;
mod ops_commit;
mod ops_read_policy;
mod ops_serve_pin;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_invoke_errors;
#[cfg(test)]
mod test_operations;
#[cfg(test)]
mod test_policy_ops;
mod validation;

use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use cas_port::declaration::{CasIdentifier, CasMemberDeclaration, CasOperationKind};
use cas_port::error::CasPreEffectDisposition;
use cas_port::port::{CasCallFuture, CasCallPayload, CasPortParams, ICasPort};
use filesystem_port::declaration::FilesystemHolderScope;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use crate::declaration::{
    FILESYSTEM_CAS_IDENTIFIER, FilesystemCasDeclarationForSettingsParams,
    filesystem_cas_member_declaration_for_settings,
};
use crate::error::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasPreEffectErrorParams,
};
use crate::settings::FilesystemCasSettings;

pub use interface::{
    FILESYSTEM_CAS_DEFAULT_LEASE_DURATION_MILLIS, FILESYSTEM_CAS_DEFAULT_RETENTION_DURATION_MILLIS,
    FILESYSTEM_CAS_FINGERPRINT_CONTEXT, FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
    FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE, FILESYSTEM_CAS_SPAN_INNER_CALL,
    FILESYSTEM_CAS_SPAN_INVOKE, FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapter,
    FilesystemCasAdapterConstructorParams, FilesystemCasAdapterDeps,
    FilesystemCasAdapterTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    FilesystemCasAdapterConstructorParamsOverrides, FilesystemCasAdapterDepsOverrides,
    FilesystemCasPortContractSubjectFactory, build_cas_idempotency_plan_params,
    build_cas_plaintext_filesystem_declaration, build_cas_plaintext_storage_declaration,
    build_default_cas_fingerprint_key, build_default_cas_settings, build_filesystem_cas_adapter,
    build_filesystem_cas_adapter_constructor_params, build_filesystem_cas_adapter_deps,
};

fn is_all_zero_constant_time(bytes: &[u8]) -> bool {
    let mut acc = 0_u8;
    for byte in bytes {
        acc |= *byte;
    }
    bool::from(acc.ct_eq(&0_u8))
}

impl FilesystemCasAdapter {
    /// Validates `fingerprint_key`, holder-scoped `PlaintextCasStore` confinement, and collaborator registration, returning a ready [`FilesystemCasAdapter`] (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: PR-04, XA-04, BRANCH-ADAPTER-TRY-NEW-REJECT-FINGERPRINT-KEY
    /// // Contract: FilesystemCasAdapter::try_new refuses all-zero 32-byte DerivedKeyMaterial fingerprint keys fail-closed with SecretMaterialForbidden without exposing raw secret bytes.
    /// // Arrange: default FilesystemCasSettings, an all-zero 32-byte DerivedKeyMaterial SecretWrapper, and minimal injected collaborator bundles.
    /// // Act: call FilesystemCasAdapter::try_new.
    /// // Assert: returns Err(FilesystemCasError) with SecretMaterialForbidden carrying DerivedKeyMaterial(32).
    /// use std::collections::{BTreeMap, BTreeSet};
    /// use std::sync::Arc;
    /// use adapter_cas_filesystem::adapter::{
    ///     FILESYSTEM_CAS_DEFAULT_LEASE_DURATION_MILLIS,
    ///     FILESYSTEM_CAS_DEFAULT_RETENTION_DURATION_MILLIS,
    ///     FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES, FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE,
    ///     FilesystemCasAdapter, FilesystemCasAdapterConstructorParams, FilesystemCasAdapterDeps,
    /// };
    /// use adapter_cas_filesystem::error::FilesystemCasErrorCauseKind;
    /// use adapter_cas_filesystem::settings::{
    ///     FilesystemCasDefaultsForRootParams, FilesystemCasRootPath, FilesystemCasRootPathParams,
    ///     FilesystemCasSettings,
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
    /// use hashing_port::call::HashingCallDeps;
    /// use hashing_port::declaration::HashingIdentifier;
    /// use idempotency_store_port::call::IdempotencyStoreCallDeps;
    /// use idempotency_store_port::declaration::{
    ///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    ///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    ///     IdempotencyStorePlanParams, IdempotencyStorePlanParamsConstructorParams,
    ///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
    /// };
    /// use storage_port::call::{StorageCallDeps, StorageCallDepsConstructorParams};
    /// use storage_port::declaration::StorageIdentifier;
    ///
    /// struct StubFsPort;
    /// impl IFilesystemPort for StubFsPort {
    ///     fn invoke<'a>(
    ///         &'a self,
    ///         _params: FilesystemPortCallParams,
    ///         _payload: FilesystemPortCallPayload,
    ///     ) -> FilesystemPortCallFuture<'a> {
    ///         unreachable!("constructor fails before any port invocation")
    ///     }
    /// }
    ///
    /// // Arrange
    /// let root = FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
    ///     raw: "/var/lib/chaintorrent/cas".to_owned(),
    /// })?;
    /// let settings = FilesystemCasSettings::with_defaults_for_root(
    ///     FilesystemCasDefaultsForRootParams {
    ///         cas_root_path: root,
    ///     },
    /// );
    /// let fs_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
    ///     identifier: FilesystemIdentifier::Os,
    ///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
    ///     admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
    ///     admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::RootDirectory {
    ///         holder_scope: FilesystemHolderScope::PlaintextCasStore,
    ///         includes_same_volume_staging_dir: true,
    ///     }]),
    ///     admitted_permission_forms: BTreeSet::from([
    ///         PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
    ///     ]),
    ///     admitted_atomic_write_forms: BTreeSet::new(),
    ///     admitted_single_use_forms: BTreeSet::new(),
    ///     admitted_finality_declarations: BTreeSet::new(),
    ///     max_supported_io_bytes: 1_048_576,
    ///     max_supported_deadline_millis: 15_000,
    /// })?;
    /// let idemp_plan = IdempotencyStorePlanParams::try_new(
    ///     IdempotencyStorePlanParamsConstructorParams {
    ///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
    ///             namespace: FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE.to_owned(),
    ///         })?,
    ///         admitted_tables: BTreeSet::from([
    ///             IdempotencyRecordTableKind::StageLeasesAndOutcomes,
    ///         ]),
    ///         admitted_operations: BTreeSet::from([
    ///             IdempotencyStoreOperationKind::AcquireStageLease,
    ///         ]),
    ///         timing_policy: RetentionAndLeasePolicy::try_new(
    ///             RetentionAndLeasePolicyConstructorParams {
    ///                 lease_duration_millis: FILESYSTEM_CAS_DEFAULT_LEASE_DURATION_MILLIS,
    ///                 retention_duration_millis: FILESYSTEM_CAS_DEFAULT_RETENTION_DURATION_MILLIS,
    ///             },
    ///         )?,
    ///     },
    /// )?;
    /// let zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
    ///     form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
    ///         declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
    ///     },
    ///     secret_bytes: vec![0_u8; FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES],
    /// })?;
    /// let deps = FilesystemCasAdapterDeps {
    ///     filesystem_identifier: FilesystemIdentifier::Os,
    ///     filesystem_declaration: fs_decl,
    ///     filesystem_port: Arc::new(StubFsPort),
    ///     idempotency_store_deps: IdempotencyStoreCallDeps {
    ///         members: BTreeMap::new(),
    ///     },
    ///     idempotency_store_identifier: IdempotencyStoreIdentifier::Redb,
    ///     idempotency_store_plan_params: idemp_plan,
    ///     hashing_deps: HashingCallDeps {
    ///         members: BTreeMap::new(),
    ///     },
    ///     hashing_identifier: HashingIdentifier::CtMerkle,
    ///     storage_deps: StorageCallDeps::try_new(StorageCallDepsConstructorParams {
    ///         members: Vec::new(),
    ///     })?,
    ///     storage_identifier: StorageIdentifier::Redb,
    /// };
    ///
    /// // Act
    /// let err = FilesystemCasAdapter::try_new(FilesystemCasAdapterConstructorParams {
    ///     settings,
    ///     fingerprint_key: zero_key,
    ///     deps,
    /// })
    /// .expect_err("all-zero fingerprint key must be refused");
    ///
    /// // Assert
    /// assert_eq!(err.cause_kind(), FilesystemCasErrorCauseKind::SecretMaterialForbidden);
    /// assert_eq!(
    ///     err.secret_material_form(),
    ///     Some(SecretFormDescriptor::DerivedKeyMaterial {
    ///         declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
    ///     })
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new(
        params: FilesystemCasAdapterConstructorParams,
    ) -> FilesystemCasAdapterTryNewReturn {
        let expected_form = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
        };
        if params.fingerprint_key.form_descriptor() != expected_form
            || is_all_zero_constant_time(params.fingerprint_key.expose_secret_bytes())
        {
            return Err(FilesystemCasError::from_pre_effect(
                FilesystemCasPreEffectErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::InspectCachePolicy,
                    cause: FilesystemCasErrorCause::SecretMaterialForbidden {
                        secret_form: params.fingerprint_key.form_descriptor(),
                    },
                    unconsumed_single_use_ticket: None,
                },
            ));
        }

        let fs_scope_ok = params.deps.filesystem_declaration.holder_scope()
            == FilesystemHolderScope::PlaintextCasStore;
        let fs_id_ok =
            params.deps.filesystem_declaration.identifier() == params.deps.filesystem_identifier;
        let hashing_ok = params
            .deps
            .hashing_deps
            .members
            .contains_key(&params.deps.hashing_identifier);
        let idemp_ok = params
            .deps
            .idempotency_store_deps
            .members
            .contains_key(&params.deps.idempotency_store_identifier);
        let storage_ok = params
            .deps
            .storage_deps
            .member(params.deps.storage_identifier)
            .is_some();

        if !fs_scope_ok || !fs_id_ok || !hashing_ok || !idemp_ok || !storage_ok {
            return Err(FilesystemCasError::from_pre_effect(
                FilesystemCasPreEffectErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::InspectCachePolicy,
                    cause: FilesystemCasErrorCause::BoundaryFailure {
                        kind: FilesystemCasBoundaryFailureKind::LocalArtifactAbsent,
                    },
                    unconsumed_single_use_ticket: None,
                },
            ));
        }

        let declaration = filesystem_cas_member_declaration_for_settings(
            FilesystemCasDeclarationForSettingsParams {
                settings: &params.settings,
            },
        );
        let permits = usize::from(params.settings.concurrency_limit().get());

        Ok(Self {
            settings: params.settings,
            declaration,
            fingerprint_key: params.fingerprint_key,
            deps: params.deps,
            staging_semaphore: Semaphore::new(permits),
            accounting: Mutex::new(interface::AdapterAccountingState::default()),
        })
    }

    /// Returns the validated holder-scoped [`FilesystemCasSettings`].
    #[must_use]
    pub fn settings(&self) -> &FilesystemCasSettings {
        &self.settings
    }

    /// Returns the settings-bound [`CasMemberDeclaration`] for this adapter.
    #[must_use]
    pub fn declaration(&self) -> &CasMemberDeclaration {
        &self.declaration
    }

    /// Returns the fixed CAS family member identifier ([`FILESYSTEM_CAS_IDENTIFIER`]).
    #[must_use]
    pub const fn member_identifier(&self) -> CasIdentifier {
        FILESYSTEM_CAS_IDENTIFIER
    }

    /// Returns the validated [`SecretFormDescriptor`] of the adapter's internal fingerprint key.
    #[must_use]
    pub fn fingerprint_key_form(&self) -> SecretFormDescriptor {
        self.fingerprint_key.form_descriptor()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn with_full_contract_declaration(mut self) -> Self {
        self.declaration = crate::declaration::filesystem_cas_member_declaration();
        self
    }
}

impl ICasPort for FilesystemCasAdapter {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        Box::pin(async move {
            invoke::invoke_adapter(self, params, payload)
                .await
                .map_err(|err| *err)
        })
    }
}
