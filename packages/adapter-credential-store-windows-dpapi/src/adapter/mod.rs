//! Windows DPAPI `ICredentialStorePort` process-boundary adapter over private Windows DPAPI storage and [`idempotency_store_port::call`] with lease-fenced custody, distinct rotation and retirement slots, zeroized `SecretWrapper` output, non-secret `inspect_slot`, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`credential_store_port::port`], [`credential_store_port::acceptance`], [`credential_store_port::call`], and [`credential_store_port::reconcile`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Under `test-support` and `#[cfg(test)]`, also cross-references [`credential_store_port::port_substitute`] and [`idempotency_store_port::port_substitute`] (with adapter instrumentation asserted in `#[cfg(test)]` exclusively through `telemetry_capture::capture`)."
)]
//!
//! This adapter folder sits at the top of `adapter-credential-store-windows-dpapi` above [`crate::settings`], [`crate::declaration`], and [`crate::error`] and owns `WindowsDpapiCredentialStoreAdapter`, the `Send`-future `ICredentialStorePort` implementation for `CredentialStoreIdentifier::WindowsDpapi`.
//! Production code in this folder is imported solely by composition roots, keeps all Windows DPAPI storage handles, Win32 `DATA_BLOB` structures, and protected ciphertext buffers strictly private, derives zero `Default`, forbids `unsafe` (`#![forbid(unsafe_code)]`), holds zero lock guard or borrowed cell across `.await`, and reports every port operation and outcome directly via `tracing` without measuring, storing, or reporting any duration or timer (`Instant::now()`, `.elapsed()`, or `duration_*` are forbidden; the collector timestamps span starts and events, and durations are calculated by readers).
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//! - `XA-03@v2`
//! - `XA-04@v2`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Tracing target, span, domain-separation, and error-size constants:
//!   - `WINDOWS_DPAPI_ADAPTER_TRACING_TARGET: &str = "adapter_credential_store_windows_dpapi::adapter"` (sole `tracing` target used by `WindowsDpapiCredentialStoreAdapter` spans and structured events so `#[cfg(test)]` `telemetry_capture::capture` assertions filter deterministically).
//!   - `WINDOWS_DPAPI_SPAN_INVOKE: &str = "credential_store.windows_dpapi.invoke"` and `WINDOWS_DPAPI_SPAN_INSPECT_SLOT: &str = "credential_store.windows_dpapi.inspect_slot"` (secret-free spans carrying `member_identifier`, `operation_kind`, `execution_scope`, `envelope_kind`, `lease_authority`, `holder_principal_form`, `target_slot_id`, `expected_width`, and optional `fencing_token`, never raw secret or principal bytes).
//!   - `WINDOWS_DPAPI_STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.windows-dpapi.stage-fingerprint.v1"` and `WINDOWS_DPAPI_ENTROPY_DERIVATION_CUSTOMIZATION: &[u8] = b"chaintorrent.windows-dpapi.entropy.v1"` (bounded `NIST SP 800-185` `KMAC256` customization strings within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] isolating idempotency stage fingerprints from DPAPI optional-entropy derivation).
//!   - `MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES: usize = 128` (strict upper bound with `std::mem::size_of::<WindowsDpapiAdapterSetupError>() < MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES` enforced by boxing `IdempotencyStoreCompositionRefusal` inside uniquely owned `Box<...>`).
//! - Uniquely owned secret-free setup error `WindowsDpapiAdapterSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes, strictly `< MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES`):
//!   - `DeclarationIdentifierMismatch { expected: CredentialStoreIdentifier, actual: CredentialStoreIdentifier }` (when `params.declaration.identifier() != WINDOWS_DPAPI_IDENTIFIER` from [`crate::declaration`]).
//!   - `DeclarationNamespaceMismatch` (when `params.declaration.holder_scope().keystore_namespace() != params.settings.keystore_namespace()` from [`crate::settings`]).
//!   - `DeclarationPrincipalsExceedSettingsLimit { actual_count: usize, max_allowed_by_settings: usize }` (when `params.declaration.holder_scope().authorized_principals().len() > params.settings.max_authorized_principals()`).
//!   - `UnsupportedOutcomeRecordVersion { identifier: CredentialStoreIdentifier, record_version: SettlementOutcomeRecordVersion }` (when `!params.declaration.supported_outcome_record_versions().contains(&params.outcome_record_version)` over [`boundary_wrappers::idempotency_primitives`]).
//!   - `ConfinedScopeExceedsDeclaration { unauthorized_principal_count: usize }` (when `confined_holder_scope` changes `keystore_namespace` or authorizes any `PrincipalId` outside the active `CredentialStoreHolderScope`).
//!   - `IdempotencyStoreMemberUnselected { identifier: IdempotencyStoreIdentifier }` (when `params.idempotency_store_deps.members` lacks `params.idempotency_store_params.identifier` or holds a declaration with a mismatched identifier).
//!   - `MissingRequiredIdempotencyStoreOperation { missing_operation: IdempotencyStoreOperationKind }` (when `params.idempotency_store_params.plan_params.admitted_operations()` omits any of `[AcquireStageLease, ResumeStageByKey, SettleStageOutcome]` in ascending `IdempotencyStoreOperationKind` order from [`idempotency_store_port::declaration`]).
//!   - `IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>)` (carrying the underlying `IdempotencyStoreCompositionRefusal` from [`idempotency_store_port::acceptance`] unchanged and exposing it via `std::error::Error::source`).
//!   - `Declaration(WindowsDpapiDeclarationError)` (carrying `WindowsDpapiDeclarationError` from [`crate::declaration`] unchanged and exposing it via `std::error::Error::source`).
//! - Adapter constructor, least-authority scoping, and handle types (`interface.rs`, `mod.rs`):
//!   - `WindowsDpapiAdapterConstructorParams` (metadata-only secret-free `std::fmt::Debug`, `Send + Sync + 'static`; zero `Default`) carrying `pub settings: WindowsDpapiSettings` from [`crate::settings`], `pub declaration: CredentialStoreDeclaration` from [`credential_store_port::declaration`], `pub idempotency_store_deps: IdempotencyStoreCallDeps` and `pub idempotency_store_params: IdempotencyStoreCallParams` from [`idempotency_store_port::call`], `pub outcome_record_version: SettlementOutcomeRecordVersion` from [`boundary_wrappers::idempotency_primitives`], and `pub confined_holder_scope: Option<CredentialStoreHolderScope>`.
//!   - `ScopeWindowsDpapiAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default`) carrying `pub confined_holder_scope: CredentialStoreHolderScope`, and fieldless `ScopeWindowsDpapiAdapterPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default`).
//!   - Direct two-arm return alias `WindowsDpapiAdapterReturn = Result<WindowsDpapiCredentialStoreAdapter, WindowsDpapiAdapterSetupError>`.
//!   - `WindowsDpapiCredentialStoreAdapter` (`Clone`, metadata-only secret-free `std::fmt::Debug`, `Send + Sync + 'static`; zero `Default`) implementing `ICredentialStorePort` (`invoke` and `inspect_slot`) from [`credential_store_port::port`]:
//!     - Constructed fallibly via `WindowsDpapiCredentialStoreAdapter::try_new(params: WindowsDpapiAdapterConstructorParams) -> WindowsDpapiAdapterReturn`, and narrowed by least authority via fixed 3-arity `scope_to_holder(&self, params: ScopeWindowsDpapiAdapterParams, payload: ScopeWindowsDpapiAdapterPayload) -> WindowsDpapiAdapterReturn`.
//!     - Exposes non-secret accessors `settings(&self) -> &WindowsDpapiSettings`, `declaration(&self) -> &CredentialStoreDeclaration`, `effective_declaration(&self) -> CredentialStoreDeclaration` (applying `confined_holder_scope` when `Some`), `confined_holder_scope(&self) -> Option<&CredentialStoreHolderScope>`, `idempotency_store_params(&self) -> &IdempotencyStoreCallParams`, and `const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion`.
//! - Private Windows DPAPI storage seam, concurrency, timing, and zeroization rationale:
//!   - Private DPAPI backend protection binds `pOptionalEntropy` deterministically from `WINDOWS_DPAPI_ENTROPY_DERIVATION_CUSTOMIZATION`, `settings.entropy_scope()` (`DpapiEntropyScope::HolderNamespaceAndSlot` or `DpapiEntropyScope::HolderNamespaceSlotAndPrincipalProfile`), `settings.entropy_label()`, `settings.keystore_namespace()`, `holder_principal`, and `target_slot_id`, always enforces `WINDOWS_DPAPI_CURRENT_USER_ONLY` (`true`), `WINDOWS_DPAPI_PROMPT_SUPPRESSED` (`true`), and `WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE` (`false`), verifies slot-record integrity tags in constant time via `subtle::ConstantTimeEq`, and scrubs every temporary plaintext wrapping-key buffer on drop and on every error path via `zeroize::Zeroize` (`WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP`, `IW-04`, `CR-07`).
//!   - Synchronization and lock-free `.await`: any private backend state `std::sync::Mutex` critical section completes synchronously and drops its lock guard before any `call_idempotency_store(...).await`, before any `tokio::time::timeout` / `tokio::time::sleep` await point, and before returning any future, recovering poisoned guards deterministically via `std::sync::PoisonError::into_inner` with zero panics.
//!   - Caller-supplied timestamps and bounded deadlines: `call_idempotency_store` receives `call_started_at_unix_millis` from `payload.idempotency_key.issued_at_unix_millis()` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) and settles outcomes using store-returned `granted_at_unix_millis`, avoiding direct OS clock reads. Per-call DPAPI deadlines (`settings.call_deadline_millis()`) and bounded exponential retry backoffs (`settings.max_retry_attempts()`, `settings.retry_base_backoff_millis()`, `settings.retry_max_backoff_millis()`) are enforced via `tokio::time::timeout` and `tokio::time::sleep`, emitting structured `tracing` events naming the governing setting on every retry and elapsed deadline with zero measured durations (`RO-04`, `RO-05@v2`).
//!   - Distinct rotation and retirement slots (`IW-04`): `RotateWrappingKey` stages the new wrapping key in `slot_pair.target_slot_id()` as `Provisional` only when `slot_pair.origin_slot_id()` is `Active` and `target_slot_id()` is absent, never overwriting `origin_slot_id()` in place; `RetireWrappingKey` verifies `slot_pair.target_slot_id()` (the active replacement) is `Active` before erasing and zeroizing `slot_pair.origin_slot_id()` into `Retired`.
//! - Test-support builders and contract-runner subject factory behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`, verified in `#[cfg(test)]` via `run_credential_store_producer_contract` and `run_credential_store_consumer_contract` from [`credential_store_port::call`], `run_credential_store_port_contract` from `credential_store_port::port_substitute`, `reconcile_credential_store` from [`credential_store_port::reconcile`], and `telemetry_capture::capture`):
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders: `WindowsDpapiAdapterConstructorParamsOverrides`, `build_windows_dpapi_adapter_constructor_params`, `ScopeWindowsDpapiAdapterParamsOverrides`, `build_scope_windows_dpapi_adapter_params`, `ScopeWindowsDpapiAdapterPayloadOverrides`, `build_scope_windows_dpapi_adapter_payload`, and `build_windows_dpapi_credential_store_adapter`.
//!   - `WindowsDpapiContractSubjectFactory` implementing `ICredentialStorePortContractSubjectFactory` over a private deterministic in-memory DPAPI backend and `IdempotencyStoreSubstituteSubjectFactory` from `idempotency_store_port::port_substitute`, adding zero mock variants to `CredentialStoreIdentifier`.
//!
//! Branches (`WindowsDpapiCredentialStoreAdapter::try_new` and `scope_to_holder`):
//! - `BRANCH-ADAPTER-SETUP-DECLARATION-MISMATCH`: Condition: `params.declaration.identifier() != WINDOWS_DPAPI_IDENTIFIER`, `params.declaration.holder_scope().keystore_namespace() != params.settings.keystore_namespace()`, or `params.declaration.holder_scope().authorized_principals().len() > params.settings.max_authorized_principals()`.
//!   Decision: refuses mismatched member identifier, namespace drift, or principal-allowlist excess ahead of idempotency-store wiring (`IW-04`).
//!   Dependency: `CredentialStoreDeclaration::{identifier, holder_scope}` from [`credential_store_port::declaration`] and `WindowsDpapiSettings::{keystore_namespace, max_authorized_principals}` from [`crate::settings`].
//!   Outcome: returns `Err(WindowsDpapiAdapterSetupError::DeclarationIdentifierMismatch { .. })`, `Err(WindowsDpapiAdapterSetupError::DeclarationNamespaceMismatch)`, or `Err(WindowsDpapiAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit { .. })`.
//! - `BRANCH-ADAPTER-SETUP-UNSUPPORTED-OUTCOME-VERSION`: Condition: declaration checks hold and `!params.declaration.supported_outcome_record_versions().contains(&params.outcome_record_version)`.
//!   Decision: rejects settlement outcome-record version absent from `params.declaration.supported_outcome_record_versions()` (`XA-03@v2`).
//!   Dependency: `CredentialStoreDeclaration::supported_outcome_record_versions` and `BTreeSet::contains`.
//!   Outcome: returns `Err(WindowsDpapiAdapterSetupError::UnsupportedOutcomeRecordVersion { identifier: WINDOWS_DPAPI_IDENTIFIER, record_version: params.outcome_record_version })`.
//! - `BRANCH-ADAPTER-SETUP-CONFINED-SCOPE-EXCEEDS-DECLARATION`: Condition: declaration and record-version checks hold and `params.confined_holder_scope` is `Some(ref confined)` where `confined.keystore_namespace() != params.declaration.holder_scope().keystore_namespace()` or `!confined.authorized_principals().is_subset(params.declaration.holder_scope().authorized_principals())`.
//!   Decision: refuses initial confinement that changes `keystore_namespace` or widens principals beyond `params.declaration.holder_scope()` (`IW-04`).
//!   Dependency: `CredentialStoreHolderScope::{keystore_namespace, authorized_principals}` and `BTreeSet::difference`.
//!   Outcome: returns `Err(WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration { unauthorized_principal_count })`.
//! - `BRANCH-ADAPTER-SETUP-IDEMPOTENCY-STORE-REFUSED`: Condition: preceding adapter checks hold and either `params.idempotency_store_deps.members.get(&params.idempotency_store_params.identifier)` is `None` or disagrees on `declaration.identifier()`, `params.idempotency_store_params.plan_params.admitted_operations()` omits any of `[AcquireStageLease, ResumeStageByKey, SettleStageOutcome]`, or `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`] returns `Err(refusal)`.
//!   Decision: fails closed at adapter construction when the backing `idempotency-store-port` member is missing, lacks required stage-lease/settlement authority, or fails acceptance (`XA-03@v2`).
//!   Dependency: `BTreeMap::get`, `IdempotencyStorePlanParams::admitted_operations` from [`idempotency_store_port::declaration`], and `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Err(WindowsDpapiAdapterSetupError::IdempotencyStoreMemberUnselected { .. })`, `Err(WindowsDpapiAdapterSetupError::MissingRequiredIdempotencyStoreOperation { .. })`, or `Err(WindowsDpapiAdapterSetupError::IdempotencyStoreAcceptance(Box::new(refusal)))`.
//! - `BRANCH-ADAPTER-SETUP-VALID`: Condition: declaration, outcome-record version, optional confinement, and backing `idempotency-store-port` wiring and acceptance checks all hold.
//!   Decision: initializes `WindowsDpapiCredentialStoreAdapter` over its private Windows DPAPI storage backend and validated collaborators with zero ambient OS calls before `invoke` or `inspect_slot`.
//!   Dependency: `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Ok(WindowsDpapiCredentialStoreAdapter)`.
//! - `BRANCH-ADAPTER-SCOPE-TO-HOLDER-WIDENING-REFUSED`: Condition: `scope_to_holder` receives `params.confined_holder_scope` whose `keystore_namespace()` differs from the active scope's namespace or whose `authorized_principals()` is not a subset of the active scope's `authorized_principals()`.
//!   Decision: enforces holder-scoped least authority by refusing lateral namespace switches or principal widening (`IW-04`).
//!   Dependency: `CredentialStoreHolderScope::{keystore_namespace, authorized_principals}` and `BTreeSet::difference`.
//!   Outcome: returns `Err(WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration { unauthorized_principal_count })`.
//! - `BRANCH-ADAPTER-SCOPE-TO-HOLDER-VALID`: Condition: `scope_to_holder` receives `params.confined_holder_scope` matching the active namespace with `authorized_principals()` a subset of the active scope.
//!   Decision: derives a narrowed `WindowsDpapiCredentialStoreAdapter` handle sharing the private DPAPI storage backend and backing `idempotency_store_deps` under the confined scope (`IW-04`).
//!   Dependency: `CredentialStoreHolderScope::{keystore_namespace, authorized_principals}`.
//!   Outcome: returns `Ok(WindowsDpapiCredentialStoreAdapter)`.
//!
//! Branches (`ICredentialStorePort::invoke` on `WindowsDpapiCredentialStoreAdapter`, executed inside `WINDOWS_DPAPI_SPAN_INVOKE` with structured secret-free outcome events and zero measured durations):
//! - `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-OR-PRINCIPAL-REFUSED`: Condition: `payload.envelope` is `Fresh(input)` and either `accept_credential_store` against `effective_declaration()` returns `Err(_)`, `input.holder_principal().decode_receipt(PrincipalIdReceiptParams { accepted_form: params.stage_plan_params.holder_principal().form_descriptor() })` returns `Err(_)`, or `input.holder_principal() != params.stage_plan_params.holder_principal()`; or `payload.envelope` is `ResumeByKey` and `accept_credential_store` against `effective_declaration()` refuses the operation, scope, or holder principal.
//!   Decision: refuses unaccepted stage plans, unauthorized holders, or malformed/mismatched principals ahead of DPAPI or idempotency-store calls, extracts any `SingleUseWrapper` via `payload.into_unconsumed_inputs()`, emits a secret-free refusal event carrying disposition and refusal detail in `WINDOWS_DPAPI_SPAN_INVOKE`, and converts `WindowsDpapiError::new_pre_effect_backend` via `into_credential_store_error` (`IW-04`, `CR-07`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_credential_store` from [`credential_store_port::acceptance`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `CredentialStorePortPayload::into_unconsumed_inputs` from [`credential_store_port::port`], and `WindowsDpapiError::{new_pre_effect_backend, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`CredentialStoreDisposition::ValueRefusal`, `WindowsDpapiError` opaque source, unconsumed `SingleUseWrapper` returned by move).
//! - `BRANCH-INVOKE-RESUME-BY-KEY-NON-IRREVERSIBLE-REFUSED`: Condition: `params.stage_plan_params.operation_kind() == CredentialStoreOperationKind::LoadWrappingKey` and `payload.envelope` is `CredentialStoreInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resume on non-irreversible read-only `LoadWrappingKey`, emits a secret-free outcome event carrying `ValueRefusal` and `KeyPayloadMismatch`, and returns `CredentialStoreError::new_pre_effect_refusal` (`XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CredentialStoreError::new_pre_effect_refusal` and `CredentialStoreUnconsumedInputs::empty` from [`credential_store_port::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`ValueRefusal`, `CredentialStoreRefusalDetail::KeyPayloadMismatch`, empty unconsumed inputs).
//! - `BRANCH-INVOKE-LOAD-WRAPPING-KEY-SUCCESS`: Condition: `params.stage_plan_params.operation_kind() == CredentialStoreOperationKind::LoadWrappingKey`, pre-decode acceptance and principal verification hold, and the private Windows DPAPI backend locates the holder's `Active` slot matching `expected_width`, verifies its integrity tag in constant time via `subtle::ConstantTimeEq`, and unprotects the wrapping key within `settings.call_deadline_millis()` (with at most `settings.max_retry_attempts()` transient retries).
//!   Decision: wraps the unprotected wrapping-key bytes directly into `SecretWrapper::try_new` (`SecretFormDescriptor::WrappingKey`), scrubs any temporary plaintext buffer via `zeroize::Zeroize`, constructs `CredentialStoreOutput::try_new_load` without touching `idempotency-store-port`, and emits a secret-free success event naming only form descriptors and slot state (`IW-04`, `CR-07`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `CredentialStoreOutput::try_new_load` from [`credential_store_port::port`], `subtle::ConstantTimeEq`, and `zeroize::Zeroize`.
//!   Outcome: resolves to `Ok(CredentialStoreOutput)` carrying `Active` `CredentialStoreSlotReceipt` (`settled_fencing_token: None`) and zeroize-on-drop `Some(SecretWrapper)`.
//! - `BRANCH-INVOKE-LOAD-WRAPPING-KEY-REFUSAL-OR-FAILURE`: Condition: `LoadWrappingKey` passes pre-decode checks and encounters an absent slot (`SlotNotFound`), non-`Active` slot (`SlotStateConflict`), width mismatch (`SlotStateConflict`), failed constant-time integrity check (`SlotRecordCorrupted`), DPAPI unprotect failure (`UnprotectDataFailed`), or exhausted `call_deadline_millis` / `max_retry_attempts` (`DeadlineExceeded` / `BackendUnavailable`).
//!   Decision: scrubs any temporary plaintext buffer via `zeroize::Zeroize`, emits structured retry/deadline events naming `call_deadline_millis` / `max_retry_attempts` / `retry_base_backoff_millis` / `retry_max_backoff_millis` where triggered and a secret-free error outcome event, and wraps `WindowsDpapiBackendDetail` via `WindowsDpapiError::new_pre_effect_backend(...).into_credential_store_error()` (`IW-04`, `CR-07`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `WindowsDpapiError::{new_pre_effect_backend, into_credential_store_error}` from [`crate::error`] and `zeroize::Zeroize`.
//!   Outcome: resolves to `Err(CredentialStoreError)` (`ValueRefusal` on slot-state/not-found refusals or `PreEffectFailure` on DPAPI/deadline/backend failures, `WindowsDpapiError` opaque source).
//! - `BRANCH-INVOKE-IRREVERSIBLE-LEASE-REPLAY-OR-STORE-REFUSAL`: Condition: an irreversible operation (`StoreWrappingKey`, `RotateWrappingKey`, `FinalizeWrappingKey`, `CompensateWrappingKey`, or `RetireWrappingKey`) runs under `CredentialStoreLeaseAuthority::AdapterManagedLease` and `call_idempotency_store` (`AcquireStageLease` for `Fresh`, `ResumeStageByKey` for `ResumeByKey`) returns `SettledReplay` or `Err(store_error)`.
//!   Decision: on `SettledReplay` with `OutputProducts`, reconstructs `CredentialStoreOutput` directly from admitted `stage_plan_params` and `outcome_record.fencing_token()` without re-mutating DPAPI and emits a replay-hit outcome event; on `IdempotencyStoreRefusalDetail::ReplayedFailure(observed)` maps to `CredentialStoreError::new_replayed_failure`; on `LiveLeaseConflict` or `KeyPayloadMismatch` maps to `CredentialStoreError::new_pre_effect_refusal` (or propagates `store_error` unchanged via `WindowsDpapiError::from_idempotency_store_error(...).into_credential_store_error()`), returning any unconsumed `SingleUseWrapper` by move on pre-effect arms and emitting a secret-free outcome event (`XA-03@v2`, `XA-04@v2`, `CR-07`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `CredentialStoreOutput::{new_single_slot_irreversible, new_slot_transition}` from [`credential_store_port::port`], `CredentialStoreError::{new_pre_effect_refusal, new_replayed_failure}` from [`credential_store_port::error`], and `WindowsDpapiError::{from_idempotency_store_error, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to replayed `Ok(CredentialStoreOutput)` or `Err(CredentialStoreError)` preserving inner `IdempotencyStoreError` and any pre-effect unconsumed `SingleUseWrapper` intact.
//! - `BRANCH-INVOKE-IRREVERSIBLE-STORE-AND-ROTATE-PROVISIONAL`: Condition: `StoreWrappingKey` or `RotateWrappingKey` holds an active `FencingToken` (from `AdapterManagedLease` grant/reclaim or `CallerFencedLease`), `target_slot_id` is absent (and for `RotateWrappingKey`, distinct `slot_pair.origin_slot_id()` is `Active`), and `SingleUseWrapper::inspect_for_receipt` and `expose_for_custody` admit the `CustodyProtected` `WrappingKey` bytes.
//!   Decision: protects the wrapping key via private Windows DPAPI bound to `DpapiEntropyScope`, `entropy_label`, `keystore_namespace`, `holder_principal`, and `target_slot_id` (`WINDOWS_DPAPI_CURRENT_USER_ONLY`, `WINDOWS_DPAPI_PROMPT_SUPPRESSED`), writes the `Provisional` slot record tagged with `active_fencing_token` without modifying `origin_slot_id()`, commits `SingleUseWrapper` via `SingleUseCommitMode::DurableStoreCustody`, scrubs temporary buffers via `zeroize::Zeroize`, settles data-only `OutputProducts` (`SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH`) via `call_idempotency_store` (`SettleStageOutcome`) when `AdapterManagedLease`, and emits a secret-free success event (`IW-04`, `CR-07`, `XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SingleUseWrapper::{inspect_for_receipt, expose_for_custody, commit}` from [`boundary_wrappers::single_use_wrapper`], `call_idempotency_store` from [`idempotency_store_port::call`], `CredentialStoreOutput::{new_single_slot_irreversible, new_slot_transition}` from [`credential_store_port::port`], and `zeroize::Zeroize`.
//!   Outcome: resolves to `Ok(CredentialStoreOutput)` carrying `Provisional` `CredentialStoreSlotReceipt` with `settled_fencing_token: Some(active_fencing_token)` and `loaded_wrapping_key: None`.
//! - `BRANCH-INVOKE-IRREVERSIBLE-FINALIZE-COMPENSATE-RETIRE`: Condition: `FinalizeWrappingKey`, `CompensateWrappingKey`, or `RetireWrappingKey` holds an active `FencingToken` (not superseded by a higher recorded slot token), and slot preconditions hold (`FinalizeWrappingKey`: `target_slot_id` is `Provisional` or idempotently `Active`; `CompensateWrappingKey`: `target_slot_id` is `Provisional` or idempotently `CompensatedRemoved`/`Absent`; `RetireWrappingKey`: distinct `slot_pair.target_slot_id()` replacement is `Active` and `slot_pair.origin_slot_id()` is `Active` or idempotently `Retired`).
//!   Decision: transitions the private Windows DPAPI slot record (`Provisional -> Active`, `Provisional -> CompensatedRemoved` with in-place ciphertext zeroization, or `Active -> Retired` with in-place ciphertext zeroization while preserving `active_replacement_slot_id`), settles data-only `OutputProducts` via `call_idempotency_store` (`SettleStageOutcome`) when `AdapterManagedLease`, and emits a secret-free success event (`IW-04`, `CR-07`, `XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `CredentialStoreOutput::{new_single_slot_irreversible, new_slot_transition}` from [`credential_store_port::port`], and `zeroize::Zeroize`.
//!   Outcome: resolves to `Ok(CredentialStoreOutput)` carrying the resulting `Active`, `CompensatedRemoved`, or `Retired` `CredentialStoreSlotReceipt` with `settled_fencing_token: Some(active_fencing_token)` and `loaded_wrapping_key: None`.
//! - `BRANCH-INVOKE-IRREVERSIBLE-BACKEND-OR-SETTLEMENT-FAILURE`: Condition: an irreversible operation fails DPAPI slot-precondition checks (`SlotAlreadyExists`, `SlotNotFound`, `SlotStateConflict`, superseded `FencingToken`), fails DPAPI protection/storage/verification (`ProtectDataFailed`, `StorageIoFailed`, `PostEffectVerificationFailed`), exhausts `call_deadline_millis` or `max_retry_attempts` (`DeadlineExceeded`, `BackendUnavailable`), or receives `Err(store_error)` from post-mutation `call_idempotency_store` (`SettleStageOutcome`).
//!   Decision: scrubs temporary plaintext buffers via `zeroize::Zeroize`, emits structured retry/deadline/lapsed-lease events naming the governing setting and a secret-free outcome event carrying disposition and refusal detail, preserves any inner `IdempotencyStoreError` unchanged inside `WindowsDpapiError`, and returns `PreEffectFailure`/`ValueRefusal` with unconsumed inputs by move before durable custody or `SettledPostEffectFailure`/`AmbiguousInFlightFailure` with zero unconsumed inputs once custody or DPAPI mutation began (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `WindowsDpapiError::{new_pre_effect_backend, new_post_custody_backend, new_idempotency_store, from_idempotency_store_error, into_credential_store_error}` from [`crate::error`] and `zeroize::Zeroize`.
//!   Outcome: resolves to `Err(CredentialStoreError)` recovering `&WindowsDpapiError` via `member_source_as::<WindowsDpapiError>()` and any inner `&IdempotencyStoreError` via `Error::source()`.
//!
//! Branches (`ICredentialStorePort::inspect_slot` on `WindowsDpapiCredentialStoreAdapter`, executed inside `WINDOWS_DPAPI_SPAN_INSPECT_SLOT` with structured secret-free outcome events and zero measured durations):
//! - `BRANCH-INSPECT-SLOT-UNAUTHORIZED-OR-INVALID-PRINCIPAL`: Condition: `params.holder_principal.decode_receipt(PrincipalIdReceiptParams { accepted_form: params.holder_principal.form_descriptor() })` fails or `!self.effective_declaration().holder_scope().contains_principal(&params.holder_principal)`.
//!   Decision: refuses non-secret slot inspection for malformed or unauthorized holder principals without touching private DPAPI metadata, emits a secret-free refusal outcome event in `WINDOWS_DPAPI_SPAN_INSPECT_SLOT`, and returns `WindowsDpapiError::new_pre_effect_backend` (`ValueRefusal`, `HolderPrincipalUnauthorized`) converted via `into_credential_store_error` (`IW-04`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `CredentialStoreHolderScope::contains_principal` from [`credential_store_port::declaration`], and `WindowsDpapiError::{new_pre_effect_backend, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`ValueRefusal`, `WindowsDpapiError` opaque source).
//! - `BRANCH-INSPECT-SLOT-ABSENT-OR-OCCUPIED`: Condition: `params.holder_principal` is valid and authorized within `effective_declaration().holder_scope()`, and the private Windows DPAPI metadata read succeeds within `settings.call_deadline_millis()`.
//!   Decision: projects non-secret slot presence (`CredentialStoreSlotObservation::Absent` or `CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot { wrapping_key_width, lifecycle_state, recorded_fencing_token })`) without calling DPAPI unprotect or reading protected key bytes (`CR-07`), constructs `CredentialStoreSlotInspection::new` bound to `WINDOWS_DPAPI_IDENTIFIER` and `payload.fencing_token`, and emits a secret-free outcome event naming slot presence and lifecycle state (`IW-04`, `XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CredentialStoreSlotInspection::new` from [`credential_store_port::port`].
//!   Outcome: resolves to `Ok(CredentialStoreSlotInspection)` carrying zero secret bytes.
//! - `BRANCH-INSPECT-SLOT-BACKEND-FAILURE`: Condition: authorized `inspect_slot` fails reading private DPAPI slot metadata (`StorageIoFailed`, `BackendUnavailable`, `SlotRecordCorrupted`) or exhausts `settings.call_deadline_millis()` / `settings.max_retry_attempts()` (`DeadlineExceeded`).
//!   Decision: emits structured retry/deadline events naming the governing setting and a secret-free failure outcome event in `WINDOWS_DPAPI_SPAN_INSPECT_SLOT`, and returns `WindowsDpapiError::new_pre_effect_backend` (`PreEffectFailure`) converted via `into_credential_store_error` (`XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `WindowsDpapiError::{new_pre_effect_backend, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`PreEffectFailure`, `WindowsDpapiError` opaque source).
//!
//! Branches (`WindowsDpapiAdapterSetupError` `std::fmt::Display` / `std::error::Error::source` and `WindowsDpapiCredentialStoreAdapter` metadata-only `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-DIAGNOSTICS-SECRET-FREE`: Condition: `WindowsDpapiAdapterSetupError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`, or `WindowsDpapiCredentialStoreAdapter` / `WindowsDpapiAdapterConstructorParams` is formatted via `std::fmt::Debug`.
//!   Decision: exhaustive `match` renders secret-free diagnostics strictly from closed identifier `name()` spellings, principal counts, `WindowsDpapiSettings`, `CredentialStoreDeclaration`, and inner secret-free error messages with zero raw secret bytes or OS handle addresses (`CR-07`, `XA-04@v2`), and `Error::source` returns `Some(inner)` on `IdempotencyStoreAcceptance` and `Declaration` and `None` on local setup variants.
//!   Dependency: `CredentialStoreIdentifier::name`, `IdempotencyStoreIdentifier::name`, `IdempotencyStoreOperationKind::name`, `SettlementOutcomeRecordVersion::name`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output and preserves standard `Error::source` chains.

mod dpapi_backend;
mod interface;
mod port_impl;
mod port_intake;
mod slot_encoding;
mod slot_ops;
mod store_bridge;
mod store_settle;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts_and_telemetry;
#[cfg(test)]
mod test_faults;
#[cfg(test)]
mod test_lifecycle;

use std::error::Error;
use std::fmt;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParams,
    CredentialStoreHolderScope,
};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;
use crate::settings::WindowsDpapiSettings;

use dpapi_backend::DpapiBackendState;
#[cfg(test)]
use dpapi_backend::{DpapiTestFault, lock_backend};
use store_settle::expected_public_outcome_form;

pub use interface::{
    MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES, ScopeWindowsDpapiAdapterParams,
    ScopeWindowsDpapiAdapterPayload, WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
    WINDOWS_DPAPI_ENTROPY_DERIVATION_CUSTOMIZATION, WINDOWS_DPAPI_SPAN_INSPECT_SLOT,
    WINDOWS_DPAPI_SPAN_INVOKE, WINDOWS_DPAPI_STAGE_FINGERPRINT_CUSTOMIZATION,
    WindowsDpapiAdapterConstructorParams, WindowsDpapiAdapterReturn, WindowsDpapiAdapterSetupError,
    WindowsDpapiCredentialStoreAdapter,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    ScopeWindowsDpapiAdapterParamsOverrides, ScopeWindowsDpapiAdapterPayloadOverrides,
    WindowsDpapiAdapterConstructorParamsOverrides, WindowsDpapiContractSubjectFactory,
    build_scope_windows_dpapi_adapter_params, build_scope_windows_dpapi_adapter_payload,
    build_windows_dpapi_adapter_constructor_params, build_windows_dpapi_credential_store_adapter,
};

const REQUIRED_IDEMPOTENCY_STORE_OPERATIONS: [IdempotencyStoreOperationKind; 3] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

fn build_scoped_declaration(
    base: &CredentialStoreDeclaration,
    confined_scope: &CredentialStoreHolderScope,
) -> CredentialStoreDeclaration {
    match CredentialStoreDeclaration::try_new(CredentialStoreDeclarationConstructorParams {
        identifier: base.identifier(),
        holder_scope: confined_scope.clone(),
        accepted_wrapping_key_widths: base.accepted_wrapping_key_widths().clone(),
        supported_operations: base.supported_operations().clone(),
        required_slot_relations: base.required_slot_relations().clone(),
        inner_selection_policy: base.inner_selection_policy(),
        performs_irreversible_effect: base.performs_irreversible_effect(),
        supported_finality_modes: base.supported_finality_modes().clone(),
        crash_repetition_policy: base.crash_repetition_policy(),
        can_raise_post_admission_refusal_or_failure: base
            .can_raise_post_admission_refusal_or_failure(),
        post_effect_refusal_capability: base.post_effect_refusal_capability(),
        supported_outcome_record_versions: base.supported_outcome_record_versions().clone(),
    }) {
        Ok(scoped) => scoped,
        Err(_) => base.clone(),
    }
}

impl fmt::Display for WindowsDpapiAdapterSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeclarationIdentifierMismatch { expected, actual } => write!(
                f,
                "Windows DPAPI adapter declaration identifier mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::DeclarationNamespaceMismatch => write!(
                f,
                "Windows DPAPI adapter declaration keystore_namespace disagrees with settings"
            ),
            Self::DeclarationPrincipalsExceedSettingsLimit {
                actual_count,
                max_allowed_by_settings,
            } => write!(
                f,
                "Windows DPAPI adapter declaration principal count {actual_count} exceeds settings limit {max_allowed_by_settings}"
            ),
            Self::UnsupportedOutcomeRecordVersion {
                identifier,
                record_version,
            } => write!(
                f,
                "Windows DPAPI adapter {} does not support outcome record version {}",
                identifier.name(),
                record_version.name()
            ),
            Self::ConfinedScopeExceedsDeclaration {
                unauthorized_principal_count,
            } => write!(
                f,
                "Windows DPAPI adapter confined holder scope exceeds active scope ({unauthorized_principal_count} unauthorized principals)"
            ),
            Self::IdempotencyStoreMemberUnselected { identifier } => write!(
                f,
                "Windows DPAPI adapter backing idempotency store member {} is not selected",
                identifier.name()
            ),
            Self::MissingRequiredIdempotencyStoreOperation { missing_operation } => write!(
                f,
                "Windows DPAPI adapter backing idempotency store plan omits required operation {}",
                missing_operation.name()
            ),
            Self::IdempotencyStoreAcceptance(refusal) => {
                write!(
                    f,
                    "Windows DPAPI adapter backing idempotency store acceptance refused: {refusal}"
                )
            }
            Self::Declaration(err) => {
                write!(f, "Windows DPAPI adapter declaration error: {err}")
            }
        }
    }
}

impl Error for WindowsDpapiAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStoreAcceptance(refusal) => Some(refusal.as_ref()),
            Self::Declaration(err) => Some(err),
            Self::DeclarationIdentifierMismatch { .. }
            | Self::DeclarationNamespaceMismatch
            | Self::DeclarationPrincipalsExceedSettingsLimit { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::ConfinedScopeExceedsDeclaration { .. }
            | Self::IdempotencyStoreMemberUnselected { .. }
            | Self::MissingRequiredIdempotencyStoreOperation { .. } => None,
        }
    }
}

impl fmt::Debug for WindowsDpapiAdapterConstructorParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiAdapterConstructorParams")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("idempotency_store_deps", &self.idempotency_store_deps)
            .field("idempotency_store_params", &self.idempotency_store_params)
            .field("outcome_record_version", &self.outcome_record_version)
            .field("confined_holder_scope", &self.confined_holder_scope)
            .finish()
    }
}

impl fmt::Debug for WindowsDpapiCredentialStoreAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiCredentialStoreAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("idempotency_store_params", &self.idempotency_store_params)
            .field("outcome_record_version", &self.outcome_record_version)
            .field("confined_holder_scope", &self.confined_holder_scope)
            .finish()
    }
}

impl WindowsDpapiCredentialStoreAdapter {
    /// Validates declaration alignment, outcome record version, optional holder-scope confinement, and backing `idempotency-store-port` wiring, then initializes a [`WindowsDpapiCredentialStoreAdapter`] handle.
    pub fn try_new(params: WindowsDpapiAdapterConstructorParams) -> WindowsDpapiAdapterReturn {
        if params.declaration.identifier() != WINDOWS_DPAPI_IDENTIFIER {
            return Err(
                WindowsDpapiAdapterSetupError::DeclarationIdentifierMismatch {
                    expected: WINDOWS_DPAPI_IDENTIFIER,
                    actual: params.declaration.identifier(),
                },
            );
        }
        if params.declaration.holder_scope().keystore_namespace()
            != params.settings.keystore_namespace()
        {
            return Err(WindowsDpapiAdapterSetupError::DeclarationNamespaceMismatch);
        }
        let actual_count = params
            .declaration
            .holder_scope()
            .authorized_principals()
            .len();
        let max_allowed_by_settings = params.settings.max_authorized_principals();
        if actual_count > max_allowed_by_settings {
            return Err(
                WindowsDpapiAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit {
                    actual_count,
                    max_allowed_by_settings,
                },
            );
        }
        if !params
            .declaration
            .supported_outcome_record_versions()
            .contains(&params.outcome_record_version)
        {
            return Err(
                WindowsDpapiAdapterSetupError::UnsupportedOutcomeRecordVersion {
                    identifier: WINDOWS_DPAPI_IDENTIFIER,
                    record_version: params.outcome_record_version,
                },
            );
        }
        if let Some(ref confined) = params.confined_holder_scope {
            let declared = params.declaration.holder_scope();
            let unauthorized_principal_count = confined
                .authorized_principals()
                .difference(declared.authorized_principals())
                .count();
            if confined.keystore_namespace() != declared.keystore_namespace()
                || unauthorized_principal_count > 0_usize
            {
                return Err(
                    WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration {
                        unauthorized_principal_count,
                    },
                );
            }
        }

        let Some(registered_member) = params
            .idempotency_store_deps
            .members
            .get(&params.idempotency_store_params.identifier)
        else {
            return Err(
                WindowsDpapiAdapterSetupError::IdempotencyStoreMemberUnselected {
                    identifier: params.idempotency_store_params.identifier,
                },
            );
        };
        if registered_member.declaration.identifier() != params.idempotency_store_params.identifier
        {
            return Err(
                WindowsDpapiAdapterSetupError::IdempotencyStoreMemberUnselected {
                    identifier: params.idempotency_store_params.identifier,
                },
            );
        }

        let admitted_ops = params
            .idempotency_store_params
            .plan_params
            .admitted_operations();
        for required_op in REQUIRED_IDEMPOTENCY_STORE_OPERATIONS {
            if !admitted_ops.contains(&required_op) {
                return Err(
                    WindowsDpapiAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
                        missing_operation: required_op,
                    },
                );
            }
        }

        let (_slot_decl, expected_outcome_form) =
            expected_public_outcome_form(params.outcome_record_version);
        let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form,
        };
        let input_form = operation_slots.to_input_form();
        accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            IdempotencyStoreAcceptanceParams {
                declaration: registered_member.declaration.clone(),
                plan_params: params.idempotency_store_params.plan_params.clone(),
            },
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            },
        )
        .map_err(|refusal| {
            WindowsDpapiAdapterSetupError::IdempotencyStoreAcceptance(Box::new(refusal))
        })?;

        let backend_state = DpapiBackendState::try_new_for_settings(&params.settings)
            .map_err(|_| WindowsDpapiAdapterSetupError::DeclarationNamespaceMismatch)?;
        let backend = Arc::new(Mutex::new(backend_state));
        Ok(Self {
            settings: params.settings,
            declaration: params.declaration,
            idempotency_store_deps: params.idempotency_store_deps,
            idempotency_store_params: params.idempotency_store_params,
            outcome_record_version: params.outcome_record_version,
            confined_holder_scope: params.confined_holder_scope,
            backend,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn new_fallback_from_validated_parts(
        params: WindowsDpapiAdapterConstructorParams,
    ) -> Self {
        let backend = Arc::new(Mutex::new(
            DpapiBackendState::new_fallback_for_test_support(&params.settings),
        ));
        Self {
            settings: params.settings,
            declaration: params.declaration,
            idempotency_store_deps: params.idempotency_store_deps,
            idempotency_store_params: params.idempotency_store_params,
            outcome_record_version: params.outcome_record_version,
            confined_holder_scope: params.confined_holder_scope,
            backend,
        }
    }

    /// Derives a narrowed least-authority handle sharing the private DPAPI backend and backing idempotency-store collaborators while refusing namespace changes or principal widening (`IW-04`).
    pub fn scope_to_holder(
        &self,
        params: ScopeWindowsDpapiAdapterParams,
        _payload: ScopeWindowsDpapiAdapterPayload,
    ) -> WindowsDpapiAdapterReturn {
        let active_scope = self
            .confined_holder_scope
            .as_ref()
            .unwrap_or_else(|| self.declaration.holder_scope());
        let unauthorized_principal_count = params
            .confined_holder_scope
            .authorized_principals()
            .difference(active_scope.authorized_principals())
            .count();
        if params.confined_holder_scope.keystore_namespace() != active_scope.keystore_namespace()
            || unauthorized_principal_count > 0_usize
        {
            return Err(
                WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration {
                    unauthorized_principal_count,
                },
            );
        }
        Ok(Self {
            settings: self.settings.clone(),
            declaration: self.declaration.clone(),
            idempotency_store_deps: self.idempotency_store_deps.clone(),
            idempotency_store_params: self.idempotency_store_params.clone(),
            outcome_record_version: self.outcome_record_version,
            confined_holder_scope: Some(params.confined_holder_scope),
            backend: Arc::clone(&self.backend),
        })
    }

    /// Borrows the validated [`WindowsDpapiSettings`] governing this adapter handle.
    #[must_use]
    pub const fn settings(&self) -> &WindowsDpapiSettings {
        &self.settings
    }

    /// Borrows the base [`CredentialStoreDeclaration`] bound to this adapter handle.
    #[must_use]
    pub const fn declaration(&self) -> &CredentialStoreDeclaration {
        &self.declaration
    }

    /// Projects the effective [`CredentialStoreDeclaration`], applying `confined_holder_scope` when present.
    #[must_use]
    pub fn effective_declaration(&self) -> CredentialStoreDeclaration {
        match &self.confined_holder_scope {
            Some(confined) => build_scoped_declaration(&self.declaration, confined),
            None => self.declaration.clone(),
        }
    }

    /// Borrows the optional confining [`CredentialStoreHolderScope`] active on this handle.
    #[must_use]
    pub const fn confined_holder_scope(&self) -> Option<&CredentialStoreHolderScope> {
        self.confined_holder_scope.as_ref()
    }

    /// Borrows the backing [`IdempotencyStoreCallParams`] configured for this adapter handle.
    #[must_use]
    pub const fn idempotency_store_params(&self) -> &IdempotencyStoreCallParams {
        &self.idempotency_store_params
    }

    /// Returns the additive [`SettlementOutcomeRecordVersion`] bound to this adapter handle.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    #[cfg(test)]
    fn inject_dpapi_fault_for_test(&self, fault: DpapiTestFault) {
        let mut guard = lock_backend(&self.backend);
        guard.injected_fault = Some(fault);
    }
}
