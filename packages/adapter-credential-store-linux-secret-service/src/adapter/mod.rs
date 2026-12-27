//! Linux Secret Service `ICredentialStorePort` process-boundary adapter over private D-Bus Secret Service and kernel-keyring storage and [`idempotency_store_port::call`] with lease-fenced custody, distinct rotation and retirement slots, zeroized `SecretWrapper` output, non-secret `inspect_slot`, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Depends on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`credential_store_port::port`], [`credential_store_port::acceptance`], [`credential_store_port::call`], and [`credential_store_port::reconcile`] (verified in `#[cfg(test)]` against `credential_store_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture`).
//!
//! This adapter folder sits at the entry of `adapter-credential-store-linux-secret-service` with zero sibling-adapter dependencies and is imported in production code solely by composition roots. It binds target operating system (`Linux`) and member identity (`crate::declaration::MEMBER_IDENTIFIER` = `CredentialStoreIdentifier::LinuxSecretService`) as non-configurable constants, confines all D-Bus Secret Service and Linux kernel-keyring handles and errors strictly inside private backend state, holds zero lock guard or borrowed cell across any `.await` point, and emits direct secret-free `tracing` spans and structured events with zero measured durations or timers (`RO-04`, `RO-05@v2`, `CR-07`).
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
//! - Non-configurable tracing and framing constants:
//!   - `ADAPTER_TRACING_TARGET: &str = "adapter_credential_store_linux_secret_service::adapter"` (target used by every adapter `tracing` span and structured event so tests filter via `telemetry_capture::capture` without local subscribers).
//!   - `STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.linux-secret-service.stage-fingerprint.v1"` (domain-separated `NIST SP 800-185` `KMAC256` customization tag within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] isolating adapter stage `InputFingerprintRecord` digests).
//!   - `STAGE_FINGERPRINT_DIGEST_KEY_BYTES: usize = 32` (fixed deterministic non-secret domain key width passed to `InputFingerprint::from_components` and `SingleUseWrapper::keyed_digest` so identical `(holder_principal, operation_kind, slot_ids, expected_width, wrapping_key)` inputs yield identical `InputFingerprint` across retries without exposing raw secret bytes).
//! - Adapter setup and holder-scoping errors (uniquely owned, secret-free, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles or raw secret bytes, `CR-07`, `XA-04@v2`):
//!   - `LinuxSecretServiceAdapterSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`):
//!     - `DeclarationMemberIdentifierMismatch { declared_identifier: CredentialStoreIdentifier }` (refuses declarations whose `identifier()` differs from `crate::declaration::MEMBER_IDENTIFIER`).
//!     - `DeclarationNamespaceMismatch` (refuses declarations whose `holder_scope().keystore_namespace()` disagrees with `LinuxSecretServiceSettings::keystore_namespace()`).
//!     - `DeclarationWidthsMismatch` (refuses declarations whose `accepted_wrapping_key_widths()` disagrees with `LinuxSecretServiceSettings::accepted_wrapping_key_widths()`).
//!     - `DeclarationPrincipalsExceedSettingsLimit { actual_count: usize, settings_max_principals: usize }` (refuses declarations whose `holder_scope().authorized_principals().len()` exceeds `LinuxSecretServiceSettings::max_authorized_principals()`, `IW-04`).
//!     - `UnsupportedOutcomeRecordVersion { record_version: SettlementOutcomeRecordVersion }` (refuses `outcome_record_version` absent from `declaration.supported_outcome_record_versions()`).
//!     - `IdempotencyStoreMemberMissing { identifier: IdempotencyStoreIdentifier }` (refuses `idempotency_store_deps.members.get(&idempotency_store_params.identifier)` returning `None`).
//!     - `IdempotencyStoreIdentifierMismatch { requested_identifier: IdempotencyStoreIdentifier, declared_identifier: IdempotencyStoreIdentifier }` (refuses miskeyed `IdempotencyStoreRegisteredMember`).
//!     - `MissingRequiredIdempotencyStoreOperation { missing_operation: IdempotencyStoreOperationKind }` (refuses `idempotency_store_params.plan_params.admitted_operations()` omitting any of `[AcquireStageLease, ResumeStageByKey, SettleStageOutcome]` in ascending `IdempotencyStoreOperationKind` order).
//!     - `IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>)` (surfaces pre-construction `accept_idempotency_store_forms` refusal from [`idempotency_store_port::acceptance`] unchanged via `std::error::Error::source`).
//!   - `LinuxSecretServiceAdapterControlError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`):
//!     - `NamespaceMismatch` (refuses holder-scoping attempts that alter `keystore_namespace`).
//!     - `HolderScopeWideningForbidden { unauthorized_principal_count: usize }` (refuses holder-scoping attempts authorizing any `PrincipalId` outside the adapter's active `CredentialStoreHolderScope`, `IW-04`).
//! - Owned adapter constructor, scoping, and class types (zero production `Default`, zero leaked D-Bus/keyring vendor types, `Send + Sync + 'static`):
//!   - `LinuxSecretServiceAdapterConstructorParams` (`Clone`, metadata-only secret-free `std::fmt::Debug`, `Send + Sync + 'static`) holding `pub settings: LinuxSecretServiceSettings` (from [`crate::settings`]), `pub declaration: CredentialStoreDeclaration` (from [`credential_store_port::declaration`]), `pub idempotency_store_deps: IdempotencyStoreCallDeps` (from [`idempotency_store_port::call`]), `pub idempotency_store_params: IdempotencyStoreCallParams` (from [`idempotency_store_port::call`]), and `pub outcome_record_version: SettlementOutcomeRecordVersion` (from [`boundary_wrappers::idempotency_primitives`]).
//!   - `pub type LinuxSecretServiceAdapterReturn = Result<LinuxSecretServiceAdapter, LinuxSecretServiceAdapterSetupError>;`
//!   - `ScopeLinuxSecretServiceAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub confined_holder_scope: CredentialStoreHolderScope`, fieldless `ScopeLinuxSecretServiceAdapterPayload {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), and `pub type ScopeLinuxSecretServiceAdapterReturn = Result<LinuxSecretServiceAdapter, LinuxSecretServiceAdapterControlError>;`.
//!   - `LinuxSecretServiceAdapter` (`Clone`, metadata-only secret-free `std::fmt::Debug`, `Send + Sync + 'static`) implementing `ICredentialStorePort` from [`credential_store_port::port`]:
//!     - Constructed exclusively via `LinuxSecretServiceAdapter::try_new(params: LinuxSecretServiceAdapterConstructorParams) -> LinuxSecretServiceAdapterReturn`.
//!     - Exposes non-secret read-only accessors `settings(&self) -> &LinuxSecretServiceSettings`, `declaration(&self) -> &CredentialStoreDeclaration`, `idempotency_store_deps(&self) -> &IdempotencyStoreCallDeps`, `idempotency_store_params(&self) -> &IdempotencyStoreCallParams`, and `const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion`.
//!     - Exposes fixed 3-arity least-authority handle narrowing `scope_to_holder(&self, params: ScopeLinuxSecretServiceAdapterParams, payload: ScopeLinuxSecretServiceAdapterPayload) -> ScopeLinuxSecretServiceAdapterReturn` sharing the private backend session handle and `idempotency_store_deps` under a narrowed `CredentialStoreDeclaration` (`IW-04`).
//!     - Private Linux Secret Service storage backend: routes `LinuxSecretServiceBackendMode::DbusSecretService` to private D-Bus Secret Service collection `/org/freedesktop/secrets/collection/<collection_label>` attributes scoped by `keystore_namespace` and `LinuxSecretServiceBackendMode::KernelKeyringFallback` to private user-session kernel-keyring entries scoped by `keystore_namespace` and `collection_label`.
//!     - Concurrency and lock-order rationale: private interior session/cache synchronization uses a single owning `std::sync::Mutex` (recovering poisoned guards via `std::sync::PoisonError::into_inner` with zero `unwrap`, `expect`, or `panic!`) whose guard drops synchronously ahead of every `call_idempotency_store(...).await`, `tokio::time::timeout(...).await`, or `tokio::time::sleep(...).await` so zero lock guard or borrowed cell ever spans an `.await` point.
//!     - Direct `tracing` instrumentation rationale (`RO-04`, `RO-05@v2`, `CR-07`):
//!       - Every `ICredentialStorePort::invoke` call runs inside span `"credential_store.invoke"` (fields: `member_identifier`, `backend_mode`, `operation_kind`, `execution_scope`, `lease_authority`, `envelope_kind`, `wrapping_key_width`, `input_single_use_form`) and every `ICredentialStorePort::inspect_slot` call runs inside span `"credential_store.inspect_slot"` (fields: `member_identifier`, `backend_mode`, `wrapping_key_width`, `fencing_token`).
//!       - Every outcome emits a structured event (`outcome = "ok"` with `resulting_slot_state` / `slot_presence` and form-descriptor-only `loaded_wrapping_key_form`, or `outcome = "err"` with `disposition`, `error_kind` / `refusal_detail`, and `recovery_action`); every transient retry emits a structured event naming `setting = "max_retry_attempts"` and `backoff_setting = "retry_backoff_millis"` with `attempt`, and every elapsed call deadline emits a structured event naming `setting = "call_deadline_millis"`.
//!       - Zero code measures, stores, or reports any duration or timer (zero `Instant::now`, `.elapsed()`, or duration fields).
//! - Test-support builders behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `LinuxSecretServiceAdapterConstructorParamsOverrides`, `build_linux_secret_service_adapter_constructor_params` (taking handed `idempotency_store_deps: IdempotencyStoreCallDeps` ahead of `overrides`), `build_linux_secret_service_adapter`, `ScopeLinuxSecretServiceAdapterParamsOverrides`, `build_scope_linux_secret_service_adapter_params`, `ScopeLinuxSecretServiceAdapterPayloadOverrides`, and `build_scope_linux_secret_service_adapter_payload`.
//!   - Verification in `#[cfg(test)]` drives `run_credential_store_producer_contract` and `run_credential_store_consumer_contract` from [`credential_store_port::call`], `reconcile_credential_store` from [`credential_store_port::reconcile`], `run_credential_store_port_contract` from `credential_store_port::port_substitute` over `idempotency_store_port::port_substitute`, and `telemetry_capture::capture` asserting required spans, outcome events, retry/deadline setting events, secret redaction, and zero measured durations.
//!
//! Branches (`LinuxSecretServiceAdapter::try_new` and `LinuxSecretServiceAdapter::scope_to_holder`):
//! - `BRANCH-ADAPTER-SETUP-MEMBER-IDENTIFIER-MISMATCH`: Condition: `params.declaration.identifier() != crate::declaration::MEMBER_IDENTIFIER`.
//!   Decision: fails closed when supplied a declaration for a keystore member other than `CredentialStoreIdentifier::LinuxSecretService`.
//!   Dependency: `CredentialStoreDeclaration::identifier` from [`credential_store_port::declaration`] and `crate::declaration::MEMBER_IDENTIFIER` from [`crate::declaration`].
//!   Outcome: returns `Err(LinuxSecretServiceAdapterSetupError::DeclarationMemberIdentifierMismatch { declared_identifier })`.
//! - `BRANCH-ADAPTER-SETUP-DECLARATION-SETTINGS-MISMATCH`: Condition: `params.declaration.identifier() == crate::declaration::MEMBER_IDENTIFIER`, and either `params.declaration.holder_scope().keystore_namespace() != params.settings.keystore_namespace()`, `params.declaration.accepted_wrapping_key_widths() != params.settings.accepted_wrapping_key_widths()`, or `params.declaration.holder_scope().authorized_principals().len() > params.settings.max_authorized_principals()`.
//!   Decision: refuses drift between admitted [`crate::settings`] and `CredentialStoreDeclaration` ahead of binding any OS keystore handle (`IW-04`).
//!   Dependency: `LinuxSecretServiceSettings` accessors from [`crate::settings`] and `CredentialStoreDeclaration` / `CredentialStoreHolderScope` accessors from [`credential_store_port::declaration`].
//!   Outcome: returns `Err(LinuxSecretServiceAdapterSetupError::DeclarationNamespaceMismatch)`, `Err(LinuxSecretServiceAdapterSetupError::DeclarationWidthsMismatch)`, or `Err(LinuxSecretServiceAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit { actual_count, settings_max_principals })`.
//! - `BRANCH-ADAPTER-SETUP-UNSUPPORTED-OUTCOME-VERSION`: Condition: settings and declaration agree and `!params.declaration.supported_outcome_record_versions().contains(&params.outcome_record_version)`.
//!   Decision: refuses an outcome-record version absent from `params.declaration.supported_outcome_record_versions()`.
//!   Dependency: `CredentialStoreDeclaration::supported_outcome_record_versions` from [`credential_store_port::declaration`] and `BTreeSet::contains`.
//!   Outcome: returns `Err(LinuxSecretServiceAdapterSetupError::UnsupportedOutcomeRecordVersion { record_version: params.outcome_record_version })`.
//! - `BRANCH-ADAPTER-SETUP-IDEMPOTENCY-STORE-REFUSED`: Condition: preceding keystore checks pass and either `params.idempotency_store_deps.members.get(&params.idempotency_store_params.identifier)` returns `None`, `registered_member.declaration.identifier() != params.idempotency_store_params.identifier`, `params.idempotency_store_params.plan_params.admitted_operations()` omits any of `[AcquireStageLease, ResumeStageByKey, SettleStageOutcome]` in ascending `IdempotencyStoreOperationKind` order, or `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`] on a `StageExecution` `ResumeStageByKey` probe returns `Err(store_refusal)`.
//!   Decision: refuses incomplete or incompatible backing `idempotency-store-port` saga-custody wiring before constructing the adapter (`XA-03@v2`).
//!   Dependency: `BTreeMap::get`, `IdempotencyStoreDeclaration::identifier` and `IdempotencyStorePlanParams::admitted_operations` from [`idempotency_store_port::declaration`], and `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Err(LinuxSecretServiceAdapterSetupError::IdempotencyStoreMemberMissing { .. })`, `Err(LinuxSecretServiceAdapterSetupError::IdempotencyStoreIdentifierMismatch { .. })`, `Err(LinuxSecretServiceAdapterSetupError::MissingRequiredIdempotencyStoreOperation { .. })`, or `Err(LinuxSecretServiceAdapterSetupError::IdempotencyStoreAcceptance(Box::new(store_refusal)))`.
//! - `BRANCH-ADAPTER-SETUP-VALID`: Condition: all settings, declaration, outcome-record version, and `idempotency-store-port` wiring and acceptance invariants hold.
//!   Decision: initializes `LinuxSecretServiceAdapter` binding the private Linux Secret Service backend handle for `params.settings.backend_mode()`.
//!   Dependency: `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Ok(LinuxSecretServiceAdapter)`.
//! - `BRANCH-ADAPTER-SCOPE-HOLDER-WIDENING-REFUSED`: Condition: `scope_to_holder` is called where `params.confined_holder_scope.keystore_namespace() != self.declaration.holder_scope().keystore_namespace()` or `!params.confined_holder_scope.authorized_principals().is_subset(self.declaration.holder_scope().authorized_principals())`.
//!   Decision: enforces holder-scoped least authority by refusing lateral namespace changes or principal-allowlist widening on an already-scoped adapter handle (`IW-04`).
//!   Dependency: `CredentialStoreHolderScope::{keystore_namespace, authorized_principals}` from [`credential_store_port::declaration`] and `BTreeSet::difference`.
//!   Outcome: returns `Err(LinuxSecretServiceAdapterControlError::NamespaceMismatch)` or `Err(LinuxSecretServiceAdapterControlError::HolderScopeWideningForbidden { unauthorized_principal_count })`.
//! - `BRANCH-ADAPTER-SCOPE-HOLDER-DERIVED`: Condition: `params.confined_holder_scope` matches `self.declaration.holder_scope().keystore_namespace()` and its `authorized_principals()` is a subset of `self.declaration.holder_scope().authorized_principals()`.
//!   Decision: constructs a narrowed `CredentialStoreDeclaration` bound to `params.confined_holder_scope` and shares the private backend handle and `idempotency_store_deps`.
//!   Dependency: `CredentialStoreDeclaration::try_new` from [`credential_store_port::declaration`].
//!   Outcome: returns `Ok(LinuxSecretServiceAdapter)` confined to `params.confined_holder_scope`.
//!
//! Branches (`ICredentialStorePort::invoke` pre-dispatch receipt acceptance, `LoadWrappingKey`, and `idempotency-store-port` lease acquisition/replay):
//! - `BRANCH-INVOKE-PRE-DISPATCH-ACCEPTANCE-OR-ENVELOPE-REFUSED`: Condition: inside span `"credential_store.invoke"`, `payload.idempotency_key.execution_scope_kind() != params.stage_plan_params.execution_scope()`, `LoadWrappingKey` receives `CredentialStoreInvocationEnvelope::ResumeByKey`, `Fresh(input)` has `input.holder_principal() != params.stage_plan_params.holder_principal()` or fails `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], or `accept_credential_store` from [`credential_store_port::acceptance`] against `(self.declaration, params.stage_plan_params, input_slot_forms)` returns `Err(refusal)` (including unauthorized holder principal, unsupported wrapping-key width, missing/unexpected `SingleUseWrappingKey`, `MemoryOnly` secret material, or incompatible scope/saga wiring).
//!   Decision: refuses invalid or unauthorized invocations ahead of any `SingleUseWrapper` consumption, `idempotency-store-port` call, or Linux Secret Service mutation, moves any `Fresh` `SingleUseWrapper` intact via `payload.into_unconsumed_inputs()`, and emits a secret-free structured error event in the active span (`IW-04`, `CR-07`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_credential_store` from [`credential_store_port::acceptance`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `CredentialStorePortPayload::into_unconsumed_inputs` from [`credential_store_port::port`], `CredentialStoreError::new_pre_effect_refusal` from [`credential_store_port::error`], and `LinuxSecretServiceError::new_pre_effect_cause` / `into_credential_store_error` from [`crate::error`].
//!   Outcome: emits error event and resolves to `Err(CredentialStoreError)` (`ValueRefusal`, carrying any unconsumed `SingleUseWrapper` by move).
//! - `BRANCH-INVOKE-LOAD-WRAPPING-KEY-SUCCESS`: Condition: pre-dispatch acceptance passes for `CredentialStoreOperationKind::LoadWrappingKey`, private Linux Secret Service lookup under `tokio::time::timeout(call_deadline_millis)` and bounded retries locates an `Active` slot matching `expected_width`, and `SecretWrapper::try_new` wraps the retrieved bytes under `expected_width.secret_form_descriptor()`.
//!   Decision: builds `CredentialStoreOutput::try_new_load`, scrubs transient byte buffers in place via `zeroize::Zeroize`, and emits a secret-free success event naming only `resulting_slot_state` and `loaded_wrapping_key_form` (`IW-04`, `CR-07`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `CredentialStoreOutput::try_new_load` from [`credential_store_port::port`], `tokio::time::timeout`, and `zeroize::Zeroize`.
//!   Outcome: emits success event and resolves to `Ok(CredentialStoreOutput)` carrying `Some(SecretWrapper)` (`SecretCustodyClass::CustodyProtected`).
//! - `BRANCH-INVOKE-LOAD-WRAPPING-KEY-FAILURE`: Condition: pre-dispatch acceptance passes for `LoadWrappingKey` and private Linux Secret Service lookup fails on absent slot (`SlotNotFound`), non-`Active` slot (`SlotLifecycleViolation`), width mismatch (`WrappingKeyWidthRejected`), corrupt bytes (`CorruptedStoredMaterial`), locked/denied/unavailable backend, or elapsed `call_deadline_millis` (`DeadlineExceeded`).
//!   Decision: scrubs any partial buffer, emits structured retry/deadline/error events naming the governing setting (`call_deadline_millis`, `max_retry_attempts`, `retry_backoff_millis`), and converts `LinuxSecretServiceError` into `CredentialStoreError` (`PreEffectFailure` or `ValueRefusal`, `XA-04@v2`, `RO-05@v2`).
//!   Dependency: `LinuxSecretServiceError::{new_pre_effect_cause, new_pre_effect_backend_failure, into_credential_store_error}` from [`crate::error`], `tokio::time::timeout`, and `tokio::time::sleep`.
//!   Outcome: emits error event and resolves to `Err(CredentialStoreError)` carrying `&LinuxSecretServiceError` as opaque member source.
//! - `BRANCH-INVOKE-IDEMPOTENCY-SETTLED-REPLAY`: Condition: pre-dispatch acceptance passes for an irreversible operation under `CredentialStoreLeaseAuthority::AdapterManagedLease`, and `call_idempotency_store` (`AcquireStageLease` on `Fresh` or `ResumeStageByKey` on `ResumeByKey`) returns `StageLeaseAcquisitionDecision::SettledReplay(replay)` or `StageResumeDecision::SettledReplay(replay)` whose `outcome_record` version is supported by `self.declaration` and satisfies `matches_form`.
//!   Decision: reconstructs the deterministic `CredentialStoreOutput` (`new_single_slot_irreversible` or `new_slot_transition`) from `(MEMBER_IDENTIFIER, params.stage_plan_params, replay.outcome_record.fencing_token())` without mutating Linux Secret Service state, and emits a secret-free success event (`XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyOutcomeRecord::{record_version, matches_form, fencing_token}` from [`idempotency_store_port::declaration`], and `CredentialStoreOutput::{new_single_slot_irreversible, new_slot_transition}` from [`credential_store_port::port`].
//!   Outcome: emits success event and resolves to `Ok(CredentialStoreOutput)`.
//! - `BRANCH-INVOKE-IDEMPOTENCY-ACQUIRE-OR-RESUME-ERROR`: Condition: pre-dispatch acceptance passes for an irreversible operation under `AdapterManagedLease`, and `call_idempotency_store` (`AcquireStageLease` or `ResumeStageByKey`) returns `Err(store_error)`.
//!   Decision: maps family-level `IdempotencyStoreRefusalDetail::LiveLeaseConflict`, `KeyPayloadMismatch`, and `ReplayedFailure(observed)` directly to `CredentialStoreError::new_pre_effect_refusal` / `CredentialStoreError::new_replayed_failure` (recovering any unconsumed `SingleUseWrapper` from `store_error.into_unconsumed_single_use_slots()` on pre-custody refusals), and otherwise preserves `store_error` unchanged inside `LinuxSecretServiceError::new_pre_effect_inner_idempotency` or `new_post_custody_inner_idempotency` converted via `into_credential_store_error`, emitting a secret-free error event (`XA-03@v2`, `XA-04@v2`, `CR-07`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreError::{refusal_detail, disposition, into_unconsumed_single_use_slots}` from [`idempotency_store_port::error`], `LinuxSecretServiceError::{map_idempotency_disposition, new_pre_effect_inner_idempotency, new_post_custody_inner_idempotency, into_credential_store_error}` from [`crate::error`], and `CredentialStoreError::{new_pre_effect_refusal, new_replayed_failure}` from [`credential_store_port::error`].
//!   Outcome: emits error event and resolves to `Err(CredentialStoreError)` preserving `IdempotencyStoreError` for `Error::source` downcasting and recovering unconsumed single-use wrapping keys by move on pre-custody failures.
//!
//! Branches (`ICredentialStorePort::invoke` fenced irreversible Linux Secret Service mutations and durable `SettleStageOutcome` completion):
//! - `BRANCH-INVOKE-IRREVERSIBLE-MUTATION-SLOT-OR-FENCE-REFUSED`: Condition: active `fencing_token` is established (from `AcquireStageLease` / `ResumeStageByKey` under `AdapterManagedLease` or directly from `CallerFencedLease { fencing_token }`), and Linux Secret Service slot-lifecycle validation rejects a superseded fencing token, occupied target slot on `StoreWrappingKey` or `RotateWrappingKey`, missing or non-`Active` `origin_slot_id` on `RotateWrappingKey`, non-`Provisional` target slot on `FinalizeWrappingKey`, or missing/non-`Active` replacement slot on `RetireWrappingKey` (`IW-04`).
//!   Decision: refuses the illegal state transition without mutating existing active slots, emits a secret-free error event, and returns `LinuxSecretServiceError::new_pre_effect_cause` (with `SlotLifecycleViolation`, recovering any unconsumed `SingleUseWrapper` when pre-custody) or `new_post_custody_backend_failure` (`SlotStateConflict` when already in store custody) mapped via `into_credential_store_error` (`IW-04`, `XA-04@v2`, `RO-05@v2`).
//!   Dependency: `LinuxSecretServiceError::{new_pre_effect_cause, new_post_custody_backend_failure, into_credential_store_error}` from [`crate::error`].
//!   Outcome: emits error event and resolves to `Err(CredentialStoreError)` carrying `&LinuxSecretServiceError` as opaque member source.
//! - `BRANCH-INVOKE-IRREVERSIBLE-BACKEND-RETRY-DEADLINE-OR-FAILURE`: Condition: active `fencing_token` is established and private Linux Secret Service mutation encounters a transient transport/session failure (`SessionBusUnavailable`, `ProtocolTransportError`), an elapsed `call_deadline_millis` (`DeadlineExceeded`), or a non-retryable backend failure (`CollectionLocked`, `PermissionDenied`, `SlotNotFound`, `SlotStateConflict`, `CorruptedStoredMaterial`).
//!   Decision: retries transient failures up to `settings.max_retry_attempts()` with `tokio::time::sleep(Duration::from_millis(settings.retry_backoff_millis()))` emitting a structured retry event naming `max_retry_attempts` and `retry_backoff_millis` per attempt, emits a structured deadline event naming `call_deadline_millis` on timeout, emits the outcome error event, and maps into `LinuxSecretServiceError::new_post_custody_backend_failure` (`AmbiguousInFlightFailure` after custody transfer or `PreEffectFailure` before custody) -> `into_credential_store_error` (`XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxSecretServiceError::{new_pre_effect_backend_failure, new_post_custody_backend_failure, into_credential_store_error}` from [`crate::error`], `tokio::time::timeout`, and `tokio::time::sleep`.
//!   Outcome: emits retry/deadline/error events and resolves to `Err(CredentialStoreError)` carrying `&LinuxSecretServiceError` as opaque member source.
//! - `BRANCH-INVOKE-IRREVERSIBLE-SETTLE-STORE-ERROR`: Condition: under `AdapterManagedLease`, Linux Secret Service mutation (`StoreWrappingKey`, `RotateWrappingKey`, `FinalizeWrappingKey`, `CompensateWrappingKey`, or `RetireWrappingKey`) completes under `fencing_token`, and `call_idempotency_store` (`SettleStageOutcome` with the `SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH`-byte data-only receipt witness) returns `Err(store_error)`.
//!   Decision: preserves `store_error` unchanged inside `LinuxSecretServiceError::new_post_custody_inner_idempotency` under `SettledPostEffectFailure` or `AmbiguousInFlightFailure` (mapped via `LinuxSecretServiceError::map_idempotency_disposition`), emits a secret-free error event, and converts via `into_credential_store_error` (`XA-03@v2`, `XA-04@v2`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `LinuxSecretServiceError::{map_idempotency_disposition, new_post_custody_inner_idempotency, into_credential_store_error}` from [`crate::error`].
//!   Outcome: emits error event and resolves to `Err(CredentialStoreError)` preserving `IdempotencyStoreError` unchanged.
//! - `BRANCH-INVOKE-IRREVERSIBLE-SUCCESS`: Condition: active `fencing_token` is established, Linux Secret Service mutation succeeds (storing `Provisional` wrapping key without overwriting prior `Active` slots on `StoreWrappingKey` / `RotateWrappingKey` and committing `SingleUseWrapper` via `SingleUseWrapper::commit`, promoting `Provisional` to `Active` on `FinalizeWrappingKey`, erasing and zeroizing `Provisional` bytes to `CompensatedRemoved` on `CompensateWrappingKey`, or erasing and zeroizing `origin_slot_id` bytes to `Retired` once distinct replacement `target_slot_id` is verified `Active` on `RetireWrappingKey`, `IW-04`, `CR-07`), and under `AdapterManagedLease` `call_idempotency_store` (`SettleStageOutcome`) succeeds (or under `CallerFencedLease` settlement is owned by [`credential_store_port::reconcile`]).
//!   Decision: builds `CredentialStoreOutput::new_single_slot_irreversible` or `CredentialStoreOutput::new_slot_transition` bound to `MEMBER_IDENTIFIER` and `fencing_token`, and emits a secret-free success event in the active span (`IW-04`, `CR-07`, `XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`], `call_idempotency_store` from [`idempotency_store_port::call`], `SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH` from [`credential_store_port::reconcile`], and `CredentialStoreOutput::{new_single_slot_irreversible, new_slot_transition}` from [`credential_store_port::port`].
//!   Outcome: emits success event and resolves to `Ok(CredentialStoreOutput)` with `loaded_wrapping_key().is_none()`.
//!
//! Branches (`ICredentialStorePort::inspect_slot`):
//! - `BRANCH-INSPECT-SLOT-UNAUTHORIZED-PRINCIPAL`: Condition: inside span `"credential_store.inspect_slot"`, `!self.declaration.holder_scope().contains_principal(&params.holder_principal)`.
//!   Decision: enforces holder-scoped least authority by refusing non-secret slot inspection for principals outside `self.declaration.holder_scope()`, emitting a secret-free error event (`IW-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CredentialStoreHolderScope::contains_principal` from [`credential_store_port::declaration`] and `LinuxSecretServiceError::{new_pre_effect_cause, into_credential_store_error}` from [`crate::error`].
//!   Outcome: emits error event and resolves to `Err(CredentialStoreError)` (`ValueRefusal`, `LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized`).
//! - `BRANCH-INSPECT-SLOT-BACKEND-OR-DEADLINE-FAILURE`: Condition: `params.holder_principal` is authorized and private Linux Secret Service non-secret attribute query fails after bounded retries or exceeds `call_deadline_millis`.
//!   Decision: emits structured retry/deadline/error events naming the governing setting (`call_deadline_millis`, `max_retry_attempts`, `retry_backoff_millis`) and converts `LinuxSecretServiceError::new_pre_effect_backend_failure` via `into_credential_store_error` (`XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxSecretServiceError::{new_pre_effect_backend_failure, into_credential_store_error}` from [`crate::error`], `tokio::time::timeout`, and `tokio::time::sleep`.
//!   Outcome: emits retry/deadline/error events and resolves to `Err(CredentialStoreError)` carrying `&LinuxSecretServiceError` as opaque member source.
//! - `BRANCH-INSPECT-SLOT-SUCCESS`: Condition: `params.holder_principal` is authorized and private Linux Secret Service non-secret attribute query succeeds within `call_deadline_millis`.
//!   Decision: constructs `CredentialStoreSlotInspection::new` with `CredentialStoreSlotObservation::Absent` or `CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot)` without unwrapping, decrypting, or reading any secret wrapping-key bytes into process memory, and emits a secret-free success event (`CR-07`, `XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CredentialStoreSlotInspection::new` from [`credential_store_port::port`].
//!   Outcome: emits success event and resolves to `Ok(CredentialStoreSlotInspection)`.
//!
//! Branches (`LinuxSecretServiceAdapterSetupError`, `LinuxSecretServiceAdapterControlError`, and `LinuxSecretServiceAdapter` secret-free `Debug`, `Display`, and `Error::source`):
//! - `BRANCH-ADAPTER-ERROR-DISPLAY-AND-SOURCE`: Condition: `LinuxSecretServiceAdapterSetupError`, `LinuxSecretServiceAdapterControlError`, `LinuxSecretServiceAdapterConstructorParams`, or `LinuxSecretServiceAdapter` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or setup/control errors are queried via `std::error::Error::source`.
//!   Decision: renders only closed identifier spellings, namespace labels, and numeric bounds with zero raw secret bytes or vendor handles (`CR-07`), returning `Some(source)` solely on `LinuxSecretServiceAdapterSetupError::IdempotencyStoreAcceptance` and `None` on all local setup and control error variants.
//!   Dependency: closed-set `name` accessors, `IdempotencyStoreCompositionRefusal::fmt` from [`idempotency_store_port::acceptance`], and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output and returns the exact `Option<&(dyn std::error::Error + 'static)>`.

mod acceptance_mapping;
mod adapter_managed;
mod backend;
mod backend_lifecycle;
mod backend_seal;
mod idempotency_bridge;
mod idempotency_settlement;
mod interface;
mod port_impl;
mod telemetry_and_retry;
mod traits;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParams,
};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;

use crate::declaration::MEMBER_IDENTIFIER;
use crate::settings::LinuxSecretServiceSettings;

use self::backend::LinuxSecretServiceBackendHandle;
use self::idempotency_settlement::expected_public_outcome_form;

pub use self::interface::{
    ADAPTER_TRACING_TARGET, LinuxSecretServiceAdapter, LinuxSecretServiceAdapterConstructorParams,
    LinuxSecretServiceAdapterControlError, LinuxSecretServiceAdapterReturn,
    LinuxSecretServiceAdapterSetupError, STAGE_FINGERPRINT_CUSTOMIZATION,
    STAGE_FINGERPRINT_DIGEST_KEY_BYTES, ScopeLinuxSecretServiceAdapterParams,
    ScopeLinuxSecretServiceAdapterPayload, ScopeLinuxSecretServiceAdapterReturn,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LinuxSecretServiceAdapterConstructorParamsOverrides,
    ScopeLinuxSecretServiceAdapterParamsOverrides, ScopeLinuxSecretServiceAdapterPayloadOverrides,
    build_linux_secret_service_adapter, build_linux_secret_service_adapter_constructor_params,
    build_scope_linux_secret_service_adapter_params,
    build_scope_linux_secret_service_adapter_payload,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_inspect;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_invoke_errors;

const REQUIRED_IDEMPOTENCY_OPERATIONS: [IdempotencyStoreOperationKind; 3] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

impl LinuxSecretServiceAdapter {
    /// Validates settings, declaration alignment, outcome-record version, and backing `idempotency-store-port` wiring before binding the private Linux Secret Service backend (`IW-04`, `XA-03@v2`, `XA-04@v2`).
    pub fn try_new(
        params: LinuxSecretServiceAdapterConstructorParams,
    ) -> LinuxSecretServiceAdapterReturn {
        let declared_identifier = params.declaration.identifier();
        if declared_identifier != MEMBER_IDENTIFIER {
            return Err(
                LinuxSecretServiceAdapterSetupError::DeclarationMemberIdentifierMismatch {
                    declared_identifier,
                },
            );
        }

        if params.declaration.holder_scope().keystore_namespace()
            != params.settings.keystore_namespace()
        {
            return Err(LinuxSecretServiceAdapterSetupError::DeclarationNamespaceMismatch);
        }

        if params.declaration.accepted_wrapping_key_widths()
            != params.settings.accepted_wrapping_key_widths()
        {
            return Err(LinuxSecretServiceAdapterSetupError::DeclarationWidthsMismatch);
        }

        let actual_count = params
            .declaration
            .holder_scope()
            .authorized_principals()
            .len();
        let settings_max_principals = params.settings.max_authorized_principals();
        if actual_count > settings_max_principals {
            return Err(
                LinuxSecretServiceAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit {
                    actual_count,
                    settings_max_principals,
                },
            );
        }

        if !params
            .declaration
            .supported_outcome_record_versions()
            .contains(&params.outcome_record_version)
        {
            return Err(
                LinuxSecretServiceAdapterSetupError::UnsupportedOutcomeRecordVersion {
                    record_version: params.outcome_record_version,
                },
            );
        }

        let requested_identifier = params.idempotency_store_params.identifier;
        let Some(registered_member) = params
            .idempotency_store_deps
            .members
            .get(&requested_identifier)
        else {
            return Err(
                LinuxSecretServiceAdapterSetupError::IdempotencyStoreMemberMissing {
                    identifier: requested_identifier,
                },
            );
        };

        let store_declared_identifier = registered_member.declaration.identifier();
        if store_declared_identifier != requested_identifier {
            return Err(
                LinuxSecretServiceAdapterSetupError::IdempotencyStoreIdentifierMismatch {
                    requested_identifier,
                    declared_identifier: store_declared_identifier,
                },
            );
        }

        for required_op in REQUIRED_IDEMPOTENCY_OPERATIONS {
            if !params
                .idempotency_store_params
                .plan_params
                .admitted_operations()
                .contains(&required_op)
            {
                return Err(
                    LinuxSecretServiceAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
                        missing_operation: required_op,
                    },
                );
            }
        }

        let expected = expected_public_outcome_form(params.outcome_record_version);
        let probe_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form: expected.outcome_form,
        };
        let probe_input_form = probe_slots.to_input_form();
        if let Err(refusal) = accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            IdempotencyStoreAcceptanceParams {
                declaration: registered_member.declaration.clone(),
                plan_params: params.idempotency_store_params.plan_params.clone(),
            },
            IdempotencyStoreAcceptancePayload {
                input_form: probe_input_form,
                operation_slots: probe_slots,
            },
        ) {
            return Err(
                LinuxSecretServiceAdapterSetupError::IdempotencyStoreAcceptance(Box::new(refusal)),
            );
        }

        let Some(backend) = LinuxSecretServiceBackendHandle::new_for_settings(&params.settings)
        else {
            return Err(LinuxSecretServiceAdapterSetupError::DeclarationWidthsMismatch);
        };

        Ok(Self {
            settings: params.settings,
            declaration: params.declaration,
            idempotency_store_deps: params.idempotency_store_deps,
            idempotency_store_params: params.idempotency_store_params,
            outcome_record_version: params.outcome_record_version,
            backend,
        })
    }

    /// Returns the admitted [`LinuxSecretServiceSettings`] bound to this adapter.
    #[must_use]
    pub const fn settings(&self) -> &LinuxSecretServiceSettings {
        &self.settings
    }

    /// Returns the active [`CredentialStoreDeclaration`] governing this adapter handle.
    #[must_use]
    pub const fn declaration(&self) -> &CredentialStoreDeclaration {
        &self.declaration
    }

    /// Returns the registered `idempotency-store-port` collaborator bundle.
    #[must_use]
    pub const fn idempotency_store_deps(&self) -> &IdempotencyStoreCallDeps {
        &self.idempotency_store_deps
    }

    /// Returns the holder-scoped `idempotency-store-port` call parameters.
    #[must_use]
    pub const fn idempotency_store_params(&self) -> &IdempotencyStoreCallParams {
        &self.idempotency_store_params
    }

    /// Returns the additive [`SettlementOutcomeRecordVersion`] persisted and verified on replay.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Derives a least-authority holder-scoped adapter handle sharing the private backend and `idempotency_store_deps` (`IW-04`).
    pub fn scope_to_holder(
        &self,
        params: ScopeLinuxSecretServiceAdapterParams,
        _payload: ScopeLinuxSecretServiceAdapterPayload,
    ) -> ScopeLinuxSecretServiceAdapterReturn {
        let active_scope = self.declaration.holder_scope();
        if params.confined_holder_scope.keystore_namespace() != active_scope.keystore_namespace() {
            return Err(LinuxSecretServiceAdapterControlError::NamespaceMismatch);
        }
        let unauthorized_principal_count = params
            .confined_holder_scope
            .authorized_principals()
            .difference(active_scope.authorized_principals())
            .count();
        if unauthorized_principal_count > 0 {
            return Err(
                LinuxSecretServiceAdapterControlError::HolderScopeWideningForbidden {
                    unauthorized_principal_count,
                },
            );
        }

        let narrowed_declaration =
            CredentialStoreDeclaration::try_new(CredentialStoreDeclarationConstructorParams {
                identifier: self.declaration.identifier(),
                inner_selection_policy: self.declaration.inner_selection_policy(),
                performs_irreversible_effect: self.declaration.performs_irreversible_effect(),
                can_raise_post_admission_refusal_or_failure: self
                    .declaration
                    .can_raise_post_admission_refusal_or_failure(),
                supported_operations: self.declaration.supported_operations().clone(),
                accepted_wrapping_key_widths: self
                    .declaration
                    .accepted_wrapping_key_widths()
                    .clone(),
                supported_finality_modes: self.declaration.supported_finality_modes().clone(),
                required_slot_relations: self.declaration.required_slot_relations().clone(),
                crash_repetition_policy: self.declaration.crash_repetition_policy(),
                post_effect_refusal_capability: self.declaration.post_effect_refusal_capability(),
                supported_outcome_record_versions: self
                    .declaration
                    .supported_outcome_record_versions()
                    .clone(),
                holder_scope: params.confined_holder_scope,
            })
            .map_err(|_| LinuxSecretServiceAdapterControlError::NamespaceMismatch)?;

        Ok(Self {
            settings: self.settings.clone(),
            declaration: narrowed_declaration,
            idempotency_store_deps: self.idempotency_store_deps.clone(),
            idempotency_store_params: self.idempotency_store_params.clone(),
            outcome_record_version: self.outcome_record_version,
            backend: self.backend.clone(),
        })
    }
}
