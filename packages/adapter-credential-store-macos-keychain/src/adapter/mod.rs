//! macOS Keychain holder-scoped `ICredentialStorePort` process-boundary adapter over private macOS Keychain storage and `idempotency-store-port/call` with lease-fenced custody, distinct rotation and retirement slots, zeroized `SecretWrapper` output, non-secret `inspect_slot`, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Depends on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`credential_store_port::port`], [`credential_store_port::acceptance`], [`credential_store_port::call`], and [`credential_store_port::reconcile`].
//! Verified in `#[cfg(test)]` against `credential_store_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture`.
//!
//! Rationale for internal Keychain backend isolation and timestamp sourcing:
//! - Confining macOS `Security.framework` / Keychain handles and `OSStatus` codes behind a module-private `IMacosKeychainBackend` trait keeps vendor and OS handles out of the public surface (`IW-04`, `XA-04@v2`) while allowing deterministic in-memory Keychain simulation behind `#[cfg(any(test, feature = "test-support"))]` so producer, consumer, port-contract, and `telemetry_capture::capture` suites execute identically across macOS, Linux, and Windows CI without adding mock variants to `CredentialStoreIdentifier`.
//! - Sourcing `IdempotencyCallExecutionContext::call_started_at_unix_millis` from `payload.idempotency_key.issued_at_unix_millis()` on lease acquisition/resume and from `grant.granted_at_unix_millis.max(payload.idempotency_key.issued_at_unix_millis())` on settlement satisfies `idempotency-store-port/call` causal timestamp invariants without ambient OS clock reads or an extra `clock-port` dependency, while `tokio::time::timeout` enforces `MacosKeychainSettings::call_deadline_millis()` without measuring, storing, or reporting any duration (`RO-04`, `RO-05@v2`).
//! - Dropping every internal backend `std::sync::Mutex` guard synchronously before any `.await` (`call_idempotency_store` or `tokio::time::timeout`) and recovering poisoned guards via `std::sync::PoisonError::into_inner` keeps futures `Send`, cancel-safe, and panic-free.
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
//! - Fixed non-configurable adapter constants:
//!   - `MACOS_KEYCHAIN_TELEMETRY_TARGET: &str = "adapter_credential_store_macos_keychain::adapter"` (canonical `tracing` span and event target asserted by `telemetry_capture::capture` in `#[cfg(test)]`).
//!   - `MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX: u16 = CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX` (`0_u16` from [`credential_store_port::reconcile`], `PublicMultiUse` output slot index for settled irreversible slot-receipt witnesses).
//!   - `MACOS_KEYCHAIN_SETTLED_RECEIPT_WITNESS_BYTES: usize = SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH` (`144_usize` from [`credential_store_port::reconcile`], fixed non-secret version-tagged witness framing matching `reconcile_credential_store` with zero secret bytes).
//!   - `MACOS_KEYCHAIN_STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.macos-keychain.stage-fingerprint.v1"` (within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`]) and `MACOS_KEYCHAIN_FINGERPRINT_KEY_DOMAIN: &[u8] = b"chaintorrent.macos-keychain.fingerprint-key.v1"` (domain-separated `KMAC256` key material combined with `keystore_namespace` and `CredentialStoreIdentifier::MacosKeychain.tag()` for secret-free `InputFingerprintRecord` derivation).
//! - Construction inputs, distinct pre-run setup error, and adapter struct (zero `Default` in production, zero `unsafe`, zero public `Security.framework` or vendor types):
//!   - `MacosKeychainAdapterDeps` (`Clone`, metadata-only secret-free `std::fmt::Debug`, `Send + Sync + 'static`) carrying `pub idempotency_store_deps: IdempotencyStoreCallDeps` from [`idempotency_store_port::call`] (holding solely the `IIdempotencyStorePort` collaborator map invoked via `call_idempotency_store`).
//!   - `MacosKeychainAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying `pub settings: MacosKeychainSettings` from [`crate::settings`], `pub declaration: CredentialStoreDeclaration` from [`credential_store_port::declaration`], `pub idempotency_store_params: IdempotencyStoreCallParams` from [`idempotency_store_port::call`], and `pub outcome_record_version: SettlementOutcomeRecordVersion` from [`boundary_wrappers::idempotency_primitives`].
//!   - `MacosKeychainAdapterConstructorParams` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`) carrying `pub deps: MacosKeychainAdapterDeps` and `pub params: MacosKeychainAdapterParams`.
//!   - Distinct pre-run construction refusal `MacosKeychainAdapterSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, separate from runtime `CredentialStoreError` and `MacosKeychainError`):
//!     - `UnexpectedMemberIdentifier { actual_identifier: CredentialStoreIdentifier }`
//!     - `KeystoreNamespaceMismatch`
//!     - `AuthorizedPrincipalsExceedSettingsMaximum { actual_count: usize, configured_max_count: usize }`
//!     - `UnsupportedOutcomeRecordVersion { record_version: SettlementOutcomeRecordVersion }`
//!     - `MissingIdempotencyStoreMember { identifier: IdempotencyStoreIdentifier }`
//!     - `IdempotencyStoreIdentifierMismatch { requested_identifier: IdempotencyStoreIdentifier, declared_identifier: IdempotencyStoreIdentifier }`
//!     - `MissingRequiredIdempotencyStoreTable { missing_table: IdempotencyRecordTableKind }`
//!     - `MissingRequiredIdempotencyStoreOperation { missing_operation: IdempotencyStoreOperationKind }`
//!     - `IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>)` (exposing the inner `IdempotencyStoreCompositionRefusal` from [`idempotency_store_port::acceptance`] via `std::error::Error::source`).
//!   - Named return alias `MacosKeychainAdapterTryNewReturn = Result<MacosKeychainAdapter, MacosKeychainAdapterSetupError>`.
//!   - `MacosKeychainAdapter` (`Clone`, metadata-only secret-free `std::fmt::Debug`, `Send + Sync + 'static`):
//!     - Constructed fallibly at composition-root post-fold startup via `MacosKeychainAdapter::try_new(params: MacosKeychainAdapterConstructorParams) -> MacosKeychainAdapterTryNewReturn` (binding the platform Keychain backend privately).
//!     - Exposes non-secret accessors `settings(&self) -> &MacosKeychainSettings`, `declaration(&self) -> &CredentialStoreDeclaration`, `idempotency_store_params(&self) -> &IdempotencyStoreCallParams`, and `const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion`.
//!     - Implements `ICredentialStorePort` from [`credential_store_port::port`] (`invoke` and `inspect_slot`) returning `Send` futures (`CredentialStoreCallFuture<'a>` and `CredentialStoreSlotInspectFuture<'a>`) with zero lock guards held across `.await`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `MacosKeychainAdapterDepsOverrides` and `build_macos_keychain_adapter_deps(idempotency_store_deps: IdempotencyStoreCallDeps, overrides: MacosKeychainAdapterDepsOverrides) -> MacosKeychainAdapterDeps` (taking handed `idempotency_store_deps` ahead of overrides).
//!   - `#[derive(Default)]` `MacosKeychainAdapterParamsOverrides`, `build_macos_keychain_adapter_params`, `MacosKeychainAdapterConstructorParamsOverrides`, and `build_macos_keychain_adapter_constructor_params`.
//!   - Deterministic fault-injection control `MacosKeychainSimulatedFault` (`None`, `KeychainLocked`, `AccessDenied`, `CorruptItem`, `DeadlineExceeded`, `BackendUnavailable`, `SystemCallFailed`, `InterruptedAfterMutation`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`, `tag`) and `MacosKeychainAdapter::try_new_in_memory(params: MacosKeychainAdapterConstructorParams, fault: MacosKeychainSimulatedFault) -> MacosKeychainAdapterTryNewReturn` plus `set_simulated_fault(&self, fault: MacosKeychainSimulatedFault)` (sealing keys in memory under `KMAC256` and scrubbing buffers on compensation, retirement, and drop so cross-OS tests exercise every `ICredentialStorePort`, `reconcile_credential_store`, and `telemetry_capture::capture` branch without platform-specific `Security.framework` state).
//!
//! Branches (`MacosKeychainAdapter::try_new` and `MacosKeychainAdapter::try_new_in_memory`):
//! - `BRANCH-SETUP-UNEXPECTED-MEMBER-IDENTIFIER`: Condition: `params.params.declaration.identifier() != MACOS_KEYCHAIN_MEMBER_IDENTIFIER` (`CredentialStoreIdentifier::MacosKeychain`).
//!   Decision: refuses declarations bound to a non-macOS-Keychain member identifier ahead of wiring (`IW-04`). Dependency: `CredentialStoreDeclaration::identifier` from [`credential_store_port::declaration`].
//!   Outcome: returns `Err(MacosKeychainAdapterSetupError::UnexpectedMemberIdentifier { actual_identifier })`.
//! - `BRANCH-SETUP-NAMESPACE-OR-PRINCIPAL-CEILING-MISMATCH`: Condition: member identifier is `MacosKeychain`, and either `params.params.declaration.holder_scope().keystore_namespace() != params.params.settings.keystore_namespace()` or `params.params.declaration.holder_scope().authorized_principals().len() > params.params.settings.max_authorized_principals()`.
//!   Decision: refuses settings-to-declaration holder-scope drift without echoing raw namespace or principal bytes (`IW-04`, `CR-07`). Dependency: `MacosKeychainSettings::{keystore_namespace, max_authorized_principals}` from [`crate::settings`] and `CredentialStoreDeclaration::holder_scope` from [`credential_store_port::declaration`].
//!   Outcome: returns `Err(MacosKeychainAdapterSetupError::KeystoreNamespaceMismatch)` or `Err(MacosKeychainAdapterSetupError::AuthorizedPrincipalsExceedSettingsMaximum { actual_count, configured_max_count })`.
//! - `BRANCH-SETUP-UNSUPPORTED-OUTCOME-RECORD-VERSION`: Condition: member identifier and holder scope align, and `!params.params.declaration.supported_outcome_record_versions().contains(&params.params.outcome_record_version)`.
//!   Decision: refuses settlement outcome-record version absent from `declaration.supported_outcome_record_versions()` (`XA-03@v2`). Dependency: `CredentialStoreDeclaration::supported_outcome_record_versions` from [`credential_store_port::declaration`].
//!   Outcome: returns `Err(MacosKeychainAdapterSetupError::UnsupportedOutcomeRecordVersion { record_version })`.
//! - `BRANCH-SETUP-IDEMPOTENCY-STORE-WIRING-REFUSED`: Condition: declaration checks pass, and either `idempotency_store_deps.members.get(&idempotency_store_params.identifier)` is `None`, the registered member's `declaration.identifier()` disagrees with `idempotency_store_params.identifier`, `idempotency_store_params.plan_params.admitted_tables()` omits `IdempotencyRecordTableKind::StageLeasesAndOutcomes`, `admitted_operations()` omits any of `AcquireStageLease`, `ResumeStageByKey`, or `SettleStageOutcome`, or `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`] rejects the adapter's slot forms against the registered store member declaration.
//!   Decision: fails closed at post-fold construction before exposing a live `ICredentialStorePort` handle (`XA-03@v2`).
//!   Dependency: `IdempotencyStoreDeclaration::identifier`, `IdempotencyStorePlanParams::{admitted_tables, admitted_operations}` from [`idempotency_store_port::declaration`], and `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Err(MacosKeychainAdapterSetupError::MissingIdempotencyStoreMember | IdempotencyStoreIdentifierMismatch | MissingRequiredIdempotencyStoreTable | MissingRequiredIdempotencyStoreOperation | IdempotencyStoreAcceptance)`.
//! - `BRANCH-SETUP-VALID`: Condition: member identifier, holder scope, outcome record version, and idempotency-store collaborator wiring and acceptance all hold.
//!   Decision: initializes the private Keychain backend bound to `settings.keystore_namespace()`, `settings.keychain_accessibility()`, `settings.require_user_presence_for_sensitive_access()`, and `MACOS_KEYCHAIN_SYNCHRONIZABLE = false` (`IW-04`, `CR-07`). Dependency: `accept_idempotency_store_forms` from [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Ok(MacosKeychainAdapter)` exposing `settings`, `declaration`, `idempotency_store_params`, and `outcome_record_version`.
//!
//! Branches (`ICredentialStorePort::invoke` — pre-decode receipt gating, scope, and `LoadWrappingKey`):
//! - `BRANCH-INVOKE-EXECUTION-SCOPE-OR-RESUME-REFUSED`: Condition: `payload.idempotency_key.execution_scope_kind() != params.stage_plan_params.execution_scope()`, `!operation_kind.admits_execution_scope(payload.idempotency_key.execution_scope_kind())`, or (`!operation_kind.performs_irreversible_effect()` and `payload.envelope.kind() == CredentialStoreInvocationEnvelopeKind::ResumeByKey`).
//!   Decision: opens the secret-free `invoke` `tracing` span, refuses key-scope disagreement or key-only resume on non-irreversible `LoadWrappingKey` ahead of Keychain or store access, emits the structured error outcome event (`RO-04`, `RO-05@v2`), and moves any `Fresh` `SingleUseWrapper` out via `payload.into_unconsumed_inputs()`.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `CredentialStorePortPayload::into_unconsumed_inputs` from [`credential_store_port::port`], and `CredentialStoreError::new_pre_effect_refusal` from [`credential_store_port::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`ValueRefusal`, `KeyPayloadMismatch`, carrying unconsumed single-use inputs by move).
//! - `BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED`: Condition: execution-scope and envelope checks hold, and either `accept_credential_store` over `(self.declaration, params.stage_plan_params, input_slot_forms)` returns `Err(refusal)`, or on `Fresh(input)` either `input.holder_principal().decode_receipt` fails, `input.holder_principal() != params.stage_plan_params.holder_principal()`, or borrow-only `SingleUseWrapper::inspect_for_receipt` / `expose_for_custody` rejects the wrapping key (`MemoryOnly`, wrong width, or malformed wrapper).
//!   Decision: refuses unaccepted forms, unauthorized or mismatched holder principals, and invalid single-use wrappers ahead of any Keychain or idempotency-store call (`IW-04`, `CR-07`), emits the structured secret-free error outcome event (`RO-04`, `RO-05@v2`), and returns all unconsumed single-use inputs by move via `CredentialStoreError::new_pre_effect_refusal` (`ReceiptFormRefusal`) or `MacosKeychainError::new_pre_effect` (`HolderScopeRefused`, `SlotPrecondition`, or `SingleUseBoundary`) lifted via `into_credential_store_error()`.
//!   Dependency: `accept_credential_store` from [`credential_store_port::acceptance`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `SingleUseWrapper::{inspect_for_receipt, expose_for_custody}` from [`boundary_wrappers::single_use_wrapper`], `MacosKeychainError::{new_pre_effect, into_credential_store_error}` from [`crate::error`], and `CredentialStoreError::new_pre_effect_refusal` from [`credential_store_port::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`ValueRefusal`, carrying unconsumed `SingleUseWrapper` by move).
//! - `BRANCH-INVOKE-LOAD-KEYCHAIN-FAILURE-OR-TIMEOUT`: Condition: `operation_kind == CredentialStoreOperationKind::LoadWrappingKey`, pre-decode acceptance and principal receipt checks hold, and the private Keychain backend load fails (slot absent, slot not `Active`, width mismatch, keychain locked, access denied, corrupt item, backend unavailable, syscall failure) or exceeds `tokio::time::timeout(Duration::from_millis(self.settings.call_deadline_millis()))`.
//!   Decision: invokes zero `idempotency-store-port` calls; on elapsed deadline emits a structured `tracing` event naming `setting = "call_deadline_millis"` (`RO-04`, `RO-05@v2`), maps slot-state/absence mismatches to `ValueRefusal` (`SlotPrecondition` / `OsKeychain { kind: SlotNotFound }`) and OS/lock/timeout failures to `PreEffectFailure` (`OsKeychain`), emits the structured error outcome event, and lifts `MacosKeychainError` into `CredentialStoreError` (`XA-04@v2`).
//!   Dependency: `tokio::time::timeout` and `MacosKeychainError::{new_pre_effect, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` whose `member_source_as::<MacosKeychainError>()` recovers the classified `MacosKeychainOsFailureKind` or `MacosKeychainSlotPreconditionKind`.
//! - `BRANCH-INVOKE-LOAD-SUCCESS`: Condition: `operation_kind == CredentialStoreOperationKind::LoadWrappingKey`, pre-decode checks hold, and the private Keychain backend returns active wrapping-key bytes matching `expected_width` within `call_deadline_millis`.
//!   Decision: wraps the key bytes in `SecretWrapper::try_new` (`expected_width.secret_form_descriptor()`, `CR-07`), zeroes any intermediate buffer in place via `zeroize::Zeroize::zeroize`, constructs `CredentialStoreOutput::try_new_load` (`Active`, `EncryptedMultiUse`, `settled_fencing_token: None`), and emits the secret-free success outcome event (`RO-04`, `RO-05@v2`, zero durations).
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `zeroize::Zeroize`, and `CredentialStoreOutput::try_new_load` from [`credential_store_port::port`].
//!   Outcome: resolves to `Ok(CredentialStoreOutput)` carrying `Some(SecretWrapper)` of exact `expected_width` and `slot_receipt().settled_fencing_token().is_none()`.
//!
//! Branches (`ICredentialStorePort::invoke` — irreversible lease acquisition, resume, replay, Keychain mutation, and settlement):
//! - `BRANCH-INVOKE-IDEMPOTENCY-STORE-REFUSAL-OR-ERROR`: Condition: irreversible operation under `CredentialStoreLeaseAuthority::AdapterManagedLease`, pre-decode checks hold, and `call_idempotency_store` (`AcquireStageLease` on `Fresh` or `ResumeStageByKey` on `ResumeByKey`) returns `Err(store_error)`.
//!   Decision: maps `LiveLeaseConflict` and `KeyPayloadMismatch` to `CredentialStoreError::new_pre_effect_refusal`, maps `ReplayedFailure(observed)` to `CredentialStoreError::new_replayed_failure` (`ValueRefusal`, zero unconsumed inputs), and wraps any other `store_error` unchanged inside `MacosKeychainError::new_pre_effect` (`MacosKeychainCause::IdempotencyStore`) lifted via `into_credential_store_error()`, hoisting any recovered `SingleUseWrapper` by move via `store_error.split_unconsumed_single_use_inputs()` (`XA-03@v2`, `XA-04@v2`, `CR-07`); emits the structured secret-free error event (`RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreError::split_unconsumed_single_use_inputs` from [`idempotency_store_port::error`], `MacosKeychainError::{new_pre_effect, into_credential_store_error}` from [`crate::error`], and `CredentialStoreError::{new_pre_effect_refusal, new_replayed_failure}` from [`credential_store_port::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` preserving unconsumed single-use wrapping keys on pre-effect refusals and inner `IdempotencyStoreError` downcasting on store failures.
//! - `BRANCH-INVOKE-SETTLED-REPLAY`: Condition: irreversible operation under `AdapterManagedLease` and `call_idempotency_store` (`AcquireStageLease` or `ResumeStageByKey`) returns `SettledReplay(settled)` whose `outcome_record` version is supported by `self.declaration` and matches the expected `PublicMultiUse` receipt form.
//!   Decision: reconstructs deterministic `CredentialStoreOutput::new_single_slot_irreversible` or `new_slot_transition` bound to `settled.outcome_record.fencing_token()` without touching macOS Keychain (`XA-03@v2`), and emits the secret-free success outcome event (`RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyOutcomeRecord::{record_version, matches_form, fencing_token}` from [`idempotency_store_port::declaration`], and `CredentialStoreOutput::{new_single_slot_irreversible, new_slot_transition}` from [`credential_store_port::port`].
//!   Outcome: resolves to `Ok(CredentialStoreOutput)` with `slot_receipt().settled_fencing_token() == Some(settled.outcome_record.fencing_token())`.
//! - `BRANCH-INVOKE-MUTATION-PRECONDITION-OR-PRE-EFFECT-FAILURE`: Condition: irreversible operation has an active `FencingToken` (from `AcquireStageLease`/`ResumeStageByKey` under `AdapterManagedLease` or directly from `CallerFencedLease { fencing_token }`) and macOS Keychain refuses prior to mutating slot state (`StoreWrappingKey` on occupied non-matching slot; `RotateWrappingKey` missing `Active` `prior_active_slot_id` or occupied `target_slot_id`; `FinalizeWrappingKey` missing `Provisional` slot or width mismatch; `CompensateWrappingKey` on `Active` slot; `RetireWrappingKey` missing `Active` `active_replacement_slot_id` or non-`Active` `retired_slot_id`; superseded slot fencing token; or pre-mutation `KeychainLocked` / `AccessDenied` / `BackendUnavailable`).
//!   Decision: under `AdapterManagedLease`, settles `ObservedServiceSettlement(NoEffectObserved)` via `call_idempotency_store` (`SettleStageOutcome`) to erase in-flight custody and release any single-use wrapping key once by move in `released_unconsumed_inputs` (or returns `PostCustody` `AmbiguousInFlightFailure` if that settlement call itself fails), then lifts `MacosKeychainError::new_pre_effect` (`ValueRefusal` on slot preconditions, `PreEffectFailure` on OS locked/access/unavailable) into `CredentialStoreError`.
//!   Under `CallerFencedLease`, returns `MacosKeychainError::new_pre_effect` directly with any moved `Fresh` `SingleUseWrapper` recovered intact (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`), emitting the structured error event (`RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `MacosKeychainError::{new_pre_effect, new_post_custody, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` preserving `MacosKeychainError` cause and pre-effect single-use recovery when no effect occurred.
//! - `BRANCH-INVOKE-MUTATION-AMBIGUOUS-OR-TIMEOUT`: Condition: irreversible operation has an active `FencingToken` and the private Keychain backend mutation fails ambiguously after starting mutation or exceeds `tokio::time::timeout(Duration::from_millis(self.settings.call_deadline_millis()))`.
//!   Decision: leaves durable `idempotency-store-port` lease and custody unsettled so `reconcile_credential_store` can reclaim and inspect slot state after lease lapse (`XA-03@v2`), emits a structured `tracing` event naming `setting = "call_deadline_millis"` on timeout (`RO-04`, `RO-05@v2`), emits the structured error outcome event, and constructs `MacosKeychainError::new_post_custody` (`AmbiguousInFlightFailure`, `PostCustodyMacosKeychainCause::OsKeychain`) lifted via `into_credential_store_error()` with zero unconsumed inputs (`XA-04@v2`, `CR-07`).
//!   Dependency: `tokio::time::timeout` and `MacosKeychainError::{new_post_custody, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` with `CredentialStoreDisposition::AmbiguousInFlightFailure` and `has_unconsumed_inputs() == false`.
//! - `BRANCH-INVOKE-SETTLE-OUTCOME-FAILURE`: Condition: irreversible operation under `AdapterManagedLease` succeeds on macOS Keychain, and `call_idempotency_store` (`SettleStageOutcome` with the `144`-byte non-secret `SettledOutputSlot` receipt witness) returns `Err(store_error)`.
//!   Decision: preserves `store_error` unchanged inside `MacosKeychainError::new_post_custody` (`SettledPostEffectFailure`, `PostCustodyMacosKeychainCause::IdempotencyStore(Box::new(store_error))`) lifted via `into_credential_store_error()` (`XA-03@v2`, `XA-04@v2`), and emits the structured error outcome event (`RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `MacosKeychainError::{new_post_custody, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` with `CredentialStoreDisposition::SettledPostEffectFailure`, `has_unconsumed_inputs() == false`, and downcastable `MacosKeychainError::idempotency_source()`.
//! - `BRANCH-INVOKE-IRREVERSIBLE-SUCCESS`: Condition: irreversible operation (`StoreWrappingKey`, `RotateWrappingKey`, `FinalizeWrappingKey`, `CompensateWrappingKey`, or `RetireWrappingKey`) applies its holder-scoped macOS Keychain transition (`Provisional`, `Active`, `CompensatedRemoved`, or `Retired`, keeping distinct rotation/retirement slots and erasing key material on compensation/retirement under `IW-04` and `CR-07`) within `call_deadline_millis`, and either settles `OutputProducts` (`144`-byte non-secret receipt witness) under `AdapterManagedLease` or completes directly under `CallerFencedLease { fencing_token }`.
//!   Decision: builds `CredentialStoreOutput::new_single_slot_irreversible` or `new_slot_transition` bound to `CredentialStoreIdentifier::MacosKeychain` and `active_fencing_token` with `loaded_wrapping_key: None`, and emits the secret-free success outcome event (`RO-04`, `RO-05@v2`, zero durations).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] (under `AdapterManagedLease`) and `CredentialStoreOutput::{new_single_slot_irreversible, new_slot_transition}` from [`credential_store_port::port`].
//!   Outcome: resolves to `Ok(CredentialStoreOutput)` carrying the settled `CredentialStoreSlotReceipt` and `loaded_wrapping_key().is_none()`.
//!
//! Branches (`ICredentialStorePort::inspect_slot`):
//! - `BRANCH-INSPECT-SLOT-HOLDER-SCOPE-OR-RECEIPT-REFUSED`: Condition: `params.holder_principal.decode_receipt` fails or `!self.declaration.holder_scope().contains_principal(&params.holder_principal)`.
//!   Decision: opens the secret-free `inspect_slot` `tracing` span, refuses unauthorized or corrupt holder principals without touching macOS Keychain (`IW-04`), emits the structured error event (`RO-04`, `RO-05@v2`), and lifts `MacosKeychainError::new_pre_effect` (`ValueRefusal`, `HolderScopeRefused`) into `CredentialStoreError`.
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `CredentialStoreHolderScope::contains_principal` from [`credential_store_port::declaration`], and `MacosKeychainError::{new_pre_effect, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`ValueRefusal`, `has_unconsumed_inputs() == false`).
//! - `BRANCH-INSPECT-SLOT-BACKEND-ERROR-OR-TIMEOUT`: Condition: holder principal is authorized and the private Keychain backend non-secret attribute query fails or exceeds `tokio::time::timeout(Duration::from_millis(self.settings.call_deadline_millis()))`.
//!   Decision: on timeout emits a structured `tracing` event naming `setting = "call_deadline_millis"` (`RO-04`, `RO-05@v2`), emits the structured error outcome event, and lifts `MacosKeychainError::new_pre_effect` (`PreEffectFailure`, `OsKeychain`) into `CredentialStoreError` (`XA-04@v2`).
//!   Dependency: `tokio::time::timeout` and `MacosKeychainError::{new_pre_effect, into_credential_store_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(CredentialStoreError)` (`PreEffectFailure`, downcastable `MacosKeychainError`).
//! - `BRANCH-INSPECT-SLOT-OBSERVED`: Condition: holder principal is authorized and the private Keychain backend returns non-secret slot attributes (`Absent` or `Occupied(CredentialStoreObservedSlot)`) within `call_deadline_millis` without loading or unwrapping secret wrapping-key bytes (`CR-07`).
//!   Decision: constructs `CredentialStoreSlotInspection::new` bound to `CredentialStoreIdentifier::MacosKeychain`, `params.holder_principal`, `params.target_slot_id`, `payload.fencing_token`, and `observation`, and emits the secret-free outcome event (`presence`, optional `lifecycle_state`, zero durations; `RO-04`, `RO-05@v2`).
//!   Dependency: `CredentialStoreSlotInspection::new` from [`credential_store_port::port`].
//!   Outcome: resolves to `Ok(CredentialStoreSlotInspection)` exposing non-secret presence and lifecycle state alone.
//!
//! Branches (`MacosKeychainAdapterSetupError::fmt` for `std::fmt::Display`, `MacosKeychainAdapterSetupError::source` for `std::error::Error`, and `MacosKeychainAdapter::fmt` for `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-SETUP-ERROR-DISPLAY-AND-SOURCE`: Condition: any `MacosKeychainAdapterSetupError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`, or `MacosKeychainAdapter` / `MacosKeychainAdapterDeps` / `MacosKeychainAdapterConstructorParams` is formatted via `std::fmt::Debug`.
//!   Decision: formats non-secret closed-set `name()` spellings, numeric cardinality bounds, and declaration/settings metadata alone without exposing secret material or backend handles (`CR-07`, `XA-04@v2`), and returns `Some(inner)` from `Error::source` solely on `IdempotencyStoreAcceptance(inner)` (`None` on local setup variants).
//!   Dependency: `CredentialStoreIdentifier::name`, `IdempotencyStoreIdentifier::name`, `IdempotencyRecordTableKind::name`, `IdempotencyStoreOperationKind::name`, `SettlementOutcomeRecordVersion::name`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output and returns the exact underlying `Option<&(dyn std::error::Error + 'static)>`.

mod backend;
#[cfg(any(test, feature = "test-support"))]
mod backend_in_memory;
mod inspect;
mod interface;
mod invoke;
mod invoke_adapter_managed;
mod invoke_direct;
mod invoke_settlement;
mod invoke_store;
mod sealing;
mod setup;
mod traits;

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::MacosKeychainSimulatedFault;
pub use self::interface::{
    MACOS_KEYCHAIN_FINGERPRINT_KEY_DOMAIN, MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX,
    MACOS_KEYCHAIN_SETTLED_RECEIPT_WITNESS_BYTES, MACOS_KEYCHAIN_STAGE_FINGERPRINT_CUSTOMIZATION,
    MACOS_KEYCHAIN_TELEMETRY_TARGET, MacosKeychainAdapter, MacosKeychainAdapterConstructorParams,
    MacosKeychainAdapterDeps, MacosKeychainAdapterParams, MacosKeychainAdapterSetupError,
    MacosKeychainAdapterTryNewReturn,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    MacosKeychainAdapterConstructorParamsOverrides, MacosKeychainAdapterDepsOverrides,
    MacosKeychainAdapterParamsOverrides, build_macos_keychain_adapter_constructor_params,
    build_macos_keychain_adapter_deps, build_macos_keychain_adapter_params,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts_and_telemetry;
#[cfg(test)]
mod test_inspect;
#[cfg(test)]
mod test_invoke_and_load;
#[cfg(test)]
mod test_irreversible_and_inspect;
#[cfg(test)]
mod test_reconcile_and_settle_failure;
