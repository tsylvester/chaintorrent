//! Uniquely owned thread-safe `NpmRedirectError` confining `.npmrc` parser and writer failures locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use presence nonces by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`redirect_port::declaration`], and [`redirect_port::error`].
//!
//! This folder of `adapter-redirect-npm` owns the adapter-specific member error surface for `RedirectIdentifier::Npm`, confining `.npmrc` syntax, rewrite, target-confinement, drift, and backup-restore diagnostics behind a uniquely owned `Send + Sync + 'static` error without ever leaking raw `.npmrc` lines, `_authToken` credentials, host path secrets, or presence-confirmation nonce bytes into logs, `Debug`, or `Display` output (`SI-07`, `IC-06`, `XA-04`).
//! Inner `FilesystemError` ([`filesystem_port::error`]) and `IdempotencyStoreError` ([`idempotency_store_port::error`]) values are preserved unchanged via `std::error::Error::source` and typed borrow accessors so `RedirectError::downcast_member_source` and `RedirectError::find_source_in_chain` recover member and inner-port failures intact without lossy stringification.
//! Pre-effect failures (`RedirectDisposition::ValueRefusal` and `RedirectDisposition::PreEffectFailure`) carry any unconsumed move-only `SingleUseWrapper` presence-confirmation nonce by move and lift it into `RedirectError` on conversion, while post-custody failures (`RedirectDisposition::SettledPostEffectFailure` and `RedirectDisposition::AmbiguousInFlightFailure`) forbid attaching an unconsumed single-use wrapper.
//!
//! Requirements:
//! - `SI-07`
//! - `IC-06`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Closed capability, recovery-action, and `.npmrc` syntax classifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order and total `const fn name(self) -> &'static str` for structured diagnostics and secret-free `XA-04` failure reporting:
//!   - `NpmRedirectFailureCategory` (`ALL: [Self; 8]`; `NpmrcParse`, `NpmrcWrite`, `TargetConfinement`, `ConfigDrift`, `BackupRestore`, `ConsentAndDeclaration`, `InnerFilesystem`, `InnerIdempotencyStore`, spellings `"npmrc_parse"`, `"npmrc_write"`, `"target_confinement"`, `"config_drift"`, `"backup_restore"`, `"consent_and_declaration"`, `"inner_filesystem"`, `"inner_idempotency_store"`) naming the exact failed capability without exposing adapter internals or secret payloads.
//!   - `NpmRedirectRecoveryAction` (`ALL: [Self; 6]`; `InspectAndRepairNpmrc`, `ReconcileConfigDrift`, `VerifyTargetBoundsAndPermissions`, `ReconfirmLocalPresence`, `RetryOrReconcileIdempotentStage`, `EscalatePostEffectInconsistency`, spellings `"inspect_and_repair_npmrc"`, `"reconcile_config_drift"`, `"verify_target_bounds_and_permissions"`, `"reconfirm_local_presence"`, `"retry_or_reconcile_idempotent_stage"`, `"escalate_post_effect_inconsistency"`) naming the safe, non-bypassing recovery action (`XA-04`) for each failure state.
//!   - `NpmrcSyntaxIssueKind` (`ALL: [Self; 6]`; `InvalidUtf8`, `FileExceedsMaxBytes`, `MalformedDirectiveLine`, `DuplicateConflictingRegistryKey`, `PassthroughScopeCountExceeded`, `SecretRedactionGuardTriggered`, spellings `"invalid_utf8"`, `"file_exceeds_max_bytes"`, `"malformed_directive_line"`, `"duplicate_conflicting_registry_key"`, `"passthrough_scope_count_exceeded"`, `"secret_redaction_guard_triggered"`) classifying `.npmrc` parser and writer failures locally without copying raw configuration text or `_authToken` values into error variants.
//! - Total inner-disposition projection helpers:
//!   - `const fn map_filesystem_disposition(disposition: FilesystemDisposition) -> RedirectDisposition` mapping `FilesystemDisposition` from [`filesystem_port::error`] one-to-one onto `RedirectDisposition` from [`redirect_port::error`] (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`).
//!   - `const fn map_idempotency_store_disposition(disposition: IdempotencyStoreDisposition) -> RedirectDisposition` mapping `IdempotencyStoreDisposition` from [`idempotency_store_port::error`] one-to-one onto `RedirectDisposition` from [`redirect_port::error`] (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`).
//! - Closed local and full member-error detail sums:
//!   - `NpmRedirectLocalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating adapter-local failures that carry no inner port error:
//!     - `NpmrcParseFailed { issue: NpmrcSyntaxIssueKind, line_number: Option<usize>, byte_count: Option<u64> }` (recording only line number and byte count, never raw `.npmrc` lines or `_authToken` values);
//!     - `NpmrcWriteFailed { issue: NpmrcSyntaxIssueKind }`;
//!     - `TargetOutsideConfinedRoot { target_binding: RedirectTargetBindingKind }` (confining target-path refusals to the closed `RedirectTargetBindingKind` from [`redirect_port::declaration`] without echoing untrusted host paths verbatim);
//!     - `SettingsBoundRefused { scope: RedirectScope, target_binding: RedirectTargetBindingKind, backup_policy: RedirectBackupPolicy }`;
//!     - `ConfigDriftDetected { backup_policy: RedirectBackupPolicy, operation: RedirectOperationKind }` (`SI-07`, `IC-06`);
//!     - `BackupSnapshotUnavailable { operation: RedirectOperationKind }` (`SI-07`, `IC-06`);
//!     - `RedirectDeclaration(RedirectDeclarationError)` preserving `RedirectDeclarationError` from [`redirect_port::declaration`] unchanged.
//!
//!     Exposes `const fn category(&self) -> NpmRedirectFailureCategory` and infallible widening `fn into_error_detail(self) -> NpmRedirectErrorDetail`.
//!   - `NpmRedirectErrorDetail` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, secret-free `Debug` and `Display`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) carrying every `NpmRedirectLocalDetail` variant alongside `SingleUseNonceCommit { reason: SingleUseWrapperError }` (from [`boundary_wrappers::single_use_wrapper`]), `Filesystem(Box<FilesystemError>)` (uniquely owned `Box` preserving `FilesystemError` from [`filesystem_port::error`] unchanged while keeping enum size bounded), and `IdempotencyStore(Box<IdempotencyStoreError>)` (uniquely owned `Box` preserving `IdempotencyStoreError` from [`idempotency_store_port::error`] unchanged).
//!     Exposes `const fn category(&self) -> NpmRedirectFailureCategory`.
//! - Uniquely owned thread-safe member error `NpmRedirectError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - Holds private `operation: RedirectOperationKind`, `scope: Option<RedirectScope>`, `execution_scope: Option<ExecutionIdempotencyScopeKind>` (from [`boundary_wrappers::idempotency_primitives`]), `disposition: RedirectDisposition`, `detail: NpmRedirectErrorDetail`, and `unconsumed_presence_nonce: Option<SingleUseWrapper>` (from [`boundary_wrappers::single_use_wrapper`]).
//!     Rationale: gating `PartialEq` and `Eq` on `NpmRedirectError`, `NpmRedirectErrorDetail`, `NpmRedirectErrorValidationError`, and single-use-carrying parameter/split structs behind `#[cfg(any(test, feature = "test-support"))]` prevents production code from invoking single-use content equality while allowing tests to assert whole-error constant-time equality matching [`redirect_port::error`].
//!   - Typed infallible constructors for adapter-local and single-use commit failures:
//!     - `NpmRedirectError::from_local_pre_effect(params: NpmRedirectLocalPreEffectParams) -> NpmRedirectError` over `RedirectPreEffectDisposition` ([`redirect_port::error`]), `NpmRedirectLocalDetail`, and `Option<SingleUseWrapper>`;
//!     - `NpmRedirectError::from_local_post_custody(params: NpmRedirectLocalPostCustodyParams) -> NpmRedirectError` over `RedirectPostCustodyDisposition` ([`redirect_port::error`]) and `NpmRedirectLocalDetail`, fixing `unconsumed_presence_nonce` to `None` by type;
//!     - `NpmRedirectError::from_single_use_commit_error(params: NpmRedirectSingleUseCommitErrorParams) -> NpmRedirectError` over `RedirectPreEffectDisposition` and `SingleUseCommitError` ([`boundary_wrappers::single_use_wrapper`]), recording `SingleUseNonceCommit { reason }` and moving `commit_error.into_unconsumed()` into `Some(wrapper)`.
//!   - Fallible boundary constructors enforcing inner-disposition alignment and post-custody zero-nonce custody (`NpmRedirectErrorTryNewReturn = Result<NpmRedirectError, NpmRedirectErrorValidationError>`):
//!     - `NpmRedirectError::try_from_filesystem_error(params: NpmRedirectFilesystemErrorParams) -> NpmRedirectErrorTryNewReturn` deriving `disposition` via `map_filesystem_disposition(params.filesystem_error.disposition())`, refusing `Some(SingleUseWrapper)` on post-custody dispositions, and boxing `FilesystemError` unchanged;
//!     - `NpmRedirectError::try_from_idempotency_store_error(params: NpmRedirectIdempotencyStoreErrorParams) -> NpmRedirectErrorTryNewReturn` deriving `disposition` via `map_idempotency_store_disposition(params.idempotency_store_error.disposition())`, refusing `Some(SingleUseWrapper)` on post-custody dispositions, and boxing `IdempotencyStoreError` unchanged;
//!     - `NpmRedirectError::try_new(params: NpmRedirectErrorConstructorParams) -> NpmRedirectErrorTryNewReturn` validating both inner-port disposition agreement and post-custody zero-nonce custody.
//!   - Non-consuming inspectors:
//!     - `const fn member_identifier(&self) -> RedirectIdentifier` returning `NPM_REDIRECT_IDENTIFIER` (`RedirectIdentifier::Npm`) from [`crate::declaration`];
//!     - `const fn operation(&self) -> RedirectOperationKind`, `const fn scope(&self) -> Option<RedirectScope>`, `const fn execution_scope(&self) -> Option<ExecutionIdempotencyScopeKind>`, `const fn disposition(&self) -> RedirectDisposition`, `const fn category(&self) -> NpmRedirectFailureCategory`, `const fn detail(&self) -> &NpmRedirectErrorDetail`, and `const fn has_unconsumed_presence_nonce(&self) -> bool`;
//!     - Non-`const` `fn recovery_action(&self) -> NpmRedirectRecoveryAction` (calling `FilesystemError::refusal_kind` and `IdempotencyStoreError::refusal_kind` on inner-port arms), `fn filesystem_error(&self) -> Option<&FilesystemError>`, `fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `fn declaration_error(&self) -> Option<&RedirectDeclarationError>`, `fn single_use_wrapper_error(&self) -> Option<&SingleUseWrapperError>`, `fn unconsumed_presence_nonce_form(&self) -> Option<SingleUseFormDescriptor>`, and `fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor>` (from [`boundary_wrappers::secret_wrapper`]).
//!   - Consuming recovery and family-error lifting:
//!     - `fn into_unconsumed_presence_nonce(self) -> Option<SingleUseWrapper>`;
//!     - `fn take_unconsumed_presence_nonce(self) -> NpmRedirectErrorSingleUseSplit` (`{ pub error: NpmRedirectError, pub unconsumed_presence_nonce: Option<SingleUseWrapper> }`) moving out any unconsumed presence nonce while preserving `NpmRedirectError` and its inner `FilesystemError` / `IdempotencyStoreError` unchanged;
//!     - `fn into_parts(self) -> NpmRedirectErrorParts` (`{ pub operation: RedirectOperationKind, pub scope: Option<RedirectScope>, pub execution_scope: Option<ExecutionIdempotencyScopeKind>, pub disposition: RedirectDisposition, pub detail: NpmRedirectErrorDetail, pub unconsumed_presence_nonce: Option<SingleUseWrapper> }`);
//!     - `fn into_redirect_error(self) -> RedirectError` splitting out any unconsumed `SingleUseWrapper` via `take_unconsumed_presence_nonce`, narrowing `disposition` via `RedirectDisposition::into_custody_narrowing`, and lifting the remaining `NpmRedirectError` as an opaque `RedirectOpaqueMemberError` into `RedirectError::from_pre_effect_member` or `RedirectError::from_post_custody_member` from [`redirect_port::error`].
//! - Constructor invariant-validation error `NpmRedirectErrorValidationError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - Enumerates `PostCustodyCarriesPresenceNonce { disposition: RedirectDisposition, unconsumed_presence_nonce: SingleUseWrapper }` and `InnerDispositionMismatch { expected_disposition: RedirectDisposition, actual_disposition: RedirectDisposition, unconsumed_presence_nonce: Option<SingleUseWrapper> }`, exposing `const fn has_unconsumed_presence_nonce(&self) -> bool`, `fn unconsumed_presence_nonce_form(&self) -> Option<SingleUseFormDescriptor>`, and consuming `fn into_unconsumed_presence_nonce(self) -> Option<SingleUseWrapper>` so rejected constructions never strand move-only single-use wrappers.
//! - Test-support surface:
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` and `build_<type>` builders for `NpmRedirectLocalPreEffectParams`, `NpmRedirectLocalPostCustodyParams`, `NpmRedirectSingleUseCommitErrorParams`, `NpmRedirectFilesystemErrorParams`, `NpmRedirectIdempotencyStoreErrorParams`, `NpmRedirectErrorConstructorParams`, `NpmRedirectError`, `NpmRedirectErrorSingleUseSplit`, and `NpmRedirectErrorParts` (with zero enum builders on closed sum types).
//!
//! Branches (closed-set `Ord`, `ALL` ordering, and `name` across `NpmRedirectFailureCategory`, `NpmRedirectRecoveryAction`, and `NpmrcSyntaxIssueKind`):
//! - `BRANCH-NPM-ERROR-CLASSIFIER-ORDER-AND-NAME`: Condition: `ALL` and `name(self)` are evaluated across `NpmRedirectFailureCategory`, `NpmRedirectRecoveryAction`, and `NpmrcSyntaxIssueKind`.
//!   Decision: derived `Ord` orders every closed classifier strictly ascending over `ALL`, and exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name(self)` returns each variant's distinct static spelling.
//!
//! Branches (`map_filesystem_disposition` and `map_idempotency_store_disposition`):
//! - `BRANCH-NPM-ERROR-MAP-FILESYSTEM-DISPOSITION`: Condition: `map_filesystem_disposition(disposition)` is evaluated on any `FilesystemDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`).
//!   Decision: exhaustive `match` maps each `FilesystemDisposition` variant one-to-one onto its identical `RedirectDisposition` variant without downgrading post-custody or ambiguous in-flight states.
//!   Dependency: none.
//!   Outcome: returns the corresponding `RedirectDisposition`.
//! - `BRANCH-NPM-ERROR-MAP-IDEMPOTENCY-DISPOSITION`: Condition: `map_idempotency_store_disposition(disposition)` is evaluated on any `IdempotencyStoreDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`).
//!   Decision: exhaustive `match` maps each `IdempotencyStoreDisposition` variant one-to-one onto its identical `RedirectDisposition` variant without downgrading post-custody or ambiguous in-flight states.
//!   Dependency: none.
//!   Outcome: returns the corresponding `RedirectDisposition`.
//!
//! Branches (`NpmRedirectLocalDetail::category`, `NpmRedirectLocalDetail::into_error_detail`, and `NpmRedirectErrorDetail::category`):
//! - `BRANCH-NPM-ERROR-DETAIL-CATEGORY-AND-WIDEN`: Condition: `category(&self)` is evaluated on any `NpmRedirectLocalDetail` or `NpmRedirectErrorDetail` variant, or `into_error_detail(self)` widens an `NpmRedirectLocalDetail`.
//!   Decision: exhaustive `match` projects each detail variant onto its exact `NpmRedirectFailureCategory` (`NpmrcParse`, `NpmrcWrite`, `TargetConfinement`, `ConfigDrift`, `BackupRestore`, `ConsentAndDeclaration`, `InnerFilesystem`, or `InnerIdempotencyStore`) and widens every `NpmRedirectLocalDetail` variant into `NpmRedirectErrorDetail` without cloning.
//!   Dependency: none.
//!   Outcome: returns the matching `NpmRedirectFailureCategory` and widened `NpmRedirectErrorDetail`.
//!
//! Branches (`NpmRedirectError::from_local_pre_effect`, `from_local_post_custody`, and `from_single_use_commit_error`):
//! - `BRANCH-NPM-ERROR-LOCAL-PRE-EFFECT`: Condition: `NpmRedirectError::from_local_pre_effect(params)` is invoked with `RedirectPreEffectDisposition`, `NpmRedirectLocalDetail`, and `Option<SingleUseWrapper>`.
//!   Decision: widens `params.disposition` via `RedirectPreEffectDisposition::into_disposition()`, widens `params.detail` via `NpmRedirectLocalDetail::into_error_detail()`, and stores `params.unconsumed_presence_nonce` by move.
//!   Dependency: `RedirectPreEffectDisposition::into_disposition` from [`redirect_port::error`] and `NpmRedirectLocalDetail::into_error_detail`.
//!   Outcome: returns `NpmRedirectError` with the widened pre-effect disposition, local detail, and optional unconsumed `SingleUseWrapper`.
//! - `BRANCH-NPM-ERROR-LOCAL-POST-CUSTODY`: Condition: `NpmRedirectError::from_local_post_custody(params)` is invoked with `RedirectPostCustodyDisposition` and `NpmRedirectLocalDetail`.
//!   Decision: widens `params.disposition` via `RedirectPostCustodyDisposition::into_disposition()`, widens `params.detail` via `NpmRedirectLocalDetail::into_error_detail()`, and fixes `unconsumed_presence_nonce` to `None`.
//!   Dependency: `RedirectPostCustodyDisposition::into_disposition` from [`redirect_port::error`] and `NpmRedirectLocalDetail::into_error_detail`.
//!   Outcome: returns `NpmRedirectError` with `unconsumed_presence_nonce == None`.
//! - `BRANCH-NPM-ERROR-SINGLE-USE-COMMIT`: Condition: `NpmRedirectError::from_single_use_commit_error(params)` is invoked with `RedirectPreEffectDisposition` and `SingleUseCommitError` from [`boundary_wrappers::single_use_wrapper`].
//!   Decision: widens `params.disposition` via `RedirectPreEffectDisposition::into_disposition()`, records `params.commit_error.reason` inside `NpmRedirectErrorDetail::SingleUseNonceCommit { reason }`, and moves `params.commit_error.into_unconsumed()` into `Some(wrapper)`.
//!   Dependency: `RedirectPreEffectDisposition::into_disposition` from [`redirect_port::error`] and `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `NpmRedirectError` preserving `SingleUseWrapperError` and carrying the unconsumed `SingleUseWrapper` by move.
//!
//! Branches (`NpmRedirectError::try_from_filesystem_error`, `try_from_idempotency_store_error`, and `try_new`):
//! - `BRANCH-NPM-ERROR-TRY-FROM-FILESYSTEM-POST-CUSTODY-NONCE-REFUSED`: Condition: `try_from_filesystem_error(params)` receives a `FilesystemError` whose mapped `RedirectDisposition` fails `admits_unconsumed_single_use()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) while `params.unconsumed_presence_nonce` is `Some(wrapper)`.
//!   Decision: refuses attaching an unconsumed presence nonce to a post-custody filesystem failure and moves `wrapper` intact into `NpmRedirectErrorValidationError`.
//!   Dependency: `FilesystemError::disposition` from [`filesystem_port::error`], `map_filesystem_disposition`, and `RedirectDisposition::admits_unconsumed_single_use` from [`redirect_port::error`].
//!   Outcome: returns `Err(NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce { disposition, unconsumed_presence_nonce: wrapper })`.
//! - `BRANCH-NPM-ERROR-TRY-FROM-FILESYSTEM-VALID`: Condition: `try_from_filesystem_error(params)` either maps `FilesystemError::disposition` to a pre-effect disposition or receives `params.unconsumed_presence_nonce == None`.
//!   Decision: boxes `params.filesystem_error` unchanged inside `NpmRedirectErrorDetail::Filesystem` alongside the mapped `RedirectDisposition` and `params.unconsumed_presence_nonce`.
//!   Dependency: `FilesystemError::disposition` from [`filesystem_port::error`], `map_filesystem_disposition`, and `RedirectDisposition::admits_unconsumed_single_use` from [`redirect_port::error`].
//!   Outcome: returns `Ok(NpmRedirectError)`.
//! - `BRANCH-NPM-ERROR-TRY-FROM-IDEMPOTENCY-POST-CUSTODY-NONCE-REFUSED`: Condition: `try_from_idempotency_store_error(params)` receives an `IdempotencyStoreError` whose mapped `RedirectDisposition` fails `admits_unconsumed_single_use()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) while `params.unconsumed_presence_nonce` is `Some(wrapper)`.
//!   Decision: refuses attaching an unconsumed presence nonce to a post-custody idempotency-store failure and moves `wrapper` intact into `NpmRedirectErrorValidationError`.
//!   Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`], `map_idempotency_store_disposition`, and `RedirectDisposition::admits_unconsumed_single_use` from [`redirect_port::error`].
//!   Outcome: returns `Err(NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce { disposition, unconsumed_presence_nonce: wrapper })`.
//! - `BRANCH-NPM-ERROR-TRY-FROM-IDEMPOTENCY-VALID`: Condition: `try_from_idempotency_store_error(params)` either maps `IdempotencyStoreError::disposition` to a pre-effect disposition or receives `params.unconsumed_presence_nonce == None`.
//!   Decision: boxes `params.idempotency_store_error` unchanged inside `NpmRedirectErrorDetail::IdempotencyStore` alongside the mapped `RedirectDisposition` and `params.unconsumed_presence_nonce`.
//!   Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`], `map_idempotency_store_disposition`, and `RedirectDisposition::admits_unconsumed_single_use` from [`redirect_port::error`].
//!   Outcome: returns `Ok(NpmRedirectError)`.
//! - `BRANCH-NPM-ERROR-TRY-NEW-INNER-DISPOSITION-MISMATCH`: Condition: `NpmRedirectError::try_new(params)` receives `NpmRedirectErrorDetail::Filesystem(fs_err)` with `map_filesystem_disposition(fs_err.disposition()) != params.disposition`, or `NpmRedirectErrorDetail::IdempotencyStore(store_err)` with `map_idempotency_store_disposition(store_err.disposition()) != params.disposition`.
//!   Decision: refuses mismatched outer-versus-inner failure dispositions and preserves `params.unconsumed_presence_nonce` by move inside `NpmRedirectErrorValidationError`.
//!   Dependency: `FilesystemError::disposition`, `IdempotencyStoreError::disposition`, `map_filesystem_disposition`, and `map_idempotency_store_disposition`.
//!   Outcome: returns `Err(NpmRedirectErrorValidationError::InnerDispositionMismatch { expected_disposition, actual_disposition: params.disposition, unconsumed_presence_nonce: params.unconsumed_presence_nonce })`.
//! - `BRANCH-NPM-ERROR-TRY-NEW-POST-CUSTODY-NONCE-REFUSED`: Condition: `NpmRedirectError::try_new(params)` satisfies inner-disposition alignment, `!params.disposition.admits_unconsumed_single_use()`, and `params.unconsumed_presence_nonce` is `Some(wrapper)`.
//!   Decision: refuses attaching an unconsumed `SingleUseWrapper` to a post-custody disposition and moves `wrapper` intact into `NpmRedirectErrorValidationError`.
//!   Dependency: `RedirectDisposition::admits_unconsumed_single_use` from [`redirect_port::error`].
//!   Outcome: returns `Err(NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce { disposition: params.disposition, unconsumed_presence_nonce: wrapper })`.
//! - `BRANCH-NPM-ERROR-TRY-NEW-VALID`: Condition: `NpmRedirectError::try_new(params)` satisfies inner-disposition alignment and custody-versus-single-use invariants.
//!   Decision: seals `operation`, `scope`, `execution_scope`, `disposition`, `detail`, and `unconsumed_presence_nonce` into private `NpmRedirectError` custody.
//!   Dependency: `RedirectDisposition::admits_unconsumed_single_use` from [`redirect_port::error`].
//!   Outcome: returns `Ok(NpmRedirectError)`.
//!
//! Branches (`NpmRedirectError` inspectors, `recovery_action`, and single-use descriptor inspection):
//! - `BRANCH-NPM-ERROR-INSPECTORS-AND-INNER-BORROWS`: Condition: `member_identifier`, `operation`, `scope`, `execution_scope`, `disposition`, `category`, `detail`, `filesystem_error`, `idempotency_store_error`, `declaration_error`, or `single_use_wrapper_error` is evaluated on `&NpmRedirectError`.
//!   Decision: returns `NPM_REDIRECT_IDENTIFIER` from [`crate::declaration`], copies/borrows the private fields, delegates `category` to `NpmRedirectErrorDetail::category`, and borrows `Some(&FilesystemError)`, `Some(&IdempotencyStoreError)`, `Some(&RedirectDeclarationError)`, or `Some(&SingleUseWrapperError)` exclusively on its matching `NpmRedirectErrorDetail` arm and `None` otherwise.
//!   Dependency: `NpmRedirectErrorDetail::category`.
//!   Outcome: returns the exact metadata value or typed inner-error borrow without consuming `self`.
//! - `BRANCH-NPM-ERROR-RECOVERY-ACTION-POST-CUSTODY`: Condition: `recovery_action(&self)` is evaluated when `!self.disposition.admits_unconsumed_single_use()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: classifies settled post-effect and unsettled in-flight `.npmrc` failures for operator escalation ahead of detail matching so automatic retries never overwrite ambiguous host state.
//!   Dependency: `RedirectDisposition::admits_unconsumed_single_use` from [`redirect_port::error`].
//!   Outcome: returns `NpmRedirectRecoveryAction::EscalatePostEffectInconsistency`.
//! - `BRANCH-NPM-ERROR-RECOVERY-ACTION-LOCAL-AND-DECLARATION`: Condition: `recovery_action(&self)` is evaluated on a pre-effect `NpmRedirectError` whose `detail` is a local, declaration, or single-use commit variant.
//!   Decision: exhaustive `match` maps `NpmrcParseFailed`, `NpmrcWriteFailed`, and `BackupSnapshotUnavailable` to `InspectAndRepairNpmrc`, `TargetOutsideConfinedRoot` and `SettingsBoundRefused` to `VerifyTargetBoundsAndPermissions`, `ConfigDriftDetected` to `ReconcileConfigDrift`, and `RedirectDeclaration` and `SingleUseNonceCommit` to `ReconfirmLocalPresence`.
//!   Dependency: none.
//!   Outcome: returns the corresponding safe `NpmRedirectRecoveryAction`.
//! - `BRANCH-NPM-ERROR-RECOVERY-ACTION-INNER-FILESYSTEM`: Condition: `recovery_action(&self)` is evaluated on a pre-effect `NpmRedirectError` carrying `NpmRedirectErrorDetail::Filesystem(fs_err)`.
//!   Decision: inspects `fs_err.refusal_kind()` from [`filesystem_port::error`], mapping `Some(FilesystemRefusalKind::LiveLeaseConflict | KeyPayloadMismatch | ReplayedFailure)` to `RetryOrReconcileIdempotentStage` and all other refusal kinds or opaque filesystem member errors to `VerifyTargetBoundsAndPermissions`.
//!   Dependency: `FilesystemError::refusal_kind` from [`filesystem_port::error`].
//!   Outcome: returns `RetryOrReconcileIdempotentStage` or `VerifyTargetBoundsAndPermissions`.
//! - `BRANCH-NPM-ERROR-RECOVERY-ACTION-INNER-IDEMPOTENCY`: Condition: `recovery_action(&self)` is evaluated on a pre-effect `NpmRedirectError` carrying `NpmRedirectErrorDetail::IdempotencyStore(store_err)`.
//!   Decision: inspects `store_err.refusal_kind()` (non-`const` method on `IdempotencyStoreError` from [`idempotency_store_port::error`]), mapping `Some(IdempotencyStoreRefusalKind::ReceiptFormRefusal | UnselectedIdentifier)` to `VerifyTargetBoundsAndPermissions` and all lease, fencing, payload-mismatch, lifecycle-record, replay, or opaque store member errors to `RetryOrReconcileIdempotentStage`.
//!   Dependency: `IdempotencyStoreError::refusal_kind` from [`idempotency_store_port::error`].
//!   Outcome: returns `VerifyTargetBoundsAndPermissions` or `RetryOrReconcileIdempotentStage`.
//! - `BRANCH-NPM-ERROR-NONCE-DESCRIPTOR-INSPECTION`: Condition: `has_unconsumed_presence_nonce`, `unconsumed_presence_nonce_form`, or `unconsumed_secret_form` is evaluated on `NpmRedirectError` holding `None`, a `PublicUnscoped` `SingleUseWrapper`, or a secret-backed `SingleUseWrapper`.
//!   Decision: borrows `self.unconsumed_presence_nonce` without consuming it, returning `is_some()`, `as_ref().map(SingleUseWrapper::form_descriptor)`, and `unconsumed_presence_nonce_form().and_then(SingleUseFormDescriptor::secret_form)` (`Option<SecretFormDescriptor>` from [`boundary_wrappers::secret_wrapper`]).
//!   Dependency: `SingleUseWrapper::form_descriptor` and `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `(false, None, None)` when absent, `(true, Some(SingleUseFormDescriptor), None)` on `PublicUnscoped`, and `(true, Some(SingleUseFormDescriptor), Some(SecretFormDescriptor))` on secret-backed wrappers without reading raw payload bytes.
//!
//! Branches (`NpmRedirectError` consuming single-use recovery and `into_redirect_error`):
//! - `BRANCH-NPM-ERROR-CONSUMING-NONCE-RECOVERY`: Condition: `into_unconsumed_presence_nonce(self)`, `take_unconsumed_presence_nonce(self)`, or `into_parts(self)` consumes an `NpmRedirectError`.
//!   Decision: moves out `self.unconsumed_presence_nonce` (`into_unconsumed_presence_nonce`), splits `self` into `NpmRedirectErrorSingleUseSplit` pairing `NpmRedirectError` with `unconsumed_presence_nonce: None` alongside the extracted `Option<SingleUseWrapper>` (`take_unconsumed_presence_nonce`), or decomposes `self` into `NpmRedirectErrorParts` (`into_parts`).
//!   Dependency: none.
//!   Outcome: recovers any unconsumed `SingleUseWrapper` once by move while preserving `NpmRedirectError`'s disposition and inner port errors intact.
//! - `BRANCH-NPM-ERROR-INTO-REDIRECT-ERROR-PRE-EFFECT`: Condition: `into_redirect_error(self)` consumes an `NpmRedirectError` whose `disposition` narrows to `RedirectDispositionCustodyNarrowing::PreEffect(pre_disp)`.
//!   Decision: splits any unconsumed `SingleUseWrapper` via `take_unconsumed_presence_nonce(self)` and wraps the remaining `NpmRedirectError` as an opaque `Box::new(error)` inside `RedirectError::from_pre_effect_member` from [`redirect_port::error`] alongside `unconsumed_presence_nonce`.
//!   Dependency: `take_unconsumed_presence_nonce`, `RedirectDisposition::into_custody_narrowing`, and `RedirectError::from_pre_effect_member` from [`redirect_port::error`].
//!   Outcome: returns `RedirectError` carrying the pre-effect disposition, downcastable `&NpmRedirectError` opaque member source, intact `Error::source` chain, and moved `Option<SingleUseWrapper>`.
//! - `BRANCH-NPM-ERROR-INTO-REDIRECT-ERROR-POST-CUSTODY`: Condition: `into_redirect_error(self)` consumes an `NpmRedirectError` whose `disposition` narrows to `RedirectDispositionCustodyNarrowing::PostCustody(post_disp)` (`unconsumed_presence_nonce == None`).
//!   Decision: wraps `self` as an opaque `Box::new(self)` inside `RedirectError::from_post_custody_member` from [`redirect_port::error`].
//!   Dependency: `RedirectDisposition::into_custody_narrowing` and `RedirectError::from_post_custody_member` from [`redirect_port::error`].
//!   Outcome: returns `RedirectError` carrying the post-custody disposition, downcastable `&NpmRedirectError` opaque member source, intact `Error::source` chain, and `unconsumed_single_use == None`.
//!
//! Branches (`NpmRedirectErrorValidationError` inspection and consuming recovery):
//! - `BRANCH-NPM-VALIDATION-ERROR-NONCE-RECOVERY`: Condition: `has_unconsumed_presence_nonce`, `unconsumed_presence_nonce_form`, or `into_unconsumed_presence_nonce(self)` is evaluated on `PostCustodyCarriesPresenceNonce` or `InnerDispositionMismatch` (with `Some` or `None` nonce).
//!   Decision: exhaustive `match` returns `true` / `Some(form_descriptor)` / `Some(wrapper)` when a `SingleUseWrapper` is carried and `false` / `None` / `None` on `InnerDispositionMismatch { unconsumed_presence_nonce: None, .. }`.
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: preserves and recovers any rejected `SingleUseWrapper` by move without reading raw nonce bytes.
//!
//! Branches (secret-free `Debug`, `Display`, `std::error::Error::source`, and test-configuration constant-time `PartialEq`):
//! - `BRANCH-NPM-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `NpmRedirectLocalDetail`, `NpmRedirectErrorDetail`, `NpmRedirectError`, or `NpmRedirectErrorValidationError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats canonical closed-identifier spellings (`category().name()`, `recovery_action().name()`, `operation.name()`, `scope.name()`, `execution_scope.name()`, `disposition.name()`, `issue.name()`), `FilesystemHolderScope::name` / `FilesystemOperationKind::name` from [`filesystem_port::declaration`] via `FilesystemError::fmt`, `IdempotencyStoreOperationKind::name` from [`idempotency_store_port::declaration`] via `IdempotencyStoreError::fmt`, and `SingleUseFormDescriptor` metadata alone via `SingleUseWrapper::form_descriptor`, never emitting raw `.npmrc` lines, `_authToken` secrets, host path secrets, or presence-nonce bytes.
//!   Dependency: `<Identifier>::name`, `NpmRedirectError::recovery_action`, `SingleUseWrapper::form_descriptor`, and upstream error `Debug` / `Display` implementations.
//!   Outcome: writes secret-free `XA-04` diagnostic output identifying failed capability and safe recovery action, returning `std::fmt::Result`.
//! - `BRANCH-NPM-ERROR-TRAIT-SOURCE-CHAIN`: Condition: `std::error::Error::source` is inspected on `NpmRedirectError` or `NpmRedirectErrorValidationError`.
//!   Decision: `NpmRedirectError::source` returns `Some(err)` on `RedirectDeclaration(err)`, `SingleUseNonceCommit { reason: err }`, `Filesystem(err)`, and `IdempotencyStore(err)` (enabling `RedirectError::find_source_in_chain` downcasting across member and inner-port errors), and returns `None` on adapter-local variants and on `NpmRedirectErrorValidationError::source`.
//!   Dependency: none.
//!   Outcome: returns the exact underlying `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-NPM-ERROR-TEST-OUTER-AND-NONCE-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `NpmRedirectError`, `NpmRedirectErrorDetail`, or `NpmRedirectErrorValidationError` values (and single-use-carrying params, split, or parts structs) are compared via `PartialEq::eq`.
//!   Decision: compares `operation`, `scope`, `execution_scope`, `disposition`, `detail` (delegating to `RedirectDeclarationError::eq`, `SingleUseWrapperError::eq`, `FilesystemError::eq`, and `IdempotencyStoreError::eq`), and `Option<SingleUseWrapper>` via constant-time `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `FilesystemError::eq`, `IdempotencyStoreError::eq`, `RedirectDeclarationError::eq`, `SingleUseWrapperError::eq`, and `SingleUseWrapper::eq`.
//!   Outcome: returns `true` when all fields and any unconsumed `SingleUseWrapper` form and payload bytes match identically, and `false` otherwise.

mod classifiers;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod npm_error;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_constructors;
#[cfg(test)]
mod test_fmt_source_and_equality;
#[cfg(test)]
mod test_inspection_and_recovery;

pub use self::classifiers::{map_filesystem_disposition, map_idempotency_store_disposition};
pub use self::interface::{
    NpmRedirectError, NpmRedirectErrorConstructorParams, NpmRedirectErrorDetail,
    NpmRedirectErrorParts, NpmRedirectErrorSingleUseSplit, NpmRedirectErrorTryNewReturn,
    NpmRedirectErrorValidationError, NpmRedirectFailureCategory, NpmRedirectFilesystemErrorParams,
    NpmRedirectIdempotencyStoreErrorParams, NpmRedirectLocalDetail,
    NpmRedirectLocalPostCustodyParams, NpmRedirectLocalPreEffectParams, NpmRedirectRecoveryAction,
    NpmRedirectSingleUseCommitErrorParams, NpmrcSyntaxIssueKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    NpmRedirectErrorConstructorParamsOverrides, NpmRedirectErrorOverrides,
    NpmRedirectErrorPartsOverrides, NpmRedirectErrorSingleUseSplitOverrides,
    NpmRedirectFilesystemErrorParamsOverrides, NpmRedirectIdempotencyStoreErrorParamsOverrides,
    NpmRedirectLocalPostCustodyParamsOverrides, NpmRedirectLocalPreEffectParamsOverrides,
    NpmRedirectSingleUseCommitErrorParamsOverrides, build_npm_redirect_error,
    build_npm_redirect_error_constructor_params, build_npm_redirect_error_parts,
    build_npm_redirect_error_single_use_split, build_npm_redirect_filesystem_error_params,
    build_npm_redirect_idempotency_store_error_params,
    build_npm_redirect_local_post_custody_params, build_npm_redirect_local_pre_effect_params,
    build_npm_redirect_single_use_commit_error_params,
};
