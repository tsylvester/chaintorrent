//! Uniquely owned thread-safe `RedbIdempotencyStoreError` confining `redb` storage failures while preserving inner `ClockError`, `FilesystemError`, and `AtRestCipherError` causes and unconsumed single-use custody slots.
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`], [`idempotency_store_port::declaration`], and [`idempotency_store_port::error`].
//!
//! This error folder owns the concrete member error surface for `adapter-idempotency-store-redb` with zero `redb` vendor types, zero `Arc` or `Rc` reference sharing, zero raw secret bytes, and zero numeric error codes.
//! Every adapter failure confines vendor `redb` database, table, transaction, storage, framing, deadline, and custody-invariant faults into closed owned thread-safe facts, carries inner family errors from [`clock_port::error`], [`filesystem_port::error`], and [`at_rest_cipher_port::error`] and upstream validation errors unchanged, preserves unconsumed move-only `SingleUseCustodySlot` inputs by move on pre-custody `ValueRefusal` and `PreEffectFailure` outcomes, and lifts cleanly into `IdempotencyStoreError` from [`idempotency_store_port::error`] while preserving reference downcasting and move-only single-use recovery.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `CR-07@v3`
//!
//! Architectural surface and owned types (satisfying `clippy::enum_variant_names` with zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, zero vendor `redb` types on the public surface, and zero numeric wire codes because errors are never persisted in outcome records or wire frames):
//! - Named source-borrowing and return aliases in `interface.rs` (eliminating inline `dyn` and composed `Result<...>` signatures):
//!   - `OptionalErrorSourceRef<'a> = Option<&'a (dyn std::error::Error + 'static)>`.
//!   - Named two-arm admission and constructor return aliases: `RedbErrorDomainAdmissionReturn = Result<RedbErrorDomain, RedbErrorBuildReason>`, `RedbStorageFailureKindAdmissionReturn = Result<RedbStorageFailureKind, RedbErrorBuildReason>`, `RedbErrorCauseKindAdmissionReturn = Result<RedbErrorCauseKind, RedbErrorBuildReason>`, `RedbOperationErrorContextReturn = Result<RedbOperationErrorContext, RedbErrorBuildReason>`, and `RedbIdempotencyStoreErrorTryNewReturn = Result<RedbIdempotencyStoreError, RedbIdempotencyStoreErrorRejectedError>`.
//! - Closed error-domain, storage-failure, cause-kind, and narrowed scan-operation identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total order matching `ALL`, total lowercase snake-case `const fn name(self) -> &'static str` for structured instrumentation rendering without `Debug` or `Display` text):
//!   - `RedbErrorDomain` (`ALL: [Self; 3]`; `Domain` (`"domain"`), `StorageFailure` (`"storage_failure"`), `CauseKind` (`"cause_kind"`)), exposing `try_from_name(name: &str) -> RedbErrorDomainAdmissionReturn` and `TryFrom<&str>`, typing unknown-spelling boundary refusals without raw text domain names.
//!   - `RedbStorageFailureKind` (`ALL: [Self; 8]`; `DatabaseOpen` (`"database_open"`), `TableAccess` (`"table_access"`), `TransactionLifecycle` (`"transaction_lifecycle"`), `KeyValueStorage` (`"key_value_storage"`), `TransactionCommit` (`"transaction_commit"`), `RecordFraming` (`"record_framing"`), `CallDeadlineExceeded` (`"call_deadline_exceeded"`), `CustodyInvariant` (`"custody_invariant"`)), exposing `try_from_name(name: &str) -> RedbStorageFailureKindAdmissionReturn` and `TryFrom<&str>`.
//!     Rationale: confines vendor `redb` database, table, transaction, storage, commit, framing, call-deadline, and adapter-local custody failures into closed owned thread-safe facts so `RedbIdempotencyStoreError` stays `Send + Sync + 'static` and `PartialEq + Eq` without exposing vendor error types or lossy error strings.
//!   - `RedbErrorCauseKind` (`ALL: [Self; 9]`; `Storage` (`"storage"`), `Clock` (`"clock"`), `Filesystem` (`"filesystem"`), `AtRestCipher` (`"at_rest_cipher"`), `Declaration` (`"declaration"`), `PortDeclaration` (`"port_declaration"`), `Primitive` (`"primitive"`), `SingleUseWrapper` (`"single_use_wrapper"`), `SecretWrapper` (`"secret_wrapper"`)), exposing `try_from_name(name: &str) -> RedbErrorCauseKindAdmissionReturn`, `TryFrom<&str>`, and `const fn inner_family_kind(self) -> Option<RedbInnerFamilyKind>` over [`crate::declaration`] returning `Some(RedbInnerFamilyKind::Clock)` on `Clock`, `Some(RedbInnerFamilyKind::Filesystem)` on `Filesystem`, `Some(RedbInnerFamilyKind::AtRestCipher)` on `AtRestCipher`, and `None` on all non-inner-family variants.
//!   - Narrowed table-scan operation subset `RedbScanOperationKind` (`ALL: [Self; 2]`; `ListLapsed` (`"list_lapsed_records"`), `PurgeExpired` (`"purge_expired_records"`)), exposing `const fn name(self) -> &'static str` and total infallible widening `const fn into_operation_kind(self) -> IdempotencyStoreOperationKind` over [`idempotency_store_port::declaration`].
//!     Rationale: complements `IdempotencyStoreStageOperationKind` from [`idempotency_store_port::error`] and `IdempotencyStoreOperationKind::CheckpointSagaRun` so `RedbOperationErrorContext::new` encodes the exact partition of all eight `IdempotencyStoreOperationKind` operations without runtime table or key-scope checks.
//! - Confined vendor storage-failure fact and validated operation error context over [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], and [`boundary_wrappers::idempotency_primitives`]:
//!   - `RedbStorageFailureDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private `failure_kind: RedbStorageFailureKind`, `table_kind: Option<IdempotencyRecordTableKind>`), constructed infallibly via `RedbStorageFailureDetail::new(params: RedbStorageFailureDetailParams) -> Self` (`RedbStorageFailureDetailParams { pub failure_kind: RedbStorageFailureKind, pub table_kind: Option<IdempotencyRecordTableKind> }`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `const fn failure_kind(self) -> RedbStorageFailureKind` and `const fn table_kind(self) -> Option<IdempotencyRecordTableKind>`.
//!   - Closed typed target contexts for infallible production construction (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `RedbStageTargetContext` (`Unscoped`, `NamespaceOnly { namespace: IdempotencyNamespace }`, `Keyed { stage_key: NamespacedStageKey, optional_fencing_token: Option<FencingToken> }`) over `IdempotencyNamespace` and `NamespacedStageKey` from [`idempotency_store_port::declaration`] and `FencingToken` from [`boundary_wrappers::idempotency_primitives`].
//!     - `RedbSagaRunTargetContext` (`Unscoped`, `NamespaceOnly { namespace: IdempotencyNamespace }`, `Keyed { run_key: NamespacedSagaRunKey, optional_fencing_token: Option<FencingToken> }`) over `IdempotencyNamespace` and `NamespacedSagaRunKey` from [`idempotency_store_port::declaration`].
//!     - `RedbTypedOperationContext` (`StageScope { operation: IdempotencyStoreStageOperationKind, target: RedbStageTargetContext }`, `SagaRunScope { target: RedbSagaRunTargetContext }`, `TableScan { operation: RedbScanOperationKind, table_kind: Option<IdempotencyRecordTableKind>, namespace: Option<IdempotencyNamespace> }`), paired with `RedbOperationErrorContextNewParams { pub target: RedbTypedOperationContext }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - Validated non-secret operation context `RedbOperationErrorContext` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`; private `operation_kind: IdempotencyStoreOperationKind`, `table_kind: Option<IdempotencyRecordTableKind>`, `namespace: Option<IdempotencyNamespace>`, `stage_key: Option<StageIdempotencyKey>`, `fencing_token: Option<FencingToken>`):
//!     - Constructed infallibly in typed adapter code via `RedbOperationErrorContext::new(params: RedbOperationErrorContextNewParams) -> Self` (exhaustive mapping with zero runtime checks, binding `table_kind` to `Some(StageLeasesAndOutcomes)` on `StageScope`, `Some(SagaRuns)` on `SagaRunScope`, and `table_kind` on `TableScan`) and at unvalidated caller boundaries via `RedbOperationErrorContext::try_new(params: RedbOperationErrorContextConstructorParams) -> RedbOperationErrorContextReturn` (`RedbOperationErrorContextConstructorParams { pub operation_kind: IdempotencyStoreOperationKind, pub table_kind: Option<IdempotencyRecordTableKind>, pub namespace: Option<IdempotencyNamespace>, pub stage_key: Option<StageIdempotencyKey>, pub fencing_token: Option<FencingToken> }`).
//!     - Enforces exact `operation_kind.fixed_table_kind()` alignment, forbids `stage_key` and `fencing_token` on table-scan operations (`ListLapsedRecords`, `PurgeExpiredRecords`), requires `stage_key` whenever `fencing_token` is present, requires `namespace` whenever `stage_key` is present, and requires `table_kind.admits_scope_kind(stage_key.scope_kind())`, in exact bijection with `RedbOperationErrorContext::new`.
//!     - Exposes `const fn operation_kind(&self) -> IdempotencyStoreOperationKind`, `const fn table_kind(&self) -> Option<IdempotencyRecordTableKind>`, `fn namespace(&self) -> Option<&IdempotencyNamespace>`, `const fn stage_key(&self) -> Option<StageIdempotencyKey>`, and `const fn fencing_token(&self) -> Option<FencingToken>`.
//! - Closed failure cause, infallible typed cause selector, boundary construction-rejection types, recovery split, telemetry view, and `RedbIdempotencyStoreError`:
//!   - Closed uniquely owned failure cause `RedbIdempotencyStoreCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `Debug`, `Display`, `PartialEq`, `Eq`), naming each wrapped error variant by its callee's distinguishing noun alone:
//!     - `Storage(RedbStorageFailureDetail)` — confined vendor `redb` storage, transaction, framing, deadline, or custody-invariant failure;
//!     - `Clock(Box<ClockError>)` — unchanged inner `clock-port` family error from [`clock_port::error`] (covering operations declared in [`clock_port::declaration`]);
//!     - `Filesystem(Box<FilesystemError>)` — unchanged inner `filesystem-port` family error from [`filesystem_port::error`] (preserving holder-scope and operation context from [`filesystem_port::declaration`]);
//!     - `AtRestCipher(Box<AtRestCipherError>)` — unchanged inner `at-rest-cipher-port` family error from [`at_rest_cipher_port::error`] (preserving custody operation and role context from [`at_rest_cipher_port::declaration`]);
//!     - `Declaration(Box<RedbDeclarationError>)` — unchanged adapter declaration or custody-slot eligibility refusal from [`crate::declaration`];
//!     - `PortDeclaration(Box<IdempotencyStoreDeclarationError>)` — unchanged `idempotency-store-port` declaration or record-validation refusal from [`idempotency_store_port::declaration`];
//!     - `Primitive(IdempotencyPrimitiveError)` — unchanged idempotency-primitive validation error from [`boundary_wrappers::idempotency_primitives`];
//!     - `SingleUseWrapper(SingleUseWrapperError)` — unchanged single-use boundary wrapper error from [`boundary_wrappers::single_use_wrapper`];
//!     - `SecretWrapper(SecretWrapperError)` — unchanged secret boundary wrapper error from [`boundary_wrappers::secret_wrapper`].
//!     - Rationale: `ClockError`, `FilesystemError`, `AtRestCipherError`, `RedbDeclarationError`, and `IdempotencyStoreDeclarationError` are uniquely owned inside `Box<...>` (zero `Arc`/`Rc`) so every variant stays pointer-sized beside the `Copy` wrapper errors without `clippy::large_enum_variant` stack inflation.
//!     - Exposes `const fn kind(&self) -> RedbErrorCauseKind`, `const fn inner_family_kind(&self) -> Option<RedbInnerFamilyKind>`, `const fn storage_failure(&self) -> Option<RedbStorageFailureDetail>`, `fn clock_error(&self) -> Option<&ClockError>`, `fn filesystem_error(&self) -> Option<&FilesystemError>`, `fn at_rest_cipher_error(&self) -> Option<&AtRestCipherError>`, `fn declaration_error(&self) -> Option<&RedbDeclarationError>`, `fn port_declaration_error(&self) -> Option<&IdempotencyStoreDeclarationError>`, `const fn primitive_error(&self) -> Option<IdempotencyPrimitiveError>`, `const fn single_use_wrapper_error(&self) -> Option<SingleUseWrapperError>`, `const fn secret_wrapper_error(&self) -> Option<SecretWrapperError>`, and `fn source_error(&self) -> OptionalErrorSourceRef<'_>`.
//!   - Infallible typed cause selector `RedbTypedFailureCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `Debug`, `PartialEq`, `Eq`) mirroring `RedbIdempotencyStoreCause` except replacing `Storage(RedbStorageFailureDetail)` with `Storage { failure_kind: RedbStorageFailureKind, use_context_table: bool }`.
//!     Rationale: binding a storage failure's table directly from `operation_context.table_kind()` when `use_context_table` is `true` (and `None` when `false`) makes table-context mismatches unrepresentable in typed production constructors without runtime validation.
//!   - Secret-free uniquely owned validation error `RedbErrorBuildReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `std::error::Error::source` returning `None`):
//!     `UnknownIdentifierName { domain: RedbErrorDomain, unrecognized_name: String }`, `OperationTableMismatch { operation_kind: IdempotencyStoreOperationKind, expected_table: IdempotencyRecordTableKind, actual_table: Option<IdempotencyRecordTableKind> }`, `ScanOperationForbidsKeyOrToken { operation_kind: IdempotencyStoreOperationKind }`, `FencingTokenWithoutStageKey`, `StageKeyWithoutNamespace`, `ScopeNotAdmittedByTable { table_kind: IdempotencyRecordTableKind, scope_kind: IdempotencyScopeKind }`, `SingleUseRecoveryForbiddenForDisposition { disposition: IdempotencyStoreDisposition, slot_count: usize }`, and `StorageTableContextMismatch { context_table: Option<IdempotencyRecordTableKind>, failure_table: IdempotencyRecordTableKind }`.
//!   - Move-only constructor-rejection error `RedbIdempotencyStoreErrorRejectedError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, `PartialEq` and `Eq` across all feature configurations comparing `reason` alongside constant-time `SingleUseCustodySlot` equality under `#[cfg(any(test, feature = "test-support"))]` and `(slot_index, slot_form)` descriptor pairs under `#[cfg(not(any(test, feature = "test-support")))]`):
//!     Holds private `reason: RedbErrorBuildReason` and `unconsumed_single_use_slots: Vec<SingleUseCustodySlot>`, constructed infallibly via `RedbIdempotencyStoreErrorRejectedError::from_parts(params: RedbIdempotencyStoreErrorRejectedParams) -> Self` (`RedbIdempotencyStoreErrorRejectedParams { pub reason: RedbErrorBuildReason, pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot> }`), exposing `const fn reason(&self) -> &RedbErrorBuildReason`, `fn unconsumed_single_use_slots(&self) -> &[SingleUseCustodySlot]`, and consuming `fn into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot>` so rejected `try_new` calls never strand move-only single-use custody wrappers (`CR-07`).
//!   - Secret-free structured telemetry view `RedbErrorInstrumentationView` (`Clone`, `Debug`, `PartialEq`, `Eq`; public fields `member_identifier: IdempotencyStoreIdentifier`, `disposition: IdempotencyStoreDisposition`, `operation_kind: IdempotencyStoreOperationKind`, `table_kind: Option<IdempotencyRecordTableKind>`, `cause_kind: RedbErrorCauseKind`, `inner_family_kind: Option<RedbInnerFamilyKind>`, `storage_failure_kind: Option<RedbStorageFailureKind>`, `inner_clock_disposition: Option<ClockDisposition>`, `inner_filesystem_disposition: Option<FilesystemDisposition>`, `inner_at_rest_disposition: Option<AtRestCipherDisposition>`, `unconsumed_slots: Vec<RecoveredSingleUseSlotSummary>`):
//!     Renders member error facts solely as closed identifiers and form descriptors from [`idempotency_store_port::error`], [`clock_port::error`], [`filesystem_port::error`], and [`at_rest_cipher_port::error`], where `unconsumed_slots` preserves encounter order and may repeat identical `(slot_index, slot_form)` summaries for a rejected pre-custody batch (`CR-07`).
//!   - Move-only recovery split `RedbIdempotencyStoreErrorSplit` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `PartialEq` and `Eq` with test constant-time slot equality and non-test descriptor-pair equality; `pub error_without_inputs: RedbIdempotencyStoreError`, `pub recovered_slots: Vec<SingleUseCustodySlot>`).
//!   - Thread-safe member error `RedbIdempotencyStoreError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, zero vendor `redb` types, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `PartialEq`, `Eq`; private `disposition: IdempotencyStoreDisposition`, `operation_context: RedbOperationErrorContext`, `cause: RedbIdempotencyStoreCause`, `unconsumed_single_use_slots: Vec<SingleUseCustodySlot>`):
//!     - Constructed infallibly in typed adapter code via `from_pre_custody(params: PreCustodyRedbErrorParams) -> Self` (`PreCustodyRedbErrorParams { pub disposition: IdempotencyStorePreCustodyDisposition, pub operation_context: RedbOperationErrorContext, pub cause: RedbTypedFailureCause, pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot> }`) and `from_post_custody(params: PostCustodyRedbErrorParams) -> Self` (`PostCustodyRedbErrorParams { pub disposition: IdempotencyStorePostCustodyDisposition, pub operation_context: RedbOperationErrorContext, pub cause: RedbTypedFailureCause }`, omitting `unconsumed_single_use_slots` by type).
//!     - Constructed at unvalidated boundaries via `try_new(params: RedbIdempotencyStoreErrorConstructorParams) -> RedbIdempotencyStoreErrorTryNewReturn` (`RedbIdempotencyStoreErrorConstructorParams { pub disposition: IdempotencyStoreDisposition, pub operation_context: RedbOperationErrorContext, pub cause: RedbIdempotencyStoreCause, pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot> }`).
//!     - Exposes non-consuming inspectors `member_identifier`, `disposition`, `operation_context`, `operation_kind`, `cause`, `cause_kind`, `inner_family_kind`, `storage_failure`, `clock_error`, `filesystem_error`, `at_rest_cipher_error`, `declaration_error`, `port_declaration_error`, `primitive_error`, `single_use_wrapper_error`, `secret_wrapper_error`, `unconsumed_single_use_slots`, `has_unconsumed_single_use_inputs`, `unconsumed_slot_summaries`, and `instrumentation_view`.
//!     - Exposes consuming move-recovery and family-lifting operations `into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot>`, `into_partitioned_single_use_inputs(self) -> RecoveredSingleUseInputs`, `split_unconsumed_single_use_inputs(self) -> RedbIdempotencyStoreErrorSplit`, and `into_family_error(self) -> IdempotencyStoreError`.
//!       Rationale: `into_family_error` splits `unconsumed_single_use_slots` out by move before boxing the stripped `RedbIdempotencyStoreError` as `BoxedMemberError` inside `IdempotencyStoreError::from_pre_custody_member` (or `from_post_custody_member`), so outer family callers recover single-use wrappers directly from `IdempotencyStoreError` while reference downcasting via `IdempotencyStoreError::downcast_member_source::<RedbIdempotencyStoreError>` still inspects the unchanged member error and nested inner `ClockError`, `FilesystemError`, and `AtRestCipherError` causes.
//!     - Implements `PartialEq` and `Eq` across all feature configurations over `disposition`, `operation_context`, `cause`, and `unconsumed_single_use_slots`, comparing `unconsumed_single_use_slots` via `SingleUseCustodySlot`'s constant-time content-and-descriptor equality under `#[cfg(any(test, feature = "test-support"))]` and via `(slot_index, slot_form)` descriptor pairs under `#[cfg(not(any(test, feature = "test-support")))]` so production code never compares raw secret or single-use payload bytes while whole-error test assertions verify intact single-use custody recovery (`CR-07`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`) and `build_<type>` builders in `mock.rs` for `RedbStorageFailureDetailParams`, `RedbStorageFailureDetail`, `RedbOperationErrorContextNewParams`, `RedbOperationErrorContextConstructorParams`, `RedbOperationErrorContext`, `PreCustodyRedbErrorParams`, `PostCustodyRedbErrorParams`, `RedbIdempotencyStoreErrorConstructorParams`, `RedbIdempotencyStoreError`, `RedbIdempotencyStoreErrorRejectedParams`, `RedbIdempotencyStoreErrorRejectedError`, `RedbIdempotencyStoreErrorSplit`, and `RedbErrorInstrumentationView`, composing upstream `test-support` builders from [`crate::declaration`], [`clock_port::error`], [`filesystem_port::error`], [`at_rest_cipher_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::secret_wrapper`].
//!   - Closed-sum builders `build_redb_stage_target_context`, `build_redb_saga_run_target_context`, `build_redb_typed_operation_context`, `build_redb_typed_failure_cause`, and `build_redb_idempotency_store_cause`.
//!
//! Branches (`name`, `try_from_name`, `TryFrom<&str>`, `inner_family_kind`, and `into_operation_kind` across `RedbErrorDomain`, `RedbStorageFailureKind`, `RedbErrorCauseKind`, and `RedbScanOperationKind`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of `RedbErrorDomain`, `RedbStorageFailureKind`, `RedbErrorCauseKind`, or `RedbScanOperationKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (matching `IdempotencyStoreOperationKind::name` on `RedbScanOperationKind`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice (`RedbErrorDomain`, `RedbStorageFailureKind`, or `RedbErrorCauseKind`; `TryFrom<&str>` delegates to `try_from_name`).
//!   Decision: total spelling scan across `ALL` locates the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` in the identifier's `*AdmissionReturn`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice (`RedbErrorDomain`, `RedbStorageFailureKind`, or `RedbErrorCauseKind`).
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed at the text boundary.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RedbErrorBuildReason::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-CAUSE-KIND-INNER-FAMILY-SOME`: Condition: `RedbErrorCauseKind::inner_family_kind(self)` is evaluated on `Clock`, `Filesystem`, or `AtRestCipher`.
//!   Decision: exhaustive `match` maps each inner-family error cause kind to its `RedbInnerFamilyKind` identifier from [`crate::declaration`].
//!   Dependency: none.
//!   Outcome: returns `Some(RedbInnerFamilyKind::Clock)`, `Some(RedbInnerFamilyKind::Filesystem)`, or `Some(RedbInnerFamilyKind::AtRestCipher)`.
//! - `BRANCH-CAUSE-KIND-INNER-FAMILY-NONE`: Condition: `RedbErrorCauseKind::inner_family_kind(self)` is evaluated on `Storage`, `Declaration`, `PortDeclaration`, `Primitive`, `SingleUseWrapper`, or `SecretWrapper`.
//!   Decision: exhaustive `match` classifies adapter-local storage and validation cause kinds as carrying no inner-family selection.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-SCAN-OPERATION-WIDENING`: Condition: `RedbScanOperationKind::into_operation_kind(self)` is evaluated on `ListLapsed` or `PurgeExpired`.
//!   Decision: total exhaustive `match` widens the narrowed scan operation to its `IdempotencyStoreOperationKind` variant from [`idempotency_store_port::declaration`] with zero runtime checks.
//!   Dependency: none.
//!   Outcome: returns `IdempotencyStoreOperationKind::ListLapsedRecords` or `IdempotencyStoreOperationKind::PurgeExpiredRecords`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `RedbErrorDomain`, `RedbStorageFailureKind`, `RedbErrorCauseKind`, `RedbScanOperationKind`, and `RedbStorageFailureDetail`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set `ALL` slices on `RedbErrorDomain`, `RedbStorageFailureKind`, `RedbErrorCauseKind`, and `RedbScanOperationKind`, and `RedbStorageFailureDetail` values varying by `failure_kind` or `table_kind`, are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) orders every closed-set enum strictly in ascending declaration order matching its `ALL` slice and orders `RedbStorageFailureDetail` lexicographically by `failure_kind` then `table_kind`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending and reversed `ALL` collected into `BTreeSet` reproducing `ALL`.
//!
//! Branches (`RedbStorageFailureDetail::new`, accessors, and `std::fmt::Display`):
//! - `BRANCH-STORAGE-FAILURE-DETAIL-CONSTRUCT-AND-DISPLAY`: Condition: `RedbStorageFailureDetail::new(params)` constructs a detail from `RedbStorageFailureDetailParams { failure_kind, table_kind }`, `failure_kind()` / `table_kind()` inspect it, or `Display::fmt` formats it.
//!   Decision: stores `failure_kind` and `table_kind` infallibly with zero runtime checks, returns them by copy, and formats `failure_kind.name()` alongside optional `table_kind.name()` without emitting vendor text or secrets.
//!   Dependency: `RedbStorageFailureKind::name`, `IdempotencyRecordTableKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `RedbStorageFailureDetail`, copied field values, or secret-free `std::fmt::Result`.
//!
//! Branches (`RedbOperationErrorContext::new`, `try_new`, accessors, and `std::fmt::Display`):
//! - `BRANCH-OPERATION-CONTEXT-NEW-VALID`: Condition: `RedbOperationErrorContext::new(params)` receives `RedbOperationErrorContextNewParams { target }` carrying `StageScope`, `SagaRunScope`, or `TableScan`, or any accessor (`operation_kind`, `table_kind`, `namespace`, `stage_key`, `fencing_token`) reads a constructed context.
//!   Decision: exhaustive `match` on `target` binds `operation_kind` (`operation.to_operation_kind()`, `CheckpointSagaRun`, or `operation.into_operation_kind()`), `table_kind` (`Some(StageLeasesAndOutcomes)`, `Some(SagaRuns)`, or `table_kind`), and optional `namespace`, `stage_key`, and `fencing_token` directly from validated `NamespacedStageKey` and `NamespacedSagaRunKey` inputs with zero runtime checks.
//!   Dependency: `IdempotencyStoreStageOperationKind::to_operation_kind` in [`idempotency_store_port::error`], `RedbScanOperationKind::into_operation_kind`, and `NamespacedStageKey` / `NamespacedSagaRunKey` accessors in [`idempotency_store_port::declaration`].
//!   Outcome: returns `RedbOperationErrorContext` (and each accessor returns its stored value).
//! - `BRANCH-OPERATION-CONTEXT-TRY-NEW-VALID`: Condition: `RedbOperationErrorContext::try_new(params)` receives `table_kind == operation_kind.fixed_table_kind()` (on fixed-table operations) or `stage_key.is_none() && fencing_token.is_none()` (on scan operations), with `fencing_token` present only alongside `stage_key`, `namespace` present whenever `stage_key` is present, and `table.admits_scope_kind(key.scope_kind())` satisfied for any keyed record.
//!   Decision: verifies fixed-table alignment, scan-operation key/token exclusion, fencing-token key prerequisite, key namespace prerequisite, and table scope admission before assembling `RedbOperationErrorContext`.
//!   Dependency: `IdempotencyStoreOperationKind::fixed_table_kind`, `IdempotencyRecordTableKind::admits_scope_kind`, and `StageIdempotencyKey::scope_kind`.
//!   Outcome: returns `Ok(RedbOperationErrorContext)`.
//! - `BRANCH-OPERATION-CONTEXT-TRY-NEW-TABLE-OR-SCAN-INVALID`: Condition: `try_new` receives `operation_kind.fixed_table_kind() == Some(expected_table)` with `params.table_kind != Some(expected_table)`, or `operation_kind.fixed_table_kind() == None` with `params.stage_key.is_some() || params.fencing_token.is_some()`.
//!   Decision: refuses mismatched table binding on fixed-table operations and forbids stage keys or fencing tokens on table-scan operations fail-closed.
//!   Dependency: `IdempotencyStoreOperationKind::fixed_table_kind`.
//!   Outcome: returns `Err(RedbErrorBuildReason::OperationTableMismatch { operation_kind, expected_table, actual_table })` or `Err(RedbErrorBuildReason::ScanOperationForbidsKeyOrToken { operation_kind })`.
//! - `BRANCH-OPERATION-CONTEXT-TRY-NEW-KEY-OR-TOKEN-INVALID`: Condition: table and scan checks pass, and `params.fencing_token.is_some() && params.stage_key.is_none()`, `params.stage_key.is_some() && params.namespace.is_none()`, or `params.stage_key` carries a `scope_kind` refused by `table_kind.admits_scope_kind(scope_kind)`.
//!   Decision: enforces non-orphan fencing tokens, holder-scoped namespaces on keyed operations, and disjoint `StageLeasesAndOutcomes` versus `SagaRuns` key scopes fail-closed.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind` and `StageIdempotencyKey::scope_kind`.
//!   Outcome: returns `Err(RedbErrorBuildReason::FencingTokenWithoutStageKey)`, `Err(RedbErrorBuildReason::StageKeyWithoutNamespace)`, or `Err(RedbErrorBuildReason::ScopeNotAdmittedByTable { table_kind, scope_kind })`.
//! - `BRANCH-OPERATION-CONTEXT-DISPLAY-SECRET-FREE`: Condition: `RedbOperationErrorContext` is formatted via `std::fmt::Display`.
//!   Decision: formats `operation_kind.name()`, optional `table_kind.name()`, optional `namespace.as_str()`, optional `stage_key.scope_kind().name()`, and optional `fencing_token` without exposing raw secret bytes or correlation digests.
//!   Dependency: `IdempotencyStoreOperationKind::name`, `IdempotencyRecordTableKind::name`, `IdempotencyNamespace::as_str`, `IdempotencyScopeKind::name`, `FencingToken::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`RedbIdempotencyStoreCause` classification, typed accessors, `source_error`, and `std::fmt::Display`):
//! - `BRANCH-CAUSE-CLASSIFICATION-AND-ACCESSORS`: Condition: `kind()`, `inner_family_kind()`, `storage_failure()`, `clock_error()`, `filesystem_error()`, `at_rest_cipher_error()`, `declaration_error()`, `port_declaration_error()`, `primitive_error()`, `single_use_wrapper_error()`, or `secret_wrapper_error()` is queried on any of the nine `RedbIdempotencyStoreCause` variants.
//!   Decision: exhaustive `match` classifies the active arm into `RedbErrorCauseKind`, delegates `inner_family_kind()` to `self.kind().inner_family_kind()`, and borrows or copies the matching inner error unchanged while returning `None` on every non-matching accessor.
//!   Dependency: `RedbErrorCauseKind::inner_family_kind`.
//!   Outcome: returns `RedbErrorCauseKind`, `Option<RedbInnerFamilyKind>`, `Option<RedbStorageFailureDetail>`, or `Some`/`None` referencing the unchanged wrapped error.
//! - `BRANCH-CAUSE-SOURCE-DELEGATE`: Condition: `RedbIdempotencyStoreCause::source_error(&self)` is evaluated on `Clock(inner)`, `Filesystem(inner)`, `AtRestCipher(inner)`, `Declaration(inner)`, `PortDeclaration(inner)`, `Primitive(inner)`, `SingleUseWrapper(inner)`, or `SecretWrapper(inner)`.
//!   Decision: exhaustive `match` exposes the carried unchanged inner error as `OptionalErrorSourceRef<'_>` for standard `std::error::Error::source` traversal and reference downcasting.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` as `OptionalErrorSourceRef<'_>`.
//! - `BRANCH-CAUSE-SOURCE-STORAGE-NONE`: Condition: `RedbIdempotencyStoreCause::source_error(&self)` is evaluated on `Storage(_)`.
//!   Decision: exhaustive `match` reports no lower error source because `redb` vendor handles are confined locally into `RedbStorageFailureDetail`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-CAUSE-DISPLAY-SECRET-FREE`: Condition: `RedbIdempotencyStoreCause` is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` writes `self.kind().name()` alongside the carried storage detail or inner error's secret-free `Display` output without reading or emitting raw secret bytes (`CR-07`).
//!   Dependency: `RedbErrorCauseKind::name`, inner error `Display` implementations, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`RedbIdempotencyStoreErrorRejectedError::from_parts`, accessors, `into_unconsumed_single_use_slots`, `Debug`, `Display`, `Error::source`, and `PartialEq`):
//! - `BRANCH-REJECTED-ERROR-CONSTRUCT-AND-RECOVER`: Condition: `from_parts(params)` constructs `RedbIdempotencyStoreErrorRejectedError` from `RedbIdempotencyStoreErrorRejectedParams { reason, unconsumed_single_use_slots }`, `reason()` / `unconsumed_single_use_slots()` inspect it, or `into_unconsumed_single_use_slots(self)` consumes it by move.
//!   Decision: moves `params.reason` and `params.unconsumed_single_use_slots` verbatim in encounter order with zero runtime check and returns all move-only single-use custody slots intact on consuming extraction (`CR-07`).
//!   Dependency: none.
//!   Outcome: returns `RedbIdempotencyStoreErrorRejectedError`, `&RedbErrorBuildReason`, `&[SingleUseCustodySlot]`, or `Vec<SingleUseCustodySlot>`.
//! - `BRANCH-REJECTED-ERROR-TRAITS`: Condition: `RedbIdempotencyStoreErrorRejectedError` is formatted via `Debug` or `Display`, queried via `std::error::Error::source`, or compared via `PartialEq` / `Eq`.
//!   Decision: `Debug` and `Display` render `reason` and `(slot_index, slot_form)` summaries via `RecoveredSingleUseSlotSummary::from_slot_form` without reading secret bytes (`CR-07`), `Error::source` returns `Some(&self.reason)`, and `PartialEq` compares `reason` alongside constant-time `SingleUseCustodySlot` equality under `#[cfg(any(test, feature = "test-support"))]` and `(slot_index, slot_form)` descriptor pairs under `#[cfg(not(any(test, feature = "test-support")))]`.
//!   Dependency: `RecoveredSingleUseSlotSummary::from_slot_form` in [`idempotency_store_port::error`], `SingleUseCustodySlot::{slot_index, slot_form}` in [`idempotency_store_port::declaration`], `RedbErrorBuildReason::fmt`, and `std::fmt::Formatter`.
//!   Outcome: produces form-descriptor-only diagnostics, returns `Some(&self.reason)`, or returns `bool` equality.
//!
//! Branches (`RedbIdempotencyStoreError::from_pre_custody`, `from_post_custody`, and `try_new`):
//! - `BRANCH-ERROR-FROM-PRE-CUSTODY`: Condition: `from_pre_custody(params)` receives `PreCustodyRedbErrorParams { disposition, operation_context, cause, unconsumed_single_use_slots }`.
//!   Decision: widens `disposition` via `IdempotencyStorePreCustodyDisposition::to_disposition` (`ValueRefusal` or `PreEffectFailure`), resolves `RedbTypedFailureCause` into `RedbIdempotencyStoreCause` (binding `Storage { failure_kind, use_context_table }` to `operation_context.table_kind()` when `use_context_table` is `true` and `None` otherwise), and moves `unconsumed_single_use_slots` verbatim in encounter order with zero runtime checks.
//!   Dependency: `IdempotencyStorePreCustodyDisposition::to_disposition` in [`idempotency_store_port::error`], `RedbOperationErrorContext::table_kind`, and `RedbStorageFailureDetail::new`.
//!   Outcome: returns `RedbIdempotencyStoreError` holding `ValueRefusal` or `PreEffectFailure`, the resolved cause, and all unconsumed move-only single-use custody slots (`XA-03`, `CR-07`).
//! - `BRANCH-ERROR-FROM-POST-CUSTODY`: Condition: `from_post_custody(params)` receives `PostCustodyRedbErrorParams { disposition, operation_context, cause }`.
//!   Decision: widens `disposition` via `IdempotencyStorePostCustodyDisposition::to_disposition` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`), resolves `RedbTypedFailureCause` against `operation_context.table_kind()`, and initializes empty `unconsumed_single_use_slots` with zero runtime checks.
//!   Dependency: `IdempotencyStorePostCustodyDisposition::to_disposition` in [`idempotency_store_port::error`], `RedbOperationErrorContext::table_kind`, and `RedbStorageFailureDetail::new`.
//!   Outcome: returns `RedbIdempotencyStoreError` holding `SettledPostEffectFailure` or `AmbiguousInFlightFailure` with zero unconsumed single-use custody slots (`XA-03`).
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: `try_new(params)` receives `disposition.permits_single_use_recovery() || unconsumed_single_use_slots.is_empty()`, and either `cause` is not `Storage(detail)`, `detail.table_kind()` is `None`, or `operation_context.table_kind() == detail.table_kind()`.
//!   Decision: admits the validated disposition, operation context, unchanged cause, and encounter-ordered `unconsumed_single_use_slots` into `RedbIdempotencyStoreError`.
//!   Dependency: `IdempotencyStoreDisposition::permits_single_use_recovery` in [`idempotency_store_port::error`], `RedbOperationErrorContext::table_kind`, and `RedbStorageFailureDetail::table_kind`.
//!   Outcome: returns `Ok(RedbIdempotencyStoreError)`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-SLOTS-REFUSED`: Condition: `try_new(params)` receives `!params.disposition.permits_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) alongside non-empty `params.unconsumed_single_use_slots`.
//!   Decision: refuses post-custody single-use recovery fail-closed and preserves every move-only `SingleUseCustodySlot` by move inside `RedbIdempotencyStoreErrorRejectedError` (`CR-07`).
//!   Dependency: `IdempotencyStoreDisposition::permits_single_use_recovery` and `RedbIdempotencyStoreErrorRejectedError::from_parts`.
//!   Outcome: returns `Err(RedbIdempotencyStoreErrorRejectedError)` with `RedbErrorBuildReason::SingleUseRecoveryForbiddenForDisposition { disposition, slot_count }` and all `unconsumed_single_use_slots` intact.
//! - `BRANCH-ERROR-TRY-NEW-STORAGE-TABLE-MISMATCH-REFUSED`: Condition: single-use recovery disposition check passes, `params.cause` is `RedbIdempotencyStoreCause::Storage(detail)`, `detail.table_kind()` is `Some(failure_table)`, and `params.operation_context.table_kind() != Some(failure_table)`.
//!   Decision: refuses cross-table or unscoped storage-failure attribution fail-closed and preserves every move-only `SingleUseCustodySlot` by move inside `RedbIdempotencyStoreErrorRejectedError` (`CR-07`).
//!   Dependency: `RedbOperationErrorContext::table_kind`, `RedbStorageFailureDetail::table_kind`, and `RedbIdempotencyStoreErrorRejectedError::from_parts`.
//!   Outcome: returns `Err(RedbIdempotencyStoreErrorRejectedError)` with `RedbErrorBuildReason::StorageTableContextMismatch { context_table, failure_table }` and all `unconsumed_single_use_slots` intact.
//!
//! Branches (`RedbIdempotencyStoreError` non-consuming inspectors, `unconsumed_slot_summaries`, and `instrumentation_view`):
//! - `BRANCH-ERROR-INSPECTORS-AND-INNER-ERRORS`: Condition: any inspector (`member_identifier`, `disposition`, `operation_context`, `operation_kind`, `cause`, `cause_kind`, `inner_family_kind`, `storage_failure`, `clock_error`, `filesystem_error`, `at_rest_cipher_error`, `declaration_error`, `port_declaration_error`, `primitive_error`, `single_use_wrapper_error`, `secret_wrapper_error`, `unconsumed_single_use_slots`, `has_unconsumed_single_use_inputs`) is called on `&RedbIdempotencyStoreError`.
//!   Decision: returns `IdempotencyStoreIdentifier::Redb` from `member_identifier`, reads stored `disposition`, `operation_context`, and `unconsumed_single_use_slots` without copying or exposing secret bytes, and delegates cause inspection to `RedbIdempotencyStoreCause`.
//!   Dependency: `RedbOperationErrorContext::operation_kind` and `RedbIdempotencyStoreCause` accessors.
//!   Outcome: returns the exact member identifier, disposition, context, unchanged inner error reference (`Some`/`None`), or borrowed custody-slot slice.
//! - `BRANCH-ERROR-SLOT-SUMMARIES-AND-INSTRUMENTATION`: Condition: `unconsumed_slot_summaries(&self)` or `instrumentation_view(&self)` is called on `&RedbIdempotencyStoreError`.
//!   Decision: projects every slot in `unconsumed_single_use_slots` in encounter order via `RecoveredSingleUseSlotSummary::from_slot_form(slot.slot_index(), slot.slot_form())` without reading payload bytes (`CR-07`), and projects `RedbErrorInstrumentationView` from closed identifiers plus optional inner dispositions (`ClockError::disposition`, `FilesystemError::disposition`, `AtRestCipherError::disposition`).
//!   Dependency: `RecoveredSingleUseSlotSummary::from_slot_form` in [`idempotency_store_port::error`], `SingleUseCustodySlot::{slot_index, slot_form}` in [`idempotency_store_port::declaration`], `ClockError::disposition` in [`clock_port::error`], `FilesystemError::disposition` in [`filesystem_port::error`], and `AtRestCipherError::disposition` in [`at_rest_cipher_port::error`].
//!   Outcome: returns `Vec<RecoveredSingleUseSlotSummary>` or secret-free `RedbErrorInstrumentationView`.
//!
//! Branches (`RedbIdempotencyStoreError` single-use move recovery, split, and `into_family_error` lifting):
//! - `BRANCH-ERROR-RECOVER-AND-SPLIT-SINGLE-USE`: Condition: `into_unconsumed_single_use_slots(self)`, `into_partitioned_single_use_inputs(self)`, or `split_unconsumed_single_use_inputs(self)` is called on `RedbIdempotencyStoreError`.
//!   Decision: moves `self.unconsumed_single_use_slots` out verbatim in encounter order (`into_unconsumed_single_use_slots`), partitions it via `RecoveredSingleUseInputs::from_custody_slots` (`into_partitioned_single_use_inputs`), or detaches `recovered_slots` while retaining `disposition`, `operation_context`, and uniquely owned `cause` intact inside `error_without_inputs` (`split_unconsumed_single_use_inputs`).
//!   Dependency: `RecoveredSingleUseInputs::from_custody_slots` in [`idempotency_store_port::error`].
//!   Outcome: returns `Vec<SingleUseCustodySlot>`, `RecoveredSingleUseInputs`, or `RedbIdempotencyStoreErrorSplit { error_without_inputs, recovered_slots }` (`XA-03`, `CR-07`).
//! - `BRANCH-ERROR-INTO-FAMILY-PRE-CUSTODY`: Condition: `into_family_error(self)` is called when `self.disposition` is `IdempotencyStoreDisposition::ValueRefusal` or `IdempotencyStoreDisposition::PreEffectFailure`.
//!   Decision: splits `unconsumed_single_use_slots` out via `split_unconsumed_single_use_inputs`, boxes `error_without_inputs` as `BoxedMemberError`, and constructs `IdempotencyStoreError` via `IdempotencyStoreError::from_pre_custody_member` with `member_identifier: Some(IdempotencyStoreIdentifier::Redb)` and all `recovered_slots` moved onto the outer family error.
//!   Dependency: `RedbIdempotencyStoreError::split_unconsumed_single_use_inputs`, `Box::new`, and `IdempotencyStoreError::from_pre_custody_member` in [`idempotency_store_port::error`].
//!   Outcome: returns `IdempotencyStoreError` with matching pre-custody disposition, `Some(IdempotencyStoreIdentifier::Redb)`, downcastable `RedbIdempotencyStoreError` member source (preserving inner `ClockError`, `FilesystemError`, and `AtRestCipherError`), and all unconsumed `SingleUseCustodySlot` inputs recoverable by move (`XA-03`, `CR-07`).
//! - `BRANCH-ERROR-INTO-FAMILY-POST-CUSTODY`: Condition: `into_family_error(self)` is called when `self.disposition` is `IdempotencyStoreDisposition::SettledPostEffectFailure` or `IdempotencyStoreDisposition::AmbiguousInFlightFailure`.
//!   Decision: boxes `self` unchanged as `BoxedMemberError` (with empty `unconsumed_single_use_slots` guaranteed by invariant) and constructs `IdempotencyStoreError` via `IdempotencyStoreError::from_post_custody_member` with `member_identifier: Some(IdempotencyStoreIdentifier::Redb)`.
//!   Dependency: `Box::new` and `IdempotencyStoreError::from_post_custody_member` in [`idempotency_store_port::error`].
//!   Outcome: returns `IdempotencyStoreError` with matching post-custody disposition, `Some(IdempotencyStoreIdentifier::Redb)`, downcastable `RedbIdempotencyStoreError` member source, and zero single-use recovery slots (`XA-03`).
//!
//! Branches (`RedbIdempotencyStoreError`, `RedbIdempotencyStoreErrorSplit`, and `RedbErrorBuildReason` `Debug`, `Display`, `Error::source`, and `PartialEq`):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `RedbIdempotencyStoreError` or `RedbErrorBuildReason` is formatted via `Debug` or `Display`, `RedbIdempotencyStoreErrorSplit` is formatted via `Debug`, or `RedbErrorBuildReason::source` is queried.
//!   Decision: formats `RedbIdempotencyStoreError` using `disposition.name()`, `operation_context`, `cause`, and form-descriptor-only `unconsumed_slot_summaries()` and formats `RedbIdempotencyStoreErrorSplit` via `Debug` using `error_without_inputs` and `RecoveredSingleUseSlotSummary::from_slot_form` over `recovered_slots` without reading raw secret or single-use payload bytes (`CR-07`), formats `RedbErrorBuildReason` via exhaustive `match` over closed identifier spellings and counts, and returns `None` from `RedbErrorBuildReason::source`.
//!   Dependency: `IdempotencyStoreDisposition::name`, `RedbOperationErrorContext::fmt`, `RedbIdempotencyStoreCause::fmt`, `RedbIdempotencyStoreError::unconsumed_slot_summaries`, `RecoveredSingleUseSlotSummary::from_slot_form` in [`idempotency_store_port::error`], `SingleUseCustodySlot::{slot_index, slot_form}` in [`idempotency_store_port::declaration`], and `std::fmt::Formatter`.
//!   Outcome: writes secret-free form-descriptor-only diagnostics (`std::fmt::Result`) or returns `None` from `RedbErrorBuildReason::source`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE-AND-NONE`: Condition: `RedbIdempotencyStoreError::source(&self)` is called for `std::error::Error`.
//!   Decision: delegates directly to `self.cause.source_error()`, exposing inner `ClockError`, `FilesystemError`, `AtRestCipherError`, `RedbDeclarationError`, `IdempotencyStoreDeclarationError`, `IdempotencyPrimitiveError`, `SingleUseWrapperError`, or `SecretWrapperError` on wrapped variants and `None` on `Storage`.
//!   Dependency: `RedbIdempotencyStoreCause::source_error`.
//!   Outcome: returns `OptionalErrorSourceRef<'_>` (`Some(inner)` on wrapped causes, `None` on `Storage`).
//! - `BRANCH-ERROR-EQUALITY`: Condition: two `RedbIdempotencyStoreError` or `RedbIdempotencyStoreErrorSplit` values are compared via `PartialEq` / `Eq`.
//!   Decision: compares `disposition`, `operation_context`, and `cause` by structural equality (preserving inner family-error outer equality) and compares `unconsumed_single_use_slots` / `recovered_slots` via `SingleUseCustodySlot`'s constant-time content-and-descriptor equality under `#[cfg(any(test, feature = "test-support"))]` and via `(slot.slot_index(), slot.slot_form())` descriptor pairs under `#[cfg(not(any(test, feature = "test-support")))]` (`CR-07`).
//!   Dependency: `IdempotencyStoreDisposition::eq`, `RedbOperationErrorContext::eq`, `RedbIdempotencyStoreCause::eq`, and `SingleUseCustodySlot::{eq, slot_index, slot_form}`.
//!   Outcome: returns `true` when all compared fields match and `false` otherwise.

mod impls_cause_and_rejected;
mod impls_identifiers_and_context;
mod impls_store_error;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_error;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cause_and_rejected;
#[cfg(test)]
mod test_formatting_and_equality;
#[cfg(test)]
mod test_operation_context;
#[cfg(test)]
mod test_recovery_and_traits;
#[cfg(test)]
mod test_store_error;
#[cfg(test)]
mod test_store_inspectors;

pub use self::interface::{
    OptionalErrorSourceRef, PostCustodyRedbErrorParams, PreCustodyRedbErrorParams,
    RedbErrorBuildReason, RedbErrorCauseKind, RedbErrorCauseKindAdmissionReturn, RedbErrorDomain,
    RedbErrorDomainAdmissionReturn, RedbErrorInstrumentationView, RedbIdempotencyStoreCause,
    RedbIdempotencyStoreError, RedbIdempotencyStoreErrorConstructorParams,
    RedbIdempotencyStoreErrorRejectedError, RedbIdempotencyStoreErrorRejectedParams,
    RedbIdempotencyStoreErrorSplit, RedbIdempotencyStoreErrorTryNewReturn,
    RedbOperationErrorContext, RedbOperationErrorContextConstructorParams,
    RedbOperationErrorContextNewParams, RedbOperationErrorContextReturn, RedbSagaRunTargetContext,
    RedbScanOperationKind, RedbStageTargetContext, RedbStorageFailureDetail,
    RedbStorageFailureDetailParams, RedbStorageFailureKind, RedbStorageFailureKindAdmissionReturn,
    RedbTypedFailureCause, RedbTypedOperationContext,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PostCustodyRedbErrorParamsOverrides, PreCustodyRedbErrorParamsOverrides,
    RedbErrorInstrumentationViewOverrides, RedbIdempotencyStoreCauseOverrides,
    RedbIdempotencyStoreErrorConstructorParamsOverrides, RedbIdempotencyStoreErrorOverrides,
    RedbIdempotencyStoreErrorRejectedErrorOverrides,
    RedbIdempotencyStoreErrorRejectedParamsOverrides, RedbIdempotencyStoreErrorSplitOverrides,
    RedbOperationErrorContextConstructorParamsOverrides,
    RedbOperationErrorContextNewParamsOverrides, RedbOperationErrorContextOverrides,
    RedbSagaRunTargetContextOverrides, RedbStageTargetContextOverrides,
    RedbStorageFailureDetailOverrides, RedbStorageFailureDetailParamsOverrides,
    RedbTypedFailureCauseOverrides, RedbTypedOperationContextOverrides,
    build_post_custody_redb_error_params, build_pre_custody_redb_error_params,
    build_redb_error_instrumentation_view, build_redb_idempotency_store_cause,
    build_redb_idempotency_store_error, build_redb_idempotency_store_error_constructor_params,
    build_redb_idempotency_store_error_rejected_error,
    build_redb_idempotency_store_error_rejected_params, build_redb_idempotency_store_error_split,
    build_redb_operation_error_context, build_redb_operation_error_context_constructor_params,
    build_redb_operation_error_context_new_params, build_redb_saga_run_target_context,
    build_redb_stage_target_context, build_redb_storage_failure_detail,
    build_redb_storage_failure_detail_params, build_redb_typed_failure_cause,
    build_redb_typed_operation_context,
};
