//! Thread-safe `SystemdLifecycleError` confining Linux `systemd` unit, `systemctl`, `journald`, and single-instance lock errors locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use lifecycle authorizations by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`lifecycle_port::declaration`], and [`lifecycle_port::error`].
//!
//! This adapter error folder sits immediately above [`crate::declaration`] inside `adapter-lifecycle-systemd` with zero Linux `systemd` D-Bus handles, `systemctl` child-process handles, `std::io::Error` leaks, `tracing` calls, or raw secret bytes across its public surface.
//! It owns the uniquely owned thread-safe member error type carried inside `LifecycleErrorCause::MemberSource` from [`lifecycle_port::error`], preserves inner `FilesystemError` from [`filesystem_port::error`] and `IdempotencyStoreError` from [`idempotency_store_port::error`] unchanged in both typed accessors and `std::error::Error::source`, and moves unconsumed `SingleUseLifecycleAuthorizationProduct` values from [`lifecycle_port::declaration`] (wrapping `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]) out onto `LifecycleError` on pre-custody refusals (`ValueRefusal` and `PreEffectFailure`) while rendering single-use and secret-bearing fields strictly by closed form descriptor per [`boundary_wrappers::secret_wrapper`].
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//! - `XA-04`
//!
//! Architectural surface and owned types (zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//! - Named return aliases: `SystemdLifecycleErrorDomainAdmissionReturn`, `SystemdLifecycleCauseKindAdmissionReturn`, `SystemdSupervisorFailureKindAdmissionReturn`, `SystemdUnitDiagnosticStateAdmissionReturn`, and `SystemdLifecycleErrorTryNewReturn` (`Result<SystemdLifecycleError, SystemdLifecycleErrorConstructionError>`).
//! - Closed error-domain, cause-kind, Linux `systemd` supervisor failure-kind, and unit diagnostic-state identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, SystemdLifecycleErrorIdentifierError>`, delegated by `TryFrom<&str>`), and `std::fmt::Display` writing `self.name()`.
//!   Rationale: error-only identifiers declare zero numeric wire codes because durable settlement outcome records persist only product encodings or observed outside-service settlement facts and never serialize or reconstruct errors.
//!   - `SystemdLifecycleErrorDomain` (`Domain`, `CauseKind`, `SupervisorFailureKind`, `UnitDiagnosticState`; spellings `"domain"`, `"cause_kind"`, `"supervisor_failure_kind"`, `"unit_diagnostic_state"`) typing unknown-spelling boundary refusals without holding domain names as raw strings.
//!   - `SystemdLifecycleCauseKind` (`Supervisor`, `Filesystem`, `IdempotencyStore`, `Declaration`; spellings `"supervisor"`, `"filesystem"`, `"idempotency_store"`, `"declaration"`) classifying `SystemdLifecycleErrorCause` arms for structured diagnostics without `Debug` parsing.
//!   - `SystemdSupervisorFailureKind` (`UnitNotFound`, `UnitAlreadyExists`, `SupervisorUnavailable`, `PrivilegeDenied`, `OperationTimedOut`, `SingleInstanceLockHeld`, `UnitStateTransitionRejected`, `JournalDiagnosticUnavailable`; lowercase snake-case spellings) confining Linux `systemd`, `systemctl`, `journald`, and single-instance lock failures (`SI-06@v2`, `IC-03@v2`) inside a closed vendor-free vocabulary.
//!   - `SystemdUnitDiagnosticState` (`ActiveRunning`, `InactiveDead`, `Activating`, `Deactivating`, `Failed`, `NotLoaded`; lowercase snake-case spellings) summarizing observed Linux `systemd` unit state without leaking D-Bus or `systemctl` types.
//! - Secret-free uniquely owned boundary text-admission error `SystemdLifecycleErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`) enumerating `UnknownIdentifierName { domain: SystemdLifecycleErrorDomain, unrecognized_name: String }` with `Error::source` returning `None`.
//! - Confined supervisor failure record `SystemdSupervisorFailure` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, private fields) constructed infallibly via `SystemdSupervisorFailure::new(params: SystemdSupervisorFailureParams) -> Self` (`SystemdSupervisorFailureParams { pub kind: SystemdSupervisorFailureKind, pub optional_unit_state: Option<SystemdUnitDiagnosticState>, pub optional_exit_code: Option<i32> }`) and exposing `const fn kind(self) -> SystemdSupervisorFailureKind`, `const fn optional_unit_state(self) -> Option<SystemdUnitDiagnosticState>`, and `const fn optional_exit_code(self) -> Option<i32>`.
//! - Non-secret operation and adapter error context over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], and [`lifecycle_port::declaration`]:
//!   - Closed invariant-preserving operation-context sum `SystemdLifecycleOperationContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating:
//!     - `Inspection { operation: LifecycleInspectionOperation, optional_idempotency_key: Option<ExecutionStageIdempotencyKey> }`,
//!     - `UnkeyedMutation { operation: LifecyclePrimaryMutationOperation }`,
//!     - `KeyedMutation { operation: LifecyclePrimaryMutationOperation, idempotency_key: ExecutionStageIdempotencyKey, optional_fencing_token: Option<FencingToken> }`, and
//!     - `SagaCompletion { operation: LifecycleSagaCompletionOperation, idempotency_key: ExecutionStageIdempotencyKey, optional_fencing_token: Option<FencingToken> }`.
//!       Rationale: using `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] excludes `IdempotencyScopeKind::SagaRun` at compile time, and restricting `optional_fencing_token` to keyed mutating and saga-completion arms prevents unanchored fencing tokens on inspections or unkeyed mutations by construction.
//!   - Validated context `SystemdLifecycleErrorContext` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, private fields) constructed infallibly via `SystemdLifecycleErrorContext::new(params: SystemdLifecycleErrorContextParams) -> Self` (`SystemdLifecycleErrorContextParams { pub operation_context: SystemdLifecycleOperationContext, pub optional_privilege_scope: Option<LifecyclePrivilegeScope>, pub optional_lock_scope: Option<LifecycleLockScope>, pub optional_unit_name: Option<LifecycleUnitName> }`).
//!     Exposes `const fn member_identifier(&self) -> LifecycleIdentifier` (`SYSTEMD_DECLARATION_IDENTIFIER`), `const fn host_platform(&self) -> LifecycleHostPlatform` (`SYSTEMD_DECLARATION_HOST_PLATFORM`), `const fn operation(&self) -> LifecycleOperationKind`, `const fn operation_context(&self) -> SystemdLifecycleOperationContext`, `const fn optional_privilege_scope(&self) -> Option<LifecyclePrivilegeScope>`, `const fn optional_lock_scope(&self) -> Option<LifecycleLockScope>`, `optional_unit_name(&self) -> Option<&LifecycleUnitName>`, `const fn optional_idempotency_key(&self) -> Option<ExecutionStageIdempotencyKey>`, and `const fn optional_fencing_token(&self) -> Option<FencingToken>`.
//! - Total inner-family disposition projection functions:
//!   - `pub const fn map_filesystem_disposition(disposition: FilesystemDisposition) -> LifecycleDisposition` mapping `FilesystemDisposition` from [`filesystem_port::error`] (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) one-to-one onto `LifecycleDisposition` from [`lifecycle_port::error`].
//!   - `pub const fn map_idempotency_store_disposition(disposition: IdempotencyStoreDisposition) -> LifecycleDisposition` mapping `IdempotencyStoreDisposition` from [`idempotency_store_port::error`] (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) one-to-one onto `LifecycleDisposition` from [`lifecycle_port::error`].
//! - Owned and borrowed member error causes preserving inner family errors unchanged:
//!   - `SystemdLifecycleErrorCause` (move-only `!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc`) enumerating `Supervisor(SystemdSupervisorFailure)`, `Filesystem(Box<FilesystemError>)`, `IdempotencyStore(Box<IdempotencyStoreError>)`, and `Declaration(Box<LifecycleDeclarationError>)`, exposing `const fn kind(&self) -> SystemdLifecycleCauseKind` and `as_ref(&self) -> SystemdLifecycleErrorCauseRef<'_>`.
//!     Rationale: boxing inner `FilesystemError`, `IdempotencyStoreError`, and `LifecycleDeclarationError` with uniquely owned `Box` keeps `SystemdLifecycleErrorCause` compact alongside `SystemdSupervisorFailure` without `clippy::large_enum_variant` stack inflation while retaining unconditional `PartialEq`, `Eq`, and `Send + Sync + 'static`.
//!   - Borrowed view `SystemdLifecycleErrorCauseRef<'a>` (`Clone`, `Copy`, `Debug`) enumerating `Supervisor(&'a SystemdSupervisorFailure)`, `Filesystem(&'a FilesystemError)`, `IdempotencyStore(&'a IdempotencyStoreError)`, and `Declaration(&'a LifecycleDeclarationError)`, exposing `const fn kind(self) -> SystemdLifecycleCauseKind`.
//! - Closed invariant-preserving error specification, boundary constructor parameters, split record, and construction refusal:
//!   - `SystemdLifecycleErrorSpec` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`) wrapped in `SystemdLifecycleErrorVerifiedParams { pub spec: SystemdLifecycleErrorSpec }`, enumerating:
//!     - `PreCustody { disposition: LifecyclePreCustodyDisposition, context: SystemdLifecycleErrorContext, cause: SystemdLifecycleErrorCause, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`, and
//!     - `PostCustody { disposition: LifecyclePostCustodyDisposition, context: SystemdLifecycleErrorContext, cause: SystemdLifecycleErrorCause }`.
//!       Rationale: partitioning pre-custody and post-custody construction makes attaching an unconsumed `SingleUseLifecycleAuthorizationProduct` to `SettledPostEffectFailure` or `AmbiguousInFlightFailure` unrepresentable in production callers using `SystemdLifecycleError::new`.
//!   - Boundary constructor input `SystemdLifecycleErrorConstructorParams { pub disposition: LifecycleDisposition, pub context: SystemdLifecycleErrorContext, pub cause: SystemdLifecycleErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`, `PartialEq`, `Eq`).
//!   - Move-only split output `SystemdLifecycleErrorSplit { pub error_without_authorization: SystemdLifecycleError, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (`!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`, `PartialEq`, `Eq`).
//!   - Move-only boundary construction refusal `SystemdLifecycleErrorConstructionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Display`, `std::error::Error`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), holding private `disposition: LifecyclePostCustodyDisposition` and non-optional `unconsumed_authorization: SingleUseLifecycleAuthorizationProduct` (guaranteed present because `try_new` refuses only post-custody combinations carrying `Some(authorization)`, preserving single-use move custody even on rejected construction) and exposing `const fn disposition(&self) -> LifecyclePostCustodyDisposition`, `unconsumed_authorization_form(&self) -> LifecycleAuthorizationFormDescriptor`, and consuming `into_unconsumed_authorization(self) -> SingleUseLifecycleAuthorizationProduct`.
//! - Uniquely owned thread-safe member error `SystemdLifecycleError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, private `disposition: LifecycleDisposition`, `context: SystemdLifecycleErrorContext`, `cause: SystemdLifecycleErrorCause`, `unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>`):
//!   - Producers: infallible `SystemdLifecycleError::new(params: SystemdLifecycleErrorVerifiedParams) -> Self` and fallible boundary `SystemdLifecycleError::try_new(params: SystemdLifecycleErrorConstructorParams) -> SystemdLifecycleErrorTryNewReturn`.
//!   - Non-consuming projections: `const fn member_identifier(&self) -> LifecycleIdentifier`, `const fn host_platform(&self) -> LifecycleHostPlatform`, `const fn disposition(&self) -> LifecycleDisposition`, `const fn context(&self) -> &SystemdLifecycleErrorContext`, `const fn operation(&self) -> LifecycleOperationKind`, `const fn cause_kind(&self) -> SystemdLifecycleCauseKind`, `cause(&self) -> SystemdLifecycleErrorCauseRef<'_>`, `supervisor_failure(&self) -> Option<&SystemdSupervisorFailure>`, `filesystem_error(&self) -> Option<&FilesystemError>`, `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, and `declaration_error(&self) -> Option<&LifecycleDeclarationError>`.
//!   - Inner-source downcasting and authorization inspection: `downcast_inner_filesystem_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `downcast_inner_idempotency_store_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn has_unconsumed_authorization(&self) -> bool`, `unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor>`, and `unconsumed_authorization(&self) -> Option<&SingleUseLifecycleAuthorizationProduct>`.
//!   - Consuming single-use extractors and family-error conversion: `into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct>`, `split_unconsumed_authorization(self) -> SystemdLifecycleErrorSplit`, and `into_lifecycle_error(self) -> LifecycleError` (splitting `unconsumed_authorization` onto `LifecycleError`'s outer pre-custody recovery slot while boxing `error_without_authorization` as `LifecycleErrorCause::MemberSource` so callers recover both the unconsumed single-use authorization by move and `&SystemdLifecycleError` by reference via `LifecycleError::downcast_member_source`).
//!   - Equality, diagnostics, and `std::error::Error`: unconditional `PartialEq` and `Eq` (comparing `disposition`, `context`, `cause`, and `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct` equality under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds so production code never creates a raw single-use byte comparison oracle), form-descriptor-only `std::fmt::Debug`, canonical identifier-and-descriptor `std::fmt::Display` (`XA-04`), and `std::error::Error::source` returning `None` on `Supervisor` and `Some(inner)` on `Filesystem`, `IdempotencyStore`, and `Declaration`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders (zero `Default` bounds, zero enum builders on closed sums `SystemdLifecycleOperationContext`, `SystemdLifecycleErrorCause`, and `SystemdLifecycleErrorSpec`): `SystemdSupervisorFailureParamsOverrides` / `build_systemd_supervisor_failure_params` / `build_systemd_supervisor_failure`, `SystemdLifecycleErrorContextParamsOverrides` / `build_systemd_lifecycle_error_context_params` / `build_systemd_lifecycle_error_context`, and `SystemdLifecycleErrorVerifiedParamsOverrides` / `build_systemd_lifecycle_error_verified_params`.
//!     Also provides `SystemdLifecycleErrorConstructorParamsOverrides` / `build_systemd_lifecycle_error_constructor_params` / `build_systemd_lifecycle_error`, `SystemdLifecycleErrorSplitOverrides` / `build_systemd_lifecycle_error_split`, and `SystemdLifecycleErrorConstructionErrorOverrides` / `build_systemd_lifecycle_error_construction_error` (composing builders from [`boundary_wrappers::idempotency_primitives`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], and [`lifecycle_port::declaration`]).
//!   - Implementation files for this unit include `src/error/interface.rs`, `src/error/mock.rs`, `src/error/test.rs`, and `src/error/mod.rs`.
//!
//! Branches (canonical closed-set ordering across all error identifiers, supervisor failure record, operation context, and error context):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `SystemdLifecycleErrorDomain`, `SystemdLifecycleCauseKind`, `SystemdSupervisorFailureKind`, and `SystemdUnitDiagnosticState` via `ALL`, or parameterized records `SystemdSupervisorFailure`, `SystemdLifecycleOperationContext`, and `SystemdLifecycleErrorContext`, are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every unit closed set in strictly ascending declaration order matching `ALL`, and orders parameterized records by variant then carried fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized records order deterministically.
//!
//! Branches (closed-set `name`, `Display`, `try_from_name`, `TryFrom<&str>`, and `SystemdLifecycleErrorIdentifierError`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `SystemdLifecycleErrorDomain`, `SystemdLifecycleCauseKind`, `SystemdSupervisorFailureKind`, or `SystemdUnitDiagnosticState` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the variant's distinct static spelling and writes it verbatim in `Display`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` selects the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice, or the resulting `SystemdLifecycleErrorIdentifierError` is formatted via `Display` or inspected via `Error::source`.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed with `UnknownIdentifierName { domain, unrecognized_name: name.to_owned() }`; `Display::fmt` formats `domain.name()` and `unrecognized_name` with zero raw secrets, and `Error::source` returns `None`.
//!   Dependency: `<Identifier>::name`, `SystemdLifecycleErrorDomain::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Err(SystemdLifecycleErrorIdentifierError::UnknownIdentifierName { domain, unrecognized_name })` with secret-free `Display` and `None` error source.
//!
//! Branches (`map_filesystem_disposition` and `map_idempotency_store_disposition`):
//! - `BRANCH-MAP-FILESYSTEM-DISPOSITION`:
//!   Condition: `map_filesystem_disposition(disposition)` is called with any `FilesystemDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) from [`filesystem_port::error`].
//!   Decision: exhaustive `match` maps each `FilesystemDisposition` variant onto its identically named `LifecycleDisposition` counterpart without degrading or collapsing dispositions (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the matching `LifecycleDisposition` variant.
//! - `BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION`:
//!   Condition: `map_idempotency_store_disposition(disposition)` is called with any `IdempotencyStoreDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) from [`idempotency_store_port::error`].
//!   Decision: exhaustive `match` maps each `IdempotencyStoreDisposition` variant onto its identically named `LifecycleDisposition` counterpart without degrading or collapsing dispositions (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the matching `LifecycleDisposition` variant.
//!
//! Branches (`SystemdSupervisorFailure::new`, accessors, and `Display`):
//! - `BRANCH-SUPERVISOR-FAILURE-NEW-AND-DISPLAY`:
//!   Condition: `SystemdSupervisorFailure::new(params)` is called with any `(kind, optional_unit_state, optional_exit_code)`, or the record is queried via `kind`, `optional_unit_state`, `optional_exit_code`, or formatted via `std::fmt::Display`.
//!   Decision: seals private fields infallibly, returns exact `const` copies from accessors, and formats `Display` strictly from `kind.name()`, optional `unit_state.name()`, and optional numeric `exit_code` with zero OS handles or raw secrets (`SI-06@v2`, `IC-03@v2`, `XA-04`).
//!   Dependency: `SystemdSupervisorFailureKind::name`, `SystemdUnitDiagnosticState::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `SystemdSupervisorFailure`, exact accessor copies, and secret-free `Display` text.
//!
//! Branches (`SystemdLifecycleErrorContext::new`, accessors, and `Display`):
//! - `BRANCH-ERROR-CONTEXT-NEW-AND-PROJECTIONS`:
//!   Condition: `SystemdLifecycleErrorContext::new(params)` is called across any `SystemdLifecycleOperationContext` arm (`Inspection`, `UnkeyedMutation`, `KeyedMutation`, `SagaCompletion`), or the context is queried via its accessors or formatted via `Display`.
//!   Decision: seals private fields infallibly, derives `operation()` by exhaustive `match` widening `LifecycleInspectionOperation`, `LifecyclePrimaryMutationOperation`, or `LifecycleSagaCompletionOperation` via `into_operation_kind()`, projects `member_identifier()` (`SYSTEMD_DECLARATION_IDENTIFIER`) and `host_platform()` (`SYSTEMD_DECLARATION_HOST_PLATFORM`) from [`crate::declaration`], projects `optional_idempotency_key()` and `optional_fencing_token()`, and formats `Display` strictly from canonical `.name()` spellings, validated `LifecycleUnitName`, `ExecutionIdempotencyScopeKind::name`, and `FencingToken::sequence`.
//!   Dependency: `LifecycleInspectionOperation::into_operation_kind`, `LifecyclePrimaryMutationOperation::into_operation_kind`, `LifecycleSagaCompletionOperation::into_operation_kind`, `LifecycleIdentifier::name`, `LifecycleHostPlatform::name`, `LifecycleOperationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, `LifecycleUnitName::as_str`, `ExecutionStageIdempotencyKey::execution_scope_kind`, `ExecutionIdempotencyScopeKind::name`, and `FencingToken::sequence`.
//!   Outcome: returns `SystemdLifecycleErrorContext`, exact sealed projections, and secret-free `Display` text.
//!
//! Branches (`SystemdLifecycleErrorCause` and `SystemdLifecycleErrorCauseRef` projections and `Display`):
//! - `BRANCH-ERROR-CAUSE-PROJECTIONS-AND-DISPLAY`:
//!   Condition: any `SystemdLifecycleErrorCause` variant (`Supervisor`, `Filesystem`, `IdempotencyStore`, `Declaration`) is queried via `kind()` or `as_ref()`, or formatted via `Display`, or `SystemdLifecycleErrorCauseRef` is queried via `kind()`.
//!   Decision: exhaustive `match` maps each arm to its `SystemdLifecycleCauseKind`, borrows its inner value unchanged into `SystemdLifecycleErrorCauseRef`, and formats `Display` by pairing `kind().name()` with the inner record's or preserved family error's `Display` output (`XA-04`).
//!   Dependency: `SystemdLifecycleCauseKind::name`, `SystemdSupervisorFailure::fmt`, `FilesystemError::fmt`, `IdempotencyStoreError::fmt`, and `LifecycleDeclarationError::fmt`.
//!   Outcome: returns exact `SystemdLifecycleCauseKind`, `SystemdLifecycleErrorCauseRef<'_>`, and secret-free `Display` text.
//!
//! Branches (`SystemdLifecycleError::new`):
//! - `BRANCH-ERROR-NEW-PRE-CUSTODY`:
//!   Condition: `SystemdLifecycleError::new(params)` is called with `SystemdLifecycleErrorSpec::PreCustody { disposition, context, cause, unconsumed_authorization }`.
//!   Decision: widens `disposition.into_disposition()` onto `ValueRefusal` or `PreEffectFailure` and moves `context`, `cause`, and `unconsumed_authorization` directly into private fields with zero runtime checks.
//!   Dependency: `LifecyclePreCustodyDisposition::into_disposition` from [`lifecycle_port::error`].
//!   Outcome: returns `SystemdLifecycleError` preserving any unconsumed `SingleUseLifecycleAuthorizationProduct` by move.
//! - `BRANCH-ERROR-NEW-POST-CUSTODY`:
//!   Condition: `SystemdLifecycleError::new(params)` is called with `SystemdLifecycleErrorSpec::PostCustody { disposition, context, cause }`.
//!   Decision: widens `disposition.into_disposition()` onto `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, sets `unconsumed_authorization: None`, and moves `context` and `cause` directly into private fields with zero runtime checks.
//!   Dependency: `LifecyclePostCustodyDisposition::into_disposition` from [`lifecycle_port::error`].
//!   Outcome: returns `SystemdLifecycleError` with `unconsumed_authorization == None`.
//!
//! Branches (`SystemdLifecycleError::try_new` and `SystemdLifecycleErrorConstructionError`):
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED`:
//!   Condition: `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)` and `params.unconsumed_authorization` is `Some(authorization)`.
//!   Decision: refuses attaching an unconsumed single-use authorization to a post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and moves `authorization` unchanged into `SystemdLifecycleErrorConstructionError`.
//!   Dependency: `LifecycleDisposition::into_narrowing` from [`lifecycle_port::error`].
//!   Outcome: returns `Err(SystemdLifecycleErrorConstructionError)` preserving move-only `authorization`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`:
//!   Condition: `params.unconsumed_authorization` is `None`, or `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(_)`.
//!   Decision: admits `(disposition, context, cause, unconsumed_authorization)` directly into private `SystemdLifecycleError` storage by move without copying or consuming single-use wrapper bytes.
//!   Dependency: `LifecycleDisposition::into_narrowing` from [`lifecycle_port::error`].
//!   Outcome: returns `Ok(SystemdLifecycleError)`.
//! - `BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS`:
//!   Condition: `SystemdLifecycleErrorConstructionError` is inspected via `disposition()`, `unconsumed_authorization_form()`, or `Error::source()`, formatted via `Debug` or `Display`, compared under `#[cfg(any(test, feature = "test-support"))]`, or consumed via `into_unconsumed_authorization(self)`.
//!   Decision: returns `LifecyclePostCustodyDisposition`, projects `SingleUseLifecycleAuthorizationProduct::form_descriptor`, returns `None` from `Error::source`, renders form-descriptor-only `Debug` and canonical identifier `Display` without reading single-use nonce bytes, compares `disposition` and constant-time authorization equality in test builds, and moves `SingleUseLifecycleAuthorizationProduct` out intact on `into_unconsumed_authorization`.
//!   Dependency: `LifecyclePostCustodyDisposition::name`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, and `PrincipalIdFormDescriptor::name`.
//!   Outcome: returns sealed metadata, secret-free diagnostics, deterministic test `bool`, or unconsumed `SingleUseLifecycleAuthorizationProduct` by move.
//!
//! Branches (`SystemdLifecycleError` non-consuming projections and inner-source downcasting):
//! - `BRANCH-ERROR-PROJECTIONS`:
//!   Condition: `&SystemdLifecycleError` is queried via `member_identifier`, `host_platform`, `disposition`, `context`, `operation`, `cause_kind`, `cause`, `supervisor_failure`, `filesystem_error`, `idempotency_store_error`, `declaration_error`, `has_unconsumed_authorization`, `unconsumed_authorization_form`, or `unconsumed_authorization`.
//!   Decision: projects sealed context/cause/authorization metadata by copy or shared reference without cloning or consuming single-use custody.
//!   Dependency: `SystemdLifecycleErrorContext::{member_identifier, host_platform, operation}`, `SystemdLifecycleErrorCause::{kind, as_ref}`, and `SingleUseLifecycleAuthorizationProduct::form_descriptor`.
//!   Outcome: returns exact copied or borrowed metadata and typed inner error references.
//! - `BRANCH-ERROR-DOWNCAST-INNER-FILESYSTEM-MATCH`:
//!   Condition: `self.cause` is `SystemdLifecycleErrorCause::Filesystem(fs_err)` and `fs_err.downcast_member_source_ref::<E>()` matches `E`.
//!   Decision: delegates reference downcasting directly to `FilesystemError::downcast_member_source_ref::<E>` from [`filesystem_port::error`] without altering the preserved inner error.
//!   Dependency: `FilesystemError::downcast_member_source_ref` from [`filesystem_port::error`].
//!   Outcome: returns `Some(&E)`.
//! - `BRANCH-ERROR-DOWNCAST-INNER-FILESYSTEM-NONE`:
//!   Condition: `self.cause` is not `Filesystem(_)` or `fs_err.downcast_member_source_ref::<E>()` returns `None`.
//!   Decision: returns `None` when no inner `FilesystemError` or matching concrete source type `E` is held.
//!   Dependency: `FilesystemError::downcast_member_source_ref` from [`filesystem_port::error`].
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-DOWNCAST-INNER-IDEMPOTENCY-STORE-MATCH`:
//!   Condition: `self.cause` is `SystemdLifecycleErrorCause::IdempotencyStore(store_err)` and `store_err.downcast_member_source::<E>()` matches `E`.
//!   Decision: delegates reference downcasting directly to `IdempotencyStoreError::downcast_member_source::<E>` from [`idempotency_store_port::error`] without altering the preserved inner error.
//!   Dependency: `IdempotencyStoreError::downcast_member_source` from [`idempotency_store_port::error`].
//!   Outcome: returns `Some(&E)`.
//! - `BRANCH-ERROR-DOWNCAST-INNER-IDEMPOTENCY-STORE-NONE`:
//!   Condition: `self.cause` is not `IdempotencyStore(_)` or `store_err.downcast_member_source::<E>()` returns `None`.
//!   Decision: returns `None` when no inner `IdempotencyStoreError` or matching concrete source type `E` is held.
//!   Dependency: `IdempotencyStoreError::downcast_member_source` from [`idempotency_store_port::error`].
//!   Outcome: returns `None`.
//!
//! Branches (`SystemdLifecycleError::into_unconsumed_authorization`, `split_unconsumed_authorization`, and `into_lifecycle_error`):
//! - `BRANCH-ERROR-EXTRACT-UNCONSUMED-AUTHORIZATION`:
//!   Condition: `SystemdLifecycleError` is consumed via `into_unconsumed_authorization(self)` (whether `unconsumed_authorization` is `Some(authorization)` or `None`).
//!   Decision: moves `self.unconsumed_authorization` out by value without copying or committing its `SingleUseWrapper`.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseLifecycleAuthorizationProduct>`.
//! - `BRANCH-ERROR-SPLIT-UNCONSUMED-AUTHORIZATION`:
//!   Condition: `SystemdLifecycleError` is consumed via `split_unconsumed_authorization(self)`.
//!   Decision: moves `self.unconsumed_authorization` out into `SystemdLifecycleErrorSplit::unconsumed_authorization` while retaining `disposition`, `context`, and `cause` (with any preserved inner `FilesystemError` or `IdempotencyStoreError`) intact inside `error_without_authorization` (`unconsumed_authorization: None`).
//!   Dependency: none.
//!   Outcome: returns `SystemdLifecycleErrorSplit`.
//! - `BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY`:
//!   Condition: `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(pre_disposition)`.
//!   Decision: splits `unconsumed_authorization` via `self.split_unconsumed_authorization()` and constructs `LifecycleError::new(LifecycleErrorVerifiedParams { spec: LifecycleErrorSpec::PreCustodyMemberSource { disposition: pre_disposition, member_source: Box::new(error_without_authorization), unconsumed_authorization } })`, hoisting single-use custody onto `LifecycleError` while keeping `SystemdLifecycleError` downcastable via `LifecycleError::downcast_member_source`.
//!   Dependency: `LifecycleDisposition::into_narrowing`, `SystemdLifecycleError::split_unconsumed_authorization`, and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` carrying `SystemdLifecycleError` as opaque `MemberSource` and any unconsumed `SingleUseLifecycleAuthorizationProduct` by move.
//! - `BRANCH-ERROR-INTO-LIFECYCLE-ERROR-POST-CUSTODY`:
//!   Condition: `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)`.
//!   Decision: constructs `LifecycleError::new(LifecycleErrorVerifiedParams { spec: LifecycleErrorSpec::PostCustodyMemberSource { disposition: post_disposition, member_source: Box::new(self) } })` with zero single-use authorization attachment.
//!   Dependency: `LifecycleDisposition::into_narrowing` and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` carrying `SystemdLifecycleError` as opaque `MemberSource` and `has_unconsumed_authorization() == false`.
//!
//! Branches (`SystemdLifecycleError` outer `PartialEq`/`Eq`, secret-free `Debug` and `Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`:
//!   Condition: two `SystemdLifecycleError`, `SystemdLifecycleErrorConstructorParams`, or `SystemdLifecycleErrorSplit` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `context`, and `cause` structurally (relying on `FilesystemError` and `IdempotencyStoreError` outer equality), and compares `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds.
//!   Dependency: `SystemdLifecycleErrorContext::eq`, `SystemdLifecycleErrorCause::eq`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, and `#[cfg(any(test, feature = "test-support"))]` `SingleUseLifecycleAuthorizationProduct::eq`.
//!   Outcome: returns `true` when matching under the active build configuration and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`:
//!   Condition: `SystemdLifecycleError` (or `SystemdLifecycleErrorConstructorParams` / `SystemdLifecycleErrorSplit`) is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Debug` emits `disposition`, `context`, `cause`, and `unconsumed_authorization_form` (`Option<LifecycleAuthorizationFormDescriptor>` alone, never raw single-use nonce bytes); `Display` formats `member=systemd`, `platform=linux`, `disposition=<disposition.name()>`, `context=<context>`, `cause=<cause>`, and `unconsumed_authorization` (`none` or canonical closed form-descriptor identifiers) with zero raw secret bytes or insecure bypass text (`XA-04`).
//!   Dependency: `LifecycleDisposition::name`, `SystemdLifecycleErrorContext::fmt`, `SystemdLifecycleErrorCause::fmt`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, and `PrincipalIdFormDescriptor::name`.
//!   Outcome: writes secret-free diagnostic and boundary text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-SUPERVISOR-NONE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `SystemdLifecycleErrorCause::Supervisor(_)`.
//!   Decision: exhaustive `match` reports `None` because Linux `systemd` OS/vendor handles are confined locally.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-STD-SOURCE-INNER-DELEGATE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `Filesystem(err)`, `IdempotencyStore(err)`, or `Declaration(err)`.
//!   Decision: exhaustive `match` returns `Some(err.as_ref())` coerced to `&(dyn std::error::Error + 'static)` preserving the inner error chain unchanged.
//!   Dependency: none.
//!   Outcome: returns `Some(err.as_ref())`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` owned-object builders):
//! - `BRANCH-TEST-SUPPORT-BUILDERS`:
//!   Condition: test or downstream `test-support` caller invokes `build_systemd_supervisor_failure_params`, `build_systemd_supervisor_failure`, `build_systemd_lifecycle_error_context_params`, `build_systemd_lifecycle_error_context`, `build_systemd_lifecycle_error_verified_params`, `build_systemd_lifecycle_error_constructor_params`, `build_systemd_lifecycle_error`, `build_systemd_lifecycle_error_split`, or `build_systemd_lifecycle_error_construction_error` with default or overridden fields.
//!   Decision: supplies deterministic valid defaults composing builders from [`boundary_wrappers::idempotency_primitives`], [`filesystem_port::error`], [`idempotency_store_port::error`], and [`lifecycle_port::declaration`], aligns default `unconsumed_authorization` presence with whether the effective `disposition` admits pre-custody recovery unless explicitly overridden, and constructs real validated values through `new` or `try_new`.
//!   Dependency: `build_execution_stage_idempotency_key`, `build_fencing_token`, `build_lifecycle_unit_name`, `build_single_use_lifecycle_authorization_product`, `SystemdLifecycleError::new`, and `SystemdLifecycleError::try_new`.
//!   Outcome: returns valid owned fixtures and real `SystemdLifecycleError` / `SystemdLifecycleErrorConstructionError` instances ready for equality, inner-source downcasting, and single-use extraction tests.

mod cause_and_params;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod systemd_error;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;

pub use identifiers::{map_filesystem_disposition, map_idempotency_store_disposition};
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
