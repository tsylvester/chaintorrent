//! Uniquely owned thread-safe `ScheduledTaskLifecycleError` confining Windows Task Scheduler supervisor errors locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use lifecycle authorizations by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`lifecycle_port::declaration`], and [`lifecycle_port::error`].
//!
//! This plan-only adapter error folder owns the member-specific failure representation for `adapter-lifecycle-scheduled-task` (`LifecycleIdentifier::ScheduledTask`, `LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::UserPersistent`, `LifecycleLockScope::UserPrincipalSingleInstance` matching [`crate::declaration`]) with zero `Default`, `Arc`, `Rc`, `tracing`, or `unsafe` obligations and zero `bench.rs`.
//! Windows Task Scheduler COM, Win32, XML, and supervisor process handles remain strictly private to the adapter; public failures classify local supervisor faults through a closed application-owned enum, preserve inner `FilesystemError` from [`filesystem_port::error`] and `IdempotencyStoreError` from [`idempotency_store_port::error`] unchanged in `std::error::Error::source` and typed accessors, carry unconsumed move-only `SingleUseLifecycleAuthorizationProduct` values from [`lifecycle_port::declaration`] (backed by `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]) solely on pre-custody dispositions, render strictly secret-free closed identifiers and form descriptors following [`boundary_wrappers::secret_wrapper`] diagnostic rules, and convert infallibly into `LifecycleError` from [`lifecycle_port::error`].
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Closed error-domain, supervisor-failure, failure-source, and inner-port identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, zero `Default`, zero numeric wire codes because durable settlement outcome records in [`boundary_wrappers::idempotency_primitives`] persist only data-only product encodings or observed outside-service facts and never serialize error values), each exposing `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, ScheduledTaskErrorIdentifierError>`, delegated by `TryFrom<&str>`), and `std::fmt::Display` writing `self.name()`:
//!   - `ScheduledTaskErrorDomain` (`ScheduledTaskErrorDomainAdmissionReturn`; `Domain`, `SupervisorFailureKind`, `FailureSourceKind`, `InnerPortKind`; spellings `"domain"`, `"supervisor_failure_kind"`, `"failure_source_kind"`, `"inner_port_kind"`) typing unknown-spelling boundary refusals without holding domain names as raw strings.
//!   - `ScheduledTaskSupervisorFailureKind` (`ScheduledTaskSupervisorFailureKindAdmissionReturn`; `TaskDefinitionRejected`, `PrivilegeScopeDenied`, `LockContention`, `TaskNotRegistered`, `SupervisorUnavailable`, `SupervisorDeadlineElapsed`, `SupervisorProtocolFault`, `PostEffectStateDivergence`; canonical lowercase snake-case spellings `"task_definition_rejected"`, `"privilege_scope_denied"`, `"lock_contention"`, `"task_not_registered"`, `"supervisor_unavailable"`, `"supervisor_deadline_elapsed"`, `"supervisor_protocol_fault"`, `"post_effect_state_divergence"`) classifying local Windows Task Scheduler faults without exposing vendor handles, `HRESULT` codes, or raw OS error strings.
//!   - `ScheduledTaskFailureSourceKind` (`ScheduledTaskFailureSourceKindAdmissionReturn`; `Supervisor`, `Filesystem`, `IdempotencyStore`; spellings `"supervisor"`, `"filesystem"`, `"idempotency_store"`) classifying whether the failure originated in the local Windows Task Scheduler supervisor, inner `filesystem-port`, or inner `idempotency-store-port`.
//!   - `ScheduledTaskInnerPortKind` (`ScheduledTaskInnerPortKindAdmissionReturn`; `Filesystem`, `IdempotencyStore`; spellings `"filesystem"`, `"idempotency_store"`) naming the inner port family whose error is preserved unchanged.
//! - Secret-free uniquely owned boundary text-admission error `ScheduledTaskErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `Error::source` returning `None`) enumerating `UnknownIdentifierName { domain: ScheduledTaskErrorDomain, unrecognized_name: String }`.
//! - Closed member error cause `ScheduledTaskErrorCause` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, descriptor-only `Debug`, secret-free `Display`, unconditional `PartialEq` and `Eq`):
//!   - `Supervisor { failure_kind: ScheduledTaskSupervisorFailureKind }` — local Windows Task Scheduler failure confined to a closed identifier.
//!   - `Filesystem(Box<FilesystemError>)` — inner `FilesystemError` from [`filesystem_port::error`] (carrying validated `FilesystemHolderScope`, `FilesystemOperationKind`, and `FilesystemIdentifier` context from [`filesystem_port::declaration`] alongside `StageIdempotencyKey` and `FencingToken` context from [`boundary_wrappers::idempotency_primitives`]) preserved unchanged via uniquely owned `Box`.
//!   - `IdempotencyStore(Box<IdempotencyStoreError>)` — inner `IdempotencyStoreError` from [`idempotency_store_port::error`] (carrying `IdempotencyStoreOperationKind`, `IdempotencyStoreIdentifier`, and `IdempotencyNamespace` context from [`idempotency_store_port::declaration`] alongside data-only settlement records from [`boundary_wrappers::idempotency_primitives`]) preserved unchanged via uniquely owned `Box`.
//!   - Exposes `const fn source_kind(&self) -> ScheduledTaskFailureSourceKind`, `const fn supervisor_failure_kind(&self) -> Option<ScheduledTaskSupervisorFailureKind>`, `filesystem_error(&self) -> Option<&FilesystemError>`, and `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`.
//! - Closed invariant-preserving error specification, boundary constructor parameters, decomposition records, and construction-invariant refusal:
//!   - `ScheduledTaskErrorSpec` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, descriptor-only `Debug`) wrapped in `ScheduledTaskErrorVerifiedParams { pub operation: LifecycleOperationKind, pub spec: ScheduledTaskErrorSpec }`, enumerating:
//!     - `PreCustodySupervisor { disposition: LifecyclePreCustodyDisposition, failure_kind: ScheduledTaskSupervisorFailureKind, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`,
//!     - `PostCustodySupervisor { disposition: LifecyclePostCustodyDisposition, failure_kind: ScheduledTaskSupervisorFailureKind }`,
//!     - `PreCustodyFilesystem { disposition: LifecyclePreCustodyDisposition, error: Box<FilesystemError>, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`,
//!     - `PostCustodyFilesystem { disposition: LifecyclePostCustodyDisposition, error: Box<FilesystemError> }`,
//!     - `PreCustodyIdempotencyStore { disposition: LifecyclePreCustodyDisposition, error: Box<IdempotencyStoreError>, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`, and
//!     - `PostCustodyIdempotencyStore { disposition: LifecyclePostCustodyDisposition, error: Box<IdempotencyStoreError> }`.
//!
//!     Makes attaching an unconsumed `SingleUseLifecycleAuthorizationProduct` to a post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) unrepresentable at compile time in production callers invoking `ScheduledTaskLifecycleError::new`, because custody has already entered the durable idempotency store once a mutation is in flight or settled.
//!   - Boundary constructor input `ScheduledTaskErrorConstructorParams { pub operation: LifecycleOperationKind, pub disposition: LifecycleDisposition, pub cause: ScheduledTaskErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`, full consuming decomposition `ScheduledTaskLifecycleErrorParts { pub operation: LifecycleOperationKind, pub disposition: LifecycleDisposition, pub cause: ScheduledTaskErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`, and split decomposition `ScheduledTaskLifecycleErrorSplit { pub error_without_authorization: ScheduledTaskLifecycleError, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (each move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - Move-only boundary construction refusal `ScheduledTaskErrorConstructionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Display`, `std::error::Error`, descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) and its consuming parts `ScheduledTaskErrorConstructionErrorParts { pub post_custody_disposition: LifecyclePostCustodyDisposition, pub operation: LifecycleOperationKind, pub cause: ScheduledTaskErrorCause, pub unconsumed_authorization: SingleUseLifecycleAuthorizationProduct }`:
//!     Holds private `post_custody_disposition`, `operation`, `cause`, and non-optional `unconsumed_authorization: SingleUseLifecycleAuthorizationProduct` (guaranteed present because `ScheduledTaskLifecycleError::try_new` refuses only post-custody dispositions paired with `Some(authorization)`), preserving single-use move custody and inner errors intact even on rejected construction; exposes `const fn post_custody_disposition(&self) -> LifecyclePostCustodyDisposition`, `const fn operation(&self) -> LifecycleOperationKind`, `cause(&self) -> &ScheduledTaskErrorCause`, `unconsumed_authorization_form(&self) -> LifecycleAuthorizationFormDescriptor`, `into_unconsumed_authorization(self) -> SingleUseLifecycleAuthorizationProduct`, and `into_parts(self) -> ScheduledTaskErrorConstructionErrorParts`.
//! - Uniquely owned thread-safe adapter member error `ScheduledTaskLifecycleError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Default`, zero `Arc` or `Rc`, keeping private `operation: LifecycleOperationKind`, `disposition: LifecycleDisposition`, `cause: ScheduledTaskErrorCause`, and `unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>`):
//!   - Constructors: infallible `ScheduledTaskLifecycleError::new(params: ScheduledTaskErrorVerifiedParams) -> Self` (exhaustive `match` with zero runtime checks, panics, or defaults) and fallible boundary `ScheduledTaskLifecycleError::try_new(params: ScheduledTaskErrorConstructorParams) -> ScheduledTaskLifecycleErrorTryNewReturn` (`Result<ScheduledTaskLifecycleError, ScheduledTaskErrorConstructionError>`).
//!   - Non-consuming identity and cause projections: `const fn identifier(&self) -> LifecycleIdentifier` (`LifecycleIdentifier::ScheduledTask`), `const fn host_platform(&self) -> LifecycleHostPlatform` (`LifecycleHostPlatform::Windows`), `const fn privilege_scope(&self) -> LifecyclePrivilegeScope` (`LifecyclePrivilegeScope::UserPersistent`), `const fn lock_scope(&self) -> LifecycleLockScope` (`LifecycleLockScope::UserPrincipalSingleInstance`), `const fn operation(&self) -> LifecycleOperationKind`, `const fn disposition(&self) -> LifecycleDisposition`, `const fn source_kind(&self) -> ScheduledTaskFailureSourceKind`, `cause(&self) -> &ScheduledTaskErrorCause`, `const fn supervisor_failure_kind(&self) -> Option<ScheduledTaskSupervisorFailureKind>`, `filesystem_error(&self) -> Option<&FilesystemError>`, and `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`.
//!   - Non-consuming authorization projections: `const fn has_unconsumed_authorization(&self) -> bool`, `unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor>`, and `unconsumed_authorization(&self) -> Option<&SingleUseLifecycleAuthorizationProduct>`.
//!   - Consuming extractors and family-error conversion: `into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct>`, `into_parts(self) -> ScheduledTaskLifecycleErrorParts`, `split_unconsumed_authorization(self) -> ScheduledTaskLifecycleErrorSplit`, and `into_lifecycle_error(self) -> LifecycleError` (hoisting any pre-custody `unconsumed_authorization` into `LifecycleError` while carrying the remaining `ScheduledTaskLifecycleError` unchanged as `LifecycleError`'s uniquely owned opaque `MemberSource`).
//!   - Trait implementations: unconditional `PartialEq` and `Eq` (comparing `operation`, `disposition`, `cause` structurally, and `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds so production code never exposes a secret-comparison oracle), form-descriptor-only `std::fmt::Debug`, secret-free bypass-free `XA-04` `std::fmt::Display`, and `std::error::Error::source` returning `None` on `Supervisor` and `Some(inner.as_ref())` on `Filesystem` and `IdempotencyStore`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for every struct and owned error type: `ScheduledTaskErrorVerifiedParamsOverrides` / `build_scheduled_task_error_verified_params`, `ScheduledTaskErrorConstructorParamsOverrides` / `build_scheduled_task_error_constructor_params`, `ScheduledTaskLifecycleErrorPartsOverrides` / `build_scheduled_task_lifecycle_error_parts`, `ScheduledTaskLifecycleErrorSplitOverrides` / `build_scheduled_task_lifecycle_error_split`, `ScheduledTaskErrorConstructionErrorPartsOverrides` / `build_scheduled_task_error_construction_error_parts`, `build_scheduled_task_lifecycle_error`, and `build_scheduled_task_error_construction_error`, delegating defaults to `build_single_use_lifecycle_authorization_product` ([`lifecycle_port::declaration`]), `build_filesystem_error` ([`filesystem_port::error`]), and `build_idempotency_store_error` ([`idempotency_store_port::error`]).
//!
//! Branches (canonical closed-set ordering across all adapter error identifiers):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `ScheduledTaskErrorDomain`, `ScheduledTaskSupervisorFailureKind`, `ScheduledTaskFailureSourceKind`, and `ScheduledTaskInnerPortKind` via `ALL` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending declaration order matching `ALL`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (closed-set `name`, `try_from_name`, `Display`, and `ScheduledTaskErrorIdentifierError` across all adapter error identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `ScheduledTaskErrorDomain`, `ScheduledTaskSupervisorFailureKind`, `ScheduledTaskFailureSourceKind`, or `ScheduledTaskInnerPortKind` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the variant's distinct static spelling and writes it verbatim in `Display`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice, or the resulting `ScheduledTaskErrorIdentifierError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed with `UnknownIdentifierName { domain, unrecognized_name: name.to_owned() }`; `Display::fmt` formats `domain.name()` and `unrecognized_name` with zero raw secrets, and `Error::source` returns `None`.
//!   Dependency: `<Identifier>::name`, `ScheduledTaskErrorDomain::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Err(ScheduledTaskErrorIdentifierError::UnknownIdentifierName { domain, unrecognized_name })` with secret-free `Display` and `None` error source.
//!
//! Branches (`ScheduledTaskErrorCause` projections, equality, `Debug`, and `Display`):
//! - `BRANCH-CAUSE-PROJECTIONS-AND-DIAGNOSTICS`:
//!   Condition: `ScheduledTaskErrorCause` (`Supervisor`, `Filesystem`, or `IdempotencyStore`) is queried via `source_kind`, `supervisor_failure_kind`, `filesystem_error`, or `idempotency_store_error`, compared via `PartialEq::eq`, or formatted via `Debug` or `Display`.
//!   Decision: exhaustive `match` maps each arm to its `ScheduledTaskFailureSourceKind` and optional typed reference (`Some(failure_kind)` on `Supervisor`, `Some(err.as_ref())` on `Filesystem` or `IdempotencyStore`, `None` on non-matching arms), compares same-arm payloads structurally (delegating to `FilesystemError::eq` and `IdempotencyStoreError::eq`), and formats `Display` strictly from `ScheduledTaskSupervisorFailureKind::name` or the inner error's secret-free `Display`.
//!   Dependency: `ScheduledTaskSupervisorFailureKind::name`, `FilesystemError::{eq, fmt}`, and `IdempotencyStoreError::{eq, fmt}`.
//!   Outcome: returns exact closed projections, deterministic equality, and secret-free diagnostic text.
//!
//! Branches (`ScheduledTaskLifecycleError::new`):
//! - `BRANCH-ERROR-NEW-VERIFIED`:
//!   Condition: `ScheduledTaskLifecycleError::new(params)` is called with any closed `ScheduledTaskErrorSpec` variant (`PreCustodySupervisor`, `PostCustodySupervisor`, `PreCustodyFilesystem`, `PostCustodyFilesystem`, `PreCustodyIdempotencyStore`, or `PostCustodyIdempotencyStore`).
//!   Decision: one exhaustive `match` widens `LifecyclePreCustodyDisposition` or `LifecyclePostCustodyDisposition` via `into_disposition` from [`lifecycle_port::error`], assembles `ScheduledTaskErrorCause` preserving any inner `FilesystemError` or `IdempotencyStoreError` unchanged, retains `unconsumed_authorization` by move on pre-custody arms, and sets `unconsumed_authorization: None` on post-custody arms with zero runtime checks, panics, or backfilled defaults.
//!   Dependency: `LifecyclePreCustodyDisposition::into_disposition` and `LifecyclePostCustodyDisposition::into_disposition` from [`lifecycle_port::error`].
//!   Outcome: returns `ScheduledTaskLifecycleError` sealing private `(operation, disposition, cause, unconsumed_authorization)`.
//!
//! Branches (`ScheduledTaskLifecycleError::try_new` and `ScheduledTaskErrorConstructionError`):
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED`:
//!   Condition: `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)` and `params.unconsumed_authorization` is `Some(authorization)`.
//!   Decision: refuses attachment of an unconsumed single-use lifecycle authorization to a post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and moves `post_disposition`, `params.operation`, `params.cause`, and `authorization` unchanged into `ScheduledTaskErrorConstructionError`.
//!   Dependency: `LifecycleDisposition::into_narrowing` from [`lifecycle_port::error`].
//!   Outcome: returns `Err(ScheduledTaskErrorConstructionError)` preserving move-only `authorization` and any inner error intact.
//! - `BRANCH-ERROR-TRY-NEW-VALID`:
//!   Condition: `params.unconsumed_authorization` is `None`, or `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(_)`.
//!   Decision: admits validated `(operation, disposition, cause, unconsumed_authorization)` into private `ScheduledTaskLifecycleError` fields by move without copying or consuming single-use wrapper bytes.
//!   Dependency: `LifecycleDisposition::into_narrowing` from [`lifecycle_port::error`].
//!   Outcome: returns `Ok(ScheduledTaskLifecycleError)`.
//! - `BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS`:
//!   Condition: `ScheduledTaskErrorConstructionError` is inspected via `post_custody_disposition`, `operation`, `cause`, `unconsumed_authorization_form`, or `Error::source`, formatted via `Debug` or `Display`, compared under `#[cfg(any(test, feature = "test-support"))]`, or consumed via `into_unconsumed_authorization` or `into_parts`.
//!   Decision: accessors return `LifecyclePostCustodyDisposition`, `LifecycleOperationKind`, `&ScheduledTaskErrorCause`, and `SingleUseLifecycleAuthorizationProduct::form_descriptor`; `Error::source` delegates to `Some(inner)` when `cause` holds `Filesystem` or `IdempotencyStore` and `None` on `Supervisor`; `Debug` and `Display` render canonical identifiers and closed form descriptors alone without reading single-use nonce bytes; test equality compares all fields using constant-time `SingleUseLifecycleAuthorizationProduct` equality; and consuming extractors move out `SingleUseLifecycleAuthorizationProduct` (or all fields in `ScheduledTaskErrorConstructionErrorParts`) intact.
//!   Dependency: `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecyclePostCustodyDisposition::name`, `LifecycleOperationKind::name`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, and `PrincipalIdFormDescriptor::name`.
//!   Outcome: returns exact metadata, descriptor-only diagnostics, inner error source where present, deterministic test equality, or unconsumed `SingleUseLifecycleAuthorizationProduct` by move.
//!
//! Branches (`ScheduledTaskLifecycleError` projections, single-use extraction, splitting, and `into_lifecycle_error`):
//! - `BRANCH-ERROR-PROJECTIONS`:
//!   Condition: `&ScheduledTaskLifecycleError` is queried via `identifier`, `host_platform`, `privilege_scope`, `lock_scope`, `operation`, `disposition`, `source_kind`, `cause`, `supervisor_failure_kind`, `filesystem_error`, `idempotency_store_error`, `has_unconsumed_authorization`, `unconsumed_authorization_form`, or `unconsumed_authorization`.
//!   Decision: returns fixed Windows Task Scheduler identity constants (`LifecycleIdentifier::ScheduledTask`, `LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::UserPersistent`, `LifecycleLockScope::UserPrincipalSingleInstance`), copies `operation`, `disposition`, and `source_kind`, borrows `cause` and optional inner `FilesystemError` or `IdempotencyStoreError` unchanged, and borrows authorization presence, `LifecycleAuthorizationFormDescriptor`, or `&SingleUseLifecycleAuthorizationProduct` without consuming single-use custody.
//!   Dependency: `ScheduledTaskErrorCause::{source_kind, supervisor_failure_kind, filesystem_error, idempotency_store_error}` and `SingleUseLifecycleAuthorizationProduct::form_descriptor`.
//!   Outcome: returns exact copied or borrowed metadata with zero cloning or consumption.
//! - `BRANCH-ERROR-EXTRACT-AND-SPLIT-AUTHORIZATION`:
//!   Condition: `ScheduledTaskLifecycleError` is consumed via `into_unconsumed_authorization(self)`, `into_parts(self)`, or `split_unconsumed_authorization(self)` (whether `unconsumed_authorization` is `Some(authorization)` on a pre-custody error or `None` on an authorization-free or post-custody error).
//!   Decision: moves `self.unconsumed_authorization` out by value without copying or committing the underlying `SingleUseWrapper`, leaving `error_without_authorization` with `unconsumed_authorization: None` and identical `(operation, disposition, cause)` on `split_unconsumed_authorization`.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseLifecycleAuthorizationProduct>`, `ScheduledTaskLifecycleErrorParts`, or `ScheduledTaskLifecycleErrorSplit`.
//! - `BRANCH-INTO-LIFECYCLE-ERROR-PRE-CUSTODY`:
//!   Condition: `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(pre_disposition)` when `into_lifecycle_error(self)` is called.
//!   Decision: splits `self` via `split_unconsumed_authorization`, boxes `error_without_authorization` unchanged as the uniquely owned opaque `MemberSource`, and passes `(pre_disposition, member_source, unconsumed_authorization)` to infallible `LifecycleError::new` under `LifecycleErrorSpec::PreCustodyMemberSource`.
//!   Dependency: `ScheduledTaskLifecycleError::split_unconsumed_authorization`, `LifecycleDisposition::into_narrowing`, and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` whose `disposition()` equals `pre_disposition.into_disposition()`, whose `downcast_member_source::<ScheduledTaskLifecycleError>()` recovers `&ScheduledTaskLifecycleError` intact with inner error chain preserved, and whose `into_unconsumed_authorization()` recovers any unconsumed `SingleUseLifecycleAuthorizationProduct` by move.
//! - `BRANCH-INTO-LIFECYCLE-ERROR-POST-CUSTODY`:
//!   Condition: `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)` when `into_lifecycle_error(self)` is called.
//!   Decision: boxes `self` (whose `unconsumed_authorization` is guaranteed `None` by invariant) unchanged as the uniquely owned opaque `MemberSource` and passes `(post_disposition, member_source)` to infallible `LifecycleError::new` under `LifecycleErrorSpec::PostCustodyMemberSource`.
//!   Dependency: `LifecycleDisposition::into_narrowing` and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` whose `disposition()` equals `post_disposition.into_disposition()`, whose `has_unconsumed_authorization()` is `false`, and whose `downcast_member_source::<ScheduledTaskLifecycleError>()` recovers `&ScheduledTaskLifecycleError` intact.
//!
//! Branches (`ScheduledTaskLifecycleError` `PartialEq`/`Eq`, `Debug`, `Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-EQUALITY`:
//!   Condition: two `ScheduledTaskLifecycleError` instances (or `#[cfg(any(test, feature = "test-support"))]` `ScheduledTaskErrorConstructorParams`, `ScheduledTaskLifecycleErrorParts`, or `ScheduledTaskLifecycleErrorSplit` instances) are compared via `PartialEq::eq`.
//!   Decision: compares `operation`, `disposition`, and `cause` structurally, and compares `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds.
//!   Dependency: `ScheduledTaskErrorCause::eq`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, and `#[cfg(any(test, feature = "test-support"))]` `SingleUseLifecycleAuthorizationProduct::eq`.
//!   Outcome: returns `true` when all compared fields match under the active build configuration and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`:
//!   Condition: `ScheduledTaskLifecycleError` is formatted via `std::fmt::Debug` or `std::fmt::Display` (or parameter/parts structs are formatted via `std::fmt::Debug`).
//!   Decision: `Debug` renders `identifier`, `operation`, `disposition`, `cause`, and `unconsumed_authorization_form` (`Option<LifecycleAuthorizationFormDescriptor>` alone, never raw single-use nonce bytes); `Display` formats `adapter=scheduled_task`, `operation=<operation.name()>`, `disposition=<disposition.name()>`, `source=<source_kind.name()>(...)` (delegating to `ScheduledTaskSupervisorFailureKind::name`, `FilesystemError::fmt`, or `IdempotencyStoreError::fmt`), and `unconsumed_authorization` (`none` or `<authorization_kind.name()>:<privilege_scope.name()>:<lock_scope.name()>:<principal_id_form.name()>`).
//!   Dependency: `LifecycleIdentifier::name`, `LifecycleOperationKind::name`, `LifecycleDisposition::name`, `ScheduledTaskFailureSourceKind::name`, `ScheduledTaskErrorCause::fmt`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, and `PrincipalIdFormDescriptor::name`.
//!   Outcome: writes secret-free, bypass-free `XA-04` boundary diagnostics and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-SUPERVISOR-NONE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `ScheduledTaskErrorCause::Supervisor { .. }`.
//!   Decision: exhaustive `match` reports zero inner port error source for local Windows Task Scheduler supervisor faults.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-STD-SOURCE-INNER-PORT-DELEGATE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `ScheduledTaskErrorCause::Filesystem(err)` or `ScheduledTaskErrorCause::IdempotencyStore(err)`.
//!   Decision: exhaustive `match` coerces `err.as_ref()` to `&(dyn std::error::Error + 'static)` without wrapping, cloning, or altering the inner port error.
//!   Dependency: none.
//!   Outcome: returns `Some(err.as_ref())` recoverable by reference via `downcast_ref::<FilesystemError>()` or `downcast_ref::<IdempotencyStoreError>()`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` owned-object builders):
//! - `BRANCH-TEST-SUPPORT-BUILDERS`:
//!   Condition: test or downstream `test-support` caller invokes `build_scheduled_task_error_verified_params`, `build_scheduled_task_error_constructor_params`, `build_scheduled_task_lifecycle_error_parts`, `build_scheduled_task_lifecycle_error_split`, `build_scheduled_task_error_construction_error_parts`, `build_scheduled_task_lifecycle_error`, or `build_scheduled_task_error_construction_error` with default or overridden fields.
//!   Decision: supplies deterministic valid defaults composing `build_single_use_lifecycle_authorization_product` ([`lifecycle_port::declaration`]), `build_filesystem_error` ([`filesystem_port::error`]), and `build_idempotency_store_error` ([`idempotency_store_port::error`]), aligns default `unconsumed_authorization` presence with whether the effective `disposition` admits pre-custody recovery unless explicitly overridden, and constructs real validated `ScheduledTaskLifecycleError` and `ScheduledTaskErrorConstructionError` instances through `ScheduledTaskLifecycleError::try_new`.
//!   Dependency: `build_single_use_lifecycle_authorization_product`, `build_filesystem_error`, `build_idempotency_store_error`, and `ScheduledTaskLifecycleError::try_new`.
//!   Outcome: returns valid owned fixtures and real `ScheduledTaskLifecycleError` / `ScheduledTaskErrorConstructionError` instances ready for whole-error equality, inner-error downcasting, `LifecycleError` conversion, and single-use extraction assertions.

mod cause_and_parts;
mod error_impl;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_lifecycle_error;

pub use self::interface::{
    ScheduledTaskErrorCause, ScheduledTaskErrorConstructionError,
    ScheduledTaskErrorConstructionErrorParts, ScheduledTaskErrorConstructorParams,
    ScheduledTaskErrorDomain, ScheduledTaskErrorDomainAdmissionReturn,
    ScheduledTaskErrorIdentifierError, ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams,
    ScheduledTaskFailureSourceKind, ScheduledTaskFailureSourceKindAdmissionReturn,
    ScheduledTaskInnerPortKind, ScheduledTaskInnerPortKindAdmissionReturn,
    ScheduledTaskLifecycleError, ScheduledTaskLifecycleErrorParts,
    ScheduledTaskLifecycleErrorSplit, ScheduledTaskLifecycleErrorTryNewReturn,
    ScheduledTaskSupervisorFailureKind, ScheduledTaskSupervisorFailureKindAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ScheduledTaskErrorConstructionErrorPartsOverrides,
    ScheduledTaskErrorConstructorParamsOverrides, ScheduledTaskErrorVerifiedParamsOverrides,
    ScheduledTaskLifecycleErrorPartsOverrides, ScheduledTaskLifecycleErrorSplitOverrides,
    build_scheduled_task_error_construction_error,
    build_scheduled_task_error_construction_error_parts,
    build_scheduled_task_error_constructor_params, build_scheduled_task_error_verified_params,
    build_scheduled_task_lifecycle_error, build_scheduled_task_lifecycle_error_parts,
    build_scheduled_task_lifecycle_error_split,
};
