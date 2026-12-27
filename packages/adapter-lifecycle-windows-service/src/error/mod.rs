//! Thread-safe `WindowsServiceLifecycleError` confining Windows Service Control Manager (SCM), Event Log, and service-binary supervisor errors locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use lifecycle authorizations by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`lifecycle_port::declaration`], and [`lifecycle_port::error`].
//!
//! This folder sits directly above [`crate::declaration`] inside `adapter-lifecycle-windows-service` with zero public Win32 `SC_HANDLE`, `HRESULT`, `WIN32_ERROR`, or OS supervisor handle types, and defines the adapter's uniquely owned, thread-safe (`Send + Sync + 'static`, `!Clone`, `!Copy`, zero `Arc` or `Rc`) member error carried inside `LifecycleErrorCause::MemberSource` from [`lifecycle_port::error`].
//! Every failure binds strictly to `LifecycleIdentifier::WindowsService`, `LifecycleHostPlatform::Windows`, and `LifecyclePrivilegeScope::SystemElevated` from [`lifecycle_port::declaration`], aligns crash-repetition posture with `WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS` and `WINDOWS_SERVICE_LIFECYCLE_FINALITY_PROFILE` from [`crate::declaration`], and preserves inner `FilesystemError` (from [`filesystem_port::error`] over [`filesystem_port::declaration`]) and `IdempotencyStoreError` (from [`idempotency_store_port::error`] over [`idempotency_store_port::declaration`]) unchanged for both `std::error::Error::source` chaining and typed reference access.
//! Unconsumed move-only `SingleUseLifecycleAuthorizationProduct` inputs from [`lifecycle_port::declaration`] (backed by `SingleUseWrapper` and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] and durable custody primitives from [`boundary_wrappers::idempotency_primitives`]) are carried by move solely on pre-custody `LifecycleDisposition::ValueRefusal` and `LifecycleDisposition::PreEffectFailure` outcomes, omitted by construction on post-custody `SettledPostEffectFailure` and `AmbiguousInFlightFailure` outcomes, and rendered strictly as closed form descriptors and canonical identifiers following [`boundary_wrappers::secret_wrapper`] diagnostic safety.
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//! - `XA-04`
//!
//! Architectural surface and owned types (zero production `Default` impls and zero shared variant prefix or suffix across closed enums):
//! - Closed error-domain, supervisor-failure, and cause-category identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, WindowsServiceErrorIdentifierError>`, delegated by `TryFrom<&str>`), and `std::fmt::Display` writing `self.name()` (declaring zero numeric error codes because durable settlement outcome records in [`boundary_wrappers::idempotency_primitives`] persist only data-only product encodings or observed settlement facts):
//!   - `WindowsServiceErrorDomain` (`WindowsServiceErrorDomainAdmissionReturn`; `Domain`, `SupervisorFailure`, `CauseCategory`; spellings `"domain"`, `"supervisor_failure"`, `"cause_category"`) typing unknown-spelling boundary refusals without holding domain names as raw strings.
//!   - `WindowsServiceSupervisorFailureKind` (`WindowsServiceSupervisorFailureKindAdmissionReturn`; `ScmAccessDenied`, `ScmDatabaseLocked`, `ServiceNotInstalled`, `ServiceAlreadyExists`, `ServiceMarkedForDeletion`, `BinaryPathPolicyViolation`, `SingleInstanceLockContention`, `ControlDispatchTimedOut`, `ServiceTransitionFailed`, `EventLogUnavailable`, `SupervisorProtocolFault`; canonical lowercase snake-case spellings) classifying local Windows SCM, Event Log, and service-binary supervisor failures without exposing Win32 handles or vendor error types.
//!     Rationale: keeping a closed family-adapter enum over local Windows SCM and Event Log fault classes lets `adapter` map OS failures deterministically onto `LifecycleDisposition` and `Display` without leaking platform-specific Win32 crates across the package boundary.
//!   - `WindowsServiceErrorCauseKind` (`WindowsServiceErrorCauseKindAdmissionReturn`; `Supervisor`, `Filesystem`, `IdempotencyStore`; spellings `"supervisor"`, `"filesystem"`, `"idempotency_store"`) classifying the member error's closed cause arm for secret-free diagnostics and structured instrumentation.
//! - Secret-free uniquely owned boundary text-admission error `WindowsServiceErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `UnknownIdentifierName { domain: WindowsServiceErrorDomain, unrecognized_name: String }`.
//! - Total inner-disposition mappings (`const fn`):
//!   - `map_filesystem_disposition(disposition: FilesystemDisposition) -> LifecycleDisposition` mapping `FilesystemDisposition` from [`filesystem_port::error`] onto the matching `LifecycleDisposition` from [`lifecycle_port::error`].
//!   - `map_idempotency_store_disposition(disposition: IdempotencyStoreDisposition) -> LifecycleDisposition` mapping `IdempotencyStoreDisposition` from [`idempotency_store_port::error`] onto the matching `LifecycleDisposition` from [`lifecycle_port::error`].
//! - Closed owned cause sum `WindowsServiceErrorCause` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc` or `Rc`) and borrowed view `WindowsServiceErrorCauseRef<'a>` (`Clone`, `Copy`, `Debug`):
//!   - `WindowsServiceErrorCause`:
//!     - `Supervisor { failure_kind: WindowsServiceSupervisorFailureKind, win32_status_code: Option<u32> }` carrying the closed supervisor failure kind and an optional secret-free numeric Win32 status code (never a raw Win32 handle or vendor error type);
//!     - `Filesystem(Box<FilesystemError>)` carrying the inner `FilesystemError` from [`filesystem_port::error`] unchanged;
//!     - `IdempotencyStore(Box<IdempotencyStoreError>)` carrying the inner `IdempotencyStoreError` from [`idempotency_store_port::error`] unchanged.
//!       Rationale: boxing `FilesystemError` and `IdempotencyStoreError` via uniquely owned `Box` keeps `WindowsServiceErrorCause` compact alongside `Supervisor` without reference sharing (`Arc`/`Rc`).
//!   - `WindowsServiceErrorCauseRef<'a>`: `Supervisor { failure_kind: WindowsServiceSupervisorFailureKind, win32_status_code: Option<u32> }`, `Filesystem(&'a FilesystemError)`, `IdempotencyStore(&'a IdempotencyStoreError)`.
//!   - Both expose `const fn kind(&self) -> WindowsServiceErrorCauseKind`, and `WindowsServiceErrorCause` exposes `as_ref(&self) -> WindowsServiceErrorCauseRef<'_>`.
//! - Closed invariant-preserving specification, boundary constructor parameters, split record, and move-preserving construction refusal:
//!   - `WindowsServiceLifecycleErrorSpec` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`) wrapped in `WindowsServiceLifecycleErrorVerifiedParams { pub spec: WindowsServiceLifecycleErrorSpec }`, enumerating:
//!     - `PreCustodySupervisor { operation: LifecycleOperationKind, disposition: LifecyclePreCustodyDisposition, failure_kind: WindowsServiceSupervisorFailureKind, win32_status_code: Option<u32>, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`,
//!     - `PostCustodySupervisor { operation: LifecycleOperationKind, disposition: LifecyclePostCustodyDisposition, failure_kind: WindowsServiceSupervisorFailureKind, win32_status_code: Option<u32> }`,
//!     - `InnerFilesystem { operation: LifecycleOperationKind, source: Box<FilesystemError> }`, and
//!     - `InnerIdempotencyStore { operation: LifecycleOperationKind, source: Box<IdempotencyStoreError> }`.
//!       Rationale: `WindowsServiceLifecycleError::new` over `WindowsServiceLifecycleErrorSpec` makes post-custody single-use attachment and inner-disposition disagreement unrepresentable at compile time for total production construction, while `try_new` validates arbitrary boundary assemblies including inner pre-custody errors paired with an outer `SingleUseLifecycleAuthorizationProduct`.
//!   - Boundary constructor input `WindowsServiceLifecycleErrorConstructorParams { pub operation: LifecycleOperationKind, pub disposition: LifecycleDisposition, pub cause: WindowsServiceErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (move-only `!Clone`, `!Copy`, descriptor-only `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - Closed construction-invariant reason `WindowsServiceErrorConstructionReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `PostCustodyAuthorizationForbidden { disposition: LifecyclePostCustodyDisposition }`, `InnerFilesystemDispositionMismatch { expected: LifecycleDisposition, actual: LifecycleDisposition }`, and `InnerIdempotencyDispositionMismatch { expected: LifecycleDisposition, actual: LifecycleDisposition }`.
//!   - Move-only construction-refusal decomposition `WindowsServiceLifecycleErrorConstructionParts { pub reason: WindowsServiceErrorConstructionReason, pub cause: WindowsServiceErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` and `WindowsServiceLifecycleErrorConstructionError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, descriptor-only `Debug`, secret-free `Display`, `std::error::Error`, `PartialEq`, `Eq`), holding private `reason`, `cause`, and `unconsumed_authorization` and exposing `const fn reason(&self) -> WindowsServiceErrorConstructionReason`, `const fn cause_kind(&self) -> WindowsServiceErrorCauseKind`, `unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor>`, `into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct>`, and `into_parts(self) -> WindowsServiceLifecycleErrorConstructionParts`.
//!   - Move-only split record `WindowsServiceLifecycleErrorSplit { pub error_without_authorization: WindowsServiceLifecycleError, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (`!Clone`, `!Copy`, descriptor-only `Debug`, `Send + Sync + 'static`, `PartialEq`, `Eq`).
//!   - Named return alias `WindowsServiceLifecycleErrorTryNewReturn = Result<WindowsServiceLifecycleError, WindowsServiceLifecycleErrorConstructionError>`.
//! - Uniquely owned thread-safe member error `WindowsServiceLifecycleError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, holding private `operation: LifecycleOperationKind`, `disposition: LifecycleDisposition`, `cause: WindowsServiceErrorCause`, and `unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>`):
//!   - Producers: infallible `WindowsServiceLifecycleError::new(params: WindowsServiceLifecycleErrorVerifiedParams) -> Self` and fallible boundary `WindowsServiceLifecycleError::try_new(params: WindowsServiceLifecycleErrorConstructorParams) -> WindowsServiceLifecycleErrorTryNewReturn`.
//!   - Non-consuming member, operation, and disposition projections: `const fn member_identifier(&self) -> LifecycleIdentifier` (`LifecycleIdentifier::WindowsService`), `const fn host_platform(&self) -> LifecycleHostPlatform` (`LifecycleHostPlatform::Windows`), `const fn privilege_scope(&self) -> LifecyclePrivilegeScope` (`LifecyclePrivilegeScope::SystemElevated`), `const fn operation(&self) -> LifecycleOperationKind`, `const fn operation_may_repeat_after_crash(&self) -> bool`, and `const fn disposition(&self) -> LifecycleDisposition`.
//!   - Non-consuming cause and authorization accessors: `const fn cause_kind(&self) -> WindowsServiceErrorCauseKind`, `cause(&self) -> WindowsServiceErrorCauseRef<'_>`, `supervisor_failure_kind(&self) -> Option<WindowsServiceSupervisorFailureKind>`, `win32_status_code(&self) -> Option<u32>`, `filesystem_error(&self) -> Option<&FilesystemError>`, `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `const fn has_unconsumed_authorization(&self) -> bool`, `unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor>`, and `unconsumed_authorization(&self) -> Option<&SingleUseLifecycleAuthorizationProduct>`.
//!   - Consuming single-use extraction and family-error conversion: `into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct>`, `split_unconsumed_authorization(self) -> WindowsServiceLifecycleErrorSplit`, and `into_lifecycle_error(self) -> LifecycleError`.
//!   - Equality, diagnostics, and `std::error::Error`: unconditional `PartialEq` and `Eq` (comparing `operation`, `disposition`, `cause`, and `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds), form-descriptor-only `std::fmt::Debug`, canonical identifier-and-descriptor `std::fmt::Display` (`XA-04`), and `std::error::Error::source` returning `None` on `Supervisor`, `Some(filesystem_error)` on `Filesystem`, and `Some(idempotency_store_error)` on `IdempotencyStore`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders (`src/error/mock.rs`, zero `Default` bounds):
//!   - `WindowsServiceLifecycleErrorVerifiedParamsOverrides` + `build_windows_service_lifecycle_error_verified_params`;
//!   - `WindowsServiceLifecycleErrorConstructorParamsOverrides` + `build_windows_service_lifecycle_error_constructor_params`;
//!   - `WindowsServiceLifecycleErrorOverrides` + `build_windows_service_lifecycle_error`;
//!   - `WindowsServiceLifecycleErrorSplitOverrides` + `build_windows_service_lifecycle_error_split`;
//!   - `WindowsServiceLifecycleErrorConstructionPartsOverrides` + `build_windows_service_lifecycle_error_construction_parts`;
//!   - `WindowsServiceLifecycleErrorConstructionErrorOverrides` + `build_windows_service_lifecycle_error_construction_error`.
//! - Implementation files for this unit include `src/error/interface.rs`, `src/error/mock.rs`, `src/error/test.rs`, and `src/error/mod.rs`.
//!
//! Branches (canonical closed-set ordering across `WindowsServiceErrorDomain`, `WindowsServiceSupervisorFailureKind`, `WindowsServiceErrorCauseKind`, and `WindowsServiceErrorConstructionReason`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `WindowsServiceErrorDomain::ALL`, `WindowsServiceSupervisorFailureKind::ALL`, and `WindowsServiceErrorCauseKind::ALL`, or parameterized `WindowsServiceErrorConstructionReason` values, are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration order matching `ALL`, and orders `WindowsServiceErrorConstructionReason` deterministically by variant then carried disposition fields.
//!   Dependency: `Ord::cmp`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and `WindowsServiceErrorConstructionReason` orders deterministically.
//!
//! Branches (closed-set `name`, `try_from_name`, `TryFrom<&str>`, `Display`, and `WindowsServiceErrorIdentifierError` across `WindowsServiceErrorDomain`, `WindowsServiceSupervisorFailureKind`, and `WindowsServiceErrorCauseKind`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `WindowsServiceErrorDomain`, `WindowsServiceSupervisorFailureKind`, or `WindowsServiceErrorCauseKind` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the variant's distinct static spelling and writes it verbatim in `Display`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice, or the resulting `WindowsServiceErrorIdentifierError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed with `UnknownIdentifierName { domain, unrecognized_name: name.to_owned() }`; `Display::fmt` writes `domain.name()` and `unrecognized_name` with zero raw secrets, and `Error::source` returns `None`.
//!   Dependency: `<Identifier>::name`, `WindowsServiceErrorDomain::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName { domain, unrecognized_name })` with secret-free `Display` and `None` error source.
//!
//! Branches (`map_filesystem_disposition` and `map_idempotency_store_disposition`):
//! - `BRANCH-MAP-INNER-DISPOSITIONS`:
//!   Condition: any closed variant of `FilesystemDisposition` from [`filesystem_port::error`] or `IdempotencyStoreDisposition` from [`idempotency_store_port::error`] (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) is mapped to `LifecycleDisposition` from [`lifecycle_port::error`].
//!   Decision: exhaustive `match` maps each disposition bijectively onto the identical `LifecycleDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`).
//!   Dependency: none.
//!   Outcome: returns the matching `LifecycleDisposition` preserving pre-custody versus post-custody classification.
//!
//! Branches (`WindowsServiceErrorCause::kind`, `WindowsServiceErrorCause::as_ref`, and `WindowsServiceErrorCauseRef::kind`):
//! - `BRANCH-CAUSE-KIND-AND-BORROW`:
//!   Condition: `WindowsServiceErrorCause` (`Supervisor`, `Filesystem`, or `IdempotencyStore`) is queried via `kind(&self)` or borrowed via `as_ref(&self)`, or `WindowsServiceErrorCauseRef` is queried via `kind(self)`.
//!   Decision: exhaustive `match` projects each arm onto `WindowsServiceErrorCauseKind::Supervisor`, `Filesystem`, or `IdempotencyStore` and borrows inner `FilesystemError` or `IdempotencyStoreError` by shared reference without cloning or altering them.
//!   Dependency: none.
//!   Outcome: returns the exact `WindowsServiceErrorCauseKind` or borrowed `WindowsServiceErrorCauseRef<'_>`.
//!
//! Branches (`WindowsServiceLifecycleError::new`):
//! - `BRANCH-ERROR-NEW-PRE-CUSTODY-SUPERVISOR`:
//!   Condition: `params.spec` is `WindowsServiceLifecycleErrorSpec::PreCustodySupervisor { operation, disposition, failure_kind, win32_status_code, unconsumed_authorization }`.
//!   Decision: widens `disposition` via `LifecyclePreCustodyDisposition::into_disposition` from [`lifecycle_port::error`] and seals `(operation, disposition, WindowsServiceErrorCause::Supervisor { failure_kind, win32_status_code }, unconsumed_authorization)` into private fields with zero runtime checks.
//!   Dependency: `LifecyclePreCustodyDisposition::into_disposition` from [`lifecycle_port::error`].
//!   Outcome: returns `WindowsServiceLifecycleError` carrying any pre-custody `unconsumed_authorization` by move.
//! - `BRANCH-ERROR-NEW-POST-CUSTODY-SUPERVISOR`:
//!   Condition: `params.spec` is `WindowsServiceLifecycleErrorSpec::PostCustodySupervisor { operation, disposition, failure_kind, win32_status_code }`.
//!   Decision: widens `disposition` via `LifecyclePostCustodyDisposition::into_disposition` from [`lifecycle_port::error`] and seals `(operation, disposition, WindowsServiceErrorCause::Supervisor { failure_kind, win32_status_code }, None)` into private fields with zero runtime checks.
//!   Dependency: `LifecyclePostCustodyDisposition::into_disposition` from [`lifecycle_port::error`].
//!   Outcome: returns `WindowsServiceLifecycleError` with `unconsumed_authorization == None`.
//! - `BRANCH-ERROR-NEW-INNER-FILESYSTEM`:
//!   Condition: `params.spec` is `WindowsServiceLifecycleErrorSpec::InnerFilesystem { operation, source }`.
//!   Decision: derives `disposition` via `map_filesystem_disposition(source.disposition())` and seals `WindowsServiceErrorCause::Filesystem(source)` with `unconsumed_authorization: None` and zero runtime checks.
//!   Dependency: `FilesystemError::disposition` from [`filesystem_port::error`] and `map_filesystem_disposition`.
//!   Outcome: returns `WindowsServiceLifecycleError` preserving `FilesystemError` unchanged.
//! - `BRANCH-ERROR-NEW-INNER-IDEMPOTENCY-STORE`:
//!   Condition: `params.spec` is `WindowsServiceLifecycleErrorSpec::InnerIdempotencyStore { operation, source }`.
//!   Decision: derives `disposition` via `map_idempotency_store_disposition(source.disposition())` and seals `WindowsServiceErrorCause::IdempotencyStore(source)` with `unconsumed_authorization: None` and zero runtime checks.
//!   Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`] and `map_idempotency_store_disposition`.
//!   Outcome: returns `WindowsServiceLifecycleError` preserving `IdempotencyStoreError` unchanged.
//!
//! Branches (`WindowsServiceLifecycleError::try_new` and `WindowsServiceLifecycleErrorConstructionError`):
//! - `BRANCH-ERROR-TRY-NEW-INNER-FILESYSTEM-DISPOSITION-MISMATCH`:
//!   Condition: `params.cause` is `WindowsServiceErrorCause::Filesystem(ref source)` and `params.disposition != map_filesystem_disposition(source.disposition())`.
//!   Decision: refuses discordant outer disposition against the inner `FilesystemError` disposition and moves both `params.cause` and `params.unconsumed_authorization` unchanged into `WindowsServiceLifecycleErrorConstructionError`.
//!   Dependency: `FilesystemError::disposition` from [`filesystem_port::error`] and `map_filesystem_disposition`.
//!   Outcome: returns `Err(WindowsServiceLifecycleErrorConstructionError)` with `reason: WindowsServiceErrorConstructionReason::InnerFilesystemDispositionMismatch { expected, actual: params.disposition }` preserving all move-only inputs.
//! - `BRANCH-ERROR-TRY-NEW-INNER-IDEMPOTENCY-DISPOSITION-MISMATCH`:
//!   Condition: `params.cause` is `WindowsServiceErrorCause::IdempotencyStore(ref source)` and `params.disposition != map_idempotency_store_disposition(source.disposition())`.
//!   Decision: refuses discordant outer disposition against the inner `IdempotencyStoreError` disposition and moves both `params.cause` and `params.unconsumed_authorization` unchanged into `WindowsServiceLifecycleErrorConstructionError`.
//!   Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`] and `map_idempotency_store_disposition`.
//!   Outcome: returns `Err(WindowsServiceLifecycleErrorConstructionError)` with `reason: WindowsServiceErrorConstructionReason::InnerIdempotencyDispositionMismatch { expected, actual: params.disposition }` preserving all move-only inputs.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED`:
//!   Condition: inner-disposition agreement holds, `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)`, and `params.unconsumed_authorization.is_some()`.
//!   Decision: refuses attachment of an unconsumed single-use lifecycle authorization to a post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and moves both `params.cause` and `params.unconsumed_authorization` unchanged into `WindowsServiceLifecycleErrorConstructionError`.
//!   Dependency: `LifecycleDisposition::into_narrowing` from [`lifecycle_port::error`].
//!   Outcome: returns `Err(WindowsServiceLifecycleErrorConstructionError)` with `reason: WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden { disposition: post_disposition }` preserving all move-only inputs.
//! - `BRANCH-ERROR-TRY-NEW-VALID`:
//!   Condition: inner-disposition agreement holds and either `params.unconsumed_authorization.is_none()` or `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(_)`.
//!   Decision: admits validated `(operation, disposition, cause, unconsumed_authorization)` into private `WindowsServiceLifecycleError` fields by move without copying or consuming single-use authorization bytes.
//!   Dependency: `LifecycleDisposition::into_narrowing` from [`lifecycle_port::error`].
//!   Outcome: returns `Ok(WindowsServiceLifecycleError)`.
//! - `BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS`:
//!   Condition: `WindowsServiceLifecycleErrorConstructionError` (or `WindowsServiceErrorConstructionReason`) is inspected via `reason`, `cause_kind`, `unconsumed_authorization_form`, or `Error::source`, formatted via `Debug` or `Display`, compared via `PartialEq`/`Eq`, or consumed via `into_unconsumed_authorization` or `into_parts`.
//!   Decision: exposes `reason`, `cause_kind`, descriptor-only `unconsumed_authorization_form`, `Error::source` returning `None`, descriptor-only `Debug` and canonical identifier-only `Display` with zero raw secret or single-use nonce bytes, and moves out `unconsumed_authorization` or full `WindowsServiceLifecycleErrorConstructionParts` intact.
//!   Dependency: `WindowsServiceErrorCause::kind`, `SingleUseLifecycleAuthorizationProduct::form_descriptor` from [`lifecycle_port::declaration`], and `LifecycleDisposition::name` / `LifecyclePostCustodyDisposition::name` from [`lifecycle_port::error`].
//!   Outcome: returns exact metadata, secret-free diagnostics, deterministic equality, or unconsumed move-only inputs intact.
//!
//! Branches (`WindowsServiceLifecycleError` projections, crash-repetition query, single-use extraction, and `into_lifecycle_error`):
//! - `BRANCH-ERROR-PROJECTIONS-AND-INNER-ACCESS`:
//!   Condition: `&WindowsServiceLifecycleError` is queried via `member_identifier`, `host_platform`, `privilege_scope`, `operation`, `operation_may_repeat_after_crash`, `disposition`, `cause_kind`, `cause`, `supervisor_failure_kind`, `win32_status_code`, `filesystem_error`, `idempotency_store_error`, `has_unconsumed_authorization`, `unconsumed_authorization_form`, or `unconsumed_authorization`.
//!   Decision: returns fixed `LifecycleIdentifier::WindowsService`, `LifecycleHostPlatform::Windows`, and `LifecyclePrivilegeScope::SystemElevated`; classifies `operation_may_repeat_after_crash` by matching `self.operation` against `WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS` from [`crate::declaration`]; borrows `Supervisor`, `Filesystem`, or `IdempotencyStore` cause fields without cloning; and borrows authorization metadata or `&SingleUseLifecycleAuthorizationProduct` without consuming custody.
//!   Dependency: `WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS` from [`crate::declaration`], `LifecyclePrimaryMutationOperation::into_operation_kind` and `SingleUseLifecycleAuthorizationProduct::form_descriptor` from [`lifecycle_port::declaration`], and `WindowsServiceErrorCause::{kind, as_ref}`.
//!   Outcome: returns exact copied identifiers, `bool`, or borrowed references with zero cloning or consumption.
//! - `BRANCH-ERROR-EXTRACT-AND-SPLIT-AUTHORIZATION`:
//!   Condition: `WindowsServiceLifecycleError` is consumed via `into_unconsumed_authorization(self)` or `split_unconsumed_authorization(self)`.
//!   Decision: moves `self.unconsumed_authorization` out by value (retaining `operation`, `disposition`, and `cause` inside `error_without_authorization` with `unconsumed_authorization: None` on `split_unconsumed_authorization`) without committing or copying the underlying `SingleUseWrapper`.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseLifecycleAuthorizationProduct>` or `WindowsServiceLifecycleErrorSplit`.
//! - `BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY`:
//!   Condition: `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(pre_disposition)` when `into_lifecycle_error(self)` is called.
//!   Decision: calls `split_unconsumed_authorization(self)` to lift `unconsumed_authorization` onto `LifecycleErrorSpec::PreCustodyMemberSource` while boxing `error_without_authorization` as the uniquely owned opaque `member_source`.
//!   Dependency: `WindowsServiceLifecycleError::split_unconsumed_authorization`, `LifecycleDisposition::into_narrowing`, and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` preserving `&WindowsServiceLifecycleError` via `downcast_member_source`, preserving inner `FilesystemError`/`IdempotencyStoreError` via `Error::source`, and carrying any unconsumed single-use authorization by move.
//! - `BRANCH-ERROR-INTO-LIFECYCLE-ERROR-POST-CUSTODY`:
//!   Condition: `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)` when `into_lifecycle_error(self)` is called.
//!   Decision: boxes `self` unchanged as `member_source` inside `LifecycleErrorSpec::PostCustodyMemberSource` with zero unconsumed authorization by construction.
//!   Dependency: `LifecycleDisposition::into_narrowing` and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` preserving `&WindowsServiceLifecycleError` via `downcast_member_source` and `has_unconsumed_authorization() == false`.
//!
//! Branches (`WindowsServiceLifecycleError` outer `PartialEq`/`Eq`, descriptor-only `Debug`, `XA-04` `Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`:
//!   Condition: two `WindowsServiceLifecycleError` instances are compared via `PartialEq::eq`.
//!   Decision: compares `operation`, `disposition`, `cause` (structural equality on `Supervisor`, `FilesystemError::eq` on `Filesystem`, `IdempotencyStoreError::eq` on `IdempotencyStore`, `false` across arms), and `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds.
//!   Dependency: `FilesystemError::eq` from [`filesystem_port::error`], `IdempotencyStoreError::eq` from [`idempotency_store_port::error`], and `SingleUseLifecycleAuthorizationProduct::{form_descriptor, eq}` from [`lifecycle_port::declaration`].
//!   Outcome: returns `true` when matching under the active build configuration and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`:
//!   Condition: `WindowsServiceLifecycleError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Debug` emits `member`, `operation`, `disposition`, `cause`, and `unconsumed_authorization_form` (`Option<LifecycleAuthorizationFormDescriptor>` alone, never raw single-use nonce bytes); `Display` formats `member=windows_service`, `operation=<operation.name()>`, `disposition=<disposition.name()>`, `cause=<cause_kind.name()>(...)` (canonical `WindowsServiceSupervisorFailureKind::name` and optional `win32_status_code`, or inner `FilesystemError`/`IdempotencyStoreError` `Display`), and `unconsumed_authorization` (`none` or canonical form-descriptor identifiers).
//!   Dependency: `LifecycleIdentifier::name`, `LifecycleOperationKind::name`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name` from [`lifecycle_port::declaration`], `LifecycleDisposition::name` from [`lifecycle_port::error`], `WindowsServiceErrorCauseKind::name`, `WindowsServiceSupervisorFailureKind::name`, `FilesystemError::fmt` from [`filesystem_port::error`], and `IdempotencyStoreError::fmt` from [`idempotency_store_port::error`].
//!   Outcome: writes secret-free, bypass-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-SUPERVISOR-NONE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `WindowsServiceErrorCause::Supervisor { .. }`.
//!   Decision: exhaustive `match` reports zero lower error source for local Windows SCM/Event Log failures.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-STD-SOURCE-INNER-DELEGATE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `WindowsServiceErrorCause::Filesystem(source)` or `WindowsServiceErrorCause::IdempotencyStore(source)`.
//!   Decision: exhaustive `match` returns `Some(source.as_ref())` coerced to `&(dyn std::error::Error + 'static)` without wrapping or altering the inner family error.
//!   Dependency: none.
//!   Outcome: returns `Some(source.as_ref())` pointing directly to the inner `FilesystemError` or `IdempotencyStoreError`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` owned-object builders):
//! - `BRANCH-TEST-SUPPORT-BUILDERS`:
//!   Condition: test or downstream `test-support` caller invokes `build_windows_service_lifecycle_error_verified_params`, `build_windows_service_lifecycle_error_constructor_params`, `build_windows_service_lifecycle_error`, `build_windows_service_lifecycle_error_split`, `build_windows_service_lifecycle_error_construction_parts`, or `build_windows_service_lifecycle_error_construction_error` with default or overridden fields.
//!   Decision: supplies deterministic valid defaults composing `build_single_use_lifecycle_authorization_product` from [`lifecycle_port::declaration`], `build_filesystem_error` from [`filesystem_port::error`], and `build_idempotency_store_error` from [`idempotency_store_port::error`] with zero `Default` bounds, constructing real validated `WindowsServiceLifecycleError` and `WindowsServiceLifecycleErrorConstructionError` instances.
//!   Dependency: `build_single_use_lifecycle_authorization_product`, `build_filesystem_error`, `build_idempotency_store_error`, and `WindowsServiceLifecycleError::try_new`.
//!   Outcome: returns valid owned fixtures ready for whole-error equality, inner-source preservation, opaque-source downcasting, and single-use recovery assertions.

mod construction;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_behavior;
mod windows_service_error;

pub use identifiers::{map_filesystem_disposition, map_idempotency_store_disposition};
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
