//! Thread-safe `LaunchdLifecycleError` confining macOS `launchd` property-list and `launchctl` supervisor errors locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use lifecycle authorizations by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`lifecycle_port::declaration`], and [`lifecycle_port::error`].
//!
//! This adapter-error folder owns the uniquely owned, thread-safe (`Send + Sync + 'static`) member error surface for `LifecycleIdentifier::Launchd` (`adapter-lifecycle-launchd`), consumed by `adapter-lifecycle-launchd/adapter` and downcast by composition roots inspecting `LifecycleError::downcast_member_source::<LaunchdLifecycleError>` from [`lifecycle_port::error`].
//! It confines macOS `launchd` property-list (plist) serialization and `launchctl` supervisor failures inside closed, secret-free local failure records without leaking OS process handles, `std::io::Error` values, or vendor types across the adapter boundary.
//! Inner failures from `filesystem-port` ([`filesystem_port::error`], over `FilesystemHolderScope` and `FilesystemOperationKind` from [`filesystem_port::declaration`]) and `idempotency-store-port` ([`idempotency_store_port::error`], over `IdempotencyStoreOperationKind` and `IdempotencyRecordTableKind` from [`idempotency_store_port::declaration`]) are preserved unchanged inside `LaunchdLifecycleError` and surfaced through `std::error::Error::source`.
//! Unconsumed move-only `SingleUseLifecycleAuthorizationProduct` inputs from [`lifecycle_port::declaration`] (wrapping `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and anchored to [`crate::declaration`] capability scopes and `FencingToken` lease context from [`boundary_wrappers::idempotency_primitives`]) are carried by move strictly on pre-custody `ValueRefusal` and `PreEffectFailure` errors, omitted by construction after custody handoff, hoisted intact into `LifecycleError` on `into_lifecycle_error`, and rendered strictly by closed form descriptors following [`boundary_wrappers::secret_wrapper`] diagnostic safety.
//! All production types omit `Default`, hold zero `Arc` or `Rc` handles, emit zero `tracing` calls, and contain zero `unsafe` code.
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Constants:
//!   - `LAUNCHD_ERROR_CAPABILITY_NAME: &str = LIFECYCLE_CAPABILITY_NAME` (`"lifecycle"`, anchored to [`lifecycle_port::error`] so `Display` and diagnostics identify the failed OS lifecycle capability canonically per `XA-04`).
//!   - `LAUNCHD_ADAPTER_IDENTIFIER: LifecycleIdentifier = LifecycleIdentifier::Launchd` (from [`lifecycle_port::declaration`]).
//!   - `MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES: usize = 256` (bounds non-secret OS supervisor diagnostic summaries attached to confined `launchd` errors so untrusted `launchctl` or plist parser text cannot trigger unbounded error allocation).
//! - Closed failure-kind and supervisor-phase identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and `std::fmt::Display` writing `self.name()` (with zero shared word prefix or suffix across any enum's variants):
//!   - `LaunchdFailureKind` (`ALL: [Self; 8]`): `PlistSerialization` (`"plist_serialization"`), `SupervisorInvocation` (`"supervisor_invocation"`), `PermissionDenied` (`"permission_denied"`), `UnitNotFound` (`"unit_not_found"`), `LockContention` (`"lock_contention"`), `SupervisorTimeout` (`"supervisor_timeout"`), `FilesystemInner` (`"filesystem_inner"`), and `IdempotencyStoreInner` (`"idempotency_store_inner"`).
//!   - `LaunchdLocalFailureKind` (`ALL: [Self; 6]`): narrowed closed subset of local `launchd` failure kinds (`PlistSerialization`, `SupervisorInvocation`, `PermissionDenied`, `UnitNotFound`, `LockContention`, `SupervisorTimeout`), exposing `const fn name(self) -> &'static str` and total infallible widening `const fn into_failure_kind(self) -> LaunchdFailureKind`.
//!   - `LaunchdSupervisorPhase` (`ALL: [Self; 4]`): `PreFlight` (`"pre_flight"`), `PlistStaging` (`"plist_staging"`), `CustodyLease` (`"custody_lease"`), and `DomainControl` (`"domain_control"`).
//! - Disposition mapping helpers:
//!   - `pub const fn map_filesystem_disposition(disposition: FilesystemDisposition) -> LifecycleDisposition`: maps each `FilesystemDisposition` from [`filesystem_port::error`] bijectively onto its matching `LifecycleDisposition` from [`lifecycle_port::error`].
//!   - `pub const fn map_idempotency_store_disposition(disposition: IdempotencyStoreDisposition) -> LifecycleDisposition`: maps each `IdempotencyStoreDisposition` from [`idempotency_store_port::error`] bijectively onto its matching `LifecycleDisposition` from [`lifecycle_port::error`].
//! - Confined local `launchd` failure record `LaunchdLocalFailureDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private fields `kind: LaunchdLocalFailureKind`, `phase: LaunchdSupervisorPhase`, `exit_code: Option<i32>`, and `diagnostic_summary: Option<String>`):
//!   - Infallible constructor `LaunchdLocalFailureDetail::new(params: LaunchdLocalFailureNewParams) -> Self` (`LaunchdLocalFailureNewParams { pub kind: LaunchdLocalFailureKind, pub phase: LaunchdSupervisorPhase, pub exit_code: Option<i32> }`, setting `diagnostic_summary: None`).
//!   - Fallible boundary constructor `LaunchdLocalFailureDetail::try_new(params: LaunchdLocalFailureBoundaryParams) -> LaunchdLocalFailureDetailReturn` (`Result<LaunchdLocalFailureDetail, LaunchdErrorConstructionError>` over `LaunchdLocalFailureBoundaryParams { pub kind: LaunchdLocalFailureKind, pub phase: LaunchdSupervisorPhase, pub exit_code: Option<i32>, pub diagnostic_summary: Option<String> }`), enforcing that any `Some(summary)` has `1..=MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES` bytes and zero ASCII control characters.
//!   - Non-consuming accessors: `const fn kind(&self) -> LaunchdLocalFailureKind`, `const fn phase(&self) -> LaunchdSupervisorPhase`, `const fn exit_code(&self) -> Option<i32>`, and `diagnostic_summary(&self) -> Option<&str>`.
//! - Closed inner-and-local cause sum `LaunchdLifecycleErrorCause` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `Debug`, `PartialEq`, `Eq`):
//!   - Enumerates `Local(LaunchdLocalFailureDetail)`, `Filesystem(Box<FilesystemError>)`, and `IdempotencyStore(Box<IdempotencyStoreError>)` (boxing inner family errors via uniquely owned `Box` so every variant stays pointer-sized while preserving inner `FilesystemError` and `IdempotencyStoreError` and their downcastable member sources unchanged).
//!   - Exposes `const fn failure_kind(&self) -> LaunchdFailureKind`, `local_detail(&self) -> Option<&LaunchdLocalFailureDetail>`, `filesystem_error(&self) -> Option<&FilesystemError>`, and `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`.
//! - Validated operation and custody context `LaunchdErrorContext` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private fields `operation: LifecycleOperationKind`, `privilege_scope: LifecyclePrivilegeScope`, `lock_scope: LifecycleLockScope`, `unit_name: Option<LifecycleUnitName>`, and `fencing_token: Option<FencingToken>`):
//!   - Constructed infallibly via `LaunchdErrorContext::new(params: LaunchdErrorContextParams) -> Self` over already-validated identifiers from [`lifecycle_port::declaration`] and [`boundary_wrappers::idempotency_primitives`] (aligned with [`crate::declaration`] privilege and lock scopes).
//!   - Exposes `const fn operation(&self) -> LifecycleOperationKind`, `const fn privilege_scope(&self) -> LifecyclePrivilegeScope`, `const fn lock_scope(&self) -> LifecycleLockScope`, `unit_name(&self) -> Option<&LifecycleUnitName>`, and `const fn fencing_token(&self) -> Option<FencingToken>`.
//! - Construction-invariant refusal types preserving move-only single-use custody:
//!   - `LaunchdErrorConstructionReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`): enumerates `EmptyDiagnosticSummary`, `DiagnosticSummaryExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `DiagnosticSummaryContainsControlChars`, and `PostCustodyAuthorizationForbidden { disposition: LifecyclePostCustodyDisposition }`.
//!   - `LaunchdErrorConstructionError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Display`, `std::error::Error`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`): holds private `reason: LaunchdErrorConstructionReason` and `unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>`, exposing `const fn reason(&self) -> LaunchdErrorConstructionReason`, `unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor>`, and consuming `into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct>`.
//! - Closed invariant-preserving error specification, boundary params, decomposition record, and `LaunchdLifecycleError`:
//!   - `LaunchdLifecycleErrorSpec` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`) wrapped in `LaunchdLifecycleErrorVerifiedParams { pub spec: LaunchdLifecycleErrorSpec }`, enumerating `PreCustody { disposition: LifecyclePreCustodyDisposition, context: LaunchdErrorContext, cause: LaunchdLifecycleErrorCause, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` and `PostCustody { disposition: LifecyclePostCustodyDisposition, context: LaunchdErrorContext, cause: LaunchdLifecycleErrorCause }` so attaching an unconsumed authorization to a post-custody disposition is unrepresentable at compile time in production callers using `LaunchdLifecycleError::new`.
//!   - Boundary constructor input `LaunchdLifecycleErrorConstructorParams { pub disposition: LifecycleDisposition, pub context: LaunchdErrorContext, pub cause: LaunchdLifecycleErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` and consuming decomposition record `LaunchdLifecycleErrorParts { pub disposition: LifecycleDisposition, pub context: LaunchdErrorContext, pub cause: LaunchdLifecycleErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (each move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - Inner-lift inputs `FromFilesystemErrorParams { pub context: LaunchdErrorContext, pub error: FilesystemError, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` and `FromIdempotencyStoreErrorParams { pub context: LaunchdErrorContext, pub error: IdempotencyStoreError, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (each move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - Uniquely owned thread-safe member error `LaunchdLifecycleError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, private `disposition: LifecycleDisposition`, `context: LaunchdErrorContext`, `cause: LaunchdLifecycleErrorCause`, and `unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>`):
//!     - Producers: infallible `LaunchdLifecycleError::new(params: LaunchdLifecycleErrorVerifiedParams) -> Self`, fallible boundary `LaunchdLifecycleError::try_new(params: LaunchdLifecycleErrorConstructorParams) -> LaunchdLifecycleErrorTryNewReturn` (`Result<LaunchdLifecycleError, LaunchdErrorConstructionError>`), and inner-error lifts `LaunchdLifecycleError::try_from_filesystem_error(params: FromFilesystemErrorParams) -> LaunchdLifecycleErrorTryNewReturn` and `LaunchdLifecycleError::try_from_idempotency_store_error(params: FromIdempotencyStoreErrorParams) -> LaunchdLifecycleErrorTryNewReturn`.
//!     - Non-consuming projections: `const fn capability_name(&self) -> &'static str`, `const fn member_identifier(&self) -> LifecycleIdentifier`, `const fn disposition(&self) -> LifecycleDisposition`, `const fn failure_kind(&self) -> LaunchdFailureKind`, `const fn context(&self) -> &LaunchdErrorContext`, `const fn cause(&self) -> &LaunchdLifecycleErrorCause`, `local_detail(&self) -> Option<&LaunchdLocalFailureDetail>`, `filesystem_error(&self) -> Option<&FilesystemError>`, `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `const fn has_unconsumed_authorization(&self) -> bool`, `unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor>`, `unconsumed_authorization(&self) -> Option<&SingleUseLifecycleAuthorizationProduct>`, and `const fn recovery_action(&self) -> LifecycleRecoveryAction`.
//!     - Consuming extractors and family-error conversion: `into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct>`, `into_parts(self) -> LaunchdLifecycleErrorParts`, and infallible `into_lifecycle_error(self) -> LifecycleError` (hoisting any `unconsumed_authorization` into `LifecycleError` by move while boxing the authorization-stripped `LaunchdLifecycleError` as `LifecycleError`'s downcastable opaque member source).
//!     - Equality, diagnostics, and `std::error::Error`: unconditional `PartialEq` and `Eq` (comparing `disposition`, `context`, `cause`, and `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds), form-descriptor-only `Debug`, secret-free `XA-04` `Display`, and `std::error::Error::source` returning `None` on `Local`, `Some(err.as_ref())` on `Filesystem`, and `Some(err.as_ref())` on `IdempotencyStore`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders for `LaunchdLocalFailureNewParams`, `LaunchdLocalFailureBoundaryParams`, `LaunchdLocalFailureDetail`, `LaunchdErrorContextParams`, `LaunchdErrorContext`, `LaunchdLifecycleErrorVerifiedParams`, `LaunchdLifecycleErrorConstructorParams`, `FromFilesystemErrorParams`, `FromIdempotencyStoreErrorParams`, `LaunchdLifecycleErrorParts`, `LaunchdErrorConstructionError`, and `LaunchdLifecycleError` (composing builders from [`lifecycle_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::error`], and [`boundary_wrappers::idempotency_primitives`]).
//!
//! Branches (canonical closed-set ordering, spelling, `Display`, and widening across `LaunchdFailureKind`, `LaunchdLocalFailureKind`, and `LaunchdSupervisorPhase`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `LaunchdFailureKind::ALL`, `LaunchdLocalFailureKind::ALL`, and `LaunchdSupervisorPhase::ALL` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration order matching `ALL`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//! - `BRANCH-IDENTIFIER-SPELLING-DISPLAY-AND-WIDENING`:
//!   Condition: any closed variant of `LaunchdFailureKind`, `LaunchdLocalFailureKind`, or `LaunchdSupervisorPhase` is queried via `name(self)` or formatted via `std::fmt::Display`, or `LaunchdLocalFailureKind::into_failure_kind(self)` widens a local failure kind.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, `Display::fmt` writes `self.name()`, and `into_failure_kind` maps each local failure variant bijectively onto its matching `LaunchdFailureKind` variant preserving spelling identity.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the variant's distinct static spelling, writes it verbatim in `Display`, or returns the widened `LaunchdFailureKind`.
//!
//! Branches (`map_filesystem_disposition` and `map_idempotency_store_disposition`):
//! - `BRANCH-MAP-FILESYSTEM-DISPOSITION`:
//!   Condition: `map_filesystem_disposition(disposition)` is called for any `FilesystemDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`).
//!   Decision: exhaustive `match` maps each `FilesystemDisposition` variant bijectively onto the corresponding `LifecycleDisposition` variant.
//!   Dependency: none.
//!   Outcome: returns the matching `LifecycleDisposition` preserving pre-custody vs. post-custody semantics.
//! - `BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION`:
//!   Condition: `map_idempotency_store_disposition(disposition)` is called for any `IdempotencyStoreDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`).
//!   Decision: exhaustive `match` maps each `IdempotencyStoreDisposition` variant bijectively onto the corresponding `LifecycleDisposition` variant.
//!   Dependency: none.
//!   Outcome: returns the matching `LifecycleDisposition` preserving pre-custody vs. post-custody semantics.
//!
//! Branches (`LaunchdLocalFailureDetail::new`, `LaunchdLocalFailureDetail::try_new`, accessors, and `Display`):
//! - `BRANCH-LOCAL-FAILURE-NEW-AND-ACCESSORS`:
//!   Condition: `LaunchdLocalFailureDetail::new(params)` is invoked, or a validated `LaunchdLocalFailureDetail` is queried via `kind`, `phase`, `exit_code`, `diagnostic_summary`, or formatted via `std::fmt::Display`.
//!   Decision: seals `(params.kind, params.phase, params.exit_code, diagnostic_summary: None)` infallibly, exposes non-consuming accessors, and formats `Display` strictly from `kind.name()`, `phase.name()`, optional numeric `exit_code`, and bounded non-secret `diagnostic_summary`.
//!   Dependency: `LaunchdLocalFailureKind::name`, `LaunchdSupervisorPhase::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `LaunchdLocalFailureDetail` and secret-free formatted output.
//! - `BRANCH-LOCAL-FAILURE-TRY-NEW-EMPTY-SUMMARY-REFUSED`:
//!   Condition: `params.diagnostic_summary` is `Some(summary)` with `summary.is_empty()`.
//!   Decision: rejects vacuous empty diagnostic string so `None` remains the sole representation of an absent summary.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdErrorConstructionError)` with `reason: LaunchdErrorConstructionReason::EmptyDiagnosticSummary` and `unconsumed_authorization: None`.
//! - `BRANCH-LOCAL-FAILURE-TRY-NEW-SUMMARY-EXCEEDS-MAX-REFUSED`:
//!   Condition: `params.diagnostic_summary` is `Some(summary)` with `summary.len() > MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES` (`256`).
//!   Decision: rejects oversized supervisor diagnostic text ahead of storage to prevent unbounded error allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdErrorConstructionError)` with `reason: LaunchdErrorConstructionReason::DiagnosticSummaryExceedsMaximum { actual_bytes: summary.len(), max_bytes: MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES }` and `unconsumed_authorization: None`.
//! - `BRANCH-LOCAL-FAILURE-TRY-NEW-SUMMARY-CONTROL-CHARS-REFUSED`:
//!   Condition: `params.diagnostic_summary` is `Some(summary)` with `1..=MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES` bytes containing any ASCII control character (`byte < 0x20 || byte == 0x7F`).
//!   Decision: refuses control characters (including CR/LF/NUL) so confined OS diagnostics cannot forge structured log or terminal lines.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdErrorConstructionError)` with `reason: LaunchdErrorConstructionReason::DiagnosticSummaryContainsControlChars` and `unconsumed_authorization: None`.
//! - `BRANCH-LOCAL-FAILURE-TRY-NEW-VALID`:
//!   Condition: `params.diagnostic_summary` is `None`, or `Some(summary)` has `1..=MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES` bytes with zero ASCII control characters.
//!   Decision: seals validated `(kind, phase, exit_code, diagnostic_summary)` into private storage.
//!   Dependency: none.
//!   Outcome: returns `Ok(LaunchdLocalFailureDetail)`.
//!
//! Branches (`LaunchdErrorContext::new`, accessors, `Display`, and `LaunchdLifecycleErrorCause` projections):
//! - `BRANCH-ERROR-CONTEXT-NEW-AND-PROJECTIONS`:
//!   Condition: `LaunchdErrorContext::new(params)` is invoked, or `&LaunchdErrorContext` is queried via `operation`, `privilege_scope`, `lock_scope`, `unit_name`, `fencing_token`, or formatted via `std::fmt::Display`.
//!   Decision: seals validated `operation`, `privilege_scope`, `lock_scope`, `unit_name`, and `fencing_token` infallibly, exposes non-consuming accessors, and formats `Display` strictly from canonical `.name()` identifiers, optional validated `LifecycleUnitName`, and optional `FencingToken::sequence`.
//!   Dependency: `LifecycleOperationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, `LifecycleUnitName::as_str`, and `FencingToken::sequence`.
//!   Outcome: returns `LaunchdErrorContext` and secret-free context output.
//! - `BRANCH-CAUSE-PROJECTIONS`:
//!   Condition: `&LaunchdLifecycleErrorCause` is queried via `failure_kind`, `local_detail`, `filesystem_error`, or `idempotency_store_error`.
//!   Decision: exhaustive `match` projects `Local(detail)` onto `(detail.kind().into_failure_kind(), Some(detail), None, None)`, `Filesystem(err)` onto `(LaunchdFailureKind::FilesystemInner, None, Some(err.as_ref()), None)`, and `IdempotencyStore(err)` onto `(LaunchdFailureKind::IdempotencyStoreInner, None, None, Some(err.as_ref()))`.
//!   Dependency: `LaunchdLocalFailureKind::into_failure_kind`.
//!   Outcome: returns exact closed `LaunchdFailureKind` and borrowed inner-error references without altering or cloning inner errors.
//!
//! Branches (`LaunchdLifecycleError::new`, `LaunchdLifecycleError::try_new`, `try_from_filesystem_error`, and `try_from_idempotency_store_error`):
//! - `BRANCH-ERROR-NEW-VERIFIED`:
//!   Condition: `LaunchdLifecycleError::new(params)` is called with `LaunchdLifecycleErrorSpec::PreCustody` or `LaunchdLifecycleErrorSpec::PostCustody`.
//!   Decision: exhaustive `match` widens `LifecyclePreCustodyDisposition` or `LifecyclePostCustodyDisposition` via `into_disposition`, preserves `unconsumed_authorization` by move on `PreCustody`, and sets `unconsumed_authorization: None` on `PostCustody` with zero runtime checks or panics.
//!   Dependency: `LifecyclePreCustodyDisposition::into_disposition` and `LifecyclePostCustodyDisposition::into_disposition`.
//!   Outcome: returns `LaunchdLifecycleError` sealing private `(disposition, context, cause, unconsumed_authorization)`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED`:
//!   Condition: `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)` and `params.unconsumed_authorization` is `Some(authorization)`.
//!   Decision: refuses attachment of an unconsumed single-use authorization to `SettledPostEffectFailure` or `AmbiguousInFlightFailure` and moves `authorization` intact into `LaunchdErrorConstructionError` under `LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden { disposition: post_disposition }`.
//!   Dependency: `LifecycleDisposition::into_narrowing`.
//!   Outcome: returns `Err(LaunchdErrorConstructionError)` preserving move-only `authorization`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`:
//!   Condition: `params.unconsumed_authorization` is `None`, or `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(_)`.
//!   Decision: admits validated `(disposition, context, cause, unconsumed_authorization)` into private `LaunchdLifecycleError` fields by move without copying or consuming single-use wrapper bytes.
//!   Dependency: `LifecycleDisposition::into_narrowing`.
//!   Outcome: returns `Ok(LaunchdLifecycleError)`.
//! - `BRANCH-ERROR-TRY-FROM-FILESYSTEM-ERROR`:
//!   Condition: `LaunchdLifecycleError::try_from_filesystem_error(params)` is called with an inner `FilesystemError`, `LaunchdErrorContext`, and optional `SingleUseLifecycleAuthorizationProduct`.
//!   Decision: maps `params.error.disposition()` via `map_filesystem_disposition`, boxes `params.error` unchanged into `LaunchdLifecycleErrorCause::Filesystem`, and delegates to `LaunchdLifecycleError::try_new`.
//!   Dependency: `FilesystemError::disposition`, `map_filesystem_disposition`, and `LaunchdLifecycleError::try_new`.
//!   Outcome: returns `Ok(LaunchdLifecycleError)` preserving `FilesystemError` unchanged, or `Err(LaunchdErrorConstructionError)` recovering `unconsumed_authorization` by move if a post-custody `FilesystemError` was paired with `Some(authorization)`.
//! - `BRANCH-ERROR-TRY-FROM-IDEMPOTENCY-STORE-ERROR`:
//!   Condition: `LaunchdLifecycleError::try_from_idempotency_store_error(params)` is called with an inner `IdempotencyStoreError`, `LaunchdErrorContext`, and optional `SingleUseLifecycleAuthorizationProduct`.
//!   Decision: maps `params.error.disposition()` via `map_idempotency_store_disposition`, boxes `params.error` unchanged into `LaunchdLifecycleErrorCause::IdempotencyStore`, and delegates to `LaunchdLifecycleError::try_new`.
//!   Dependency: `IdempotencyStoreError::disposition`, `map_idempotency_store_disposition`, and `LaunchdLifecycleError::try_new`.
//!   Outcome: returns `Ok(LaunchdLifecycleError)` preserving `IdempotencyStoreError` unchanged, or `Err(LaunchdErrorConstructionError)` recovering `unconsumed_authorization` by move if a post-custody `IdempotencyStoreError` was paired with `Some(authorization)`.
//!
//! Branches (`LaunchdLifecycleError` projections, deterministic safe `recovery_action`, consuming extraction, and `into_lifecycle_error`):
//! - `BRANCH-ERROR-PROJECTIONS-AND-RECOVERY-ACTION`:
//!   Condition: `&LaunchdLifecycleError` is queried via `capability_name`, `member_identifier`, `disposition`, `failure_kind`, `context`, `cause`, `local_detail`, `filesystem_error`, `idempotency_store_error`, `has_unconsumed_authorization`, `unconsumed_authorization_form`, `unconsumed_authorization`, or `recovery_action`.
//!   Decision: returns `LAUNCHD_ERROR_CAPABILITY_NAME` (`"lifecycle"`), `LifecycleIdentifier::Launchd`, closed fields, borrowed inner-error/authorization views without consuming custody, and exhaustive `(disposition, failure_kind)` `recovery_action` mapping (`LockContention` to `AwaitOrReconcileLiveLease`; `PlistSerialization | UnitNotFound` to `SupplyAcceptedLifecycleForm`; remaining `ValueRefusal` to `SupplyAcceptedLifecycleForm`, `PreEffectFailure` to `RetryPreEffectLifecycleCall`, `SettledPostEffectFailure` to `InspectObservedServiceSettlement`, and `AmbiguousInFlightFailure` to `AwaitOrReconcileLiveLease`).
//!   Dependency: `LaunchdLifecycleErrorCause::{failure_kind, local_detail, filesystem_error, idempotency_store_error}` and `SingleUseLifecycleAuthorizationProduct::form_descriptor`.
//!   Outcome: returns exact metadata and a deterministic safe `LifecycleRecoveryAction` with zero insecure bypasses (`XA-04`).
//! - `BRANCH-ERROR-EXTRACT-UNCONSUMED-AUTHORIZATION`:
//!   Condition: `LaunchdLifecycleError` is consumed via `into_unconsumed_authorization(self)` or `into_parts(self)`, or `LaunchdErrorConstructionError` is consumed via `into_unconsumed_authorization(self)`.
//!   Decision: moves `unconsumed_authorization` out by value (alongside `disposition`, `context`, and `cause` on `into_parts`) without committing or copying the underlying `SingleUseWrapper`.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseLifecycleAuthorizationProduct>` or `LaunchdLifecycleErrorParts` preserving move-only custody.
//! - `BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY`:
//!   Condition: `LaunchdLifecycleError::into_lifecycle_error(self)` is called when `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(pre_disposition)`.
//!   Decision: splits `self.unconsumed_authorization` out by move, retains the remaining `LaunchdLifecycleError` (with `unconsumed_authorization: None` and any inner `FilesystemError` or `IdempotencyStoreError` intact) inside `Box::new(...)`, and constructs `LifecycleError::new` with `LifecycleErrorSpec::PreCustodyMemberSource`.
//!   Dependency: `LifecycleDisposition::into_narrowing` and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` whose `downcast_member_source::<LaunchdLifecycleError>()` recovers `&LaunchdLifecycleError` and whose `into_unconsumed_authorization()` recovers the moved `SingleUseLifecycleAuthorizationProduct`.
//! - `BRANCH-ERROR-INTO-LIFECYCLE-ERROR-POST-CUSTODY`:
//!   Condition: `LaunchdLifecycleError::into_lifecycle_error(self)` is called when `self.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)`.
//!   Decision: boxes `self` unchanged (guaranteed to hold `unconsumed_authorization: None`) and constructs `LifecycleError::new` with `LifecycleErrorSpec::PostCustodyMemberSource`.
//!   Dependency: `LifecycleDisposition::into_narrowing` and `LifecycleError::new` from [`lifecycle_port::error`].
//!   Outcome: returns `LifecycleError` whose `downcast_member_source::<LaunchdLifecycleError>()` recovers `&LaunchdLifecycleError` and whose `has_unconsumed_authorization()` is `false`.
//!
//! Branches (`LaunchdLifecycleError` outer `PartialEq`/`Eq`, descriptor-only `Debug`, `XA-04` `Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`:
//!   Condition: two `LaunchdLifecycleError` values (or `#[cfg(any(test, feature = "test-support"))]` params/parts/construction-error values) are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `context`, `cause` (delegating to `LaunchdLocalFailureDetail::eq`, `FilesystemError::eq`, or `IdempotencyStoreError::eq`), and `unconsumed_authorization` (constant-time `SingleUseLifecycleAuthorizationProduct::eq` under `#[cfg(any(test, feature = "test-support"))]` and `Option<LifecycleAuthorizationFormDescriptor>` equality outside test builds).
//!   Dependency: `LaunchdLocalFailureDetail::eq`, `FilesystemError::eq`, `IdempotencyStoreError::eq`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, and `#[cfg(any(test, feature = "test-support"))]` `SingleUseLifecycleAuthorizationProduct::eq`.
//!   Outcome: returns `true` when matching under the active build configuration and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`:
//!   Condition: `LaunchdLifecycleError` or `LaunchdErrorConstructionError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Debug` renders closed identifiers, `context`, `cause`, `unconsumed_authorization_form` (`Option<LifecycleAuthorizationFormDescriptor>` alone, never raw single-use nonce bytes), and `recovery_action`; `Display` formats `capability=lifecycle`, `member=launchd`, `disposition=<disposition.name()>`, `failure_kind=<failure_kind.name()>`, `context`, `unconsumed_authorization` (`none` or `<authorization_kind.name()>:<privilege_scope.name()>:<lock_scope.name()>:<principal_id_form.name()>`), and `recovery_action=<recovery_action.name()>`.
//!   Dependency: `LifecycleDisposition::name`, `LaunchdFailureKind::name`, `LifecycleRecoveryAction::name`, `LaunchdErrorContext::fmt`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, and `PrincipalIdFormDescriptor::name`.
//!   Outcome: writes secret-free, bypass-free diagnostic and user-facing text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-CHAIN`:
//!   Condition: `std::error::Error::source(&self)` is called on `LaunchdLifecycleError` or `LaunchdErrorConstructionError`.
//!   Decision: on `LaunchdLifecycleError`, exhaustive `match` on `self.cause` returns `None` for `Local(_)`, `Some(err.as_ref())` for `Filesystem(err)`, and `Some(err.as_ref())` for `IdempotencyStore(err)`; on `LaunchdErrorConstructionError`, returns `Some(&self.reason)`.
//!   Dependency: none.
//!   Outcome: preserves inner `FilesystemError` and `IdempotencyStoreError` unchanged in the standard error chain and returns `None` for local `launchd` errors.

mod construction_and_params;
mod interface;
mod launchd_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_behavior;
#[cfg(test)]
mod test_error_construction;

pub use self::interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::*;

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::FencingToken;
use filesystem_port::error::FilesystemDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use lifecycle_port::declaration::{
    LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleUnitName,
};
use lifecycle_port::error::LifecycleDisposition;

impl LaunchdFailureKind {
    /// Closed list of all [`LaunchdFailureKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::PlistSerialization,
        Self::SupervisorInvocation,
        Self::PermissionDenied,
        Self::UnitNotFound,
        Self::LockContention,
        Self::SupervisorTimeout,
        Self::FilesystemInner,
        Self::IdempotencyStoreInner,
    ];

    /// Returns the canonical lowercase snake-case identifier spelling for this failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PlistSerialization => "plist_serialization",
            Self::SupervisorInvocation => "supervisor_invocation",
            Self::PermissionDenied => "permission_denied",
            Self::UnitNotFound => "unit_not_found",
            Self::LockContention => "lock_contention",
            Self::SupervisorTimeout => "supervisor_timeout",
            Self::FilesystemInner => "filesystem_inner",
            Self::IdempotencyStoreInner => "idempotency_store_inner",
        }
    }
}

impl Display for LaunchdFailureKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl LaunchdLocalFailureKind {
    /// Closed list of all [`LaunchdLocalFailureKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::PlistSerialization,
        Self::SupervisorInvocation,
        Self::PermissionDenied,
        Self::UnitNotFound,
        Self::LockContention,
        Self::SupervisorTimeout,
    ];

    /// Returns the canonical lowercase snake-case identifier spelling for this local failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PlistSerialization => "plist_serialization",
            Self::SupervisorInvocation => "supervisor_invocation",
            Self::PermissionDenied => "permission_denied",
            Self::UnitNotFound => "unit_not_found",
            Self::LockContention => "lock_contention",
            Self::SupervisorTimeout => "supervisor_timeout",
        }
    }

    /// Widens this local failure kind infallibly into [`LaunchdFailureKind`], preserving spelling identity.
    #[must_use]
    pub const fn into_failure_kind(self) -> LaunchdFailureKind {
        match self {
            Self::PlistSerialization => LaunchdFailureKind::PlistSerialization,
            Self::SupervisorInvocation => LaunchdFailureKind::SupervisorInvocation,
            Self::PermissionDenied => LaunchdFailureKind::PermissionDenied,
            Self::UnitNotFound => LaunchdFailureKind::UnitNotFound,
            Self::LockContention => LaunchdFailureKind::LockContention,
            Self::SupervisorTimeout => LaunchdFailureKind::SupervisorTimeout,
        }
    }
}

impl Display for LaunchdLocalFailureKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl LaunchdSupervisorPhase {
    /// Closed list of all [`LaunchdSupervisorPhase`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::PreFlight,
        Self::PlistStaging,
        Self::CustodyLease,
        Self::DomainControl,
    ];

    /// Returns the canonical lowercase snake-case identifier spelling for this supervisor phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreFlight => "pre_flight",
            Self::PlistStaging => "plist_staging",
            Self::CustodyLease => "custody_lease",
            Self::DomainControl => "domain_control",
        }
    }
}

impl Display for LaunchdSupervisorPhase {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Maps a [`FilesystemDisposition`] bijectively onto its matching [`LifecycleDisposition`].
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-MAP-FILESYSTEM-DISPOSITION, BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION
/// // Contract: map_filesystem_disposition and map_idempotency_store_disposition map inner dispositions bijectively onto LifecycleDisposition.
/// // Arrange: PreEffectFailure from FilesystemDisposition and AmbiguousInFlightFailure from IdempotencyStoreDisposition.
/// // Act: call map_filesystem_disposition and map_idempotency_store_disposition.
/// // Assert: each returns its exact LifecycleDisposition counterpart.
/// use adapter_lifecycle_launchd::error::{
///     map_filesystem_disposition, map_idempotency_store_disposition,
/// };
/// use filesystem_port::error::FilesystemDisposition;
/// use idempotency_store_port::error::IdempotencyStoreDisposition;
/// use lifecycle_port::error::LifecycleDisposition;
///
/// // Arrange
/// let fs_disp = FilesystemDisposition::PreEffectFailure;
/// let store_disp = IdempotencyStoreDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let mapped_fs = map_filesystem_disposition(fs_disp);
/// let mapped_store = map_idempotency_store_disposition(store_disp);
///
/// // Assert
/// assert_eq!(mapped_fs, LifecycleDisposition::PreEffectFailure);
/// assert_eq!(mapped_store, LifecycleDisposition::AmbiguousInFlightFailure);
/// ```
#[must_use]
pub const fn map_filesystem_disposition(
    disposition: FilesystemDisposition,
) -> LifecycleDisposition {
    match disposition {
        FilesystemDisposition::ValueRefusal => LifecycleDisposition::ValueRefusal,
        FilesystemDisposition::PreEffectFailure => LifecycleDisposition::PreEffectFailure,
        FilesystemDisposition::SettledPostEffectFailure => {
            LifecycleDisposition::SettledPostEffectFailure
        }
        FilesystemDisposition::AmbiguousInFlightFailure => {
            LifecycleDisposition::AmbiguousInFlightFailure
        }
    }
}

/// Maps an [`IdempotencyStoreDisposition`] bijectively onto its matching [`LifecycleDisposition`].
#[must_use]
pub const fn map_idempotency_store_disposition(
    disposition: IdempotencyStoreDisposition,
) -> LifecycleDisposition {
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => LifecycleDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => LifecycleDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            LifecycleDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            LifecycleDisposition::AmbiguousInFlightFailure
        }
    }
}

impl LaunchdLocalFailureDetail {
    /// Constructs a confined [`LaunchdLocalFailureDetail`] infallibly with `diagnostic_summary: None`.
    #[must_use]
    pub const fn new(params: LaunchdLocalFailureNewParams) -> Self {
        Self {
            kind: params.kind,
            phase: params.phase,
            exit_code: params.exit_code,
            diagnostic_summary: None,
        }
    }

    /// Validates an optional bounded non-secret OS diagnostic summary at a boundary (`1..=256` bytes, zero ASCII control chars).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, XA-04, BRANCH-LOCAL-FAILURE-TRY-NEW-VALID, BRANCH-LOCAL-FAILURE-TRY-NEW-EMPTY-SUMMARY-REFUSED
    /// // Contract: LaunchdLocalFailureDetail::try_new admits bounded printable summaries and refuses empty summaries with EmptyDiagnosticSummary.
    /// // Arrange: one bounded printable summary and one empty summary.
    /// // Act: call LaunchdLocalFailureDetail::try_new on both.
    /// // Assert: printable summary succeeds with matching accessor while empty summary returns EmptyDiagnosticSummary.
    /// use adapter_lifecycle_launchd::error::{
    ///     LaunchdErrorConstructionReason, LaunchdLocalFailureBoundaryParams,
    ///     LaunchdLocalFailureDetail, LaunchdLocalFailureKind, LaunchdSupervisorPhase,
    /// };
    ///
    /// // Arrange
    /// let valid_params = LaunchdLocalFailureBoundaryParams {
    ///     kind: LaunchdLocalFailureKind::SupervisorInvocation,
    ///     phase: LaunchdSupervisorPhase::DomainControl,
    ///     exit_code: Some(113),
    ///     diagnostic_summary: Some("launchctl bootstrap exited 113".to_owned()),
    /// };
    /// let empty_params = LaunchdLocalFailureBoundaryParams {
    ///     kind: LaunchdLocalFailureKind::SupervisorInvocation,
    ///     phase: LaunchdSupervisorPhase::DomainControl,
    ///     exit_code: Some(113),
    ///     diagnostic_summary: Some(String::new()),
    /// };
    ///
    /// // Act
    /// let valid = LaunchdLocalFailureDetail::try_new(valid_params);
    /// let empty = LaunchdLocalFailureDetail::try_new(empty_params);
    ///
    /// // Assert
    /// assert_eq!(
    ///     valid.as_ref().ok().and_then(LaunchdLocalFailureDetail::diagnostic_summary),
    ///     Some("launchctl bootstrap exited 113")
    /// );
    /// assert_eq!(
    ///     empty.err().map(|err| err.reason()),
    ///     Some(LaunchdErrorConstructionReason::EmptyDiagnosticSummary)
    /// );
    /// ```
    pub fn try_new(params: LaunchdLocalFailureBoundaryParams) -> LaunchdLocalFailureDetailReturn {
        if let Some(summary) = &params.diagnostic_summary {
            if summary.is_empty() {
                return Err(LaunchdErrorConstructionError {
                    reason: LaunchdErrorConstructionReason::EmptyDiagnosticSummary,
                    unconsumed_authorization: None,
                });
            }
            if summary.len() > MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES {
                return Err(LaunchdErrorConstructionError {
                    reason: LaunchdErrorConstructionReason::DiagnosticSummaryExceedsMaximum {
                        actual_bytes: summary.len(),
                        max_bytes: MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES,
                    },
                    unconsumed_authorization: None,
                });
            }
            if summary.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
                return Err(LaunchdErrorConstructionError {
                    reason: LaunchdErrorConstructionReason::DiagnosticSummaryContainsControlChars,
                    unconsumed_authorization: None,
                });
            }
        }
        Ok(Self {
            kind: params.kind,
            phase: params.phase,
            exit_code: params.exit_code,
            diagnostic_summary: params.diagnostic_summary,
        })
    }

    /// Returns the narrowed local `launchd` failure kind.
    #[must_use]
    pub const fn kind(&self) -> LaunchdLocalFailureKind {
        self.kind
    }

    /// Returns the supervisor execution phase where the failure occurred.
    #[must_use]
    pub const fn phase(&self) -> LaunchdSupervisorPhase {
        self.phase
    }

    /// Returns the optional numeric exit status from `launchctl`.
    #[must_use]
    pub const fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Borrows the optional bounded non-secret OS diagnostic summary.
    #[must_use]
    pub fn diagnostic_summary(&self) -> Option<&str> {
        self.diagnostic_summary.as_deref()
    }
}

impl Display for LaunchdLocalFailureDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "kind={}, phase={}", self.kind.name(), self.phase.name())?;
        if let Some(code) = self.exit_code {
            write!(f, ", exit_code={code}")?;
        }
        if let Some(summary) = &self.diagnostic_summary {
            write!(f, ", summary={summary}")?;
        }
        Ok(())
    }
}

impl LaunchdErrorContext {
    /// Constructs a validated [`LaunchdErrorContext`] infallibly from already-validated identifiers.
    #[must_use]
    pub fn new(params: LaunchdErrorContextParams) -> Self {
        Self {
            operation: params.operation,
            privilege_scope: params.privilege_scope,
            lock_scope: params.lock_scope,
            unit_name: params.unit_name,
            fencing_token: params.fencing_token,
        }
    }

    /// Returns the closed lifecycle operation kind.
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        self.operation
    }

    /// Returns the validated lifecycle privilege scope.
    #[must_use]
    pub const fn privilege_scope(&self) -> LifecyclePrivilegeScope {
        self.privilege_scope
    }

    /// Returns the validated single-instance lock scope.
    #[must_use]
    pub const fn lock_scope(&self) -> LifecycleLockScope {
        self.lock_scope
    }

    /// Borrows the optional validated target unit name.
    #[must_use]
    pub fn unit_name(&self) -> Option<&LifecycleUnitName> {
        self.unit_name.as_ref()
    }

    /// Returns the optional monotonic lease fencing token.
    #[must_use]
    pub const fn fencing_token(&self) -> Option<FencingToken> {
        self.fencing_token
    }
}

impl Display for LaunchdErrorContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "operation={}, privilege_scope={}, lock_scope={}",
            self.operation.name(),
            self.privilege_scope.name(),
            self.lock_scope.name()
        )?;
        if let Some(unit_name) = &self.unit_name {
            write!(f, ", unit_name={}", unit_name.as_str())?;
        }
        if let Some(fencing_token) = self.fencing_token {
            write!(f, ", fencing_token={}", fencing_token.sequence())?;
        }
        Ok(())
    }
}
