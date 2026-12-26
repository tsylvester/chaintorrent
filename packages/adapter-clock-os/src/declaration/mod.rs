//! Static `ClockDeclaration` (`ClockIdentifier::OsClock`) and monotonic authority-scope narrowing for direct no-deadline OS time reads and separate deadlined retry waits over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], and [`clock_port::declaration`].
//!
//! This adapter folder depends exclusively on [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], and [`clock_port::declaration`] with zero process-boundary I/O, runtime-timer, vendor, or sibling-adapter dependencies, binding admitted [`crate::settings`] handles and holder-declared `ClockRequestForm` sets into static `ClockIdentifier::OsClock` member declarations with monotonic least-authority scope narrowing:
//! - Named adapter identity, timestamp-bound, and static capability constants (each carrying its declarative rationale):
//!   - Member identifier `OS_CLOCK_IDENTIFIER` (`ClockIdentifier::OsClock` from [`clock_port::declaration`]). Rationale: fixes `adapter-clock-os` permanently to its sole production `ClockIdentifier` member so declarations for another member identifier are unrepresentable in this package.
//!   - Wall-clock timestamp floor `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS` (`MIN_ISSUED_AT_UNIX_MILLIS = 1_u64` from [`boundary_wrappers::idempotency_primitives`], matching `MIN_WALL_CLOCK_UNIX_MILLIS` from [`clock_port::declaration`]) and upper timestamp ceiling `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` (`MAX_REPRESENTABLE_CLOCK_MILLIS = 9_223_372_036_854_775_807_u64` from [`clock_port::declaration`]). Rationale: anchoring the wall-clock floor directly to `MIN_ISSUED_AT_UNIX_MILLIS` guarantees every wall-clock timestamp emitted by `ClockIdentifier::OsClock` is admissible by `StageIdempotencyKey`, `ObservedServiceSettlement`, and `SettlementOutcomeEnvelope`, while `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` confines wall-clock and monotonic readings to non-negative signed-64-bit millisecond boundaries.
//!   - Static behavioral invariants `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` (`false`), `OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS` (`false`), and `OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE` (`true`). Rationale: direct synchronous no-deadline OS time reads (`WallClockSample`, `MonotonicSample`, and `XA-06` `FreshnessWindowCheck`) and separate future-returning deadlined cancel-safe `XA-10` retry-backoff waits (`RetryBackoffWait`) perform zero irreversible side effects (safe crash repetition with zero idempotency-store custody), invoke zero inner family ports, and can fail post-admission on pre-epoch or out-of-range OS clock readings (reads and waits), retry-wait call-deadline expiry (`wait_retry` only), or receipt-decode value refusals.
//! - Standalone trusted four-slot declaration function, validated adapter declaration wrapper, and monotonic narrowing types:
//!   - Fieldless collaborator slot `DeclareOsClockDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding zero collaborators because constructing the static `ClockDeclaration` is pure pre-fold admission with zero inner family selections).
//!   - Trusted caller parameters `DeclareOsClockParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding `pub settings: OsClockSettings` (from [`crate::settings`], supplying the holder's admitted `ClockAuthorityScope` ceiling) and `pub narrowed_authority_scope: Option<ClockAuthorityScope>` (optional stricter scope that must satisfy `settings.authority_scope().permits_scope(narrowed)`).
//!   - Trusted declaration payload `DeclareOsClockPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub accepted_request_forms: BTreeSet<ClockRequestForm>` (`1..=MAX_DECLARED_CLOCK_FORMS` canonically ordered request forms covering the holder's `WallClockSample`, `MonotonicSample`, `XA-06` `FreshnessWindowCheck(FreshnessWindowBounds)`, and `XA-10` `RetryBackoffWait(RetryBackoffBounds)` stages).
//!   - Narrowing parameter struct `NarrowOsClockAuthorityScopeParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub target_authority_scope: ClockAuthorityScope` and `pub accepted_request_forms: Option<BTreeSet<ClockRequestForm>>` (when `None`, retains the parent declaration's `accepted_request_forms` unchanged and fails closed if any retained form exceeds `target_authority_scope`; when `Some(forms)`, requires `forms` to be a non-empty subset of the parent declaration's `accepted_request_forms` permitted by `target_authority_scope`).
//!   - Validated adapter declaration `OsClockDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding private `clock_declaration: ClockDeclaration` (fixed to `OS_CLOCK_IDENTIFIER`, `OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE`, `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT`, and `OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS`) and private `minimum_required_authority_scope: ClockAuthorityScope` (the unique join-semilattice minimum `ClockAuthorityScope` covering every `ClockRequestForm::operation_kind()` in `accepted_request_forms`, guaranteed `granted_authority_scope.permits_scope(minimum_required_authority_scope)`). Constructed exclusively by `declare_os_clock(deps: &DeclareOsClockDeps, params: DeclareOsClockParams, payload: DeclareOsClockPayload) -> DeclareOsClockReturn` (`DeclareOsClockFn`) or `OsClockDeclaration::narrow_authority_scope(&self, params: NarrowOsClockAuthorityScopeParams) -> OsClockDeclarationReturn`.
//!   - `OsClockDeclaration` exposes `clock_declaration(&self) -> &ClockDeclaration`, `into_clock_declaration(self) -> ClockDeclaration`, `identifier(&self) -> ClockIdentifier`, `granted_authority_scope(&self) -> ClockAuthorityScope`, `accepted_request_forms(&self) -> &BTreeSet<ClockRequestForm>`, `accepts_request_form(&self, form: ClockRequestForm) -> bool`, `minimum_required_authority_scope(&self) -> ClockAuthorityScope`, `performs_irreversible_effect(&self) -> bool`, `has_inner_family_selections(&self) -> bool`, `can_raise_post_admission_refusal_or_failure(&self) -> bool`, and `narrow_authority_scope(&self, params: NarrowOsClockAuthorityScopeParams) -> OsClockDeclarationReturn`.
//!   - Type aliases `OsClockDeclarationReturn` (`Result<OsClockDeclaration, OsClockDeclarationError>`), `DeclareOsClockReturn` (`Result<OsClockDeclaration, OsClockDeclarationError>`), and `DeclareOsClockFn` (`fn(&DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload) -> DeclareOsClockReturn`).
//! - Distinct pre-fold declaration refusal `OsClockDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, heap-free, secret-free, zero `Arc`/`Rc`, separate from `OsClockConfigurationRefusal`, `ClockError`, `OsClockError`, and runtime value refusals):
//!   - Variants `AuthorityScopeWideningRefused { current_scope: ClockAuthorityScope, requested_scope: ClockAuthorityScope }`, `NarrowedFormNotAcceptedByParent { offending_form: ClockRequestForm }`, and `ClockDeclaration(ClockDeclarationError)` (carrying the callee's error from [`clock_port::declaration`] unchanged and exposing it via `std::error::Error::source`).
//! - `#[cfg(any(test, feature = "test-support"))]` builders and function mock:
//!   - `Option`-override builders for every owned struct (`DeclareOsClockDeps`, `DeclareOsClockParams`, `DeclareOsClockPayload`, `NarrowOsClockAuthorityScopeParams`, and `OsClockDeclaration`, with `build_os_clock_declaration` routing through `declare_os_clock` and `build_declare_os_clock_params` composing `build_os_clock_settings` from [`crate::settings`]), plus `mock_declare_os_clock` implementing `DeclareOsClockFn`.
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`clock_port::declaration`]
//!
//! Requirements:
//! - `XA-06@v3`
//! - `XA-10@v3`
//!
//! Coupled: adapter-clock-os/{settings,declaration,error,adapter}
//!
//! Branches (`declare_os_clock`):
//! - `BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED`: Condition: `params.narrowed_authority_scope` is `Some(requested_scope)` and `!params.settings.authority_scope().permits_scope(requested_scope)`.
//!   Decision: enforces monotonic least-authority narrowing by refusing any scope widening or cross-domain jump past `params.settings.authority_scope()` before declaration construction. Dependency: `OsClockSettings::authority_scope` and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Err(OsClockDeclarationError::AuthorityScopeWideningRefused { current_scope: params.settings.authority_scope(), requested_scope })`.
//! - `BRANCH-DECLARE-CLOCK-DECLARATION-INVALID`: Condition: `params.narrowed_authority_scope` is `None` or `Some(requested_scope)` permitted by `params.settings.authority_scope()`, and `ClockDeclaration::try_new` rejects `payload.accepted_request_forms` (`EmptyAcceptedRequestForms`, `AcceptedRequestFormsExceedMaximum`, or `AcceptedFormExceedsAuthorityScope`).
//!   Decision: delegates form-set cardinality and per-operation authority validation to `ClockDeclaration::try_new` with `OS_CLOCK_IDENTIFIER` and `OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE` (`true`), propagating the callee's `ClockDeclarationError` unchanged. Dependency: `OsClockSettings::authority_scope`, `ClockAuthorityScope::permits_scope`, and `ClockDeclaration::try_new`.
//!   Outcome: returns `Err(OsClockDeclarationError::ClockDeclaration(source))`.
//! - `BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE`: Condition: `params.narrowed_authority_scope` is `None`, and `ClockDeclaration::try_new` admits `OS_CLOCK_IDENTIFIER`, `params.settings.authority_scope()`, `payload.accepted_request_forms`, and `OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE` (`true`).
//!   Decision: computes `minimum_required_authority_scope` by total lattice join over `ClockRequestForm::operation_kind` across `payload.accepted_request_forms` (`WallClockSample -> WallClockReadOnly`, `MonotonicSample -> MonotonicReadOnly`, `FreshnessWindowCheck -> WallAndMonotonicReadOnly`, `RetryBackoffWait -> MonotonicReadAndWait`) and seals the admitted `ClockDeclaration` inside `OsClockDeclaration`. Dependency: `OsClockSettings::authority_scope`, `ClockDeclaration::try_new`, `ClockRequestForm::operation_kind`, and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Ok(OsClockDeclaration)` with `identifier() == ClockIdentifier::OsClock`, `granted_authority_scope() == params.settings.authority_scope()`, and `granted_authority_scope().permits_scope(minimum_required_authority_scope())`.
//! - `BRANCH-DECLARE-NARROWED-SCOPE`: Condition: `params.narrowed_authority_scope` is `Some(requested_scope)` permitted by `params.settings.authority_scope()`, and `ClockDeclaration::try_new` admits `OS_CLOCK_IDENTIFIER`, `requested_scope`, `payload.accepted_request_forms`, and `OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE` (`true`).
//!   Decision: computes `minimum_required_authority_scope` by total lattice join over `ClockRequestForm::operation_kind` across `payload.accepted_request_forms` and seals the narrowed `ClockDeclaration` inside `OsClockDeclaration`. Dependency: `OsClockSettings::authority_scope`, `ClockAuthorityScope::permits_scope`, `ClockDeclaration::try_new`, and `ClockRequestForm::operation_kind`.
//!   Outcome: returns `Ok(OsClockDeclaration)` with `identifier() == ClockIdentifier::OsClock`, `granted_authority_scope() == requested_scope`, and `granted_authority_scope().permits_scope(minimum_required_authority_scope())`.
//!
//! Branches (`OsClockDeclaration::narrow_authority_scope`):
//! - `BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED`: Condition: `!self.clock_declaration.granted_authority_scope().permits_scope(params.target_authority_scope)`.
//!   Decision: refuses widening or incomparable cross-domain scope changes fail-closed before inspecting request forms. Dependency: `ClockDeclaration::granted_authority_scope` and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Err(OsClockDeclarationError::AuthorityScopeWideningRefused { current_scope: self.clock_declaration.granted_authority_scope(), requested_scope: params.target_authority_scope })`.
//! - `BRANCH-NARROW-FORM-NOT-IN-PARENT`: Condition: `self.clock_declaration.granted_authority_scope().permits_scope(params.target_authority_scope)` holds, `params.accepted_request_forms` is `Some(requested_forms)`, and at least one form in `requested_forms` is not accepted by `self.clock_declaration`.
//!   Decision: scans `requested_forms` in ascending canonical `BTreeSet` order and rejects the least `offending_form` absent from `self.clock_declaration.accepted_request_forms()` so narrowing never adds forms beyond the parent declaration. Dependency: `ClockDeclaration::granted_authority_scope`, `ClockAuthorityScope::permits_scope`, and `ClockDeclaration::accepts_request_form`.
//!   Outcome: returns `Err(OsClockDeclarationError::NarrowedFormNotAcceptedByParent { offending_form })`.
//! - `BRANCH-NARROW-CLOCK-DECLARATION-INVALID`: Condition: scope narrowing is monotonic, every explicitly requested form (when `Some`) is accepted by `self.clock_declaration`, and `ClockDeclaration::try_new` rejects the candidate forms against `params.target_authority_scope` (`EmptyAcceptedRequestForms` when `Some(empty)` is supplied, or `AcceptedFormExceedsAuthorityScope` when a retained or subset form is unpermitted by `params.target_authority_scope`).
//!   Decision: preserves fail-closed validation without silently dropping unpermitted forms, propagating `ClockDeclaration::try_new`'s `ClockDeclarationError` unchanged. Dependency: `ClockDeclaration::granted_authority_scope`, `ClockAuthorityScope::permits_scope`, `ClockDeclaration::accepts_request_form`, and `ClockDeclaration::try_new`.
//!   Outcome: returns `Err(OsClockDeclarationError::ClockDeclaration(source))`.
//! - `BRANCH-NARROW-RETAINING-FORMS`: Condition: `params.accepted_request_forms` is `None`, `self.clock_declaration.granted_authority_scope().permits_scope(params.target_authority_scope)` holds, and every form in `self.clock_declaration.accepted_request_forms()` is permitted by `params.target_authority_scope`.
//!   Decision: constructs the narrowed `ClockDeclaration` retaining `self.clock_declaration.accepted_request_forms()` unchanged via `ClockDeclaration::try_new` and preserves `self.minimum_required_authority_scope`. Dependency: `ClockDeclaration::granted_authority_scope`, `ClockAuthorityScope::permits_scope`, `ClockDeclaration::accepted_request_forms`, and `ClockDeclaration::try_new`.
//!   Outcome: returns `Ok(OsClockDeclaration)` with `granted_authority_scope() == params.target_authority_scope`, identical `accepted_request_forms()`, and identical `minimum_required_authority_scope()`.
//! - `BRANCH-NARROW-SUBSET-FORMS`: Condition: `params.accepted_request_forms` is `Some(requested_forms)` forming a non-empty subset of `self.clock_declaration.accepted_request_forms()`, `self.clock_declaration.granted_authority_scope().permits_scope(params.target_authority_scope)` holds, and every form in `requested_forms` is permitted by `params.target_authority_scope`.
//!   Decision: recomputes `minimum_required_authority_scope` by total lattice join over `requested_forms` and constructs the narrowed `ClockDeclaration` via `ClockDeclaration::try_new`. Dependency: `ClockDeclaration::granted_authority_scope`, `ClockAuthorityScope::permits_scope`, `ClockDeclaration::accepts_request_form`, `ClockDeclaration::try_new`, and `ClockRequestForm::operation_kind`.
//!   Outcome: returns `Ok(OsClockDeclaration)` with `granted_authority_scope() == params.target_authority_scope`, `accepted_request_forms() == &requested_forms`, and `granted_authority_scope().permits_scope(minimum_required_authority_scope())`.
//!
//! Branches (`OsClockDeclaration::clock_declaration`):
//! - `BRANCH-OS-DECL-INSPECT-CLOCK-DECLARATION`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: borrows the private `ClockDeclaration` in place for fold and receipt acceptance checks. Dependency: none.
//!   Outcome: returns `&ClockDeclaration`.
//!
//! Branches (`OsClockDeclaration::into_clock_declaration`):
//! - `BRANCH-OS-DECL-INTO-CLOCK-DECLARATION`: Condition: `OsClockDeclaration` passed by value.
//!   Decision: moves the private `ClockDeclaration` out of `OsClockDeclaration` without cloning. Dependency: none.
//!   Outcome: returns `ClockDeclaration`.
//!
//! Branches (`OsClockDeclaration::identifier`):
//! - `BRANCH-OS-DECL-INSPECT-IDENTIFIER`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: delegates to `self.clock_declaration.identifier()`. Dependency: `ClockDeclaration::identifier`.
//!   Outcome: returns `ClockIdentifier::OsClock`.
//!
//! Branches (`OsClockDeclaration::granted_authority_scope`):
//! - `BRANCH-OS-DECL-INSPECT-AUTHORITY-SCOPE`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: delegates to `self.clock_declaration.granted_authority_scope()`. Dependency: `ClockDeclaration::granted_authority_scope`.
//!   Outcome: returns `ClockAuthorityScope`.
//!
//! Branches (`OsClockDeclaration::accepted_request_forms`):
//! - `BRANCH-OS-DECL-INSPECT-ACCEPTED-FORMS`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: delegates to `self.clock_declaration.accepted_request_forms()`. Dependency: `ClockDeclaration::accepted_request_forms`.
//!   Outcome: returns `&BTreeSet<ClockRequestForm>`.
//!
//! Branches (`OsClockDeclaration::accepts_request_form`):
//! - `BRANCH-OS-DECL-ACCEPTS-FORM-TRUE`: Condition: `self.clock_declaration.accepts_request_form(form)` returns `true`.
//!   Decision: delegates membership lookup to `ClockDeclaration::accepts_request_form`. Dependency: `ClockDeclaration::accepts_request_form`.
//!   Outcome: returns `true`.
//! - `BRANCH-OS-DECL-ACCEPTS-FORM-FALSE`: Condition: `self.clock_declaration.accepts_request_form(form)` returns `false`.
//!   Decision: delegates membership lookup to `ClockDeclaration::accepts_request_form`. Dependency: `ClockDeclaration::accepts_request_form`.
//!   Outcome: returns `false`.
//!
//! Branches (`OsClockDeclaration::minimum_required_authority_scope`):
//! - `BRANCH-OS-DECL-INSPECT-MINIMUM-SCOPE`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: reads private `minimum_required_authority_scope` by copy. Dependency: none.
//!   Outcome: returns `ClockAuthorityScope` covering every operation in `self.accepted_request_forms()` and contained within `self.granted_authority_scope()`.
//!
//! Branches (`OsClockDeclaration::performs_irreversible_effect`):
//! - `BRANCH-OS-DECL-NO-IRREVERSIBLE-EFFECT`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: delegates to `self.clock_declaration.performs_irreversible_effect()`, confirming zero irreversible side effects and safe crash repetition. Dependency: `ClockDeclaration::performs_irreversible_effect`.
//!   Outcome: returns `false`.
//!
//! Branches (`OsClockDeclaration::has_inner_family_selections`):
//! - `BRANCH-OS-DECL-NO-INNER-SELECTIONS`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: delegates to `self.clock_declaration.has_inner_family_selections()`, confirming zero inner family selections. Dependency: `ClockDeclaration::has_inner_family_selections`.
//!   Outcome: returns `false`.
//!
//! Branches (`OsClockDeclaration::can_raise_post_admission_refusal_or_failure`):
//! - `BRANCH-OS-DECL-POST-ADMISSION-FAILURE`: Condition: `OsClockDeclaration` borrowed by shared reference.
//!   Decision: delegates to `self.clock_declaration.can_raise_post_admission_refusal_or_failure()`. Dependency: `ClockDeclaration::can_raise_post_admission_refusal_or_failure`.
//!   Outcome: returns `true`.
//!
//! Branches (`OsClockDeclarationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-OS-DECL-ERROR-DISPLAY`: Condition: any `OsClockDeclarationError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats secret-free diagnostics-only failure context rendering closed identifiers via `ClockAuthorityScope::name` and `ClockOperationKind::name` and delegating `ClockDeclaration(source)` to `ClockDeclarationError::fmt` (never used for admission, comparison, keying, or persistence). Dependency: `ClockAuthorityScope::name`, `ClockOperationKind::name`, `ClockRequestForm::operation_kind`, `ClockDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`OsClockDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-OS-DECL-ERROR-SOURCE-CLOCK-DECLARATION`: Condition: `self` is `OsClockDeclarationError::ClockDeclaration(source)`.
//!   Decision: exposes the carried `ClockDeclarationError` unchanged by reference. Dependency: none.
//!   Outcome: returns `Some(source)`.
//! - `BRANCH-OS-DECL-ERROR-SOURCE-NONE`: Condition: `self` is `OsClockDeclarationError::AuthorityScopeWideningRefused { .. }` or `OsClockDeclarationError::NarrowedFormNotAcceptedByParent { .. }`.
//!   Decision: exhaustive `match` over the local refusal variants reports no nested underlying error cause. Dependency: none.
//!   Outcome: returns `None`.

mod error_impl;
mod interface;
mod lattice;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_narrowing_and_errors;

pub use self::interface::{
    DeclareOsClockDeps, DeclareOsClockFn, DeclareOsClockParams, DeclareOsClockPayload,
    DeclareOsClockReturn, NarrowOsClockAuthorityScopeParams,
    OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE, OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS,
    OS_CLOCK_IDENTIFIER, OS_CLOCK_MAX_REPRESENTABLE_MILLIS, OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS,
    OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT, OsClockDeclaration, OsClockDeclarationError,
    OsClockDeclarationReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeclareOsClockDepsOverrides, DeclareOsClockParamsOverrides, DeclareOsClockPayloadOverrides,
    NarrowOsClockAuthorityScopeParamsOverrides, OsClockDeclarationOverrides,
    build_declare_os_clock_deps, build_declare_os_clock_params, build_declare_os_clock_payload,
    build_narrow_os_clock_authority_scope_params, build_os_clock_declaration,
    mock_declare_os_clock,
};

use std::collections::BTreeSet;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
    ClockDeclarationError, ClockIdentifier, ClockRequestForm,
};

use self::lattice::compute_minimum_required_authority_scope;

/// Validates monotonic least-authority scope narrowing against admitted [`crate::settings::OsClockSettings`], delegates request-form admission to [`ClockDeclaration::try_new`] under [`OS_CLOCK_IDENTIFIER`], and constructs a sealed [`OsClockDeclaration`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED, BRANCH-DECLARE-CLOCK-DECLARATION-INVALID, BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE, BRANCH-DECLARE-NARROWED-SCOPE
/// // Contract: declare_os_clock refuses scope widening beyond settings.authority_scope(), propagates ClockDeclarationError on invalid forms, and admits both full-settings and monotonically narrowed declarations.
/// // Arrange: WallAndMonotonicReadOnly settings and payloads covering widening refusal, empty-form refusal, settings-scope admission, and WallClockReadOnly narrowing.
/// // Act: invoke declare_os_clock across all four scenarios.
/// // Assert: widening returns AuthorityScopeWideningRefused, empty forms returns ClockDeclaration(EmptyAcceptedRequestForms), and valid admissions fix identifier to OsClock while preserving granted and minimum required scopes.
/// use std::collections::BTreeSet;
/// use adapter_clock_os::declaration::{
///     DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload, OsClockDeclarationError,
///     declare_os_clock,
/// };
/// use adapter_clock_os::settings::{
///     AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, admit_os_clock_settings,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockRequestForm,
/// };
///
/// // Arrange
/// let deps = DeclareOsClockDeps {};
/// let settings = admit_os_clock_settings(
///     &AdmitOsClockSettingsDeps {},
///     AdmitOsClockSettingsParams {
///         holder_scope_ceiling: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     },
///     serde_json::json!({ "authority_scope": "wall_and_monotonic_read_only" }),
/// )
/// .expect("valid settings");
///
/// // Act
/// let widening = declare_os_clock(
///     &deps,
///     DeclareOsClockParams {
///         settings,
///         narrowed_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
///     },
///     DeclareOsClockPayload {
///         accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample]),
///     },
/// );
/// let empty = declare_os_clock(
///     &deps,
///     DeclareOsClockParams {
///         settings,
///         narrowed_authority_scope: None,
///     },
///     DeclareOsClockPayload {
///         accepted_request_forms: BTreeSet::new(),
///     },
/// );
/// let admitted = declare_os_clock(
///     &deps,
///     DeclareOsClockParams {
///         settings,
///         narrowed_authority_scope: None,
///     },
///     DeclareOsClockPayload {
///         accepted_request_forms: BTreeSet::from([
///             ClockRequestForm::WallClockSample,
///             ClockRequestForm::MonotonicSample,
///         ]),
///     },
/// )?;
/// let narrowed = declare_os_clock(
///     &deps,
///     DeclareOsClockParams {
///         settings,
///         narrowed_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
///     },
///     DeclareOsClockPayload {
///         accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample]),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     widening,
///     Err(OsClockDeclarationError::AuthorityScopeWideningRefused {
///         current_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///         requested_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
///     })
/// );
/// assert_eq!(
///     empty,
///     Err(OsClockDeclarationError::ClockDeclaration(
///         ClockDeclarationError::EmptyAcceptedRequestForms,
///     ))
/// );
/// assert_eq!(admitted.identifier(), ClockIdentifier::OsClock);
/// assert_eq!(
///     admitted.granted_authority_scope(),
///     ClockAuthorityScope::WallAndMonotonicReadOnly
/// );
/// assert_eq!(
///     admitted.minimum_required_authority_scope(),
///     ClockAuthorityScope::WallAndMonotonicReadOnly
/// );
/// assert_eq!(
///     narrowed.granted_authority_scope(),
///     ClockAuthorityScope::WallClockReadOnly
/// );
/// assert_eq!(
///     narrowed.minimum_required_authority_scope(),
///     ClockAuthorityScope::WallClockReadOnly
/// );
/// Ok::<(), OsClockDeclarationError>(())
/// ```
pub fn declare_os_clock(
    deps: &DeclareOsClockDeps,
    params: DeclareOsClockParams,
    payload: DeclareOsClockPayload,
) -> DeclareOsClockReturn {
    let &DeclareOsClockDeps {} = deps;
    let settings_scope = params.settings.authority_scope();
    let granted_authority_scope = match params.narrowed_authority_scope {
        None => settings_scope,
        Some(requested_scope) => {
            if !settings_scope.permits_scope(requested_scope) {
                return Err(OsClockDeclarationError::AuthorityScopeWideningRefused {
                    current_scope: settings_scope,
                    requested_scope,
                });
            }
            requested_scope
        }
    };

    let clock_declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: OS_CLOCK_IDENTIFIER,
        granted_authority_scope,
        accepted_request_forms: payload.accepted_request_forms,
        can_raise_post_admission_refusal_or_failure: OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE,
    })
    .map_err(OsClockDeclarationError::ClockDeclaration)?;

    let minimum_required_authority_scope =
        compute_minimum_required_authority_scope(clock_declaration.accepted_request_forms())
            .ok_or(OsClockDeclarationError::ClockDeclaration(
                ClockDeclarationError::EmptyAcceptedRequestForms,
            ))?;

    Ok(OsClockDeclaration {
        clock_declaration,
        minimum_required_authority_scope,
    })
}

impl OsClockDeclaration {
    /// Borrows the sealed [`ClockDeclaration`] in place for fold and receipt acceptance checks.
    #[must_use]
    pub const fn clock_declaration(&self) -> &ClockDeclaration {
        &self.clock_declaration
    }

    /// Moves the sealed [`ClockDeclaration`] out of this wrapper without cloning.
    #[must_use]
    pub fn into_clock_declaration(self) -> ClockDeclaration {
        self.clock_declaration
    }

    /// Returns the permanently fixed [`ClockIdentifier::OsClock`] member identifier.
    #[must_use]
    pub const fn identifier(&self) -> ClockIdentifier {
        self.clock_declaration.identifier()
    }

    /// Returns the holder-scoped [`ClockAuthorityScope`] granted to this declaration.
    #[must_use]
    pub const fn granted_authority_scope(&self) -> ClockAuthorityScope {
        self.clock_declaration.granted_authority_scope()
    }

    /// Borrows the canonically ordered set of accepted [`ClockRequestForm`]s.
    #[must_use]
    pub const fn accepted_request_forms(&self) -> &BTreeSet<ClockRequestForm> {
        self.clock_declaration.accepted_request_forms()
    }

    /// Reports whether `form` is accepted by this declaration.
    #[must_use]
    pub fn accepts_request_form(&self, form: ClockRequestForm) -> bool {
        self.clock_declaration.accepts_request_form(form)
    }

    /// Returns the join-semilattice minimum [`ClockAuthorityScope`] covering every accepted request form.
    #[must_use]
    pub const fn minimum_required_authority_scope(&self) -> ClockAuthorityScope {
        self.minimum_required_authority_scope
    }

    /// Reports that OS clock reads and cancel-safe retry waits perform zero irreversible side effects (`false`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.clock_declaration.performs_irreversible_effect()
    }

    /// Reports that `adapter-clock-os` invokes zero inner family selections (`false`).
    #[must_use]
    pub const fn has_inner_family_selections(&self) -> bool {
        self.clock_declaration.has_inner_family_selections()
    }

    /// Reports that this process-boundary clock adapter can raise post-admission refusals or failures (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal_or_failure(&self) -> bool {
        self.clock_declaration
            .can_raise_post_admission_refusal_or_failure()
    }

    /// Monotonically narrows this declaration's authority scope and optionally its accepted request forms fail-closed, never widening scope, adding parent-absent forms, or silently dropping unpermitted forms.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-06, XA-10, BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED, BRANCH-NARROW-FORM-NOT-IN-PARENT, BRANCH-NARROW-CLOCK-DECLARATION-INVALID, BRANCH-NARROW-RETAINING-FORMS, BRANCH-NARROW-SUBSET-FORMS
    /// // Contract: OsClockDeclaration::narrow_authority_scope refuses scope widening, parent-absent forms, and unpermitted/empty forms fail-closed while admitting valid retained-form and subset-form narrowings.
    /// // Arrange: a WallAndMonotonicReadOnly parent declaration accepting WallClockSample and MonotonicSample.
    /// // Act: attempt widening to WallAndMonotonicReadAndWait, adding an unaccepted FreshnessWindowCheck form, retaining MonotonicSample under WallClockReadOnly, subsetting to WallClockSample, and retaining WallClockSample under WallClockReadOnly.
    /// // Assert: each invalid narrowing returns its exact OsClockDeclarationError variant and both valid narrowings succeed with expected scopes and forms.
    /// use std::collections::BTreeSet;
    /// use adapter_clock_os::declaration::{
    ///     DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload,
    ///     NarrowOsClockAuthorityScopeParams, OsClockDeclarationError, declare_os_clock,
    /// };
    /// use adapter_clock_os::settings::{
    ///     AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, admit_os_clock_settings,
    /// };
    /// use clock_port::declaration::{
    ///     ClockAuthorityScope, ClockDeclarationError, ClockOperationKind, ClockRequestForm,
    ///     FreshnessWindowBounds, FreshnessWindowBoundsParams,
    /// };
    ///
    /// // Arrange
    /// let settings = admit_os_clock_settings(
    ///     &AdmitOsClockSettingsDeps {},
    ///     AdmitOsClockSettingsParams {
    ///         holder_scope_ceiling: ClockAuthorityScope::WallAndMonotonicReadOnly,
    ///     },
    ///     serde_json::json!({ "authority_scope": "wall_and_monotonic_read_only" }),
    /// )
    /// .expect("valid settings");
    /// let parent = declare_os_clock(
    ///     &DeclareOsClockDeps {},
    ///     DeclareOsClockParams {
    ///         settings,
    ///         narrowed_authority_scope: None,
    ///     },
    ///     DeclareOsClockPayload {
    ///         accepted_request_forms: BTreeSet::from([
    ///             ClockRequestForm::WallClockSample,
    ///             ClockRequestForm::MonotonicSample,
    ///         ]),
    ///     },
    /// )?;
    /// let unaccepted_freshness = ClockRequestForm::FreshnessWindowCheck(
    ///     FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
    ///         declared_window_millis: 30_000,
    ///         stricter_local_cap_millis: None,
    ///     })
    ///     .expect("valid freshness bounds"),
    /// );
    ///
    /// // Act
    /// let widening = parent.narrow_authority_scope(NarrowOsClockAuthorityScopeParams {
    ///     target_authority_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
    ///     accepted_request_forms: None,
    /// });
    /// let absent_form = parent.narrow_authority_scope(NarrowOsClockAuthorityScopeParams {
    ///     target_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
    ///     accepted_request_forms: Some(BTreeSet::from([unaccepted_freshness])),
    /// });
    /// let unpermitted_retained = parent.narrow_authority_scope(NarrowOsClockAuthorityScopeParams {
    ///     target_authority_scope: ClockAuthorityScope::WallClockReadOnly,
    ///     accepted_request_forms: None,
    /// });
    /// let subset = parent.narrow_authority_scope(NarrowOsClockAuthorityScopeParams {
    ///     target_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
    ///     accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
    /// })?;
    /// let retained = subset.narrow_authority_scope(NarrowOsClockAuthorityScopeParams {
    ///     target_authority_scope: ClockAuthorityScope::WallClockReadOnly,
    ///     accepted_request_forms: None,
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(
    ///     widening,
    ///     Err(OsClockDeclarationError::AuthorityScopeWideningRefused {
    ///         current_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
    ///         requested_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
    ///     })
    /// );
    /// assert_eq!(
    ///     absent_form,
    ///     Err(OsClockDeclarationError::NarrowedFormNotAcceptedByParent {
    ///         offending_form: unaccepted_freshness,
    ///     })
    /// );
    /// assert_eq!(
    ///     unpermitted_retained,
    ///     Err(OsClockDeclarationError::ClockDeclaration(
    ///         ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
    ///             granted_scope: ClockAuthorityScope::WallClockReadOnly,
    ///             offending_operation: ClockOperationKind::MonotonicSample,
    ///         },
    ///     ))
    /// );
    /// assert_eq!(
    ///     subset.minimum_required_authority_scope(),
    ///     ClockAuthorityScope::WallClockReadOnly
    /// );
    /// assert_eq!(
    ///     retained.granted_authority_scope(),
    ///     ClockAuthorityScope::WallClockReadOnly
    /// );
    /// assert_eq!(
    ///     retained.accepted_request_forms(),
    ///     subset.accepted_request_forms()
    /// );
    /// Ok::<(), OsClockDeclarationError>(())
    /// ```
    pub fn narrow_authority_scope(
        &self,
        params: NarrowOsClockAuthorityScopeParams,
    ) -> OsClockDeclarationReturn {
        let current_scope = self.clock_declaration.granted_authority_scope();
        if !current_scope.permits_scope(params.target_authority_scope) {
            return Err(OsClockDeclarationError::AuthorityScopeWideningRefused {
                current_scope,
                requested_scope: params.target_authority_scope,
            });
        }

        match params.accepted_request_forms {
            None => {
                let clock_declaration =
                    ClockDeclaration::try_new(ClockDeclarationConstructorParams {
                        identifier: OS_CLOCK_IDENTIFIER,
                        granted_authority_scope: params.target_authority_scope,
                        accepted_request_forms: self
                            .clock_declaration
                            .accepted_request_forms()
                            .clone(),
                        can_raise_post_admission_refusal_or_failure:
                            OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE,
                    })
                    .map_err(OsClockDeclarationError::ClockDeclaration)?;
                Ok(Self {
                    clock_declaration,
                    minimum_required_authority_scope: self.minimum_required_authority_scope,
                })
            }
            Some(requested_forms) => {
                for &form in &requested_forms {
                    if !self.clock_declaration.accepts_request_form(form) {
                        return Err(OsClockDeclarationError::NarrowedFormNotAcceptedByParent {
                            offending_form: form,
                        });
                    }
                }
                let clock_declaration =
                    ClockDeclaration::try_new(ClockDeclarationConstructorParams {
                        identifier: OS_CLOCK_IDENTIFIER,
                        granted_authority_scope: params.target_authority_scope,
                        accepted_request_forms: requested_forms,
                        can_raise_post_admission_refusal_or_failure:
                            OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE,
                    })
                    .map_err(OsClockDeclarationError::ClockDeclaration)?;
                let minimum_required_authority_scope = compute_minimum_required_authority_scope(
                    clock_declaration.accepted_request_forms(),
                )
                .ok_or(OsClockDeclarationError::ClockDeclaration(
                    ClockDeclarationError::EmptyAcceptedRequestForms,
                ))?;
                Ok(Self {
                    clock_declaration,
                    minimum_required_authority_scope,
                })
            }
        }
    }
}
