//! Named adapter identity, timestamp-bound, and static capability constants, four-slot declaration types, validated declaration wrapper, monotonic narrowing parameters, and typed pre-fold declaration refusal for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationError, ClockIdentifier,
    ClockRequestForm, MAX_REPRESENTABLE_CLOCK_MILLIS, MIN_WALL_CLOCK_UNIX_MILLIS,
};

use crate::settings::OsClockSettings;

/// Sole production [`ClockIdentifier`] member (`ClockIdentifier::OsClock`) fixed permanently for `adapter-clock-os` so declarations for another member identifier are unrepresentable in this package.
pub const OS_CLOCK_IDENTIFIER: ClockIdentifier = ClockIdentifier::OsClock;

/// Wall-clock Unix timestamp floor in milliseconds (`1_u64`), anchored directly to [`MIN_ISSUED_AT_UNIX_MILLIS`] (matching [`MIN_WALL_CLOCK_UNIX_MILLIS`]) so every wall-clock timestamp emitted by `ClockIdentifier::OsClock` is admissible by `StageIdempotencyKey`, `ObservedServiceSettlement`, and `SettlementOutcomeEnvelope`.
pub const OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS: u64 = MIN_ISSUED_AT_UNIX_MILLIS;

/// Upper wall-clock and monotonic timestamp ceiling in milliseconds (`9_223_372_036_854_775_807_u64`), anchored to [`MAX_REPRESENTABLE_CLOCK_MILLIS`] to confine readings to non-negative signed-64-bit millisecond boundaries.
pub const OS_CLOCK_MAX_REPRESENTABLE_MILLIS: u64 = MAX_REPRESENTABLE_CLOCK_MILLIS;

/// Static non-irreversibility invariant (`false`): OS clock sampling, `XA-06` freshness evaluation, and cancel-safe `XA-10` retry-backoff waits perform zero irreversible side effects and require zero idempotency-store custody.
pub const OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT: bool = false;

/// Static leaf-member invariant (`false`): `adapter-clock-os` invokes zero inner family ports.
pub const OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS: bool = false;

/// Static process-boundary failure invariant (`true`): direct OS clock reads and deadlined retry waits can fail post-admission on pre-epoch or out-of-range OS clock readings, retry-wait call-deadline expiry (`wait_retry` only), or receipt-decode value refusals.
pub const OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE: bool = true;

const _: () = assert!(OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS == MIN_WALL_CLOCK_UNIX_MILLIS);
const _: () = assert!(OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS <= OS_CLOCK_MAX_REPRESENTABLE_MILLIS);

/// Fieldless collaborator slot for [`super::declare_os_clock`], holding zero collaborators because static [`ClockDeclaration`] construction is pure pre-fold admission with zero inner family selections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareOsClockDeps {}

/// Trusted caller parameters for [`super::declare_os_clock`] supplying the holder's admitted [`OsClockSettings`] authority ceiling and an optional stricter scope narrowing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareOsClockParams {
    /// Admitted holder-scoped [`OsClockSettings`] handle supplying the holder's [`ClockAuthorityScope`] ceiling.
    pub settings: OsClockSettings,
    /// Optional stricter [`ClockAuthorityScope`] that must satisfy `settings.authority_scope().permits_scope(narrowed)`.
    pub narrowed_authority_scope: Option<ClockAuthorityScope>,
}

/// Trusted declaration payload for [`super::declare_os_clock`] carrying the holder's canonically ordered accepted request forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareOsClockPayload {
    /// Non-empty canonically ordered set (`1..=MAX_DECLARED_CLOCK_FORMS`) of accepted [`ClockRequestForm`]s covering the holder's `WallClockSample`, `MonotonicSample`, `XA-06` `FreshnessWindowCheck`, and `XA-10` `RetryBackoffWait` stages.
    pub accepted_request_forms: BTreeSet<ClockRequestForm>,
}

/// Parameters consumed by [`OsClockDeclaration::narrow_authority_scope`] to derive a strictly narrower or equal authority declaration without widening scope or adding unaccepted forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarrowOsClockAuthorityScopeParams {
    /// Target [`ClockAuthorityScope`] that must be permitted by the parent declaration's granted scope.
    pub target_authority_scope: ClockAuthorityScope,
    /// Optional non-empty subset of the parent declaration's accepted forms; `None` retains the parent's forms unchanged and fails closed if any retained form exceeds `target_authority_scope`.
    pub accepted_request_forms: Option<BTreeSet<ClockRequestForm>>,
}

/// Validated `ClockIdentifier::OsClock` adapter declaration sealing a [`ClockDeclaration`] alongside its join-semilattice minimum required [`ClockAuthorityScope`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE, BRANCH-NARROW-RETAINING-FORMS, BRANCH-NARROW-SUBSET-FORMS, BRANCH-OS-DECL-INSPECT-CLOCK-DECLARATION, BRANCH-OS-DECL-INTO-CLOCK-DECLARATION, BRANCH-OS-DECL-INSPECT-IDENTIFIER, BRANCH-OS-DECL-INSPECT-AUTHORITY-SCOPE, BRANCH-OS-DECL-INSPECT-ACCEPTED-FORMS, BRANCH-OS-DECL-ACCEPTS-FORM-TRUE, BRANCH-OS-DECL-ACCEPTS-FORM-FALSE, BRANCH-OS-DECL-INSPECT-MINIMUM-SCOPE, BRANCH-OS-DECL-NO-IRREVERSIBLE-EFFECT, BRANCH-OS-DECL-NO-INNER-SELECTIONS, BRANCH-OS-DECL-POST-ADMISSION-FAILURE
/// // Contract: OsClockDeclaration is constructed via declare_os_clock, supports monotonic narrow_authority_scope retaining or subsetting forms, and exposes read-only accessors and inner ClockDeclaration extraction.
/// // Arrange: admitted WallAndMonotonicReadAndWait settings, wall/monotonic/freshness/retry request forms, and narrowing targets.
/// // Act: declare an OsClockDeclaration, narrow it with a subset of forms and by retaining forms, and inspect every accessor.
/// // Assert: identifier is OsClock, granted and minimum scopes track narrowing monotonically, accepts_request_form reflects membership, static flags hold, and clock_declaration()/into_clock_declaration() match.
/// use std::collections::BTreeSet;
/// use adapter_clock_os::declaration::{
///     DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload,
///     NarrowOsClockAuthorityScopeParams, OsClockDeclarationError, declare_os_clock,
/// };
/// use adapter_clock_os::settings::{
///     AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, admit_os_clock_settings,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockIdentifier, ClockRequestForm, FreshnessWindowBounds,
///     FreshnessWindowBoundsParams, RetryBackoffBounds, RetryBackoffBoundsParams,
/// };
///
/// // Arrange
/// let settings = admit_os_clock_settings(
///     &AdmitOsClockSettingsDeps {},
///     AdmitOsClockSettingsParams {
///         holder_scope_ceiling: ClockAuthorityScope::WallAndMonotonicReadAndWait,
///     },
///     serde_json::json!({ "authority_scope": "wall_and_monotonic_read_and_wait" }),
/// )
/// .expect("valid settings");
/// let freshness = ClockRequestForm::FreshnessWindowCheck(
///     FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
///         declared_window_millis: 60_000,
///         stricter_local_cap_millis: None,
///     })
///     .expect("valid freshness bounds"),
/// );
/// let retry = ClockRequestForm::RetryBackoffWait(
///     RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///         base_delay_millis: 100,
///         max_ceiling_millis: 1_000,
///         max_attempts: 4,
///     })
///     .expect("valid retry bounds"),
/// );
/// let all_forms = BTreeSet::from([
///     ClockRequestForm::WallClockSample,
///     ClockRequestForm::MonotonicSample,
///     freshness,
///     retry,
/// ]);
///
/// // Act
/// let full = declare_os_clock(
///     &DeclareOsClockDeps {},
///     DeclareOsClockParams {
///         settings,
///         narrowed_authority_scope: None,
///     },
///     DeclareOsClockPayload {
///         accepted_request_forms: all_forms.clone(),
///     },
/// )?;
/// let narrowed_subset = full.narrow_authority_scope(NarrowOsClockAuthorityScopeParams {
///     target_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
/// })?;
/// let narrowed_retained = narrowed_subset.narrow_authority_scope(NarrowOsClockAuthorityScopeParams {
///     target_authority_scope: ClockAuthorityScope::WallClockReadOnly,
///     accepted_request_forms: None,
/// })?;
/// let borrowed_inner = narrowed_retained.clock_declaration().clone();
/// let moved_inner = narrowed_retained.clone().into_clock_declaration();
///
/// // Assert
/// assert_eq!(full.identifier(), ClockIdentifier::OsClock);
/// assert_eq!(full.granted_authority_scope(), ClockAuthorityScope::WallAndMonotonicReadAndWait);
/// assert_eq!(full.minimum_required_authority_scope(), ClockAuthorityScope::WallAndMonotonicReadAndWait);
/// assert_eq!(full.accepted_request_forms(), &all_forms);
/// assert!(!full.performs_irreversible_effect());
/// assert!(!full.has_inner_family_selections());
/// assert!(full.can_raise_post_admission_refusal_or_failure());
/// assert_eq!(narrowed_subset.granted_authority_scope(), ClockAuthorityScope::WallAndMonotonicReadOnly);
/// assert_eq!(narrowed_subset.minimum_required_authority_scope(), ClockAuthorityScope::WallClockReadOnly);
/// assert_eq!(narrowed_retained.granted_authority_scope(), ClockAuthorityScope::WallClockReadOnly);
/// assert!(narrowed_retained.accepts_request_form(ClockRequestForm::WallClockSample));
/// assert!(!narrowed_retained.accepts_request_form(retry));
/// assert_eq!(borrowed_inner, moved_inner);
/// Ok::<(), OsClockDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsClockDeclaration {
    pub(super) clock_declaration: ClockDeclaration,
    pub(super) minimum_required_authority_scope: ClockAuthorityScope,
}

/// Secret-free, heap-free, thread-safe pre-fold declaration refusal owned by [`super`], distinct from configuration refusals, port errors, adapter runtime errors, and receipt value refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-OS-DECL-ERROR-DISPLAY, BRANCH-OS-DECL-ERROR-SOURCE-CLOCK-DECLARATION, BRANCH-OS-DECL-ERROR-SOURCE-NONE
/// // Contract: OsClockDeclarationError formats secret-free diagnostics, exposes ClockDeclarationError via Error::source, and returns None on local refusal variants.
/// // Arrange: AuthorityScopeWideningRefused local refusal and ClockDeclaration(EmptyAcceptedRequestForms) refusal.
/// // Act: format both refusals via Display and inspect std::error::Error::source.
/// // Assert: local refusal renders both scope names with source() == None, and ClockDeclaration downcasts source() to ClockDeclarationError::EmptyAcceptedRequestForms.
/// use std::error::Error;
/// use adapter_clock_os::declaration::OsClockDeclarationError;
/// use clock_port::declaration::{ClockAuthorityScope, ClockDeclarationError};
///
/// // Arrange
/// let local_refusal = OsClockDeclarationError::AuthorityScopeWideningRefused {
///     current_scope: ClockAuthorityScope::WallClockReadOnly,
///     requested_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
/// };
/// let upstream_refusal =
///     OsClockDeclarationError::ClockDeclaration(ClockDeclarationError::EmptyAcceptedRequestForms);
///
/// // Act
/// let local_text = format!("{local_refusal}");
/// let local_has_no_source = local_refusal.source().is_none();
/// let recovered = upstream_refusal
///     .source()
///     .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
///     .copied();
///
/// // Assert
/// assert!(local_text.contains(ClockAuthorityScope::WallClockReadOnly.name()));
/// assert!(local_text.contains(ClockAuthorityScope::WallAndMonotonicReadAndWait.name()));
/// assert!(local_has_no_source);
/// assert_eq!(recovered, Some(ClockDeclarationError::EmptyAcceptedRequestForms));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsClockDeclarationError {
    /// Requested authority scope widened beyond or jumped across domains from the current admitted scope.
    AuthorityScopeWideningRefused {
        /// Current admitted [`ClockAuthorityScope`] ceiling.
        current_scope: ClockAuthorityScope,
        /// Rejected [`ClockAuthorityScope`] not permitted by `current_scope`.
        requested_scope: ClockAuthorityScope,
    },
    /// Narrowing requested a [`ClockRequestForm`] absent from the parent declaration's accepted forms.
    NarrowedFormNotAcceptedByParent {
        /// Least offending [`ClockRequestForm`] in ascending canonical `BTreeSet` order absent from the parent declaration.
        offending_form: ClockRequestForm,
    },
    /// Upstream [`clock_port::declaration`] refusal propagated unchanged from [`ClockDeclaration::try_new`].
    ClockDeclaration(ClockDeclarationError),
}

/// Two-arm outcome returned by [`OsClockDeclaration::narrow_authority_scope`].
pub type OsClockDeclarationReturn = Result<OsClockDeclaration, OsClockDeclarationError>;

/// Two-arm outcome returned by [`super::declare_os_clock`].
pub type DeclareOsClockReturn = Result<OsClockDeclaration, OsClockDeclarationError>;

/// Named four-slot declaration function signature for [`super::declare_os_clock`].
pub type DeclareOsClockFn =
    fn(&DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload) -> DeclareOsClockReturn;
