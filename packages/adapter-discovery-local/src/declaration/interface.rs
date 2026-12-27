//! Declared capability and intake-ceiling constants, closed declaration identifiers,
//! [`LocalDiscoveryDeclaration`] value object, [`LocalDiscoveryDeclarationError`] refusal surface,
//! and four-slot declaration signature types for [`super`].

use discovery_port::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationError, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, MAX_CANDIDATES_PER_SOURCE_LIMIT,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{LocalDiscoverySettings, LocalInterfaceScope};

/// Number of accepted locator query forms supported by `adapter-discovery-local` (`24`, equal to `DiscoveryLocatorQueryForm::ALL.len()`).
pub const LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT: usize = 24_usize;

/// Number of supported output codecs for `adapter-discovery-local` (`2`, equal to `SwarmCodecKind::ALL.len()`).
pub const LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT: usize = 2_usize;

/// Maximum per-query candidate peer ceiling for `adapter-discovery-local` (`256`, equal to [`MAX_CANDIDATES_PER_SOURCE_LIMIT`]).
pub const LOCAL_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING: usize = 256_usize;

const _: () =
    assert!(LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT == DiscoveryLocatorQueryForm::ALL.len());
const _: () = assert!(LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT == SwarmCodecKind::ALL.len());
const _: () =
    assert!(LOCAL_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING == MAX_CANDIDATES_PER_SOURCE_LIMIT);

/// Closed identifier naming every closed identifier domain in [`super`] for typed unknown-name refusals.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: LocalDiscoveryDeclarationDomain round-trips canonical spellings via try_from_name and TryFrom<&str>, refuses unknown spellings with UnknownIdentifierName, and ALL is strictly ascending under Ord.
/// // Arrange: LocalDiscoveryDeclarationDomain::ALL and an unrecognized spelling "unknown_domain".
/// // Act: project name(), admit every spelling via TryFrom::try_from, refuse "unknown_domain", and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["domain", "scope_kind"], round-trip succeeds, "unknown_domain" fails with UnknownIdentifierName, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_discovery_local::declaration::{
///     LocalDiscoveryDeclarationDomain, LocalDiscoveryDeclarationError,
/// };
///
/// // Arrange
/// let all = LocalDiscoveryDeclarationDomain::ALL;
/// let unknown = "unknown_domain";
///
/// // Act
/// let names: Vec<&'static str> = all
///     .into_iter()
///     .map(LocalDiscoveryDeclarationDomain::name)
///     .collect();
/// let round_tripped: Result<Vec<LocalDiscoveryDeclarationDomain>, LocalDiscoveryDeclarationError> =
///     names
///         .iter()
///         .map(|spelling| LocalDiscoveryDeclarationDomain::try_from(*spelling))
///         .collect();
/// let rejected = LocalDiscoveryDeclarationDomain::try_from_name(unknown);
/// let ordered: Vec<LocalDiscoveryDeclarationDomain> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(names, vec!["domain", "scope_kind"]);
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(LocalDiscoveryDeclarationError::UnknownIdentifierName {
///         domain: LocalDiscoveryDeclarationDomain::Domain,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), LocalDiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoveryDeclarationDomain {
    /// [`LocalDiscoveryDeclarationDomain`] domain (`"domain"`).
    Domain,
    /// [`LocalDiscoveryDeclarationScopeKind`] domain (`"scope_kind"`).
    ScopeKind,
}

/// Two-arm boundary admission return type for [`LocalDiscoveryDeclarationDomain::try_from_name`].
pub type LocalDiscoveryDeclarationDomainAdmissionReturn =
    Result<LocalDiscoveryDeclarationDomain, LocalDiscoveryDeclarationError>;

/// Closed identifier distinguishing unnarrowed static catalog capability ceilings from settings-narrowed least-authority adapter declarations (`SW-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: LocalDiscoveryDeclarationScopeKind round-trips canonical spellings, refuses unknown spellings with UnknownIdentifierName(ScopeKind), and ALL is strictly ascending.
/// // Arrange: LocalDiscoveryDeclarationScopeKind::ALL and an unrecognized spelling "unrestricted".
/// // Act: project name(), round-trip via try_from_name, reject "unrestricted", and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["static_full_capability", "settings_scoped"], round-trip succeeds, "unrestricted" fails closed, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_discovery_local::declaration::{
///     LocalDiscoveryDeclarationDomain, LocalDiscoveryDeclarationError,
///     LocalDiscoveryDeclarationScopeKind,
/// };
///
/// // Arrange
/// let all = LocalDiscoveryDeclarationScopeKind::ALL;
/// let unknown = "unrestricted";
///
/// // Act
/// let names: Vec<&'static str> = all
///     .into_iter()
///     .map(LocalDiscoveryDeclarationScopeKind::name)
///     .collect();
/// let round_tripped: Result<Vec<LocalDiscoveryDeclarationScopeKind>, LocalDiscoveryDeclarationError> =
///     names
///         .iter()
///         .map(|spelling| LocalDiscoveryDeclarationScopeKind::try_from_name(spelling))
///         .collect();
/// let rejected = LocalDiscoveryDeclarationScopeKind::try_from_name(unknown);
/// let ordered: Vec<LocalDiscoveryDeclarationScopeKind> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(names, vec!["static_full_capability", "settings_scoped"]);
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(LocalDiscoveryDeclarationError::UnknownIdentifierName {
///         domain: LocalDiscoveryDeclarationDomain::ScopeKind,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), LocalDiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoveryDeclarationScopeKind {
    /// Unnarrowed static catalog capability ceiling (`"static_full_capability"`).
    StaticFullCapability,
    /// Settings-narrowed least-authority adapter declaration bound to admitted settings (`"settings_scoped"`).
    SettingsScoped,
}

/// Two-arm boundary admission return type for [`LocalDiscoveryDeclarationScopeKind::try_from_name`].
pub type LocalDiscoveryDeclarationScopeKindAdmissionReturn =
    Result<LocalDiscoveryDeclarationScopeKind, LocalDiscoveryDeclarationError>;

/// Constructor parameters for [`LocalDiscoveryDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDiscoveryDeclarationConstructorParams {
    /// Whether this declaration represents the unnarrowed static catalog ceiling or a settings-narrowed scope.
    pub scope_kind: LocalDiscoveryDeclarationScopeKind,
    /// Upstream [`DiscoveryDeclaration`] validated for `DiscoveryIdentifier::Local` invariants.
    pub member_declaration: DiscoveryDeclaration,
    /// Admitted LAN interface scope (`LoopbackOnly < PrivateLanInterfaces < AllLocalInterfaces`).
    pub interface_scope: LocalInterfaceScope,
    /// Bounded per-query call deadline in milliseconds.
    pub call_deadline_millis: u64,
    /// Bounded initial exponential retry backoff in milliseconds.
    pub retry_initial_backoff_millis: u64,
    /// Bounded exponential retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: u64,
    /// Bounded maximum retry attempt count (`0..=8`).
    pub max_retry_attempts: u8,
}

/// Immutable adapter member declaration and monotonic least-authority value object over [`discovery_port::declaration`] and [`crate::settings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDiscoveryDeclaration {
    pub(super) scope_kind: LocalDiscoveryDeclarationScopeKind,
    pub(super) member_declaration: DiscoveryDeclaration,
    pub(super) interface_scope: LocalInterfaceScope,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Two-arm return alias for [`LocalDiscoveryDeclaration::try_new`] and [`LocalDiscoveryDeclaration::narrow_for_settings`].
pub type LocalDiscoveryDeclarationReturn =
    Result<LocalDiscoveryDeclaration, LocalDiscoveryDeclarationError>;

/// Two-arm return alias for [`LocalDiscoveryDeclaration::admits_plan_params`].
pub type LocalDiscoveryPlanAdmissionReturn = Result<(), LocalDiscoveryDeclarationError>;

/// Fieldless collaborator slot for [`super::declare_local_discovery`] because pre-fold declaration construction invokes zero external ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareLocalDiscoveryDeps {}

/// Fieldless caller-parameter slot for [`super::declare_local_discovery`] because scope and optional admitted settings travel in [`DeclareLocalDiscoveryPayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareLocalDiscoveryParams {}

/// Closed payload sum for [`super::declare_local_discovery`] making illegal scope-settings pairs unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeclareLocalDiscoveryPayload {
    /// Construct the unnarrowed static capability ceiling for `DiscoveryIdentifier::Local`.
    StaticFullCapability,
    /// Construct a settings-narrowed least-authority declaration bound to admitted [`LocalDiscoverySettings`].
    SettingsScoped(LocalDiscoverySettings),
}

/// Success return wrapping an admitted [`LocalDiscoveryDeclaration`] from [`super::declare_local_discovery`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareLocalDiscoverySuccessReturn {
    /// Validated `DiscoveryIdentifier::Local` adapter declaration.
    pub declaration: LocalDiscoveryDeclaration,
}

/// Two-arm return alias for [`super::declare_local_discovery`].
pub type DeclareLocalDiscoveryReturn =
    Result<DeclareLocalDiscoverySuccessReturn, LocalDiscoveryDeclarationError>;

/// Standalone four-slot function signature implemented by [`super::declare_local_discovery`].
pub type DeclareLocalDiscoveryFn = fn(
    &DeclareLocalDiscoveryDeps,
    DeclareLocalDiscoveryParams,
    DeclareLocalDiscoveryPayload,
) -> DeclareLocalDiscoveryReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold declaration refusal for [`super`],
/// separate from `DiscoveryError`, `LocalDiscoverySettingsRefusal`, and `LocalDiscoveryError`.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-ADMITS-PLAN-PARAMS-REFUSED
/// // Contract: LocalDiscoveryDeclarationError formats secret-free diagnostics, downcasts DiscoveryDeclaration via Error::source, and returns None on local refusal variants.
/// // Arrange: a local PlanExcludesLocalSource refusal and a wrapped DiscoveryDeclarationError::EmptyAcceptedQueryForms.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: local refusal reports no source while DiscoveryDeclaration downcasts to the exact DiscoveryDeclarationError.
/// use std::error::Error;
/// use adapter_discovery_local::declaration::LocalDiscoveryDeclarationError;
/// use discovery_port::declaration::DiscoveryDeclarationError;
///
/// // Arrange
/// let local_refusal = LocalDiscoveryDeclarationError::PlanExcludesLocalSource;
/// let inner = DiscoveryDeclarationError::EmptyAcceptedQueryForms;
/// let wrapped = LocalDiscoveryDeclarationError::from(inner.clone());
///
/// // Act
/// let local_msg = local_refusal.to_string();
/// let local_source = local_refusal.source();
/// let recovered = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<DiscoveryDeclarationError>());
///
/// // Assert
/// assert!(!local_msg.is_empty());
/// assert!(local_source.is_none());
/// assert_eq!(recovered, Some(&inner));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalDiscoveryDeclarationError {
    /// Upstream [`discovery_port::declaration`] refusal surfaced unchanged via `std::error::Error::source`.
    DiscoveryDeclaration(DiscoveryDeclarationError),
    /// Boundary spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that refused the spelling.
        domain: LocalDiscoveryDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Upstream `DiscoveryDeclaration` did not identify [`DiscoveryIdentifier::Local`].
    UnexpectedMemberIdentifier {
        /// Non-`Local` discovery member identifier encountered.
        actual_identifier: DiscoveryIdentifier,
    },
    /// Upstream `DiscoveryDeclaration` omitted a required [`DiscoveryLocatorQueryForm`].
    MissingAcceptedQueryForm {
        /// Required locator query form absent from `accepted_query_forms`.
        missing_form: DiscoveryLocatorQueryForm,
    },
    /// Upstream `DiscoveryDeclaration` did not declare [`CandidatePeerPolicy::ObservedUnfiltered`].
    UnexpectedEmissionPolicy {
        /// Actual member emission policy encountered.
        actual_policy: CandidatePeerPolicy,
    },
    /// Upstream `DiscoveryDeclaration` omitted a required [`SwarmCodecKind`].
    MissingSupportedOutputCodec {
        /// Required output codec absent from `supported_output_codecs`.
        missing_codec: SwarmCodecKind,
    },
    /// Upstream `DiscoveryDeclaration` did not declare `DiscoveryInnerServiceExpectation::None`.
    UnexpectedInnerServiceExpectation,
    /// Upstream `DiscoveryDeclaration` violated read-only non-irreversible safe-idempotent-retry or post-admission failure posture.
    InvalidEffectOrFailurePosture,
    /// `call_deadline_millis` fell outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Rejected call deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted call deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum permitted call deadline in milliseconds.
        max_millis: u64,
    },
    /// `retry_initial_backoff_millis` fell outside `MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS`.
    RetryInitialBackoffOutOfBounds {
        /// Rejected initial retry backoff in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted initial retry backoff in milliseconds.
        min_millis: u64,
        /// Inclusive maximum permitted initial retry backoff in milliseconds.
        max_millis: u64,
    },
    /// `retry_backoff_ceiling_millis` fell outside `MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS`.
    RetryBackoffCeilingOutOfBounds {
        /// Rejected retry backoff ceiling in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted retry backoff ceiling in milliseconds.
        min_millis: u64,
        /// Inclusive maximum permitted retry backoff ceiling in milliseconds.
        max_millis: u64,
    },
    /// `retry_backoff_ceiling_millis` was strictly less than `retry_initial_backoff_millis`.
    BackoffCeilingBelowInitialDelay {
        /// Admitted initial retry backoff in milliseconds.
        initial_millis: u64,
        /// Admitted retry backoff ceiling in milliseconds.
        ceiling_millis: u64,
    },
    /// `max_retry_attempts` fell outside `MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS`.
    MaxRetryAttemptsOutOfBounds {
        /// Rejected maximum retry attempt count.
        actual_attempts: u8,
        /// Inclusive minimum permitted retry attempt count.
        min_attempts: u8,
        /// Inclusive maximum permitted retry attempt count.
        max_attempts: u8,
    },
    /// `scope_kind` disagreed with the declared static ceiling bounds or interface scope.
    ScopeBoundsMismatch {
        /// Scope kind whose consistency invariant failed.
        scope_kind: LocalDiscoveryDeclarationScopeKind,
    },
    /// Monotonic narrowing attempted to widen `interface_scope` beyond the parent declaration's scope.
    InterfaceScopeWideningRefused {
        /// Parent declaration's LAN interface scope.
        parent_scope: LocalInterfaceScope,
        /// Requested wider LAN interface scope.
        requested_scope: LocalInterfaceScope,
    },
    /// Monotonic narrowing attempted to raise `max_candidates_per_query` above the parent declaration's ceiling.
    CandidateLimitWideningRefused {
        /// Parent declaration's per-query candidate ceiling.
        parent_limit: usize,
        /// Requested per-query candidate ceiling exceeding the parent ceiling.
        requested_limit: usize,
    },
    /// Monotonic narrowing attempted to raise `call_deadline_millis` above the parent declaration's ceiling.
    CallDeadlineWideningRefused {
        /// Parent declaration's call deadline ceiling in milliseconds.
        parent_deadline_millis: u64,
        /// Requested call deadline exceeding the parent ceiling.
        requested_deadline_millis: u64,
    },
    /// Monotonic narrowing attempted to raise `retry_initial_backoff_millis` above the parent declaration's ceiling.
    RetryInitialBackoffWideningRefused {
        /// Parent declaration's initial retry backoff ceiling in milliseconds.
        parent_millis: u64,
        /// Requested initial retry backoff exceeding the parent ceiling.
        requested_millis: u64,
    },
    /// Monotonic narrowing attempted to raise `retry_backoff_ceiling_millis` above the parent declaration's ceiling.
    RetryBackoffCeilingWideningRefused {
        /// Parent declaration's retry backoff ceiling in milliseconds.
        parent_millis: u64,
        /// Requested retry backoff ceiling exceeding the parent ceiling.
        requested_millis: u64,
    },
    /// Monotonic narrowing attempted to raise `max_retry_attempts` above the parent declaration's ceiling.
    MaxRetryAttemptsWideningRefused {
        /// Parent declaration's maximum retry attempt ceiling.
        parent_attempts: u8,
        /// Requested maximum retry attempts exceeding the parent ceiling.
        requested_attempts: u8,
    },
    /// Stage plan did not include [`DiscoveryIdentifier::Local`] in `configured_sources`.
    PlanExcludesLocalSource,
    /// Stage plan selected a [`SwarmCodecKind`] not supported by this declaration.
    PlanOutputCodecUnaccepted {
        /// Unaccepted output codec selected by the stage plan.
        output_codec_kind: SwarmCodecKind,
    },
    /// Stage plan requested more candidates per source than this declaration's `max_candidates_per_query`.
    PlanCandidatesPerSourceExceedsDeclaration {
        /// Per-source candidate limit requested by the stage plan.
        requested_limit: usize,
        /// Per-source candidate limit admitted by this declaration.
        declared_limit: usize,
    },
}
