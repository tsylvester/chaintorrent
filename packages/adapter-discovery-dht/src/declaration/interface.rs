//! Declared capability and intake-ceiling constants, closed declaration identifiers,
//! [`DhtDiscoveryDeclaration`] value object, [`DhtDiscoveryDeclarationError`] refusal surface,
//! and four-slot declaration signature types for [`super`].

use discovery_port::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationError, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, MAX_CANDIDATES_PER_SOURCE_LIMIT,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{DhtDiscoverySettings, DhtUdpBindScope};

/// Number of closed locator query forms accepted by `adapter-discovery-dht` (`24`, equal to `DiscoveryLocatorQueryForm::ALL.len()`).
pub const DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT: usize = 24_usize;

/// Number of canonical output codecs supported by `adapter-discovery-dht` (`2`, equal to `SwarmCodecKind::ALL.len()`).
pub const DHT_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT: usize = 2_usize;

/// Maximum per-query candidate peer ceiling admitted by `adapter-discovery-dht` (`256`, equal to [`MAX_CANDIDATES_PER_SOURCE_LIMIT`]).
pub const DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING: usize = 256_usize;

const _: () =
    assert!(DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT == DiscoveryLocatorQueryForm::ALL.len());
const _: () = assert!(DHT_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT == SwarmCodecKind::ALL.len());
const _: () =
    assert!(DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING == MAX_CANDIDATES_PER_SOURCE_LIMIT);

/// Closed identifier naming every closed identifier domain in [`super`] for typed unknown-name refusals.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: DhtDiscoveryDeclarationDomain round-trips canonical spellings via try_from_name and TryFrom<&str>, refuses unknown spellings with UnknownIdentifierName, and ALL is strictly ascending under Ord.
/// // Arrange: DhtDiscoveryDeclarationDomain::ALL and an unrecognized spelling "unknown_domain".
/// // Act: project name(), admit every spelling via TryFrom::try_from, refuse "unknown_domain", and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["domain", "scope_kind"], round-trip succeeds, "unknown_domain" fails with UnknownIdentifierName, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_discovery_dht::declaration::{
///     DhtDiscoveryDeclarationDomain, DhtDiscoveryDeclarationError,
/// };
///
/// // Arrange
/// let all = DhtDiscoveryDeclarationDomain::ALL;
/// let unknown = "unknown_domain";
///
/// // Act
/// let names: Vec<&'static str> = all
///     .into_iter()
///     .map(DhtDiscoveryDeclarationDomain::name)
///     .collect();
/// let round_tripped: Result<Vec<DhtDiscoveryDeclarationDomain>, DhtDiscoveryDeclarationError> =
///     names
///         .iter()
///         .map(|spelling| DhtDiscoveryDeclarationDomain::try_from(*spelling))
///         .collect();
/// let rejected = DhtDiscoveryDeclarationDomain::try_from_name(unknown);
/// let ordered: Vec<DhtDiscoveryDeclarationDomain> = all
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
///     Err(DhtDiscoveryDeclarationError::UnknownIdentifierName {
///         domain: DhtDiscoveryDeclarationDomain::Domain,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), DhtDiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtDiscoveryDeclarationDomain {
    /// [`DhtDiscoveryDeclarationDomain`] domain (`"domain"`).
    Domain,
    /// [`DhtDiscoveryDeclarationScopeKind`] domain (`"scope_kind"`).
    ScopeKind,
}

/// Two-arm boundary admission return type for [`DhtDiscoveryDeclarationDomain::try_from_name`].
pub type DhtDiscoveryDeclarationDomainAdmissionReturn =
    Result<DhtDiscoveryDeclarationDomain, DhtDiscoveryDeclarationError>;

/// Closed identifier distinguishing unnarrowed static catalog capability ceilings from settings-narrowed least-authority adapter declarations.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: DhtDiscoveryDeclarationScopeKind round-trips canonical spellings, refuses unknown spellings with UnknownIdentifierName(ScopeKind), and ALL is strictly ascending.
/// // Arrange: DhtDiscoveryDeclarationScopeKind::ALL and an unrecognized spelling "unrestricted".
/// // Act: project name(), round-trip via try_from_name, reject "unrestricted", and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["static_full_capability", "settings_scoped"], round-trip succeeds, "unrestricted" fails closed, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_discovery_dht::declaration::{
///     DhtDiscoveryDeclarationDomain, DhtDiscoveryDeclarationError,
///     DhtDiscoveryDeclarationScopeKind,
/// };
///
/// // Arrange
/// let all = DhtDiscoveryDeclarationScopeKind::ALL;
/// let unknown = "unrestricted";
///
/// // Act
/// let names: Vec<&'static str> = all
///     .into_iter()
///     .map(DhtDiscoveryDeclarationScopeKind::name)
///     .collect();
/// let round_tripped: Result<Vec<DhtDiscoveryDeclarationScopeKind>, DhtDiscoveryDeclarationError> =
///     names
///         .iter()
///         .map(|spelling| DhtDiscoveryDeclarationScopeKind::try_from_name(spelling))
///         .collect();
/// let rejected = DhtDiscoveryDeclarationScopeKind::try_from_name(unknown);
/// let ordered: Vec<DhtDiscoveryDeclarationScopeKind> = all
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
///     Err(DhtDiscoveryDeclarationError::UnknownIdentifierName {
///         domain: DhtDiscoveryDeclarationDomain::ScopeKind,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), DhtDiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtDiscoveryDeclarationScopeKind {
    /// Unnarrowed static catalog capability ceiling across all 24 query forms and maximum operational bounds (`"static_full_capability"`).
    StaticFullCapability,
    /// Settings-narrowed least-authority adapter declaration bound to admitted settings (`"settings_scoped"`).
    SettingsScoped,
}

/// Two-arm boundary admission return type for [`DhtDiscoveryDeclarationScopeKind::try_from_name`].
pub type DhtDiscoveryDeclarationScopeKindAdmissionReturn =
    Result<DhtDiscoveryDeclarationScopeKind, DhtDiscoveryDeclarationError>;

/// Constructor parameters for [`DhtDiscoveryDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DhtDiscoveryDeclarationConstructorParams {
    /// Whether this declaration represents the unnarrowed static catalog ceiling or a settings-narrowed scope.
    pub scope_kind: DhtDiscoveryDeclarationScopeKind,
    /// Upstream [`DiscoveryDeclaration`] validated for `DiscoveryIdentifier::Dht` invariants.
    pub member_declaration: DiscoveryDeclaration,
    /// Ordered local UDP socket bind scope ceiling.
    pub udp_bind_scope: DhtUdpBindScope,
    /// Bounded Kademlia per-step query fan-out.
    pub query_fan_out: u8,
    /// Bounded concurrent active DHT lookup ceiling.
    pub max_concurrent_lookups: u8,
    /// Bounded KRPC UDP datagram receive buffer ceiling in bytes.
    pub max_udp_datagram_bytes: u16,
    /// Bounded per-query call deadline in milliseconds.
    pub call_deadline_millis: u64,
    /// Bounded exponential retry initial backoff delay in milliseconds.
    pub retry_initial_backoff_millis: u64,
    /// Bounded exponential retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: u64,
    /// Bounded maximum retry attempt count.
    pub max_retry_attempts: u8,
}

/// Immutable adapter member declaration and monotonic least-authority value object over [`discovery_port::declaration`] and [`crate::settings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DhtDiscoveryDeclaration {
    pub(super) scope_kind: DhtDiscoveryDeclarationScopeKind,
    pub(super) member_declaration: DiscoveryDeclaration,
    pub(super) udp_bind_scope: DhtUdpBindScope,
    pub(super) query_fan_out: u8,
    pub(super) max_concurrent_lookups: u8,
    pub(super) max_udp_datagram_bytes: u16,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Two-arm return alias for [`DhtDiscoveryDeclaration::try_new`] and [`DhtDiscoveryDeclaration::narrow_for_settings`].
pub type DhtDiscoveryDeclarationReturn =
    Result<DhtDiscoveryDeclaration, DhtDiscoveryDeclarationError>;

/// Two-arm return alias for [`DhtDiscoveryDeclaration::admits_plan_params`].
pub type DhtDiscoveryPlanAdmissionReturn = Result<(), DhtDiscoveryDeclarationError>;

/// Fieldless collaborator slot for [`super::declare_dht_discovery`] because pre-fold declaration construction invokes zero external ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareDhtDiscoveryDeps {}

/// Fieldless caller-parameter slot for [`super::declare_dht_discovery`] because scope and optional admitted settings travel in [`DeclareDhtDiscoveryPayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareDhtDiscoveryParams {}

/// Closed payload sum for [`super::declare_dht_discovery`] making illegal scope-settings pairs unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeclareDhtDiscoveryPayload {
    /// Construct the unnarrowed static capability ceiling across all 24 query forms and maximum operational bounds.
    StaticFullCapability,
    /// Construct a settings-narrowed least-authority declaration bound to admitted [`DhtDiscoverySettings`].
    SettingsScoped(DhtDiscoverySettings),
}

/// Success return wrapping an admitted [`DhtDiscoveryDeclaration`] from [`super::declare_dht_discovery`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareDhtDiscoverySuccessReturn {
    /// Validated `DiscoveryIdentifier::Dht` adapter declaration.
    pub declaration: DhtDiscoveryDeclaration,
}

/// Two-arm return alias for [`super::declare_dht_discovery`].
pub type DeclareDhtDiscoveryReturn =
    Result<DeclareDhtDiscoverySuccessReturn, DhtDiscoveryDeclarationError>;

/// Standalone four-slot function signature implemented by [`super::declare_dht_discovery`].
pub type DeclareDhtDiscoveryFn = fn(
    &DeclareDhtDiscoveryDeps,
    DeclareDhtDiscoveryParams,
    DeclareDhtDiscoveryPayload,
) -> DeclareDhtDiscoveryReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold declaration refusal for [`super`],
/// separate from `DiscoveryError`, `DhtDiscoverySettingsRefusal`, and `DhtDiscoveryError`.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-INNER-OR-POSTURE-INVALID
/// // Contract: DhtDiscoveryDeclarationError formats secret-free diagnostics, downcasts DiscoveryDeclaration via Error::source, and returns None on local refusal variants.
/// // Arrange: a local UnexpectedInnerServiceExpectation refusal and a wrapped DiscoveryDeclarationError::EmptyAcceptedQueryForms.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: local refusal reports no source while DiscoveryDeclaration downcasts to the exact DiscoveryDeclarationError.
/// use std::error::Error;
/// use adapter_discovery_dht::declaration::DhtDiscoveryDeclarationError;
/// use discovery_port::declaration::DiscoveryDeclarationError;
///
/// // Arrange
/// let local_refusal = DhtDiscoveryDeclarationError::UnexpectedInnerServiceExpectation;
/// let inner = DiscoveryDeclarationError::EmptyAcceptedQueryForms;
/// let wrapped = DhtDiscoveryDeclarationError::from(inner.clone());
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
pub enum DhtDiscoveryDeclarationError {
    /// Upstream [`discovery_port::declaration`] refusal surfaced unchanged via `std::error::Error::source`.
    DiscoveryDeclaration(DiscoveryDeclarationError),
    /// Boundary spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that refused the spelling.
        domain: DhtDiscoveryDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Upstream `DiscoveryDeclaration` did not identify [`DiscoveryIdentifier::Dht`].
    UnexpectedMemberIdentifier {
        /// Non-`Dht` discovery member identifier encountered.
        actual_identifier: DiscoveryIdentifier,
    },
    /// Upstream `DiscoveryDeclaration` omitted a required [`DiscoveryLocatorQueryForm`].
    MissingAcceptedQueryForm {
        /// Required locator query form absent from `accepted_query_forms`.
        missing_form: DiscoveryLocatorQueryForm,
    },
    /// Upstream `DiscoveryDeclaration` did not emit [`CandidatePeerPolicy::ObservedUnfiltered`].
    UnexpectedEmissionPolicy {
        /// Non-`ObservedUnfiltered` emission policy encountered.
        actual_policy: CandidatePeerPolicy,
    },
    /// Upstream `DiscoveryDeclaration` omitted a required [`SwarmCodecKind`].
    MissingSupportedOutputCodec {
        /// Required output codec absent from `supported_output_codecs`.
        missing_codec: SwarmCodecKind,
    },
    /// Upstream `DiscoveryDeclaration` declared a non-`None` inner service expectation.
    UnexpectedInnerServiceExpectation,
    /// Upstream `DiscoveryDeclaration` violated read-only non-irreversible posture, safe idempotent retry, or post-admission failure capability.
    InvalidEffectOrFailurePosture,
    /// `query_fan_out` fell outside `MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT`.
    QueryFanOutOutOfBounds {
        /// Rejected query fan-out value.
        actual_fan_out: u8,
        /// Inclusive minimum permitted fan-out.
        min_fan_out: u8,
        /// Inclusive maximum permitted fan-out.
        max_fan_out: u8,
    },
    /// `max_concurrent_lookups` fell outside `MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS`.
    MaxConcurrentLookupsOutOfBounds {
        /// Rejected concurrent lookup ceiling.
        actual_lookups: u8,
        /// Inclusive minimum permitted lookup ceiling.
        min_lookups: u8,
        /// Inclusive maximum permitted lookup ceiling.
        max_lookups: u8,
    },
    /// `max_udp_datagram_bytes` fell outside `MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES`.
    MaxUdpDatagramBytesOutOfBounds {
        /// Rejected UDP datagram ceiling in bytes.
        actual_bytes: u16,
        /// Inclusive minimum permitted datagram ceiling in bytes.
        min_bytes: u16,
        /// Inclusive maximum permitted datagram ceiling in bytes.
        max_bytes: u16,
    },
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
        /// Rejected retry backoff ceiling in milliseconds.
        ceiling_millis: u64,
    },
    /// `max_retry_attempts` fell outside `MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS`.
    MaxRetryAttemptsOutOfBounds {
        /// Rejected retry attempt ceiling.
        actual_attempts: u8,
        /// Inclusive minimum permitted retry attempt ceiling.
        min_attempts: u8,
        /// Inclusive maximum permitted retry attempt ceiling.
        max_attempts: u8,
    },
    /// `StaticFullCapability` carried non-ceiling bounds or a non-`DualStackUnspecified` UDP bind scope.
    ScopeBoundsMismatch {
        /// Scope kind whose consistency invariant failed.
        scope_kind: DhtDiscoveryDeclarationScopeKind,
    },
    /// Monotonic narrowing attempted to widen `udp_bind_scope` beyond the parent declaration.
    UdpBindScopeWideningRefused {
        /// Parent declaration's UDP bind scope ceiling.
        parent_scope: DhtUdpBindScope,
        /// Requested UDP bind scope exceeding the parent ceiling.
        requested_scope: DhtUdpBindScope,
    },
    /// Monotonic narrowing attempted to raise `max_candidates_per_query` above the parent declaration.
    CandidateLimitWideningRefused {
        /// Parent declaration's per-query candidate ceiling.
        parent_limit: usize,
        /// Requested per-query candidate ceiling exceeding the parent ceiling.
        requested_limit: usize,
    },
    /// Monotonic narrowing attempted to raise `query_fan_out` above the parent declaration.
    QueryFanOutWideningRefused {
        /// Parent declaration's query fan-out ceiling.
        parent_fan_out: u8,
        /// Requested query fan-out exceeding the parent ceiling.
        requested_fan_out: u8,
    },
    /// Monotonic narrowing attempted to raise `max_concurrent_lookups` above the parent declaration.
    MaxConcurrentLookupsWideningRefused {
        /// Parent declaration's lookup concurrency ceiling.
        parent_lookups: u8,
        /// Requested lookup concurrency exceeding the parent ceiling.
        requested_lookups: u8,
    },
    /// Monotonic narrowing attempted to raise `max_udp_datagram_bytes` above the parent declaration.
    MaxUdpDatagramBytesWideningRefused {
        /// Parent declaration's UDP datagram ceiling in bytes.
        parent_bytes: u16,
        /// Requested UDP datagram ceiling exceeding the parent ceiling.
        requested_bytes: u16,
    },
    /// Monotonic narrowing attempted to raise `call_deadline_millis` above the parent declaration.
    CallDeadlineWideningRefused {
        /// Parent declaration's call deadline ceiling in milliseconds.
        parent_deadline_millis: u64,
        /// Requested call deadline exceeding the parent ceiling.
        requested_deadline_millis: u64,
    },
    /// Monotonic narrowing attempted to raise `retry_initial_backoff_millis` above the parent declaration.
    RetryInitialBackoffWideningRefused {
        /// Parent declaration's initial backoff ceiling in milliseconds.
        parent_millis: u64,
        /// Requested initial backoff exceeding the parent ceiling.
        requested_millis: u64,
    },
    /// Monotonic narrowing attempted to raise `retry_backoff_ceiling_millis` above the parent declaration.
    RetryBackoffCeilingWideningRefused {
        /// Parent declaration's backoff ceiling in milliseconds.
        parent_millis: u64,
        /// Requested backoff ceiling exceeding the parent ceiling.
        requested_millis: u64,
    },
    /// Monotonic narrowing attempted to raise `max_retry_attempts` above the parent declaration.
    MaxRetryAttemptsWideningRefused {
        /// Parent declaration's retry attempt ceiling.
        parent_attempts: u8,
        /// Requested retry attempt ceiling exceeding the parent ceiling.
        requested_attempts: u8,
    },
    /// Stage plan did not include [`DiscoveryIdentifier::Dht`] in `configured_sources`.
    PlanExcludesDhtSource,
    /// Stage plan selected an output codec not supported by this declaration.
    PlanOutputCodecUnaccepted {
        /// Unsupported output codec selected by the stage plan.
        output_codec_kind: SwarmCodecKind,
    },
    /// Stage plan requested more candidates per source than this declaration's `max_candidates_per_query`.
    PlanCandidatesPerSourceExceedsDeclaration {
        /// Per-source candidate limit requested by the stage plan.
        requested_limit: usize,
        /// Per-query candidate ceiling declared by this declaration.
        declared_limit: usize,
    },
}
