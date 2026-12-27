//! Static `DiscoveryDeclaration` for `DiscoveryIdentifier::Local` (`ReadOnlyNonIrreversible`, `SafeIdempotentRetry`, `DiscoveryInnerServiceExpectation::None`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`discovery_port::declaration`].
//!
//! This declaration folder binds admitted local LAN discovery settings from [`crate::settings`] to `DiscoveryDeclaration` from [`discovery_port::declaration`] for `DiscoveryIdentifier::Local`, declares zero inner family dependencies (`DiscoveryInnerServiceExpectation::None`) and zero shared transport engine handle for pre-fold declaration-graph cycle checks and composition-root wiring, enforces monotonic least-authority narrowing across `LocalInterfaceScope`, per-query candidate ceilings, call deadlines, and retry-backoff bounds, and verifies stage `DiscoveryStagePlanParams` against admitted query forms, output codecs, and candidate ceilings with zero network, socket, or clock side effects.
//!
//! Requirements:
//! - `SW-02@v2`
//!
//! Architectural surface and owned types (zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, and zero socket, runtime, or transport-engine types on the public surface):
//! - Declared capability and intake-ceiling constants aligning directly with [`discovery_port::declaration`] so pre-fold checks compare exact integers with zero lossy casts:
//!   - `LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT` (`24_usize`, equal to `DiscoveryLocatorQueryForm::ALL.len()`, covering all 24 `BitTorrentV1` and `MerkleStreamNative` root-only, deployment-ciphertext, and deployment-sidecar query forms parameterized over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`]).
//!   - `LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT` (`2_usize`, equal to `SwarmCodecKind::ALL.len()`, admitting both `FieldFrame` and `EvmAbi` canonical encodings from [`protocol_products::swarm_locators`]).
//!   - `LOCAL_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING` (`256_usize`, equal to `MAX_CANDIDATES_PER_SOURCE_LIMIT` in [`discovery_port::declaration`], matching the family per-source candidate ceiling).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total order matching `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary `try_from_name(name: &str) -> <Identifier>AdmissionReturn`, and `TryFrom<&str>`):
//!   - `LocalDiscoveryDeclarationDomain` (`LocalDiscoveryDeclarationDomainAdmissionReturn`; `ALL: [Self; 2]`; `Domain` (`"domain"`), `ScopeKind` (`"scope_kind"`)), typing unknown-name boundary refusals without carrying closed-set domain names as raw text.
//!   - `LocalDiscoveryDeclarationScopeKind` (`LocalDiscoveryDeclarationScopeKindAdmissionReturn`; `ALL: [Self; 2]`; `StaticFullCapability` (`"static_full_capability"`), `SettingsScoped` (`"settings_scoped"`)), distinguishing unnarrowed static catalog capability ceilings from settings-narrowed least-authority adapter declarations.
//! - Adapter member declaration and monotonic authority-narrowing value object over [`discovery_port::declaration`] and [`crate::settings`]:
//!   - `LocalDiscoveryDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Keeps all fields private (`scope_kind: LocalDiscoveryDeclarationScopeKind`, `member_declaration: DiscoveryDeclaration`, `interface_scope: LocalInterfaceScope`, `call_deadline_millis: u64`, `retry_initial_backoff_millis: u64`, `retry_backoff_ceiling_millis: u64`, `max_retry_attempts: u8`) so valid instances exist strictly as outputs of `try_new`, `declare_local_discovery`, or `narrow_for_settings` (correctness by construction).
//!     - Fixes `member_declaration` invariants for `DiscoveryIdentifier::Local`: `identifier() == DiscoveryIdentifier::Local`, `accepted_query_forms() == &BTreeSet::from(DiscoveryLocatorQueryForm::ALL)` (all 24 closed locator query forms), `emission_policy() == CandidatePeerPolicy::ObservedUnfiltered`, `supported_output_codecs() == &BTreeSet::from(SwarmCodecKind::ALL)` (`FieldFrame` and `EvmAbi`), `inner_service_expectation() == &DiscoveryInnerServiceExpectation::None`, `effect_posture() == DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition() == DiscoveryCrashRepetition::SafeIdempotentRetry` (safe bounded retry under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]), and `can_raise_post_admission_failure() == true`.
//!     - Rationale for `emission_policy == CandidatePeerPolicy::ObservedUnfiltered`: LAN broadcast/mDNS datagrams arrive from untrusted local peers; emitting `ObservedUnfiltered` lets `discovery-port` apply stage-configured bogon and reachability admission (`LocalNetwork` or `GlobalUnicast`) centrally without aborting member batch decodes, making the local adapter structurally compatible with both stage peer-admission policies.
//!     - Rationale for `DiscoveryInnerServiceExpectation::None` and zero inner family set: local LAN broadcast/mDNS discovery depends solely on local non-blocking UDP sockets and `clock-port` at runtime, invoking zero inner `chain-port` or `transport-port` calls and keeping peer discovery strictly decoupled from swarm transport engines.
//!     - `StaticFullCapability` binds `max_candidates_per_query: MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`), `interface_scope: LocalInterfaceScope::AllLocalInterfaces`, `call_deadline_millis: MAX_CALL_DEADLINE_MILLIS` (`30_000`), `retry_initial_backoff_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`10_000`), `retry_backoff_ceiling_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS` (`60_000`), and `max_retry_attempts: MAX_MAX_RETRY_ATTEMPTS` (`8`).
//!     - `SettingsScoped` binds `max_candidates_per_query: settings.max_candidates_per_query().get()`, `interface_scope: settings.interface_scope()`, `call_deadline_millis: settings.call_deadline_millis()`, `retry_initial_backoff_millis: settings.retry_initial_backoff_millis()`, `retry_backoff_ceiling_millis: settings.retry_backoff_ceiling_millis()`, and `max_retry_attempts: settings.max_retry_attempts()` from [`crate::settings`].
//!     - Constructed at boundaries via `LocalDiscoveryDeclaration::try_new(params: LocalDiscoveryDeclarationConstructorParams) -> LocalDiscoveryDeclarationReturn` (`Result<LocalDiscoveryDeclaration, LocalDiscoveryDeclarationError>`) or through `declare_local_discovery` and `narrow_for_settings`.
//!     - Exposes read-only accessors (`scope_kind`, `member_id` returning `DiscoveryIdentifier::Local`, `member_declaration`, `interface_scope`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, `max_retry_attempts`, and `accepts_query_form(&self, query_form: DiscoveryLocatorQueryForm) -> bool`), monotonic narrowing `narrow_for_settings(&self, settings: &LocalDiscoverySettings) -> LocalDiscoveryDeclarationReturn`, and pre-fold stage plan admission `admits_plan_params(&self, plan_params: &DiscoveryStagePlanParams) -> LocalDiscoveryPlanAdmissionReturn` (`Result<(), LocalDiscoveryDeclarationError>`).
//! - Distinct pre-fold declaration refusal `LocalDiscoveryDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `From<DiscoveryDeclarationError>`, uniquely owned with zero `Arc`/`Rc`, zero raw secret bytes, and zero socket or runtime handles; separate from `DiscoveryError`, `LocalDiscoverySettingsRefusal`, and `LocalDiscoveryError`):
//!   - `std::error::Error::source` returns `Some(inner)` strictly on `DiscoveryDeclaration(inner)` (surfacing `DiscoveryDeclarationError` unchanged without alteration) and `None` on all other variants.
//!   - Upstream, identifier, and member-invariant variants: `DiscoveryDeclaration(DiscoveryDeclarationError)`, `UnknownIdentifierName { domain: LocalDiscoveryDeclarationDomain, unrecognized_name: String }`, `UnexpectedMemberIdentifier { actual_identifier: DiscoveryIdentifier }`, `MissingAcceptedQueryForm { missing_form: DiscoveryLocatorQueryForm }`, `UnexpectedEmissionPolicy { actual_policy: CandidatePeerPolicy }`, `MissingSupportedOutputCodec { missing_codec: SwarmCodecKind }`, `UnexpectedInnerServiceExpectation`, and `InvalidEffectOrFailurePosture`.
//!   - Operational bound and scope-consistency variants: `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryInitialBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `BackoffCeilingBelowInitialDelay { initial_millis: u64, ceiling_millis: u64 }`, `MaxRetryAttemptsOutOfBounds { actual_attempts: u8, min_attempts: u8, max_attempts: u8 }`, and `ScopeBoundsMismatch { scope_kind: LocalDiscoveryDeclarationScopeKind }`.
//!   - Monotonic narrowing and stage plan admission variants: `InterfaceScopeWideningRefused { parent_scope: LocalInterfaceScope, requested_scope: LocalInterfaceScope }`, `CandidateLimitWideningRefused { parent_limit: usize, requested_limit: usize }`, `CallDeadlineWideningRefused { parent_deadline_millis: u64, requested_deadline_millis: u64 }`, `RetryInitialBackoffWideningRefused { parent_millis: u64, requested_millis: u64 }`, `RetryBackoffCeilingWideningRefused { parent_millis: u64, requested_millis: u64 }`, `MaxRetryAttemptsWideningRefused { parent_attempts: u8, requested_attempts: u8 }`, `PlanExcludesLocalSource`, `PlanOutputCodecUnaccepted { output_codec_kind: SwarmCodecKind }`, and `PlanCandidatesPerSourceExceedsDeclaration { requested_limit: usize, declared_limit: usize }`.
//! - Primary standalone four-slot function and signature aliases:
//!   - `DeclareLocalDiscoveryDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because pre-fold declaration construction invokes zero external ports).
//!   - `DeclareLocalDiscoveryParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because the declaration scope and optional admitted settings travel inside the closed payload sum so illegal scope-settings pairs are unrepresentable).
//!   - Closed payload sum `DeclareLocalDiscoveryPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `StaticFullCapability` and `SettingsScoped(LocalDiscoverySettings)`.
//!   - `DeclareLocalDiscoverySuccessReturn { pub declaration: LocalDiscoveryDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `DeclareLocalDiscoveryReturn = Result<DeclareLocalDiscoverySuccessReturn, LocalDiscoveryDeclarationError>`.
//!   - `DeclareLocalDiscoveryFn = fn(&DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryParams, DeclareLocalDiscoveryPayload) -> DeclareLocalDiscoveryReturn`.
//!   - `declare_local_discovery(deps: &DeclareLocalDiscoveryDeps, params: DeclareLocalDiscoveryParams, payload: DeclareLocalDiscoveryPayload) -> DeclareLocalDiscoveryReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for `DeclareLocalDiscoveryDeps`, `DeclareLocalDiscoveryParams`, `LocalDiscoveryDeclarationConstructorParams`, `LocalDiscoveryDeclaration`, and `DeclareLocalDiscoverySuccessReturn`, plus `mock_declare_local_discovery` matching `DeclareLocalDiscoveryFn`.
//!   - Deterministic seeded `proptest` strategy `arb_local_discovery_declaration` generating both `StaticFullCapability` and `SettingsScoped` declarations across all three `LocalInterfaceScope` variants and valid candidate-limit, deadline, and backoff bounds.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across `LocalDiscoveryDeclarationDomain` and `LocalDiscoveryDeclarationScopeKind`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `LocalDiscoveryDeclarationDomain` or `LocalDiscoveryDeclarationScopeKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant spelling in the target identifier's `ALL` slice (`TryFrom<&str>` delegates to `try_from_name`).
//!   Decision: total spelling scan across `ALL` locates the unique closed variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(LocalDiscoveryDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `LocalDiscoveryDeclarationDomain`, `LocalDiscoveryDeclarationScopeKind`, `LocalDiscoveryDeclaration`, and `DeclareLocalDiscoverySuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`ALL` slices), `LocalDiscoveryDeclaration`, or `DeclareLocalDiscoverySuccessReturn` values are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) orders every unit closed-set enum strictly in declaration order matching its `ALL` slice and orders structs lexicographically by declared fields. Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`LocalDiscoveryDeclaration::try_new`, accessors, `narrow_for_settings`, and `admits_plan_params`):
//! - `BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FORMS-INVALID`: Condition: `params.member_declaration.identifier() != DiscoveryIdentifier::Local`, `accepted_query_forms()` omits any variant of `DiscoveryLocatorQueryForm::ALL`, `emission_policy() != CandidatePeerPolicy::ObservedUnfiltered`, or `supported_output_codecs()` omits any variant of `SwarmCodecKind::ALL`.
//!   Decision: enforces `DiscoveryIdentifier::Local` identity, full 24-form query acceptance, `ObservedUnfiltered` member emission, and dual `FieldFrame`/`EvmAbi` codec support (`SW-02@v2`). Dependency: `DiscoveryDeclaration::{identifier, accepted_query_forms, emission_policy, supported_output_codecs}` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(LocalDiscoveryDeclarationError::UnexpectedMemberIdentifier { actual_identifier })`, `Err(LocalDiscoveryDeclarationError::MissingAcceptedQueryForm { missing_form })`, `Err(LocalDiscoveryDeclarationError::UnexpectedEmissionPolicy { actual_policy })`, or `Err(LocalDiscoveryDeclarationError::MissingSupportedOutputCodec { missing_codec })`.
//! - `BRANCH-DECLARATION-TRY-NEW-INNER-OR-POSTURE-INVALID`: Condition: `inner_service_expectation() != &DiscoveryInnerServiceExpectation::None`, `effect_posture() != DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition() != DiscoveryCrashRepetition::SafeIdempotentRetry`, or `!can_raise_post_admission_failure()`.
//!   Decision: enforces zero inner family expectations, read-only non-irreversible posture, safe idempotent retry under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and declared post-admission failure capability (`SW-02@v2`). Dependency: `DiscoveryDeclaration::{inner_service_expectation, effect_posture, crash_repetition, can_raise_post_admission_failure}` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(LocalDiscoveryDeclarationError::UnexpectedInnerServiceExpectation)` or `Err(LocalDiscoveryDeclarationError::InvalidEffectOrFailurePosture)`.
//! - `BRANCH-DECLARATION-TRY-NEW-BOUNDS-OR-SCOPE-MISMATCH`: Condition: `params.call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`, `params.retry_initial_backoff_millis` lies outside `MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS`, `params.retry_backoff_ceiling_millis` lies outside `MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS`, `params.retry_backoff_ceiling_millis < params.retry_initial_backoff_millis`, `params.max_retry_attempts` lies outside `MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS`, or `StaticFullCapability` carries non-ceiling `max_candidates_per_query`, non-`AllLocalInterfaces` `interface_scope`, or non-ceiling deadline/backoff/retry bounds.
//!   Decision: enforces operational deadline, monotonic backoff-window, and retry-count bounds from [`crate::settings`] and exact ceiling agreement on `StaticFullCapability`. Dependency: `DiscoveryDeclaration::max_candidates_per_query` from [`discovery_port::declaration`], bound constants from [`crate::settings`].
//!   Outcome: returns `Err(LocalDiscoveryDeclarationError::CallDeadlineOutOfBounds { actual_millis, min_millis, max_millis })`, `Err(LocalDiscoveryDeclarationError::RetryInitialBackoffOutOfBounds { actual_millis, min_millis, max_millis })`, `Err(LocalDiscoveryDeclarationError::RetryBackoffCeilingOutOfBounds { actual_millis, min_millis, max_millis })`, `Err(LocalDiscoveryDeclarationError::BackoffCeilingBelowInitialDelay { initial_millis, ceiling_millis })`, `Err(LocalDiscoveryDeclarationError::MaxRetryAttemptsOutOfBounds { actual_attempts, min_attempts, max_attempts })`, or `Err(LocalDiscoveryDeclarationError::ScopeBoundsMismatch { scope_kind })`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS`: Condition: `params` satisfies all member identity, accepted query-form, `ObservedUnfiltered` emission, dual codec, zero inner-service, read-only retry posture, operational bound, and scope-consistency invariants.
//!   Decision: constructs immutable `LocalDiscoveryDeclaration` and exposes every read-only accessor (`scope_kind`, `member_id`, `member_declaration`, `interface_scope`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, `max_retry_attempts`, and `accepts_query_form`). Dependency: `DiscoveryDeclaration::accepts_query_form` from [`discovery_port::declaration`].
//!   Outcome: returns `Ok(LocalDiscoveryDeclaration)` (and each accessor returns its stored value or `member_declaration.accepts_query_form(query_form)`).
//! - `BRANCH-NARROW-FOR-SETTINGS-WIDENING-REFUSED`: Condition: `settings.interface_scope() > self.interface_scope`, `settings.max_candidates_per_query().get() > self.member_declaration.max_candidates_per_query()`, `settings.call_deadline_millis() > self.call_deadline_millis`, `settings.retry_initial_backoff_millis() > self.retry_initial_backoff_millis`, `settings.retry_backoff_ceiling_millis() > self.retry_backoff_ceiling_millis`, or `settings.max_retry_attempts() > self.max_retry_attempts`.
//!   Decision: enforces monotonic least-authority narrowing across interface scope (`LoopbackOnly < PrivateLanInterfaces < AllLocalInterfaces`), candidate ceiling, call deadline, retry backoff delays, and retry attempt ceiling. Dependency: `LocalDiscoverySettings` accessors from [`crate::settings`], `DiscoveryDeclaration::max_candidates_per_query` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(LocalDiscoveryDeclarationError::InterfaceScopeWideningRefused { parent_scope, requested_scope })`, `Err(LocalDiscoveryDeclarationError::CandidateLimitWideningRefused { parent_limit, requested_limit })`, `Err(LocalDiscoveryDeclarationError::CallDeadlineWideningRefused { parent_deadline_millis, requested_deadline_millis })`, `Err(LocalDiscoveryDeclarationError::RetryInitialBackoffWideningRefused { parent_millis, requested_millis })`, `Err(LocalDiscoveryDeclarationError::RetryBackoffCeilingWideningRefused { parent_millis, requested_millis })`, or `Err(LocalDiscoveryDeclarationError::MaxRetryAttemptsWideningRefused { parent_attempts, requested_attempts })`.
//! - `BRANCH-NARROW-FOR-SETTINGS-VALID`: Condition: every operational bound and `interface_scope` in `settings` is monotonically within `self`.
//!   Decision: constructs the narrowed `DiscoveryDeclaration` via `DiscoveryDeclaration::try_new` (propagating `DiscoveryDeclarationError` unchanged if refused) with `settings.max_candidates_per_query().get()`, and returns the `SettingsScoped` `LocalDiscoveryDeclaration` (`SW-02@v2`). Dependency: `DiscoveryDeclaration::try_new` from [`discovery_port::declaration`], `LocalDiscoverySettings` accessors from [`crate::settings`].
//!   Outcome: returns `Ok(LocalDiscoveryDeclaration)` with `scope_kind() == LocalDiscoveryDeclarationScopeKind::SettingsScoped`.
//! - `BRANCH-ADMITS-PLAN-PARAMS-REFUSED`: Condition: `!plan_params.includes_source(DiscoveryIdentifier::Local)`, `!self.member_declaration.supports_output_codec(plan_params.output_codec_kind())`, or `plan_params.max_candidates_per_source() > self.member_declaration.max_candidates_per_query()`.
//!   Decision: checks configured source inclusion, supported output codec, and per-source candidate ceiling against `self.member_declaration` (`SW-02@v2`). Dependency: `DiscoveryStagePlanParams::{includes_source, output_codec_kind, max_candidates_per_source}` and `DiscoveryDeclaration::{supports_output_codec, max_candidates_per_query}` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(LocalDiscoveryDeclarationError::PlanExcludesLocalSource)`, `Err(LocalDiscoveryDeclarationError::PlanOutputCodecUnaccepted { output_codec_kind })`, or `Err(LocalDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration { requested_limit, declared_limit })`.
//! - `BRANCH-ADMITS-PLAN-PARAMS-VALID`: Condition: `plan_params` includes `DiscoveryIdentifier::Local`, selects a supported output codec, and requests `max_candidates_per_source() <= self.member_declaration.max_candidates_per_query()`.
//!   Decision: confirms the stage plan falls strictly inside this declaration's admitted capability surface (admitting both `DiscoveryAdmittedPeerPolicy::LocalNetwork` and `DiscoveryAdmittedPeerPolicy::GlobalUnicast` because member emission is `ObservedUnfiltered` and `discovery-port` applies stage peer filtering centrally). Dependency: `DiscoveryStagePlanParams` and `DiscoveryDeclaration` accessors from [`discovery_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`declare_local_discovery`):
//! - `BRANCH-DECLARE-STATIC-FULL-CAPABILITY`: Condition: `payload` is `DeclareLocalDiscoveryPayload::StaticFullCapability`.
//!   Decision: constructs the unnarrowed `DiscoveryDeclaration` for `DiscoveryIdentifier::Local` across all 24 `DiscoveryLocatorQueryForm::ALL` query forms, `CandidatePeerPolicy::ObservedUnfiltered`, both `SwarmCodecKind::ALL` codecs, `MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`), `DiscoveryInnerServiceExpectation::None`, `DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `DiscoveryCrashRepetition::SafeIdempotentRetry`, and `can_raise_post_admission_failure: true` via `DiscoveryDeclaration::try_new`, binding `LocalInterfaceScope::AllLocalInterfaces` and all operational ceiling constants from [`crate::settings`] (`SW-02@v2`). Dependency: `DiscoveryDeclaration::try_new` from [`discovery_port::declaration`].
//!   Outcome: returns `Ok(DeclareLocalDiscoverySuccessReturn { declaration })` with `declaration.scope_kind() == LocalDiscoveryDeclarationScopeKind::StaticFullCapability` (or propagates `Err(LocalDiscoveryDeclarationError::DiscoveryDeclaration(source))` unchanged).
//! - `BRANCH-DECLARE-SETTINGS-SCOPED-VALID`: Condition: `payload` is `DeclareLocalDiscoveryPayload::SettingsScoped(settings)`.
//!   Decision: constructs the static full-capability declaration and monotonically narrows it via `narrow_for_settings(&settings)` to the admitted `interface_scope`, `max_candidates_per_query`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` (`SW-02@v2`). Dependency: `DiscoveryDeclaration::try_new` from [`discovery_port::declaration`], `LocalDiscoveryDeclaration::narrow_for_settings`, `LocalDiscoverySettings` accessors from [`crate::settings`].
//!   Outcome: returns `Ok(DeclareLocalDiscoverySuccessReturn { declaration })` with `declaration.scope_kind() == LocalDiscoveryDeclarationScopeKind::SettingsScoped` (or propagates `Err(LocalDiscoveryDeclarationError::DiscoveryDeclaration(source))` unchanged).

mod error_fmt;
mod impls;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration;

use discovery_port::declaration::MAX_CANDIDATES_PER_SOURCE_LIMIT;

use crate::settings::{
    LocalInterfaceScope, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
};

pub use self::interface::{
    DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryFn, DeclareLocalDiscoveryParams,
    DeclareLocalDiscoveryPayload, DeclareLocalDiscoveryReturn, DeclareLocalDiscoverySuccessReturn,
    LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT, LOCAL_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING,
    LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT, LocalDiscoveryDeclaration,
    LocalDiscoveryDeclarationConstructorParams, LocalDiscoveryDeclarationDomain,
    LocalDiscoveryDeclarationDomainAdmissionReturn, LocalDiscoveryDeclarationError,
    LocalDiscoveryDeclarationReturn, LocalDiscoveryDeclarationScopeKind,
    LocalDiscoveryDeclarationScopeKindAdmissionReturn, LocalDiscoveryPlanAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeclareLocalDiscoveryDepsOverrides, DeclareLocalDiscoveryParamsOverrides,
    DeclareLocalDiscoverySuccessReturnOverrides,
    LocalDiscoveryDeclarationConstructorParamsOverrides, LocalDiscoveryDeclarationOverrides,
    arb_local_discovery_declaration, build_declare_local_discovery_deps,
    build_declare_local_discovery_params, build_declare_local_discovery_success_return,
    build_local_discovery_declaration, build_local_discovery_declaration_constructor_params,
    mock_declare_local_discovery,
};

fn build_static_full_capability_declaration() -> LocalDiscoveryDeclarationReturn {
    let member_declaration =
        self::impls::build_local_member_declaration(MAX_CANDIDATES_PER_SOURCE_LIMIT)?;
    LocalDiscoveryDeclaration::try_new(LocalDiscoveryDeclarationConstructorParams {
        scope_kind: LocalDiscoveryDeclarationScopeKind::StaticFullCapability,
        member_declaration,
        interface_scope: LocalInterfaceScope::AllLocalInterfaces,
        call_deadline_millis: MAX_CALL_DEADLINE_MILLIS,
        retry_initial_backoff_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        retry_backoff_ceiling_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        max_retry_attempts: MAX_MAX_RETRY_ATTEMPTS,
    })
}

/// Constructs a static full-capability or settings-narrowed [`LocalDiscoveryDeclaration`] for
/// `DiscoveryIdentifier::Local` with zero inner family dependencies and zero network, socket, or
/// clock side effects.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-SETTINGS-SCOPED-VALID, BRANCH-ADMITS-PLAN-PARAMS-VALID, BRANCH-ADMITS-PLAN-PARAMS-REFUSED
/// // Contract: declare_local_discovery constructs both StaticFullCapability and SettingsScoped declarations and enforces per-source candidate ceilings on stage plans.
/// // Arrange: fieldless deps/params, admitted LoopbackOnly settings capped at 32 candidates, a valid 32-candidate Local plan, and an oversized 64-candidate Local plan.
/// // Act: invoke declare_local_discovery for static and settings-scoped payloads, then check admits_plan_params on the settings-scoped declaration.
/// // Assert: static declaration exposes all 24 query forms and 2 codecs, settings-scoped declaration admits the 32-candidate plan and refuses the 64-candidate plan with PlanCandidatesPerSourceExceedsDeclaration.
/// use std::collections::BTreeSet;
/// use adapter_discovery_local::declaration::{
///     DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryParams, DeclareLocalDiscoveryPayload,
///     LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT, LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT,
///     LocalDiscoveryDeclarationError, LocalDiscoveryDeclarationScopeKind,
///     declare_local_discovery,
/// };
/// use adapter_discovery_local::settings::{
///     AdmitLocalDiscoverySettingsDeps, AdmitLocalDiscoverySettingsParams, LocalInterfaceScope,
///     admit_local_discovery_settings,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryStagePlanParams,
///     DiscoveryStagePlanParamsConstructorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::swarm_locators::SwarmCodecKind;
///
/// // Arrange
/// let deps = DeclareLocalDiscoveryDeps {};
/// let params = DeclareLocalDiscoveryParams {};
/// let settings_deps = AdmitLocalDiscoverySettingsDeps {};
/// let settings_params = AdmitLocalDiscoverySettingsParams {};
/// let scoped_settings = admit_local_discovery_settings(
///     &settings_deps,
///     settings_params,
///     serde_json::json!({
///         "interface_scope": "loopback_only",
///         "max_candidates_per_query": 32
///     }),
/// )
/// .expect("valid settings JSON must admit");
/// let admitted_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([DiscoveryIdentifier::Local]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::LocalNetwork,
///         output_codec_kind: SwarmCodecKind::FieldFrame,
///         max_candidates_per_source: 32,
///         max_aggregated_candidates: 32,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
/// let oversized_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([DiscoveryIdentifier::Local]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::EvmAbi,
///         max_candidates_per_source: 64,
///         max_aggregated_candidates: 64,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
///
/// // Act
/// let static_out = declare_local_discovery(
///     &deps,
///     params,
///     DeclareLocalDiscoveryPayload::StaticFullCapability,
/// )?;
/// let scoped_out = declare_local_discovery(
///     &deps,
///     params,
///     DeclareLocalDiscoveryPayload::SettingsScoped(scoped_settings),
/// )?;
/// let plan_ok = scoped_out.declaration.admits_plan_params(&admitted_plan);
/// let plan_err = scoped_out.declaration.admits_plan_params(&oversized_plan);
///
/// // Assert
/// assert_eq!(
///     static_out.declaration.scope_kind(),
///     LocalDiscoveryDeclarationScopeKind::StaticFullCapability
/// );
/// assert_eq!(
///     static_out.declaration.member_declaration().accepted_query_forms().len(),
///     LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT
/// );
/// assert_eq!(
///     static_out.declaration.member_declaration().supported_output_codecs().len(),
///     LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT
/// );
/// assert_eq!(
///     scoped_out.declaration.scope_kind(),
///     LocalDiscoveryDeclarationScopeKind::SettingsScoped
/// );
/// assert_eq!(
///     scoped_out.declaration.interface_scope(),
///     LocalInterfaceScope::LoopbackOnly
/// );
/// assert_eq!(plan_ok, Ok(()));
/// assert_eq!(
///     plan_err,
///     Err(LocalDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
///         requested_limit: 64,
///         declared_limit: 32,
///     })
/// );
/// # Ok::<(), LocalDiscoveryDeclarationError>(())
/// ```
pub fn declare_local_discovery(
    deps: &DeclareLocalDiscoveryDeps,
    params: DeclareLocalDiscoveryParams,
    payload: DeclareLocalDiscoveryPayload,
) -> DeclareLocalDiscoveryReturn {
    let DeclareLocalDiscoveryDeps {} = *deps;
    let DeclareLocalDiscoveryParams {} = params;

    let static_declaration = build_static_full_capability_declaration()?;
    let declaration = match payload {
        DeclareLocalDiscoveryPayload::StaticFullCapability => static_declaration,
        DeclareLocalDiscoveryPayload::SettingsScoped(settings) => {
            static_declaration.narrow_for_settings(&settings)?
        }
    };
    Ok(DeclareLocalDiscoverySuccessReturn { declaration })
}
